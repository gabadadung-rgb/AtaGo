//! Pure and loopback TLS 1.3 mTLS+CRL tests for `atago-auditor` reject-log archival & security
//! (ADR-0098, ADR-0103, ADR-0131).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_auditor::cli::{parse_cli_args, AuditorCommand};
use atago_auditor::error::AuditorError;
use atago_auditor::reject_log_archive::{
    archive_reject_log, enforce_five_year_worm_profile, parse_reject_log_line,
    validate_archive_date, validate_reject_log_lines, verify_reject_logs, RejectLogObjectStore,
    MIN_REJECT_LOG_RETAIN_DAYS,
};
use atago_auditor::tls_config::{
    build_verified_tls13_connector_with_mtls, validate_mtls_crl_params, ClientIdentityParams,
    MtlsCrlParams, TlsConfigError,
};
use atago_auditor::worm_s3::{
    ObjectLockMode, S3EndpointConfig, S3SigV4WormAnchorStore, S3UrlStyle, WormAnchorReceipt,
    WormSecurityProfile,
};
use atago_core::decision::RejectCode;
use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, CrlNumber, ExtendedKeyUsage, KeyUsage,
    SubjectAlternativeName, SubjectKeyIdentifier,
};
use openssl::x509::{X509Builder, X509CrlBuilder, X509NameBuilder, X509RevokedBuilder, X509};

struct InMemoryRejectStore {
    profile: WormSecurityProfile,
    objects: RefCell<BTreeMap<String, Vec<u8>>>,
}

impl InMemoryRejectStore {
    fn new(profile: WormSecurityProfile) -> Self {
        Self {
            profile,
            objects: RefCell::new(BTreeMap::new()),
        }
    }
}

impl RejectLogObjectStore for InMemoryRejectStore {
    fn security_profile(&self) -> &WormSecurityProfile {
        &self.profile
    }

    fn put_raw_object(
        &self,
        key: &str,
        _content_type: &str,
        payload: &[u8],
    ) -> Result<WormAnchorReceipt, AuditorError> {
        self.objects
            .borrow_mut()
            .insert(key.to_owned(), payload.to_vec());
        Ok(WormAnchorReceipt {
            key: key.to_owned(),
            payload_sha256_hex: "ab".repeat(32),
            etag: Some("\"etag-1\"".to_owned()),
            version_id: Some("v1".to_owned()),
        })
    }

    fn list_object_keys(&self, prefix: &str) -> Result<Vec<String>, AuditorError> {
        Ok(self
            .objects
            .borrow()
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn get_object(&self, key: &str) -> Result<Vec<u8>, AuditorError> {
        self.objects
            .borrow()
            .get(key)
            .cloned()
            .ok_or_else(|| AuditorError::WormAnchorError {
                detail: format!("object '{key}' not found"),
            })
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "atago_auditor_9c1b_{label}_{nanos}_{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_ca() -> (X509, PKey<openssl::pkey::Private>) {
    let rsa = Rsa::generate(2048).unwrap();
    let key = PKey::from_rsa(rsa).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "AtaGO Auditor Test CA")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    builder
        .append_extension(KeyUsage::new().key_cert_sign().crl_sign().build().unwrap())
        .unwrap();
    let ski = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(None, None))
        .unwrap();
    builder.append_extension(ski).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (builder.build(), key)
}

fn make_leaf(
    cn: &str,
    serial_num: u32,
    san_ip: Option<&str>,
    is_client: bool,
    ca_cert: &X509,
    ca_key: &PKey<openssl::pkey::Private>,
) -> (X509, PKey<openssl::pkey::Private>) {
    let rsa = Rsa::generate(2048).unwrap();
    let key = PKey::from_rsa(rsa).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(serial_num).unwrap()).unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(ca_cert.subject_name()).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().build().unwrap())
        .unwrap();
    let eku = if is_client {
        ExtendedKeyUsage::new().client_auth().build().unwrap()
    } else {
        ExtendedKeyUsage::new().server_auth().build().unwrap()
    };
    builder.append_extension(eku).unwrap();
    if let Some(ip) = san_ip {
        let san = SubjectAlternativeName::new()
            .ip(ip)
            .build(&builder.x509v3_context(Some(ca_cert), None))
            .unwrap();
        builder.append_extension(san).unwrap();
    }
    builder.sign(ca_key, MessageDigest::sha256()).unwrap();
    (builder.build(), key)
}

fn make_crl(
    ca_cert: &X509,
    ca_key: &PKey<openssl::pkey::Private>,
    revoked_serial: Option<u32>,
) -> Vec<u8> {
    let mut crl = X509CrlBuilder::new().unwrap();
    crl.set_issuer_name(ca_cert.subject_name()).unwrap();
    crl.set_last_update(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    crl.set_next_update(&Asn1Time::days_from_now(7).unwrap())
        .unwrap();
    let dummy = X509::builder().unwrap();
    let ctx = dummy.x509v3_context(Some(ca_cert), None);
    let aki = AuthorityKeyIdentifier::new()
        .keyid(true)
        .issuer(true)
        .build(&ctx)
        .unwrap();
    crl.append_extension(aki).unwrap();
    crl.append_extension(
        CrlNumber::new(BigNum::from_u32(1).unwrap())
            .unwrap()
            .build()
            .unwrap(),
    )
    .unwrap();
    if let Some(ser) = revoked_serial {
        let mut rb = X509RevokedBuilder::new().unwrap();
        rb.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(ser).unwrap()).unwrap())
            .unwrap();
        rb.set_revocation_date(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        crl.add_revoked(rb.build()).unwrap();
    }
    crl.sign(ca_key, MessageDigest::sha256()).unwrap();
    crl.build().unwrap().to_pem().unwrap()
}

#[test]
fn reject_log_parser_enforces_strict_anti_pii_contract() {
    let t = "11111111111111111111111111111111";
    let e = "22222222222222222222222222222222";
    let ok_line = format!("REJECT tenant_id={t} event_id={e} code=CLOCK_DRIFT");
    let parsed = parse_reject_log_line(&ok_line).unwrap();
    assert_eq!(parsed.tenant_id, [0x11; 16]);
    assert_eq!(parsed.event_id, [0x22; 16]);
    assert_eq!(parsed.code, RejectCode::ClockDrift);

    let pii_line = format!("REJECT tenant_id={t} event_id={e} code=MALFORMED phone=08123");
    assert!(matches!(
        parse_reject_log_line(&pii_line),
        Err(AuditorError::WormContinuityViolation { .. })
    ));

    let bad_hex =
        format!("REJECT tenant_id=1111111111111111111111111111111G event_id={e} code=MALFORMED");
    assert!(parse_reject_log_line(&bad_hex).is_err());

    let wrong_tenant = [0x99; 16];
    let log_bytes = format!("{ok_line}\n").into_bytes();
    assert!(validate_reject_log_lines(&log_bytes, Some(&wrong_tenant)).is_err());
    assert_eq!(
        validate_reject_log_lines(&log_bytes, Some(&[0x11; 16]))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn archive_reject_log_enforces_five_year_object_lock_and_verifies_roundtrip() {
    assert_eq!(MIN_REJECT_LOG_RETAIN_DAYS, 1827);
    assert!(validate_archive_date("2026-12-01").is_ok());
    assert!(validate_archive_date("2026-13-01").is_err());
    assert!(validate_archive_date("26-12-01").is_err());

    let too_short = WormSecurityProfile::StrictAwsKmsObjectLock {
        kms_key_id: None,
        lock_mode: ObjectLockMode::Compliance,
        retain_days: 365,
    };
    assert!(enforce_five_year_worm_profile(&too_short).is_err());

    let no_lock = WormSecurityProfile::S3Compatible {
        sse_aes256: true,
        object_lock: None,
    };
    assert!(enforce_five_year_worm_profile(&no_lock).is_err());

    let tenant = [0x11; 16];
    let log_bytes = b"REJECT tenant_id=11111111111111111111111111111111 event_id=22222222222222222222222222222222 code=BAD_DEVICE_SIG\nREJECT tenant_id=11111111111111111111111111111111 event_id=33333333333333333333333333333333 code=UNBALANCED\n";

    let short_store = InMemoryRejectStore::new(too_short);
    assert!(archive_reject_log(
        &short_store,
        "reject-logs",
        &tenant,
        "2026-12-01",
        log_bytes,
        1_700_000_000_000_000,
    )
    .is_err());

    let five_year_store = InMemoryRejectStore::new(WormSecurityProfile::StrictAwsKmsObjectLock {
        kms_key_id: Some("alias/atago-worm".to_owned()),
        lock_mode: ObjectLockMode::Compliance,
        retain_days: MIN_REJECT_LOG_RETAIN_DAYS,
    });
    let receipt = archive_reject_log(
        &five_year_store,
        "reject-logs",
        &tenant,
        "2026-12-01",
        log_bytes,
        1_700_000_000_000_000,
    )
    .unwrap();
    assert_eq!(receipt.line_count, 2);
    assert!(receipt
        .key
        .starts_with("reject-logs/11111111-1111-1111-1111-111111111111/2026-12-01/"));

    let summary = verify_reject_logs(&five_year_store, "reject-logs", &tenant).unwrap();
    assert_eq!(summary.checked_objects, 1);
    assert_eq!(summary.verified_lines, 2);
    assert!(summary.manifest_sha256_hex.is_some());
}

#[test]
fn auditor_cli_parses_reject_log_and_mtls_crl_flags() {
    std::env::set_var("ATAGO_TEST_9C1B_AK", "AKIA9C1BTEST");
    std::env::set_var("ATAGO_TEST_9C1B_SK", "secret9c1btest");

    let dir = temp_dir("cli");
    let log_file = dir.join("reject.log");
    std::fs::write(&log_file, "REJECT tenant_id=11111111111111111111111111111111 event_id=22222222222222222222222222222222 code=MALFORMED\n").unwrap();

    let args = vec![
        "archive-reject-log".to_owned(),
        "--tenant-id".to_owned(),
        "11111111111111111111111111111111".to_owned(),
        "--reject-log-file".to_owned(),
        log_file.display().to_string(),
        "--archive-date".to_owned(),
        "2026-12-01".to_owned(),
        "--worm-s3-endpoint".to_owned(),
        "https://s3.ap-southeast-3.amazonaws.com".to_owned(),
        "--worm-s3-region".to_owned(),
        "ap-southeast-3".to_owned(),
        "--worm-s3-bucket".to_owned(),
        "atago-worm-audit".to_owned(),
        "--worm-s3-access-key-env".to_owned(),
        "ATAGO_TEST_9C1B_AK".to_owned(),
        "--worm-s3-secret-key-env".to_owned(),
        "ATAGO_TEST_9C1B_SK".to_owned(),
        "--worm-s3-crl".to_owned(),
        dir.join("ca_crl.txt").display().to_string(),
        "--worm-s3-client-cert".to_owned(),
        dir.join("cli_cert.txt").display().to_string(),
        "--worm-s3-client-key".to_owned(),
        dir.join("cli_priv.txt").display().to_string(),
    ];
    let parsed = parse_cli_args(&args).unwrap();
    assert_eq!(parsed.command, AuditorCommand::ArchiveRejectLog);
    assert_eq!(parsed.archive_date.as_deref(), Some("2026-12-01"));
    assert!(parsed.s3_mtls.crl_path.is_some());
    assert!(parsed.s3_mtls.client_identity.is_some());

    // Unpaired client cert rejects fail-closed
    assert!(matches!(
        validate_mtls_crl_params(None, Some(&dir.join("c.txt")), None),
        Err(TlsConfigError::UnpairedClientIdentity)
    ));

    // HTTP endpoint rejects mTLS/CRL config
    let http_s3 = S3EndpointConfig {
        endpoint_url: "http://127.0.0.1:9000".to_owned(),
        region: "us-east-1".to_owned(),
        bucket: "b".to_owned(),
        key_prefix: "reject-logs".to_owned(),
        access_key_id: "ak".to_owned(),
        secret_access_key: zeroize::Zeroizing::new("sk".to_owned()),
        session_token: None,
        ca_cert_path: None,
        url_style: S3UrlStyle::PathStyle,
        security_profile: WormSecurityProfile::default(),
    };
    assert!(S3SigV4WormAnchorStore::new_with_mtls(http_s3, parsed.s3_mtls).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auditor_tls13_connector_enforces_mtls_and_rejects_revoked_peer_cert() {
    let dir = temp_dir("mtls_crl");
    let (ca_cert, ca_key) = make_ca();
    let (srv_ok_cert, srv_ok_key) =
        make_leaf("127.0.0.1", 10, Some("127.0.0.1"), false, &ca_cert, &ca_key);
    let (srv_rev_cert, srv_rev_key) =
        make_leaf("127.0.0.1", 20, Some("127.0.0.1"), false, &ca_cert, &ca_key);
    let (cli_cert, cli_key) = make_leaf("auditor-client", 30, None, true, &ca_cert, &ca_key);
    let crl_pem = make_crl(&ca_cert, &ca_key, Some(20));

    let ca_file = dir.join("ca_cert.txt");
    let crl_file = dir.join("ca_crl.txt");
    let cli_cert_file = dir.join("cli_cert.txt");
    let cli_key_file = dir.join("cli_priv.txt");
    std::fs::write(&ca_file, ca_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&crl_file, crl_pem).unwrap();
    std::fs::write(&cli_cert_file, cli_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&cli_key_file, cli_key.private_key_to_pem_pkcs8().unwrap()).unwrap();

    let mtls = MtlsCrlParams {
        crl_path: Some(crl_file),
        client_identity: Some(ClientIdentityParams {
            cert_path: cli_cert_file,
            key_path: cli_key_file,
        }),
    };
    let connector = build_verified_tls13_connector_with_mtls(Some(&ca_file), &mtls).unwrap();

    // 1. Non-revoked server + client cert check succeeds
    let mut acc_ok = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
    acc_ok
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acc_ok.set_certificate(&srv_ok_cert).unwrap();
    acc_ok.set_private_key(&srv_ok_key).unwrap();
    acc_ok.cert_store_mut().add_cert(ca_cert.clone()).unwrap();
    acc_ok.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    let acc_ok = acc_ok.build();

    let listener_ok = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_ok = listener_ok.local_addr().unwrap();
    let handle_ok = std::thread::spawn(move || {
        let (stream, _) = listener_ok.accept().unwrap();
        let mut tls = acc_ok.accept(stream).unwrap();
        let mut buf = [0u8; 4];
        let _ = tls.read(&mut buf);
        let _ = tls.write_all(b"PONG");
    });

    let tcp_ok = std::net::TcpStream::connect(addr_ok).unwrap();
    let mut cli_stream = connector.connect("127.0.0.1", tcp_ok).unwrap();
    cli_stream.write_all(b"PING").unwrap();
    let mut resp = [0u8; 4];
    cli_stream.read_exact(&mut resp).unwrap();
    assert_eq!(&resp, b"PONG");
    handle_ok.join().unwrap();

    // 2. Revoked server cert (serial 20) is rejected by CRL
    let mut acc_rev = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
    acc_rev
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acc_rev.set_certificate(&srv_rev_cert).unwrap();
    acc_rev.set_private_key(&srv_rev_key).unwrap();
    let acc_rev = acc_rev.build();

    let listener_rev = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_rev = listener_rev.local_addr().unwrap();
    let handle_rev = std::thread::spawn(move || {
        let (stream, _) = listener_rev.accept().unwrap();
        let _ = acc_rev.accept(stream);
    });
    let tcp_rev = std::net::TcpStream::connect(addr_rev).unwrap();
    assert!(connector.connect("127.0.0.1", tcp_rev).is_err());
    handle_rev.join().unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}
