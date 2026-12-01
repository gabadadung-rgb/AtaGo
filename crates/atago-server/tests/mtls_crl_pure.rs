//! Pure and loopback TLS 1.3 mTLS+CRL verification tests for `atago-server` (ADR-0131).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_server::cli::{parse_server_args, ServerCliOutcome};
use atago_server::http_transport::build_jalur_a_router;
use atago_server::tls_server::{
    bind_jalur_a_listener_with_mtls, serve_on_listener, ServerClientMtlsConfig, ServerTlsMode,
    StartupConfigError, STRICT_TLS13_CIPHERSUITES,
};
use atago_server::vt_signer::{
    OpenBaoVirtualTerminalSigner, VtClientIdentityParams, VtMtlsCrlParams, VtSigningRequest,
    VtTlsPaths,
};
use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslConnector, SslFiletype, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, CrlNumber, ExtendedKeyUsage, KeyUsage,
    SubjectAlternativeName, SubjectKeyIdentifier,
};
use openssl::x509::{X509Builder, X509CrlBuilder, X509NameBuilder, X509RevokedBuilder, X509};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "atago_server_9c1b_{label}_{nanos}_{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_ca() -> (X509, PKey<openssl::pkey::Private>) {
    let rsa = Rsa::generate(2048).unwrap();
    let key = PKey::from_rsa(rsa).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "AtaGO Server Test CA")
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

struct DummyApiDb;

impl atago_server::http_transport::ApiDbConnector for DummyApiDb {
    fn run_in_session<F, T>(
        &self,
        _session: &atago_server::session::ApiSession,
        _op: F,
    ) -> Result<T, atago_server::api_error::ServerError>
    where
        F: FnOnce(
                &mut atago_server::session::VerifiedApiTx<'_>,
            ) -> Result<T, atago_server::api_error::ServerError>
            + Send,
        T: Send,
    {
        Err(atago_server::api_error::ServerError::InternalServerError)
    }
}

#[test]
fn server_cli_parses_client_mtls_and_vt_mtls_flags() {
    let dir = temp_dir("cli");
    let srv_cert = dir.join("srv_cert.txt");
    let srv_key = dir.join("srv_priv.txt");
    let cli_ca = dir.join("cli_ca.txt");
    let cli_crl = dir.join("cli_crl.txt");
    let vt_tok = dir.join("vt_tok.txt");
    let vt_ca = dir.join("vt_ca.txt");
    let vt_cert = dir.join("vt_cli_cert.txt");
    let vt_key = dir.join("vt_cli_priv.txt");
    std::fs::write(&vt_tok, "vt-token-value\n").unwrap();

    let args = vec![
        "--db-host",
        "/var/run/postgresql",
        "--db-name",
        "atago",
        "--db-user",
        "atago_api_user",
        "--tls-cert",
        &srv_cert.display().to_string(),
        "--tls-key",
        &srv_key.display().to_string(),
        "--tls-client-ca",
        &cli_ca.display().to_string(),
        "--tls-client-crl",
        &cli_crl.display().to_string(),
        "--vt-kms-url",
        "https://127.0.0.1:8200",
        "--vt-kms-token-file",
        &vt_tok.display().to_string(),
        "--vt-kms-ca-cert",
        &vt_ca.display().to_string(),
        "--vt-kms-client-cert",
        &vt_cert.display().to_string(),
        "--vt-kms-client-key",
        &vt_key.display().to_string(),
        "--vt-webauthn-origin",
        "https://pos.atago.local",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();

    let ServerCliOutcome::Run(cfg) = parse_server_args(args).unwrap() else {
        panic!("expected Run outcome");
    };
    assert!(cfg.client_mtls.is_some());
    assert!(cfg
        .vt_kms
        .as_ref()
        .unwrap()
        .mtls_crl
        .client_identity
        .is_some());

    let bad = vec![
        "--db-host".to_owned(),
        "/var/run/postgresql".to_owned(),
        "--db-name".to_owned(),
        "atago".to_owned(),
        "--db-user".to_owned(),
        "atago_api_user".to_owned(),
        "--tls-cert".to_owned(),
        srv_cert.display().to_string(),
        "--tls-key".to_owned(),
        srv_key.display().to_string(),
        "--tls-client-crl".to_owned(),
        cli_crl.display().to_string(),
    ];
    let err = parse_server_args(bad).unwrap_err();
    assert!(matches!(
        err,
        atago_server::cli::ServerCliParseError::Startup(
            StartupConfigError::MissingClientCaCertForCrl
        )
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn server_listener_mtls_crl_accepts_valid_and_rejects_revoked_and_missing_client_cert() {
    let dir = temp_dir("listener_mtls");
    let (ca_cert, ca_key) = make_ca();
    let (srv_cert, srv_key) =
        make_leaf("127.0.0.1", 10, Some("127.0.0.1"), false, &ca_cert, &ca_key);
    let (cli_ok_cert, cli_ok_key) = make_leaf("pos-gw-ok", 21, None, true, &ca_cert, &ca_key);
    let (cli_rev_cert, cli_rev_key) = make_leaf("pos-gw-rev", 22, None, true, &ca_cert, &ca_key);
    let crl_pem = make_crl(&ca_cert, &ca_key, Some(22));

    let ca_file = dir.join("ca_cert.txt");
    let crl_file = dir.join("ca_crl.txt");
    let srv_cert_file = dir.join("srv_cert.txt");
    let srv_key_file = dir.join("srv_priv.txt");
    let cli_ok_cert_file = dir.join("cli_ok_cert.txt");
    let cli_ok_key_file = dir.join("cli_ok_priv.txt");
    let cli_rev_cert_file = dir.join("cli_rev_cert.txt");
    let cli_rev_key_file = dir.join("cli_rev_priv.txt");

    std::fs::write(&ca_file, ca_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&crl_file, crl_pem).unwrap();
    std::fs::write(&srv_cert_file, srv_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&srv_key_file, srv_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    std::fs::write(&cli_ok_cert_file, cli_ok_cert.to_pem().unwrap()).unwrap();
    std::fs::write(
        &cli_ok_key_file,
        cli_ok_key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    std::fs::write(&cli_rev_cert_file, cli_rev_cert.to_pem().unwrap()).unwrap();
    std::fs::write(
        &cli_rev_key_file,
        cli_rev_key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();

    let tls_mode = ServerTlsMode::Tls {
        cert_path: srv_cert_file,
        key_path: srv_key_file,
    };
    let client_mtls = ServerClientMtlsConfig {
        client_ca_cert: ca_file.clone(),
        client_crl: Some(crl_file),
    };
    let (listener, acceptor) = bind_jalur_a_listener_with_mtls(
        "127.0.0.1:0".parse().unwrap(),
        &tls_mode,
        Some(&client_mtls),
    )
    .await
    .unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_jalur_a_router(
        atago_server::http_transport::ServerAppState::new(std::sync::Arc::new(DummyApiDb))
            .with_tls_enabled(true),
    );
    let (tx_done, rx_done) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = serve_on_listener(listener, acceptor, app, async move {
            let _ = rx_done.await;
        })
        .await;
    });

    let ca_clone = ca_file.clone();
    let ok_c = cli_ok_cert_file;
    let ok_k = cli_ok_key_file;
    let rev_c = cli_rev_cert_file;
    let rev_k = cli_rev_key_file;

    tokio::task::spawn_blocking(move || {
        let mut b_ok = SslConnector::builder(SslMethod::tls_client()).unwrap();
        b_ok.set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        b_ok.set_ciphersuites(STRICT_TLS13_CIPHERSUITES).unwrap();
        b_ok.set_verify(SslVerifyMode::PEER);
        b_ok.set_ca_file(&ca_clone).unwrap();
        b_ok.set_certificate_chain_file(&ok_c).unwrap();
        b_ok.set_private_key_file(&ok_k, SslFiletype::PEM).unwrap();
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        let mut tls = b_ok.build().connect("127.0.0.1", tcp).unwrap();
        tls.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut buf = String::new();
        tls.read_to_string(&mut buf).unwrap();
        assert!(
            buf.starts_with("HTTP/1.1 ") && buf.contains("strict-transport-security"),
            "unexpected response: {buf}"
        );

        let mut b_no = SslConnector::builder(SslMethod::tls_client()).unwrap();
        b_no.set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        b_no.set_verify(SslVerifyMode::PEER);
        b_no.set_ca_file(&ca_clone).unwrap();
        let tcp2 = std::net::TcpStream::connect(addr).unwrap();
        if let Ok(mut tls2) = b_no.build().connect("127.0.0.1", tcp2) {
            let _ = tls2.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let mut r2 = [0u8; 32];
            let n2 = tls2.read(&mut r2).unwrap_or(0);
            assert_eq!(
                n2, 0,
                "handshake without client cert must not serve app data"
            );
        }

        let mut b_rev = SslConnector::builder(SslMethod::tls_client()).unwrap();
        b_rev
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        b_rev.set_verify(SslVerifyMode::PEER);
        b_rev.set_ca_file(&ca_clone).unwrap();
        b_rev.set_certificate_chain_file(&rev_c).unwrap();
        b_rev
            .set_private_key_file(&rev_k, SslFiletype::PEM)
            .unwrap();
        let tcp3 = std::net::TcpStream::connect(addr).unwrap();
        if let Ok(mut tls3) = b_rev.build().connect("127.0.0.1", tcp3) {
            let _ = tls3.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let mut r3 = [0u8; 32];
            let n3 = tls3.read(&mut r3).unwrap_or(0);
            assert_eq!(n3, 0, "revoked client cert must not serve app data");
        }
    })
    .await
    .unwrap();

    let _ = tx_done.send(());
    let _ = srv_task.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vt_signer_mtls_and_crl_rejects_revoked_server_cert() {
    use atago_server::vt_signer::VirtualTerminalSigner;
    let dir = temp_dir("vt_mtls");
    let (ca_cert, ca_key) = make_ca();
    let (srv_rev_cert, srv_rev_key) =
        make_leaf("127.0.0.1", 40, Some("127.0.0.1"), false, &ca_cert, &ca_key);
    let (cli_cert, cli_key) = make_leaf("atago-server-vt", 41, None, true, &ca_cert, &ca_key);
    let crl_pem = make_crl(&ca_cert, &ca_key, Some(40));

    let ca_file = dir.join("ca_cert.txt");
    let crl_file = dir.join("ca_crl.txt");
    let cli_cert_file = dir.join("cli_cert.txt");
    let cli_key_file = dir.join("cli_priv.txt");
    let tok_file = dir.join("tok.txt");
    std::fs::write(&ca_file, ca_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&crl_file, crl_pem).unwrap();
    std::fs::write(&cli_cert_file, cli_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&cli_key_file, cli_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    std::fs::write(&tok_file, "vt-secret\n").unwrap();

    let mut acc = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
    acc.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    acc.set_certificate(&srv_rev_cert).unwrap();
    acc.set_private_key(&srv_rev_key).unwrap();
    let acc = acc.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let _ = acc.accept(stream);
    });

    let signer = OpenBaoVirtualTerminalSigner::from_paths_with_mtls(
        &format!("https://{addr}"),
        None,
        None,
        None,
        None,
        &tok_file,
        VtTlsPaths {
            ca_cert: Some(&ca_file),
            mtls_crl: &VtMtlsCrlParams {
                crl_path: Some(crl_file),
                client_identity: Some(VtClientIdentityParams {
                    cert_path: cli_cert_file,
                    key_path: cli_key_file,
                }),
            },
        },
    )
    .unwrap();

    let req = VtSigningRequest {
        tenant_id: [0x11; 16],
        device_id: [0x22; 16],
        actor_id: [0x33; 16],
        approver_actor_id: None,
        device_preimage: b"hello",
        approve_preimage: None,
    };
    assert!(signer.sign_vt_envelope(&req).is_err());
    handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
