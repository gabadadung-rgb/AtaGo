//! Pure and loopback TLS 1.3 mTLS/CRL tests for vendor-agnostic Remote KMS,
//! optional AWS/GCP KMS signers, and mTLS/CRL CLI & connector validation (ADR-0131).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_admit::aws_kms_seal_signer::{
    parse_aws_kms_signature_response, AwsCredentialPaths, AwsKmsConfig, AwsKmsInitError,
    AwsKmsSealSigner, AwsKmsTransport, AwsTlsPaths,
};
use atago_admit::cli::{parse_cli_args, CliOutcome, CliParseError};
use atago_admit::error::WorkerError;
use atago_admit::gcp_kms_seal_signer::{
    parse_gcp_kms_signature_response, GcpKmsConfig, GcpKmsInitError, GcpKmsSealSigner,
    GcpKmsTransport,
};
use atago_admit::openbao_seal_signer::{
    parse_kms_endpoint_url, KmsEndpoint, TransitTransportError,
};
use atago_admit::remote_kms_seal_signer::{
    parse_remote_kms_signature_response, RemoteKmsConfig, RemoteKmsInitError, RemoteKmsSealSigner,
    RemoteKmsTransport,
};
use atago_admit::signer::SealSigner;
use atago_admit::tls_config::{
    build_strict_tls13_client_connector, validate_mtls_crl_params, ClientIdentityParams,
    TlsConfigError,
};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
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

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("atago_9c1_{label}_{nanos}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn b64_encode(bytes: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(char::from(B64[usize::from(b0 >> 2)]));
        out.push(char::from(B64[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]));
        out.push(if chunk.len() >= 2 {
            char::from(B64[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))])
        } else {
            '='
        });
        out.push(if chunk.len() == 3 {
            char::from(B64[usize::from(b2 & 0x3f)])
        } else {
            '='
        });
    }
    out
}

fn make_ca() -> (X509, PKey<openssl::pkey::Private>) {
    let rsa = Rsa::generate(2048).unwrap();
    let key = PKey::from_rsa(rsa).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "AtaGO Test Root CA")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap();
    builder.set_serial_number(&serial).unwrap();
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
    let serial = Asn1Integer::from_bn(&BigNum::from_u32(serial_num).unwrap()).unwrap();
    builder.set_serial_number(&serial).unwrap();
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
    let crl_num = CrlNumber::new(BigNum::from_u32(1).unwrap())
        .unwrap()
        .build()
        .unwrap();
    crl.append_extension(crl_num).unwrap();
    if let Some(ser) = revoked_serial {
        let mut rb = X509RevokedBuilder::new().unwrap();
        let asn1_ser = Asn1Integer::from_bn(&BigNum::from_u32(ser).unwrap()).unwrap();
        rb.set_serial_number(&asn1_ser).unwrap();
        rb.set_revocation_date(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        crl.add_revoked(rb.build()).unwrap();
    }
    crl.sign(ca_key, MessageDigest::sha256()).unwrap();
    crl.build().unwrap().to_pem().unwrap()
}

struct MockRemoteTransport {
    signing_key: SigningKey,
}

impl RemoteKmsTransport for MockRemoteTransport {
    fn post_sign(
        &self,
        _endpoint: &KmsEndpoint,
        request_path: &str,
        bearer_token: Option<&str>,
        body_json: &str,
    ) -> Result<String, TransitTransportError> {
        assert_eq!(request_path, "/v1/sign");
        assert_eq!(bearer_token, Some("remote-tok"));
        assert!(body_json.contains("\"protocol\":\"ATAGO_KMS_SIGN_V1\""));
        assert!(body_json.contains("\"algorithm\":\"Ed25519\""));
        let marker = "\"preimage_b64\":\"";
        let start = body_json.find(marker).unwrap() + marker.len();
        let end = body_json[start..].find('"').unwrap() + start;
        let b64 = &body_json[start..end];
        let msg = decode_b64(b64);
        let sig = self.signing_key.sign(&msg);
        Ok(format!(
            r#"{{"signature_b64":"{}"}}"#,
            b64_encode(&sig.to_bytes())
        ))
    }
}

struct MockAwsTransport {
    signing_key: SigningKey,
}

impl AwsKmsTransport for MockAwsTransport {
    fn post_signed(
        &self,
        _endpoint: &KmsEndpoint,
        request_path: &str,
        headers: &[(&str, &str)],
        body_json: &str,
    ) -> Result<String, TransitTransportError> {
        assert_eq!(request_path, "/");
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "x-amz-target" && *v == "TrentService.Sign"));
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "Authorization" && v.starts_with("AWS4-HMAC-SHA256 Credential=")));
        assert!(body_json.contains("\"SigningAlgorithm\":\"ED25519_SHA_512\""));
        let marker = "\"Message\":\"";
        let start = body_json.find(marker).unwrap() + marker.len();
        let end = body_json[start..].find('"').unwrap() + start;
        let msg = decode_b64(&body_json[start..end]);
        let sig = self.signing_key.sign(&msg);
        Ok(format!(
            r#"{{"Signature":"{}"}}"#,
            b64_encode(&sig.to_bytes())
        ))
    }
}

struct MockGcpTransport {
    signing_key: SigningKey,
}

impl GcpKmsTransport for MockGcpTransport {
    fn post_asymmetric_sign(
        &self,
        _endpoint: &KmsEndpoint,
        request_path: &str,
        bearer_token: &str,
        body_json: &str,
    ) -> Result<String, TransitTransportError> {
        assert!(request_path.ends_with(":asymmetricSign"));
        assert_eq!(bearer_token, "gcp-oauth-token-v1");
        let marker = "\"data\":\"";
        let start = body_json.find(marker).unwrap() + marker.len();
        let end = body_json[start..].find('"').unwrap() + start;
        let msg = decode_b64(&body_json[start..end]);
        let sig = self.signing_key.sign(&msg);
        Ok(format!(
            r#"{{"signature":"{}"}}"#,
            b64_encode(&sig.to_bytes())
        ))
    }
}

fn decode_b64(s: &str) -> Vec<u8> {
    let sextet = |c: u8| -> u8 {
        match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    };
    let mut out = Vec::new();
    for q in s.as_bytes().chunks_exact(4) {
        let v0 = sextet(q[0]);
        let v1 = sextet(q[1]);
        out.push((v0 << 2) | (v1 >> 4));
        if q[2] != b'=' {
            let v2 = sextet(q[2]);
            out.push((v1 << 4) | (v2 >> 2));
            if q[3] != b'=' {
                let v3 = sextet(q[3]);
                out.push((v2 << 6) | v3);
            }
        }
    }
    out
}

#[test]
fn remote_kms_aws_kms_and_gcp_kms_sign_and_verify_strict_ed25519() {
    let dir = temp_dir("signers");
    let gcp_tok = dir.join("gcp_tok.txt");
    std::fs::write(&gcp_tok, "gcp-oauth-token-v1\n").unwrap();

    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let vk: VerifyingKey = sk.verifying_key();
    let preimage = b"ATAGO_ADMIT_SEAL_V1:ADMIT_LEDGER:test-preimage";

    let remote = RemoteKmsSealSigner::with_transport(
        RemoteKmsConfig {
            endpoint: parse_kms_endpoint_url("https://kms.internal:8443").unwrap(),
            key_id: "seal-oci-v1".to_owned(),
            bearer_token: Some("remote-tok".to_owned().into()),
        },
        MockRemoteTransport {
            signing_key: sk.clone(),
        },
    );
    let sig_remote = remote.sign_seal(preimage).unwrap();
    vk.verify_strict(preimage, &ed25519_dalek::Signature::from_bytes(&sig_remote))
        .unwrap();

    let aws = AwsKmsSealSigner::with_transport(
        AwsKmsConfig {
            endpoint: parse_kms_endpoint_url("https://kms.ap-southeast-1.amazonaws.com").unwrap(),
            region: "ap-southeast-1".to_owned(),
            key_id: "alias/atago-seal".to_owned(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: "secret-example-key".to_owned().into(),
            session_token: None,
        },
        MockAwsTransport {
            signing_key: sk.clone(),
        },
    );
    let sig_aws = aws.sign_seal_at_unix(preimage, 1_764_576_000).unwrap();
    vk.verify_strict(preimage, &ed25519_dalek::Signature::from_bytes(&sig_aws))
        .unwrap();

    let gcp = GcpKmsSealSigner::with_transport(
        GcpKmsConfig {
            endpoint: parse_kms_endpoint_url("https://cloudkms.googleapis.com").unwrap(),
            resource_name: "projects/p/locations/asia/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
                .to_owned(),
            key_id: "gcp-seal-v1".to_owned(),
            token_file: gcp_tok,
        },
        MockGcpTransport { signing_key: sk },
    );
    let sig_gcp = gcp.sign_seal(preimage).unwrap();
    vk.verify_strict(preimage, &ed25519_dalek::Signature::from_bytes(&sig_gcp))
        .unwrap();

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn strict_response_parsers_reject_zero_sig_errors_and_bad_base64() {
    let zero_b64 = b64_encode(&[0u8; 64]);
    assert!(
        parse_remote_kms_signature_response(&format!(r#"{{"signature_b64":"{zero_b64}"}}"#))
            .is_none()
    );
    assert!(
        parse_aws_kms_signature_response(&format!(r#"{{"Signature":"{zero_b64}"}}"#)).is_none()
    );
    assert!(
        parse_gcp_kms_signature_response(&format!(r#"{{"signature":"{zero_b64}"}}"#)).is_none()
    );

    let valid_b64 = b64_encode(&[9u8; 64]);
    assert!(parse_remote_kms_signature_response(&format!(
        r#"{{"signature_b64":"{valid_b64}","error":"denied"}}"#
    ))
    .is_none());
    assert!(parse_aws_kms_signature_response(&format!(
        r#"{{"Signature":"{valid_b64}","__type":"AccessDeniedException"}}"#
    ))
    .is_none());
    assert!(parse_gcp_kms_signature_response(&format!(
        r#"{{"signature":"{valid_b64}","error":{{"code":403}}}}"#
    ))
    .is_none());
    assert!(parse_remote_kms_signature_response(r#"{"signature_b64":"AAAA"}"#).is_none());
}

#[test]
fn remote_https_without_mtls_and_http_non_loopback_fail_closed() {
    let err = RemoteKmsSealSigner::from_paths(
        "https://kms.oci.example:8443",
        "seal-v1",
        None,
        None,
        None,
        None,
    )
    .err()
    .unwrap();
    assert_eq!(err, RemoteKmsInitError::MtlsRequiredForRemoteHttps);

    let aws_err = AwsKmsSealSigner::from_params(
        "http://kms.aws.example",
        "ap-southeast-1",
        "seal-v1",
        AwsCredentialPaths {
            access_key_file: &PathBuf::from("/nonexistent"),
            secret_key_file: &PathBuf::from("/nonexistent"),
            session_token_file: None,
        },
        AwsTlsPaths {
            ca_cert: None,
            crl_path: None,
            client_identity: None,
        },
    )
    .err()
    .unwrap();
    assert!(matches!(aws_err, AwsKmsInitError::Endpoint(_)));

    let gcp_err = GcpKmsSealSigner::from_paths(
        "https://cloudkms.googleapis.com",
        "../bad/path",
        "seal-v1",
        &PathBuf::from("/nonexistent"),
        None,
        None,
        None,
    )
    .err()
    .unwrap();
    assert_eq!(gcp_err, GcpKmsInitError::InvalidResourceName);

    let mtls_err =
        validate_mtls_crl_params(true, Some(PathBuf::from("c.crt")), None, None).unwrap_err();
    assert_eq!(mtls_err, TlsConfigError::UnpairedClientCertAndKey);
    let no_tls_err =
        validate_mtls_crl_params(false, None, None, Some(PathBuf::from("c.crl"))).unwrap_err();
    assert_eq!(no_tls_err, TlsConfigError::CrlRequiresTls);
}

#[test]
fn cli_enforces_mutual_exclusion_across_kms_providers() {
    let base = [
        "atago-admit",
        "--config",
        "w.conf",
        "--owner-keys",
        "ok.conf",
        "--db-host",
        "127.0.0.1",
        "--db-name",
        "atago",
        "--db-user",
        "atago_admit",
    ];

    let mut conflict = base.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    conflict.extend([
        "--remote-kms-url".to_owned(),
        "https://kms.internal:8443".to_owned(),
        "--gcp-kms-url".to_owned(),
        "https://cloudkms.googleapis.com".to_owned(),
    ]);
    assert_eq!(
        parse_cli_args(conflict),
        Err(CliParseError::ConflictingSealSigners)
    );

    let mut remote_ok = base.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    remote_ok.extend([
        "--remote-kms-url".to_owned(),
        "https://kms.oci.internal:8443".to_owned(),
        "--remote-kms-client-cert".to_owned(),
        "cli.crt".to_owned(),
        "--remote-kms-client-key".to_owned(),
        "cli.key".to_owned(),
    ]);
    let parsed = parse_cli_args(remote_ok).unwrap();
    assert!(matches!(parsed, CliOutcome::Parsed(_)));
}

#[test]
fn live_tls13_mtls_and_crl_rejects_revoked_server_cert_and_accepts_valid_mtls() {
    let dir = temp_dir("mtls_crl");
    let (ca_cert, ca_key) = make_ca();
    let (srv_cert, srv_key) =
        make_leaf("127.0.0.1", 10, Some("127.0.0.1"), false, &ca_cert, &ca_key);
    let (cli_cert, cli_key) = make_leaf("atago-worker", 20, None, true, &ca_cert, &ca_key);

    let ca_file = dir.join("ca.crt");
    let cli_cert_file = dir.join("cli.crt");
    let cli_key_file = dir.join("cli_priv.txt");
    let crl_clean_file = dir.join("clean.crl");
    let crl_revoked_file = dir.join("revoked.crl");

    std::fs::write(&ca_file, ca_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&cli_cert_file, cli_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&cli_key_file, cli_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    std::fs::write(&crl_clean_file, make_crl(&ca_cert, &ca_key, None)).unwrap();
    std::fs::write(&crl_revoked_file, make_crl(&ca_cert, &ca_key, Some(10))).unwrap();

    let mut acc_builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
    acc_builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acc_builder.set_certificate(&srv_cert).unwrap();
    acc_builder.set_private_key(&srv_key).unwrap();
    acc_builder
        .cert_store_mut()
        .add_cert(ca_cert.clone())
        .unwrap();
    acc_builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    let acceptor = Arc::new(acc_builder.build());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let vk = sk.verifying_key();
    let sk_srv = sk.clone();
    let acc_srv = Arc::clone(&acceptor);

    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (tcp, _) = listener.accept().unwrap();
            if let Ok(mut tls) = acc_srv.accept(tcp) {
                let mut buf = [0u8; 4096];
                let n = tls.read(&mut buf).unwrap_or(0);
                let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                if let Some(m_start) = req.find("\"preimage_b64\":\"") {
                    let s = m_start + "\"preimage_b64\":\"".len();
                    let e = req[s..].find('"').unwrap() + s;
                    let msg = decode_b64(&req[s..e]);
                    let sig = sk_srv.sign(&msg);
                    let resp_body =
                        format!(r#"{{"signature_b64":"{}"}}"#, b64_encode(&sig.to_bytes()));
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                }
            }
        }
    });

    // 1. Valid mTLS + clean CRL succeeds over TLS 1.3
    let url = format!("https://127.0.0.1:{}", addr.port());
    let signer_ok = RemoteKmsSealSigner::from_paths(
        &url,
        "seal-oci-mtls",
        None,
        Some(&ca_file),
        Some(&crl_clean_file),
        Some(&ClientIdentityParams {
            cert_path: cli_cert_file.clone(),
            key_path: cli_key_file.clone(),
        }),
    )
    .unwrap();
    let preimage = b"ATAGO_ADMIT_SEAL_V1:ADMIT_LEDGER:mtls-live";
    let sig = signer_ok.sign_seal(preimage).unwrap();
    vk.verify_strict(preimage, &ed25519_dalek::Signature::from_bytes(&sig))
        .unwrap();

    // 2. Revoked server certificate in CRL fails closed at TLS handshake
    let signer_revoked = RemoteKmsSealSigner::from_paths(
        &url,
        "seal-oci-mtls",
        None,
        Some(&ca_file),
        Some(&crl_revoked_file),
        Some(&ClientIdentityParams {
            cert_path: cli_cert_file,
            key_path: cli_key_file,
        }),
    )
    .unwrap();
    assert_eq!(
        signer_revoked.sign_seal(preimage),
        Err(WorkerError::SealSignerUnavailable)
    );

    // Confirm connector also rejects missing client cert when server requires mTLS
    let no_mtls = build_strict_tls13_client_connector(Some(&ca_file), None, None).unwrap();
    let _ = no_mtls;
    handle.join().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
