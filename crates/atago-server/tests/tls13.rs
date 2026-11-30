//! Integration tests enforcing TLS 1.3-only, strict AEAD ciphersuites, HSTS headers,
//! and fail-closed plaintext rejection on Jalur B routes (SAD 2.1, ADR-0125).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, HSTS_HEADER_VALUE, MEDIA_TYPE_CBOR,
    ROUTE_HEALTHZ, ROUTE_LANE_B_DEVICE_ENROLL,
};
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::tls_server::{bind_jalur_a_listener, serve_on_listener, ServerTlsMode};
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY};
use axum::http::{Request, StatusCode};
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509NameBuilder, X509};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_openssl::SslStream;
use tower::ServiceExt;

struct StubApiConnector;

impl ApiDbConnector for StubApiConnector {
    fn run_in_session<F, T>(&self, _session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        Err(ServerError::SessionNotActive)
    }
}

struct EphemeralCertDir {
    dir: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
}

impl EphemeralCertDir {
    fn create(suffix: &str) -> Self {
        let rsa = Rsa::generate(2048).expect("rsa");
        let pkey = PKey::from_rsa(rsa).expect("pkey");
        let mut name = X509NameBuilder::new().expect("name builder");
        name.append_entry_by_text("CN", "localhost").expect("cn");
        let name = name.build();

        let mut cert_builder = X509::builder().expect("x509 builder");
        cert_builder.set_version(2).expect("v3");
        cert_builder.set_subject_name(&name).expect("subject");
        cert_builder.set_issuer_name(&name).expect("issuer");
        cert_builder.set_pubkey(&pkey).expect("pubkey");
        let nb = Asn1Time::days_from_now(0).expect("nb");
        let na = Asn1Time::days_from_now(1).expect("na");
        cert_builder.set_not_before(&nb).expect("set_nb");
        cert_builder.set_not_after(&na).expect("set_na");
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .ip("127.0.0.1")
            .build(&cert_builder.x509v3_context(None, None))
            .expect("san");
        cert_builder.append_extension(san).expect("ext");
        cert_builder
            .sign(&pkey, MessageDigest::sha256())
            .expect("sign");
        let cert = cert_builder.build();

        let dir = std::env::temp_dir().join(format!("atago-tls13-{}-{suffix}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cert_path = dir.join("server.crt");
        let key_path = dir.join("server.key");
        std::fs::write(&cert_path, cert.to_pem().expect("cert pem")).expect("write cert");
        std::fs::write(&key_path, pkey.private_key_to_pem_pkcs8().expect("key pem"))
            .expect("write key");

        Self {
            dir,
            cert_path,
            key_path,
        }
    }
}

impl Drop for EphemeralCertDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn tls13_only_strict_ciphers_and_hsts_enforced() {
    let certs = EphemeralCertDir::create("strict");
    let state = ServerAppState::new(Arc::new(StubApiConnector)).with_tls_enabled(true);
    let app = build_jalur_a_router(state);
    let (listener, acceptor) = bind_jalur_a_listener(
        "127.0.0.1:0".parse().expect("addr"),
        &ServerTlsMode::Tls {
            cert_path: certs.cert_path.clone(),
            key_path: certs.key_path.clone(),
        },
    )
    .await
    .expect("bind tls");
    let local_addr = listener.local_addr().expect("local_addr");
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        serve_on_listener(listener, acceptor, app, async {
            let _ = rx.await;
        })
        .await
    });

    // 1. TLS 1.3 with allowed ciphersuites succeeds, negotiates TLSv1.3 + strong AEAD, returns HSTS
    let mut ok_conn = SslConnector::builder(SslMethod::tls_client()).expect("builder");
    ok_conn.set_verify(SslVerifyMode::PEER);
    ok_conn.set_ca_file(&certs.cert_path).expect("ca");
    let ok_ssl = ok_conn
        .build()
        .configure()
        .expect("cfg")
        .into_ssl("localhost")
        .expect("ssl");
    let tcp = TcpStream::connect(local_addr).await.expect("tcp");
    let mut stream = SslStream::new(ok_ssl, tcp).expect("ssl stream");
    Pin::new(&mut stream)
        .connect()
        .await
        .expect("tls 1.3 handshake must succeed");
    assert_eq!(stream.ssl().version_str(), "TLSv1.3");
    let cipher_name = stream
        .ssl()
        .current_cipher()
        .map(|c| c.name().to_owned())
        .expect("cipher");
    assert!(
        cipher_name == "TLS_AES_256_GCM_SHA384" || cipher_name == "TLS_CHACHA20_POLY1305_SHA256",
        "unexpected negotiated TLS 1.3 cipher: {cipher_name}"
    );
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let mut raw_resp = Vec::new();
    stream.read_to_end(&mut raw_resp).await.expect("read");
    let resp_text = String::from_utf8_lossy(&raw_resp);
    assert!(resp_text.starts_with("HTTP/1.1 200 OK"));
    let lower = resp_text.to_ascii_lowercase();
    assert!(
        lower.contains(&format!(
            "strict-transport-security: {}",
            HSTS_HEADER_VALUE.to_ascii_lowercase()
        )),
        "missing HSTS header in response: {resp_text}"
    );
    assert!(resp_text.ends_with("ok"));

    // 2. TLS 1.2 client must be rejected
    let mut tls12_conn = SslConnector::builder(SslMethod::tls_client()).expect("builder12");
    tls12_conn.set_verify(SslVerifyMode::PEER);
    tls12_conn.set_ca_file(&certs.cert_path).expect("ca12");
    tls12_conn
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .expect("max 1.2");
    let ssl12 = tls12_conn
        .build()
        .configure()
        .expect("cfg12")
        .into_ssl("localhost")
        .expect("ssl12");
    let tcp12 = TcpStream::connect(local_addr).await.expect("tcp12");
    let mut stream12 = SslStream::new(ssl12, tcp12).expect("stream12");
    assert!(
        Pin::new(&mut stream12).connect().await.is_err(),
        "TLS 1.2 must be rejected"
    );

    // 3. TLS 1.3 client offering only TLS_AES_128_GCM_SHA256 must be rejected
    let mut weak13_conn = SslConnector::builder(SslMethod::tls_client()).expect("builder128");
    weak13_conn.set_verify(SslVerifyMode::PEER);
    weak13_conn.set_ca_file(&certs.cert_path).expect("ca128");
    weak13_conn
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .expect("min 1.3");
    weak13_conn
        .set_ciphersuites("TLS_AES_128_GCM_SHA256")
        .expect("aes128");
    let ssl128 = weak13_conn
        .build()
        .configure()
        .expect("cfg128")
        .into_ssl("localhost")
        .expect("ssl128");
    let tcp128 = TcpStream::connect(local_addr).await.expect("tcp128");
    let mut stream128 = SslStream::new(ssl128, tcp128).expect("stream128");
    assert!(
        Pin::new(&mut stream128).connect().await.is_err(),
        "TLS_AES_128_GCM_SHA256-only client must be rejected"
    );

    let _ = tx.send(());
    srv.await.expect("join").expect("serve");
}

#[tokio::test]
async fn plaintext_loopback_mode_rejects_lane_b_and_omits_hsts() {
    let app = build_jalur_a_router(ServerAppState::new(Arc::new(StubApiConnector)));
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(ROUTE_HEALTHZ)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(health.status(), StatusCode::OK);
    assert!(!health.headers().contains_key(STRICT_TRANSPORT_SECURITY));

    let lane_b_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_DEVICE_ENROLL)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, "Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(lane_b_resp.status(), StatusCode::FORBIDDEN);
}
