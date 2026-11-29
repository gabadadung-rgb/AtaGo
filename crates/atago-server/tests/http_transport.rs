//! Unit and integration tests for `atago-server` HTTP/TLS + zstd Jalur A transport (ADR-0113).

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_core::decision::RejectCode;
use atago_server::api_error::ServerError;
use atago_server::cli::{
    parse_server_args, run_server_main, ServerCliOutcome, EXIT_CONFIG_OR_USAGE, EXIT_OK,
};
use atago_server::http_transport::{
    build_jalur_a_router, extract_api_session, ApiDbConnector, ServerAppState,
    CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID, HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_HEALTHZ,
    ROUTE_SYNC_INGEST, ROUTE_SYNC_STATUS,
};
use atago_server::protocol::{
    DeviceHorizon, EventStatusEntry, InboxEventSubmission, ServerEventStatus, SyncStatusReply,
    MAX_SYNC_BATCH_LEN,
};
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::sync_ingest::IngestOutcome;
use atago_server::tls_server::{
    accept_tls_stream, bind_jalur_a_listener, serve_on_listener, ServerTlsMode,
};
use atago_server::wire_cbor::{
    decode_ingest_request, decode_status_request, encode_ingest_response, encode_status_response,
    WIRE_SCHEMA_V1,
};
use atago_server::zstd_codec::{
    compress_zstd, decompress_zstd_bounded, DEFAULT_ZSTD_LEVEL, MAX_ZSTD_COMPRESSED_BYTES,
    MAX_ZSTD_DECOMPRESSED_BYTES,
};
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tower::ServiceExt;

fn sample_event(seed: u8) -> InboxEventSubmission {
    InboxEventSubmission {
        event_id: [seed; UUID_LEN],
        device_id: [0x22; UUID_LEN],
        device_prev_hash: [0x33; HASH_LEN],
        occurred_at_us: 1_732_752_000_000_000,
        payload: vec![0xa1, 0x61, 0x61, 0x01],
        sig_ed25519: [0x44; ED25519_SIG_LEN],
        sig_mldsa65: vec![0x55; MLDSA65_SIG_LEN],
        sig_actor_ed25519: [0x66; ED25519_SIG_LEN],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    }
}

fn encode_ingest_cbor(events: &[InboxEventSubmission]) -> Vec<u8> {
    let mut rows = Vec::with_capacity(events.len());
    for ev in events {
        rows.push(vec![
            ("event_id", CborValue::Bytes(&ev.event_id)),
            ("device_id", CborValue::Bytes(&ev.device_id)),
            ("device_prev_hash", CborValue::Bytes(&ev.device_prev_hash)),
            ("occurred_at_us", CborValue::Uint(ev.occurred_at_us as u64)),
            ("payload", CborValue::Bytes(&ev.payload)),
            ("sig_ed25519", CborValue::Bytes(&ev.sig_ed25519)),
            ("sig_mldsa65", CborValue::Bytes(&ev.sig_mldsa65)),
            ("sig_actor_ed25519", CborValue::Bytes(&ev.sig_actor_ed25519)),
        ]);
    }
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("events", CborValue::MapList(rows)),
    ]);
    encode(&root).expect("deterministic CBOR encode")
}

#[test]
fn zstd_codec_roundtrip_and_decompression_bomb_rejected() {
    let raw = vec![0xAB; 64 * 1024];
    let compressed = compress_zstd(&raw, DEFAULT_ZSTD_LEVEL).expect("compress");
    let restored = decompress_zstd_bounded(
        &compressed,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    )
    .expect("decompress");
    assert_eq!(restored, raw);

    // Decompression bomb: 512 KiB of zeroes compresses to a few dozen bytes,
    // but must fail closed when max_decompressed_bytes is 8 KiB.
    let bomb_raw = vec![0u8; 512 * 1024];
    let bomb_compressed = compress_zstd(&bomb_raw, DEFAULT_ZSTD_LEVEL).expect("compress bomb");
    assert!(bomb_compressed.len() < 1024);
    let err = decompress_zstd_bounded(&bomb_compressed, MAX_ZSTD_COMPRESSED_BYTES, 8 * 1024)
        .expect_err("must reject decompression bomb");
    assert_eq!(
        err,
        ServerError::DecompressedPayloadTooLarge { max: 8 * 1024 }
    );
}

#[test]
fn zstd_codec_rejects_empty_corrupt_and_oversized_compressed() {
    assert_eq!(
        decompress_zstd_bounded(&[], 1024, 1024).unwrap_err(),
        ServerError::InvalidCompression
    );
    assert_eq!(
        decompress_zstd_bounded(b"not-a-zstd-frame", 1024, 1024).unwrap_err(),
        ServerError::InvalidCompression
    );
    let err = decompress_zstd_bounded(&[0u8; 200], 100, 1024).unwrap_err();
    assert_eq!(
        err,
        ServerError::CompressedPayloadTooLarge {
            actual: 200,
            max: 100
        }
    );
}

#[test]
fn wire_cbor_ingest_and_status_roundtrip_and_bounds() {
    let ev1 = sample_event(0x11);
    let ev2 = sample_event(0x12);
    let encoded = encode_ingest_cbor(&[ev1.clone(), ev2.clone()]);
    let decoded = decode_ingest_request(&encoded).expect("decode ingest");
    assert_eq!(decoded, vec![ev1, ev2]);

    let empty = encode_ingest_cbor(&[]);
    assert_eq!(
        decode_ingest_request(&empty).unwrap_err(),
        ServerError::EmptyBatch
    );

    let too_many: Vec<InboxEventSubmission> = (0..=MAX_SYNC_BATCH_LEN)
        .map(|i| sample_event((i & 0xff) as u8))
        .collect();
    let encoded_many = encode_ingest_cbor(&too_many);
    assert_eq!(
        decode_ingest_request(&encoded_many).unwrap_err(),
        ServerError::BatchTooLarge {
            count: MAX_SYNC_BATCH_LEN + 1,
            max: MAX_SYNC_BATCH_LEN
        }
    );

    let mut packed_ids = Vec::new();
    packed_ids.extend_from_slice(&[0xAA; UUID_LEN]);
    packed_ids.extend_from_slice(&[0xBB; UUID_LEN]);
    let status_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("event_ids", CborValue::Bytes(&packed_ids)),
    ]))
    .expect("encode status req");
    let ids = decode_status_request(&status_req).expect("decode status req");
    assert_eq!(ids, vec![[0xAA; UUID_LEN], [0xBB; UUID_LEN]]);

    let bad_len = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("event_ids", CborValue::Bytes(&[0xAA; 15])),
    ]))
    .expect("encode bad len");
    assert_eq!(
        decode_status_request(&bad_len).unwrap_err(),
        ServerError::InvalidFieldLength { field: "event_ids" }
    );
}

#[test]
fn session_header_extraction_enforces_strict_hex_uuids() {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer 11111111111111111111111111111111"),
    );
    headers.insert(
        HEADER_TENANT_ID,
        HeaderValue::from_static("22222222222222222222222222222222"),
    );
    headers.insert(
        HEADER_DEVICE_ID,
        HeaderValue::from_static("33333333333333333333333333333333"),
    );
    let parsed = extract_api_session(&headers).expect("valid headers");
    assert_eq!(
        parsed,
        ApiSession {
            session_id: [0x11; UUID_LEN],
            tenant_id: [0x22; UUID_LEN],
            device_id: [0x33; UUID_LEN],
        }
    );

    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Basic 11111111111111111111111111111111"),
    );
    assert_eq!(
        extract_api_session(&headers).unwrap_err(),
        ServerError::InvalidSessionHeaders
    );
}

struct MockConnector {
    fail_with: Option<ServerError>,
    seen_sessions: Mutex<Vec<ApiSession>>,
}

impl ApiDbConnector for MockConnector {
    fn run_in_session<F, T>(&self, session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        self.seen_sessions.lock().unwrap().push(*session);
        if let Some(err) = &self.fail_with {
            return Err(err.clone());
        }
        Err(ServerError::InternalServerError)
    }
}

#[tokio::test]
async fn axum_router_rejects_bad_headers_and_maps_session_errors() {
    let mock = Arc::new(MockConnector {
        fail_with: Some(ServerError::SessionNotActive),
        seen_sessions: Mutex::new(Vec::new()),
    });
    let app = build_jalur_a_router(ServerAppState::new(Arc::clone(&mock)));

    // 1. /healthz returns 200 ok
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(ROUTE_HEALTHZ)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // 2. Missing Content-Type -> 415
    let no_ct = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_INGEST)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 3. Valid zstd + CBOR payload, but inactive session -> 401 UNAUTHORIZED
    let raw = encode_ingest_cbor(&[sample_event(0x09)]);
    let compressed = compress_zstd(&raw, DEFAULT_ZSTD_LEVEL).unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_INGEST)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(AUTHORIZATION, "Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .header(HEADER_TENANT_ID, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                .header(HEADER_DEVICE_ID, "cccccccccccccccccccccccccccccccc")
                .body(Body::from(compressed))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(mock.seen_sessions.lock().unwrap().len(), 1);
    let err_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(!err_bytes.is_empty());

    let status_raw = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("event_ids", CborValue::Bytes(&[0x55; UUID_LEN])),
    ]))
    .unwrap();
    let status_compressed = compress_zstd(&status_raw, DEFAULT_ZSTD_LEVEL).unwrap();
    let app2 = build_jalur_a_router(ServerAppState::new(Arc::clone(&mock)));
    let status_resp = app2
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_STATUS)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(AUTHORIZATION, "Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .header(HEADER_TENANT_ID, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                .header(HEADER_DEVICE_ID, "cccccccccccccccccccccccccccccccc")
                .body(Body::from(status_compressed))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(mock.seen_sessions.lock().unwrap().len(), 2);
}

#[test]
fn cli_enforces_fail_closed_tls_and_db_rules() {
    // Non-loopback without TLS -> rejected
    let err = parse_server_args([
        "--bind-host".to_owned(),
        "0.0.0.0".to_owned(),
        "--db-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--db-name".to_owned(),
        "atago".to_owned(),
        "--db-user".to_owned(),
        "atago_api_user".to_owned(),
    ])
    .unwrap_err();
    assert!(err.to_string().contains("--tls-cert"));

    // Loopback with --allow-insecure-loopback-http -> accepted
    let ok = parse_server_args([
        "--bind-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--allow-insecure-loopback-http".to_owned(),
        "--db-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--db-name".to_owned(),
        "atago".to_owned(),
        "--db-user".to_owned(),
        "atago_api_user".to_owned(),
    ])
    .unwrap();
    assert!(matches!(ok, ServerCliOutcome::Run(_)));

    // --help returns EXIT_OK
    let mut out = Vec::new();
    let mut err_buf = Vec::new();
    let code = run_server_main(["--help".to_owned()], &mut out, &mut err_buf);
    assert_eq!(code, EXIT_OK);
    assert!(String::from_utf8(out).unwrap().contains("atago-server"));

    // Missing required flags returns EXIT_CONFIG_OR_USAGE
    let mut out2 = Vec::new();
    let mut err_buf2 = Vec::new();
    let code2 = run_server_main([], &mut out2, &mut err_buf2);
    assert_eq!(code2, EXIT_CONFIG_OR_USAGE);
}

#[tokio::test]
async fn live_loopback_http_listener_serves_healthz_and_status_wire_encoding() {
    // Verify wire encoders produce valid deterministic CBOR
    let ingest_cbor = encode_ingest_response(&IngestOutcome {
        accepted_ids: vec![[0x77; UUID_LEN]],
        newly_inserted_count: 1,
        server_now_micros: 1_732_752_005_000_000,
    })
    .unwrap();
    assert!(!ingest_cbor.is_empty());

    let status_cbor = encode_status_response(&SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: [0x88; HASH_LEN],
            last_accepted_occurred_at: Some(1_732_752_000_000_000),
        },
        statuses: vec![EventStatusEntry {
            event_id: [0x77; UUID_LEN],
            status: ServerEventStatus::Rejected(RejectCode::ClockDrift),
        }],
        server_now_micros: 1_732_752_005_000_000,
    })
    .unwrap();
    assert!(!status_cbor.is_empty());

    // Live TCP bind on 127.0.0.1:0 with graceful shutdown
    let mock = Arc::new(MockConnector {
        fail_with: Some(ServerError::SessionNotActive),
        seen_sessions: Mutex::new(Vec::new()),
    });
    let app = build_jalur_a_router(ServerAppState::new(mock));
    let (listener, acceptor) = bind_jalur_a_listener(
        "127.0.0.1:0".parse().unwrap(),
        &ServerTlsMode::InsecureLoopbackHttp,
    )
    .await
    .unwrap();
    let local_addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        serve_on_listener(listener, acceptor, app, async {
            let _ = rx.await;
        })
        .await
    });

    let mut stream = TcpStream::connect(local_addr).await.unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 200 OK"));
    assert!(text.ends_with("ok"));

    let _ = tx.send(());
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn live_loopback_https_tls_listener_serves_healthz_and_rejects_plaintext() {
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::ssl::{SslAcceptor, SslConnector, SslFiletype, SslMethod, SslVerifyMode};
    use openssl::x509::extension::SubjectAlternativeName;
    use openssl::x509::{X509NameBuilder, X509};
    use tokio::net::TcpListener;
    use tokio_openssl::SslStream;

    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();

    let mut cert_builder = X509::builder().unwrap();
    cert_builder.set_version(2).unwrap();
    cert_builder.set_subject_name(&name).unwrap();
    cert_builder.set_issuer_name(&name).unwrap();
    cert_builder.set_pubkey(&pkey).unwrap();
    let not_before = Asn1Time::days_from_now(0).unwrap();
    let not_after = Asn1Time::days_from_now(1).unwrap();
    cert_builder.set_not_before(&not_before).unwrap();
    cert_builder.set_not_after(&not_after).unwrap();
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .ip("127.0.0.1")
        .build(&cert_builder.x509v3_context(None, None))
        .unwrap();
    cert_builder.append_extension(san).unwrap();
    cert_builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = cert_builder.build();

    let tmp_dir = std::env::temp_dir().join(format!("atago-tls-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cert_path = tmp_dir.join("server.crt");
    let key_path = tmp_dir.join("server.key");
    std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
    std::fs::write(&key_path, pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();

    let mock = Arc::new(MockConnector {
        fail_with: Some(ServerError::SessionNotActive),
        seen_sessions: Mutex::new(Vec::new()),
    });
    let app = build_jalur_a_router(ServerAppState::new(mock));
    let (listener, acceptor) = bind_jalur_a_listener(
        "127.0.0.1:0".parse().unwrap(),
        &ServerTlsMode::Tls {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
        },
    )
    .await
    .unwrap();
    let local_addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        serve_on_listener(listener, acceptor, app, async {
            let _ = rx.await;
        })
        .await
    });

    // 1. Plaintext HTTP client to TLS port must fail closed
    let mut plain = TcpStream::connect(local_addr).await.unwrap();
    let _ = plain
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await;
    let mut plain_resp = Vec::new();
    let _ = plain.read_to_end(&mut plain_resp).await;
    assert!(!String::from_utf8_lossy(&plain_resp).starts_with("HTTP/1.1 200 OK"));

    // 2. Real TLS client verifying CA succeeds over HTTPS
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::PEER);
    connector.set_ca_file(&cert_path).unwrap();
    let ssl_cfg = connector.build().configure().unwrap();
    let ssl = ssl_cfg.into_ssl("localhost").unwrap();
    let tcp = TcpStream::connect(local_addr).await.unwrap();
    let mut tls_client = SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut tls_client).connect().await.unwrap();
    tls_client
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut tls_resp = Vec::new();
    tls_client.read_to_end(&mut tls_resp).await.unwrap();
    let text = String::from_utf8_lossy(&tls_resp);
    assert!(text.starts_with("HTTP/1.1 200 OK"));
    assert!(text.ends_with("ok"));

    // 3. Stalled TLS handshake times out cleanly
    let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_addr = raw_listener.local_addr().unwrap();
    let mut acc_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    acc_builder.set_certificate_chain_file(&cert_path).unwrap();
    acc_builder
        .set_private_key_file(&key_path, SslFiletype::PEM)
        .unwrap();
    let raw_acc = acc_builder.build();
    let _stalled_client = TcpStream::connect(raw_addr).await.unwrap();
    let (server_sock, _) = raw_listener.accept().await.unwrap();
    assert!(
        accept_tls_stream(server_sock, &raw_acc, Duration::from_millis(40))
            .await
            .is_err()
    );

    let _ = tx.send(());
    srv.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
