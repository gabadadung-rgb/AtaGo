//! Pure HTTP tests for Owner Report 3 & 4 routes and Option B1 `zstd` negotiation
//! (Fase 12B-4 gamma 1a step 6; RFC 12B-4 §8.1, E-249, E-250).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{LEGACY_UNSCOPED_LOCATION_ID, UUID_LEN};
use atago_server::api_error::ServerError;
use atago_server::cli::{
    build_app_state_from_args, parse_server_args, run_server_main, ServerCliOutcome,
    ServerCliParseError, EXIT_OK,
};
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_OWNER_REPORT_AGING,
    ROUTE_OWNER_REPORT_INVENTORY_VALUATION,
};
use atago_server::lane_b_session::LaneBSession;
use atago_server::owner_report_http::{
    accepts_zstd_encoding, build_owner_report_http_response, OWNER_REPORT_ZSTD_MIN_BYTES,
};
use atago_server::owner_report_session::{OwnerReportConnector, VerifiedOwnerReadTx};
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::tls_server::StartupConfigError;
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use atago_server::zstd_codec::{
    decompress_zstd_bounded, MAX_ZSTD_COMPRESSED_BYTES, MAX_ZSTD_DECOMPRESSED_BYTES,
};
use axum::body::Body;
use axum::http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, VARY};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

struct UnusedApiConnector;

impl ApiDbConnector for UnusedApiConnector {
    fn run_in_session<F, T>(&self, _session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        Err(ServerError::DatabaseUnavailable)
    }
}

struct FailingOwnerConnector {
    calls: AtomicUsize,
    err: ServerError,
}

impl FailingOwnerConnector {
    fn new(err: ServerError) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            err,
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl OwnerReportConnector for FailingOwnerConnector {
    fn run_owner_read(
        &self,
        _session: &LaneBSession,
        _op: &mut (dyn FnMut(&mut VerifiedOwnerReadTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(self.err.clone())
    }
}

fn hex_of(byte: u8) -> String {
    [byte; UUID_LEN]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn valid_aging_body() -> Vec<u8> {
    encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
    ]))
    .unwrap()
}

fn post_report(route: &str, body: Vec<u8>, accept_zstd: bool) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(route)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .header(AUTHORIZATION, format!("Bearer {}", hex_of(0x51)))
        .header(HEADER_TENANT_ID, hex_of(0x11))
        .header(HEADER_DEVICE_ID, hex_of(0xd1));
    if accept_zstd {
        b = b.header(ACCEPT_ENCODING, "gzip, zstd");
    }
    b.body(Body::from(body)).unwrap()
}

fn error_code_from_cbor(bytes: &[u8]) -> String {
    let root = decode_deterministic(bytes).unwrap();
    let CborValue::Map(entries) = root else {
        panic!("expected CBOR map error");
    };
    entries
        .iter()
        .find(|(k, _)| *k == "error_code")
        .and_then(|(_, v)| match v {
            CborValue::Text(s) => Some((*s).to_owned()),
            _ => None,
        })
        .unwrap()
}

#[test]
fn accepts_zstd_encoding_parses_weights_without_floats() {
    let mut h = HeaderMap::new();
    assert!(!accepts_zstd_encoding(&h));

    for (val, expected) in [
        ("gzip, deflate, br", false),
        ("*", false),
        ("zstd", true),
        ("gzip, ZSTD;q=0.5", true),
        ("gzip, zstd;q=1.000", true),
        ("gzip, zstd;q=0.001", true),
        ("zstd;q=0", false),
        ("zstd;q=0.000", false),
        ("zstd;q=1.5", false),
        ("zstd;q=abc", false),
        ("zstd, zstd;q=0", false),
    ] {
        h.clear();
        h.insert(ACCEPT_ENCODING, HeaderValue::from_static(val));
        assert_eq!(accepts_zstd_encoding(&h), expected, "header={val}");
    }

    h.clear();
    h.append(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    h.append(ACCEPT_ENCODING, HeaderValue::from_static("zstd;q=0.8"));
    assert!(accepts_zstd_encoding(&h));
}

#[tokio::test]
async fn build_owner_report_http_response_negotiates_zstd_and_sets_vary() {
    let mut zstd_hdr = HeaderMap::new();
    zstd_hdr.insert(ACCEPT_ENCODING, HeaderValue::from_static("zstd"));

    let small = vec![b'a'; OWNER_REPORT_ZSTD_MIN_BYTES - 1];
    let resp_small = build_owner_report_http_response(&zstd_hdr, small.clone()).unwrap();
    assert_eq!(resp_small.status(), StatusCode::OK);
    assert_eq!(resp_small.headers().get(CONTENT_ENCODING), None);
    assert_eq!(
        resp_small.headers().get(VARY),
        Some(&HeaderValue::from_static("accept-encoding"))
    );
    let body_small = resp_small.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body_small.as_ref(), small.as_slice());

    let large = vec![b'x'; 2048];
    let resp_plain = build_owner_report_http_response(&HeaderMap::new(), large.clone()).unwrap();
    assert_eq!(resp_plain.headers().get(CONTENT_ENCODING), None);
    assert_eq!(
        resp_plain.headers().get(VARY),
        Some(&HeaderValue::from_static("accept-encoding"))
    );
    let body_plain = resp_plain.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body_plain.as_ref(), large.as_slice());

    let resp_zstd = build_owner_report_http_response(&zstd_hdr, large.clone()).unwrap();
    assert_eq!(
        resp_zstd.headers().get(CONTENT_ENCODING),
        Some(&HeaderValue::from_static(CONTENT_ENCODING_ZSTD))
    );
    assert_eq!(
        resp_zstd.headers().get(VARY),
        Some(&HeaderValue::from_static("accept-encoding"))
    );
    let body_zstd = resp_zstd.into_body().collect().await.unwrap().to_bytes();
    assert!(body_zstd.len() < large.len());
    let decoded = decompress_zstd_bounded(
        &body_zstd,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    )
    .unwrap();
    assert_eq!(decoded, large);
}

#[tokio::test]
async fn owner_report_routes_enforce_tls_headers_size_session_and_availability() {
    for route in [
        ROUTE_OWNER_REPORT_AGING,
        ROUTE_OWNER_REPORT_INVENTORY_VALUATION,
    ] {
        let app_no_tls = build_jalur_a_router(ServerAppState::new(Arc::new(UnusedApiConnector)));
        let resp = app_no_tls
            .oneshot(post_report(route, valid_aging_body(), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(error_code_from_cbor(&bytes), "TLS_REQUIRED_FOR_LANE_B");

        let app_tls = build_jalur_a_router(
            ServerAppState::new(Arc::new(UnusedApiConnector)).with_tls_enabled(true),
        );
        let bad_ct = Request::builder()
            .method("POST")
            .uri(route)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(valid_aging_body()))
            .unwrap();
        let resp = app_tls.clone().oneshot(bad_ct).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let bad_ce = Request::builder()
            .method("POST")
            .uri(route)
            .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
            .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
            .body(Body::from(valid_aging_body()))
            .unwrap();
        let resp = app_tls.clone().oneshot(bad_ce).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let no_sess = Request::builder()
            .method("POST")
            .uri(route)
            .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
            .body(Body::from(valid_aging_body()))
            .unwrap();
        let resp = app_tls.clone().oneshot(no_sess).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let resp = app_tls
            .oneshot(post_report(route, valid_aging_body(), true))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers().get(CONTENT_ENCODING), None);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(error_code_from_cbor(&bytes), "OWNER_REPORT_UNAVAILABLE");
    }
}

#[tokio::test]
async fn owner_report_routes_validate_before_db_and_propagate_connector_errors() {
    let conn = Arc::new(FailingOwnerConnector::new(
        ServerError::ReportSourceTooLarge { max: 100_000 },
    ));
    let state = ServerAppState::new(Arc::new(UnusedApiConnector))
        .with_tls_enabled(true)
        .with_owner_report_connector(Arc::clone(&conn) as Arc<dyn OwnerReportConnector>);
    let app = build_jalur_a_router(state);

    let over_limit = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        ("limit", CborValue::Uint(257)),
    ]))
    .unwrap();
    let resp = app
        .clone()
        .oneshot(post_report(ROUTE_OWNER_REPORT_AGING, over_limit, true))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(resp.headers().get(CONTENT_ENCODING), None);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(error_code_from_cbor(&bytes), "REPORT_INVALID_PAGE_LIMIT");
    assert_eq!(conn.call_count(), 0);

    let zero_loc = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        (
            "location_id",
            CborValue::Bytes(&LEGACY_UNSCOPED_LOCATION_ID),
        ),
    ]))
    .unwrap();
    let resp = app
        .clone()
        .oneshot(post_report(
            ROUTE_OWNER_REPORT_INVENTORY_VALUATION,
            zero_loc,
            true,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(conn.call_count(), 0);

    let resp = app
        .oneshot(post_report(
            ROUTE_OWNER_REPORT_AGING,
            valid_aging_body(),
            true,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(resp.headers().get(CONTENT_ENCODING), None);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(error_code_from_cbor(&bytes), "REPORT_SOURCE_TOO_LARGE");
    assert_eq!(conn.call_count(), 1);
}

fn base_tls_cli_args(extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        "--bind-host",
        "127.0.0.1",
        "--tls-cert",
        "/tmp/cert.pem",
        "--tls-key",
        "/tmp/key.pem",
        "--db-host",
        "127.0.0.1",
        "--db-name",
        "atago",
        "--db-user",
        "atago_api_user",
    ];
    args.extend_from_slice(extra);
    args.into_iter().map(str::to_owned).collect()
}

#[test]
fn cli_enforces_owner_db_tls_pairing_and_duplicate_guards() {
    let err_pw = parse_server_args(base_tls_cli_args(&[
        "--owner-db-password-file",
        "/tmp/owner.pw",
    ]))
    .unwrap_err();
    assert_eq!(
        err_pw,
        ServerCliParseError::Startup(StartupConfigError::OwnerDbPasswordWithoutUser)
    );
    assert!(err_pw.to_string().contains("--owner-db-user"));

    let err_http = parse_server_args([
        "--bind-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--allow-insecure-loopback-http".to_owned(),
        "--db-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--db-name".to_owned(),
        "atago".to_owned(),
        "--db-user".to_owned(),
        "atago_api_user".to_owned(),
        "--owner-db-user".to_owned(),
        "atago_owner_reader".to_owned(),
    ])
    .unwrap_err();
    assert_eq!(
        err_http,
        ServerCliParseError::Startup(StartupConfigError::TlsRequiredForLaneB)
    );
    assert!(err_http.to_string().contains("TLS"));

    let err_dup = parse_server_args(base_tls_cli_args(&[
        "--owner-db-user",
        "atago_owner_reader",
        "--owner-db-user",
        "atago_owner_reader",
    ]))
    .unwrap_err();
    assert_eq!(
        err_dup,
        ServerCliParseError::DuplicateFlag {
            flag: "--owner-db-user",
        }
    );

    let ok = parse_server_args(base_tls_cli_args(&[
        "--owner-db-user",
        "atago_owner_reader",
        "--owner-db-password-file",
        "/tmp/owner.pw",
    ]))
    .unwrap();
    let ServerCliOutcome::Run(cfg) = ok else {
        panic!("expected Run outcome");
    };
    let owner_db = cfg.owner_report_db.unwrap();
    assert_eq!(owner_db.user, "atago_owner_reader");
    assert_eq!(
        owner_db.password_file.as_deref(),
        Some(std::path::Path::new("/tmp/owner.pw"))
    );
    assert_eq!(owner_db.host, cfg.db.host);
    assert_eq!(owner_db.dbname, cfg.db.dbname);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_server_main(["--help".to_owned()], &mut stdout, &mut stderr);
    assert_eq!(code, EXIT_OK);
    let help = String::from_utf8(stdout).unwrap();
    assert!(help.contains("--owner-db-user"));
    assert!(help.contains("--owner-db-password-file"));
}

#[test]
fn build_app_state_attaches_owner_report_connector_only_when_configured() {
    let ServerCliOutcome::Run(base_cfg) = parse_server_args(base_tls_cli_args(&[])).unwrap() else {
        panic!("expected Run outcome");
    };
    let base_state = build_app_state_from_args(&base_cfg).unwrap();
    assert!(base_state.owner_report_connector.is_none());

    let pw_path = std::env::temp_dir().join(format!(
        "atago_owner_db_cli_test_{}.txt",
        std::process::id()
    ));
    std::fs::write(&pw_path, "dummy-test-value\n").unwrap();
    let pw_str = pw_path.to_str().unwrap().to_owned();
    let ServerCliOutcome::Run(with_owner) = parse_server_args(base_tls_cli_args(&[
        "--owner-db-user",
        "atago_owner_reader",
        "--owner-db-password-file",
        &pw_str,
    ]))
    .unwrap() else {
        let _ = std::fs::remove_file(&pw_path);
        panic!("expected Run outcome");
    };
    let owner_state = build_app_state_from_args(&with_owner);
    let _ = std::fs::remove_file(&pw_path);
    assert!(owner_state.unwrap().owner_report_connector.is_some());

    let ServerCliOutcome::Run(missing_pw) = parse_server_args(base_tls_cli_args(&[
        "--owner-db-user",
        "atago_owner_reader",
        "--owner-db-password-file",
        "/tmp/atago-nonexistent-owner-db-pw-file.txt",
    ]))
    .unwrap() else {
        panic!("expected Run outcome");
    };
    let err = build_app_state_from_args(&missing_pw)
        .err()
        .expect("missing password file must fail closed");
    assert!(matches!(
        err,
        StartupConfigError::DbPasswordReadFailed { .. }
    ));
}
