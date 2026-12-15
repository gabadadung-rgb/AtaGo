//! Pure HTTP tests for Owner Report 1, 2, and 5 routes (TLS 1.3 gate, media/encoding checks,
//! fail-fast validation before DB access, and plain-CBOR error responses even with Accept-Encoding).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::UUID_LEN;
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, HEADER_DEVICE_ID, HEADER_TENANT_ID,
    MEDIA_TYPE_CBOR, ROUTE_OWNER_REPORT_INCOME_STATEMENT, ROUTE_OWNER_REPORT_SHIFT_AUDIT,
    ROUTE_OWNER_REPORT_TRIAL_BALANCE,
};
use atago_server::lane_b_session::LaneBSession;
use atago_server::owner_report_session::{
    OwnerReportConnector, VerifiedOwnerReadTx, MAX_REPORT_SOURCE_ROWS,
};
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use axum::body::Body;
use axum::http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

struct CountingFailingOwnerConnector {
    calls: AtomicUsize,
    err: ServerError,
}

impl CountingFailingOwnerConnector {
    fn new(err: ServerError) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            err,
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl OwnerReportConnector for CountingFailingOwnerConnector {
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

fn post_cbor(
    route: &str,
    body: Vec<u8>,
    accept_zstd: bool,
) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    let mut b = Request::builder()
        .method("POST")
        .uri(route)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .header(AUTHORIZATION, format!("Bearer {}", hex_of(0x51)))
        .header(HEADER_TENANT_ID, hex_of(0x11))
        .header(HEADER_DEVICE_ID, hex_of(0xd1));
    if accept_zstd {
        b = b.header(ACCEPT_ENCODING, "zstd");
    }
    Ok(b.body(Body::from(body))?)
}

fn read_error_code(bytes: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let root = decode_deterministic(bytes)?;
    let CborValue::Map(entries) = root else {
        return Err("expected CBOR map error".into());
    };
    entries
        .iter()
        .find(|(k, _)| *k == "error_code")
        .and_then(|(_, v)| match v {
            CborValue::Text(s) => Some((*s).to_owned()),
            _ => None,
        })
        .ok_or_else(|| "missing error_code".into())
}

fn valid_range_body() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2026-06-01")),
        ("to_date_utc", CborValue::Text("2026-06-30")),
    ]))?)
}

fn valid_as_of_body() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
    ]))?)
}

#[tokio::test]
async fn all_three_routes_enforce_tls_connector_and_validation_before_db() -> TestResult {
    let routes = [
        (ROUTE_OWNER_REPORT_INCOME_STATEMENT, valid_range_body()?),
        (ROUTE_OWNER_REPORT_TRIAL_BALANCE, valid_as_of_body()?),
        (ROUTE_OWNER_REPORT_SHIFT_AUDIT, valid_range_body()?),
    ];

    // 1. Plaintext (tls_enabled = false) is rejected with 426 TLS_REQUIRED_FOR_LANE_B.
    let no_tls_app = build_jalur_a_router(ServerAppState::new(Arc::new(UnusedApiConnector)));
    for (route, body) in &routes {
        let resp = no_tls_app
            .clone()
            .oneshot(post_cbor(route, body.clone(), true)?)
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "route={route}");
        assert_eq!(resp.headers().get(CONTENT_ENCODING), None);
        let bytes = resp.into_body().collect().await?.to_bytes();
        assert_eq!(read_error_code(&bytes)?, "TLS_REQUIRED_FOR_LANE_B");
    }

    // 2. TLS enabled without owner_report_connector returns 503 OWNER_REPORT_UNAVAILABLE.
    let no_conn_app = build_jalur_a_router(
        ServerAppState::new(Arc::new(UnusedApiConnector)).with_tls_enabled(true),
    );
    for (route, body) in &routes {
        let resp = no_conn_app
            .clone()
            .oneshot(post_cbor(route, body.clone(), true)?)
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "route={route}"
        );
        let bytes = resp.into_body().collect().await?.to_bytes();
        assert_eq!(read_error_code(&bytes)?, "OWNER_REPORT_UNAVAILABLE");
    }

    // 3. Invalid date range / invalid date fails closed BEFORE hitting connector (calls == 0).
    let conn = Arc::new(CountingFailingOwnerConnector::new(
        ServerError::SessionNotActive,
    ));
    let app = build_jalur_a_router(
        ServerAppState::new(Arc::new(UnusedApiConnector))
            .with_tls_enabled(true)
            .with_owner_report_connector(conn.clone()),
    );
    let bad_wide = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2025-01-01")),
        ("to_date_utc", CborValue::Text("2026-06-30")),
    ]))?;
    let resp = app
        .clone()
        .oneshot(post_cbor(
            ROUTE_OWNER_REPORT_INCOME_STATEMENT,
            bad_wide.clone(),
            true,
        )?)
        .await?;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        read_error_code(&resp.into_body().collect().await?.to_bytes())?,
        "REPORT_RANGE_TOO_LARGE"
    );
    assert_eq!(conn.calls(), 0);

    // 4. ReportSourceTooLarge returns 422 REPORT_SOURCE_TOO_LARGE as plain CBOR (never zstd).
    let over_conn = Arc::new(CountingFailingOwnerConnector::new(
        ServerError::ReportSourceTooLarge {
            max: MAX_REPORT_SOURCE_ROWS,
        },
    ));
    let over_app = build_jalur_a_router(
        ServerAppState::new(Arc::new(UnusedApiConnector))
            .with_tls_enabled(true)
            .with_owner_report_connector(over_conn.clone()),
    );
    for (route, body) in &routes {
        let resp = over_app
            .clone()
            .oneshot(post_cbor(route, body.clone(), true)?)
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "route={route}"
        );
        assert_eq!(resp.headers().get(CONTENT_ENCODING), None);
        let bytes = resp.into_body().collect().await?.to_bytes();
        assert_eq!(read_error_code(&bytes)?, "REPORT_SOURCE_TOO_LARGE");
    }
    assert_eq!(over_conn.calls(), 3);
    Ok(())
}
