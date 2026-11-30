//! Thin Axum HTTP transport for Jalur A (SAD 2, 3, 7.1, 13; ADR-0113).
//!
//! No `admit()` rules and no ledger writes live here. Every authenticated request delegates
//! to `VerifiedApiTx` (`atago_api_user`, `role_name = 'API'`).

use std::sync::Arc;

use atago_core::constants::UUID_LEN;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;

use crate::api_error::ServerError;
use crate::lane_b_ops::{
    enroll_actor, enroll_device, issue_capability_cert, revoke_actor, revoke_capability_cert,
    revoke_device,
};
use crate::lane_b_protocol::verify_cert_issuance;
use crate::lane_b_session::{AuthDbConnector, LaneBSession};
use crate::lane_b_wire::{
    decode_enroll_actor_request, decode_enroll_device_request, decode_issue_cert_request,
    decode_revoke_actor_request, decode_revoke_cert_request, decode_revoke_device_request,
    encode_enroll_actor_reply, encode_enroll_device_reply, encode_issue_cert_reply,
    encode_revoke_actor_reply, encode_revoke_cert_reply, encode_revoke_device_reply,
    MAX_LANE_B_BODY_BYTES,
};
use crate::owner_keys::{EmptyOwnerPubResolver, OwnerPubResolver};
use crate::session::{ApiSession, VerifiedApiTx};
use crate::sync_ingest::ingest_sync_batch;
use crate::sync_status::query_sync_recovery_reply;
use crate::wire_cbor::{
    decode_ingest_request, decode_status_request, encode_error_response, encode_ingest_response,
    encode_status_response,
};
use crate::zstd_codec::{
    decompress_zstd_bounded, MAX_ZSTD_COMPRESSED_BYTES, MAX_ZSTD_DECOMPRESSED_BYTES,
};

/// HTTP route for process liveness checks.
pub const ROUTE_HEALTHZ: &str = "/healthz";
/// HTTP route for idempotent Jalur A event batch ingestion.
pub const ROUTE_SYNC_INGEST: &str = "/v1/sync/ingest";
/// HTTP route for Jalur A device horizon and event status recovery queries.
pub const ROUTE_SYNC_STATUS: &str = "/v1/sync/status";
/// HTTP route for Jalur B device enrollment.
pub const ROUTE_LANE_B_DEVICE_ENROLL: &str = "/v1/b/devices/enroll";
/// HTTP route for Jalur B device revocation.
pub const ROUTE_LANE_B_DEVICE_REVOKE: &str = "/v1/b/devices/revoke";
/// HTTP route for Jalur B actor enrollment.
pub const ROUTE_LANE_B_ACTOR_ENROLL: &str = "/v1/b/actors/enroll";
/// HTTP route for Jalur B actor revocation.
pub const ROUTE_LANE_B_ACTOR_REVOKE: &str = "/v1/b/actors/revoke";
/// HTTP route for Jalur B capability certificate issuance.
pub const ROUTE_LANE_B_CERT_ISSUE: &str = "/v1/b/certs/issue";
/// HTTP route for Jalur B capability certificate revocation.
pub const ROUTE_LANE_B_CERT_REVOKE: &str = "/v1/b/certs/revoke";
/// Canonical HSTS response header value when serving over TLS 1.3 (SAD 2.1, ADR-0125).
pub const HSTS_HEADER_VALUE: &str = "max-age=31536000; includeSubDomains";
const CONTENT_ENCODING_IDENTITY: &str = "identity";

/// Header carrying the 32-hex tenant identifier.
pub const HEADER_TENANT_ID: &str = "x-tenant-id";
/// Header carrying the 32-hex device identifier.
pub const HEADER_DEVICE_ID: &str = "x-device-id";

/// Required media type for Jalur A CBOR bodies.
pub const MEDIA_TYPE_CBOR: &str = "application/cbor";
/// Required content encoding for Jalur A requests.
pub const CONTENT_ENCODING_ZSTD: &str = "zstd";

const BEARER_PREFIX: &str = "Bearer ";
const HEX_UUID_LEN: usize = UUID_LEN * 2;
const HEALTHZ_OK_BODY: &str = "ok";

/// Abstraction over session-scoped PostgreSQL execution for Jalur A handlers.
pub trait ApiDbConnector: Send + Sync + 'static {
    /// Opens an `atago_api_user` transaction verified by `atago.current_api_session()`,
    /// executes `op`, and commits on success.
    fn run_in_session<F, T>(&self, session: &ApiSession, op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send;
}

/// Shared application state injected into the Axum router.
pub struct ServerAppState<C: ApiDbConnector> {
    pub connector: Arc<C>,
    pub auth_connector: Option<Arc<dyn AuthDbConnector>>,
    pub owner_keys: Arc<dyn OwnerPubResolver>,
    pub tls_enabled: bool,
    pub max_compressed_bytes: usize,
    pub max_decompressed_bytes: usize,
    pub max_lane_b_body_bytes: usize,
}

impl<C: ApiDbConnector> Clone for ServerAppState<C> {
    fn clone(&self) -> Self {
        Self {
            connector: Arc::clone(&self.connector),
            auth_connector: self.auth_connector.as_ref().map(Arc::clone),
            owner_keys: Arc::clone(&self.owner_keys),
            tls_enabled: self.tls_enabled,
            max_compressed_bytes: self.max_compressed_bytes,
            max_decompressed_bytes: self.max_decompressed_bytes,
            max_lane_b_body_bytes: self.max_lane_b_body_bytes,
        }
    }
}

impl<C: ApiDbConnector> ServerAppState<C> {
    /// Creates `ServerAppState` with canonical ADR-0113 byte limits and Jalur B disabled fail-closed.
    pub fn new(connector: Arc<C>) -> Self {
        Self {
            connector,
            auth_connector: None,
            owner_keys: Arc::new(EmptyOwnerPubResolver),
            tls_enabled: false,
            max_compressed_bytes: MAX_ZSTD_COMPRESSED_BYTES,
            max_decompressed_bytes: MAX_ZSTD_DECOMPRESSED_BYTES,
            max_lane_b_body_bytes: MAX_LANE_B_BODY_BYTES,
        }
    }

    /// Marks whether the HTTP transport is mounted behind an active TLS 1.3 listener.
    pub fn with_tls_enabled(mut self, enabled: bool) -> Self {
        self.tls_enabled = enabled;
        self
    }

    /// Attaches the Jalur B `atago_auth_user` PostgreSQL connector.
    pub fn with_auth_connector(mut self, auth_connector: Arc<dyn AuthDbConnector>) -> Self {
        self.auth_connector = Some(auth_connector);
        self
    }

    /// Attaches the trusted tenant owner Ed25519 public key resolver.
    pub fn with_owner_keys(mut self, owner_keys: Arc<dyn OwnerPubResolver>) -> Self {
        self.owner_keys = owner_keys;
        self
    }
}

/// Builds the Jalur A Axum `Router` with bounded request body limits.
pub fn build_jalur_a_router<C: ApiDbConnector>(state: ServerAppState<C>) -> Router {
    let body_limit = state.max_compressed_bytes;
    Router::new()
        .route(ROUTE_HEALTHZ, get(handle_healthz))
        .route(ROUTE_SYNC_INGEST, post(handle_sync_ingest::<C>))
        .route(ROUTE_SYNC_STATUS, post(handle_sync_status::<C>))
        .route(
            ROUTE_LANE_B_DEVICE_ENROLL,
            post(handle_lane_b_device_enroll::<C>),
        )
        .route(
            ROUTE_LANE_B_DEVICE_REVOKE,
            post(handle_lane_b_device_revoke::<C>),
        )
        .route(
            ROUTE_LANE_B_ACTOR_ENROLL,
            post(handle_lane_b_actor_enroll::<C>),
        )
        .route(
            ROUTE_LANE_B_ACTOR_REVOKE,
            post(handle_lane_b_actor_revoke::<C>),
        )
        .route(ROUTE_LANE_B_CERT_ISSUE, post(handle_lane_b_cert_issue::<C>))
        .route(
            ROUTE_LANE_B_CERT_REVOKE,
            post(handle_lane_b_cert_revoke::<C>),
        )
        .layer(DefaultBodyLimit::max(body_limit))
        .layer(from_fn_with_state(
            state.clone(),
            apply_hsts_middleware::<C>,
        ))
        .with_state(state)
}

fn cbor_response(status: StatusCode, body: Vec<u8>) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
    resp
}

fn error_response(error: &ServerError) -> Response {
    cbor_response(error.status_code(), encode_error_response(error))
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_uuid16(raw: &str) -> Option<[u8; UUID_LEN]> {
    let trimmed = raw.trim();
    if trimmed.len() != HEX_UUID_LEN {
        return None;
    }
    let mut out = [0u8; UUID_LEN];
    let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
    for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = decode_hex_nibble(hi_b)?;
        let lo = decode_hex_nibble(lo_b)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// Extracts and validates the format of `ApiSession` headers before hitting PostgreSQL.
pub fn extract_api_session(headers: &HeaderMap) -> Result<ApiSession, ServerError> {
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::InvalidSessionHeaders)?;
    let session_hex = auth
        .strip_prefix(BEARER_PREFIX)
        .ok_or(ServerError::InvalidSessionHeaders)?;
    let session_id = parse_hex_uuid16(session_hex).ok_or(ServerError::InvalidSessionHeaders)?;
    let tenant_hex =
        header_str(headers, HEADER_TENANT_ID).ok_or(ServerError::InvalidSessionHeaders)?;
    let tenant_id = parse_hex_uuid16(tenant_hex).ok_or(ServerError::InvalidSessionHeaders)?;
    let device_hex =
        header_str(headers, HEADER_DEVICE_ID).ok_or(ServerError::InvalidSessionHeaders)?;
    let device_id = parse_hex_uuid16(device_hex).ok_or(ServerError::InvalidSessionHeaders)?;
    Ok(ApiSession {
        session_id,
        tenant_id,
        device_id,
    })
}

fn validate_wire_headers(headers: &HeaderMap) -> Result<(), ServerError> {
    let raw_ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::UnsupportedMediaType)?;
    let media_type = raw_ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case(MEDIA_TYPE_CBOR) {
        return Err(ServerError::UnsupportedMediaType);
    }
    let raw_ce = headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::UnsupportedContentEncoding)?;
    if !raw_ce.trim().eq_ignore_ascii_case(CONTENT_ENCODING_ZSTD) {
        return Err(ServerError::UnsupportedContentEncoding);
    }
    Ok(())
}

async fn handle_healthz() -> impl IntoResponse {
    (StatusCode::OK, HEALTHZ_OK_BODY)
}

async fn handle_sync_ingest<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_wire_headers(&headers) {
        return error_response(&err);
    }
    let session = match extract_api_session(&headers) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let decompressed = match decompress_zstd_bounded(
        &body,
        state.max_compressed_bytes,
        state.max_decompressed_bytes,
    ) {
        Ok(raw) => raw,
        Err(err) => return error_response(&err),
    };
    let events = match decode_ingest_request(&decompressed) {
        Ok(list) => list,
        Err(err) => return error_response(&err),
    };
    let connector = Arc::clone(&state.connector);
    let db_result = tokio::task::spawn_blocking(move || {
        connector.run_in_session(&session, |tx| ingest_sync_batch(tx, &events))
    })
    .await;

    let outcome = match db_result {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return error_response(&err),
        Err(_) => return error_response(&ServerError::InternalServerError),
    };
    match encode_ingest_response(&outcome) {
        Ok(encoded) => cbor_response(StatusCode::OK, encoded),
        Err(err) => error_response(&err),
    }
}

async fn handle_sync_status<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_wire_headers(&headers) {
        return error_response(&err);
    }
    let session = match extract_api_session(&headers) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let decompressed = match decompress_zstd_bounded(
        &body,
        state.max_compressed_bytes,
        state.max_decompressed_bytes,
    ) {
        Ok(raw) => raw,
        Err(err) => return error_response(&err),
    };
    let event_ids = match decode_status_request(&decompressed) {
        Ok(ids) => ids,
        Err(err) => return error_response(&err),
    };
    let connector = Arc::clone(&state.connector);
    let db_result = tokio::task::spawn_blocking(move || {
        connector.run_in_session(&session, |tx| query_sync_recovery_reply(tx, &event_ids))
    })
    .await;

    let reply = match db_result {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return error_response(&err),
        Err(_) => return error_response(&ServerError::InternalServerError),
    };
    match encode_status_response(&reply) {
        Ok(encoded) => cbor_response(StatusCode::OK, encoded),
        Err(err) => error_response(&err),
    }
}

async fn apply_hsts_middleware<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    if state.tls_enabled {
        response.headers_mut().insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS_HEADER_VALUE),
        );
    }
    response
}

fn validate_lane_b_headers(headers: &HeaderMap) -> Result<(), ServerError> {
    let raw_ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::UnsupportedMediaType)?;
    let media_type = raw_ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case(MEDIA_TYPE_CBOR) {
        return Err(ServerError::UnsupportedMediaType);
    }
    if let Some(raw_ce) = headers.get(CONTENT_ENCODING) {
        let ce = raw_ce
            .to_str()
            .map_err(|_| ServerError::UnsupportedLaneBContentEncoding)?
            .trim();
        if !ce.eq_ignore_ascii_case(CONTENT_ENCODING_IDENTITY) {
            return Err(ServerError::UnsupportedLaneBContentEncoding);
        }
    }
    Ok(())
}

fn prepare_lane_b_call<C: ApiDbConnector>(
    state: &ServerAppState<C>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(LaneBSession, Arc<dyn AuthDbConnector>), ServerError> {
    if !state.tls_enabled {
        return Err(ServerError::TlsRequiredForLaneB);
    }
    validate_lane_b_headers(headers)?;
    if body.len() > state.max_lane_b_body_bytes {
        return Err(ServerError::LaneBPayloadTooLarge {
            actual: body.len(),
            max: state.max_lane_b_body_bytes,
        });
    }
    let api = extract_api_session(headers)?;
    let session = LaneBSession {
        session_id: api.session_id,
        tenant_id: api.tenant_id,
        device_id: api.device_id,
    };
    let auth = state
        .auth_connector
        .as_ref()
        .map(Arc::clone)
        .ok_or(ServerError::LaneBAuthConnectorUnavailable)?;
    Ok((session, auth))
}

async fn run_lane_b_blocking<F>(
    auth: Arc<dyn AuthDbConnector>,
    session: LaneBSession,
    op: F,
) -> Response
where
    F: FnOnce(&mut crate::lane_b_session::VerifiedLaneBTx<'_>) -> Result<Vec<u8>, ServerError>
        + Send
        + 'static,
{
    let res = tokio::task::spawn_blocking(move || auth.run_in_lane_b_session(&session, op)).await;
    match res {
        Ok(Ok(encoded)) => cbor_response(StatusCode::OK, encoded),
        Ok(Err(err)) => error_response(&err),
        Err(_) => error_response(&ServerError::InternalServerError),
    }
}

async fn handle_lane_b_device_enroll<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_enroll_device_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_blocking(auth, session, move |tx| {
        let reply = enroll_device(tx, &req)?;
        encode_enroll_device_reply(&reply)
    })
    .await
}

async fn handle_lane_b_device_revoke<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_revoke_device_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_blocking(auth, session, move |tx| {
        let reply = revoke_device(tx, &req)?;
        encode_revoke_device_reply(&reply)
    })
    .await
}

async fn handle_lane_b_actor_enroll<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_enroll_actor_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_blocking(auth, session, move |tx| {
        let reply = enroll_actor(tx, &req)?;
        encode_enroll_actor_reply(&reply)
    })
    .await
}

async fn handle_lane_b_actor_revoke<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_revoke_actor_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_blocking(auth, session, move |tx| {
        let reply = revoke_actor(tx, &req)?;
        encode_revoke_actor_reply(&reply)
    })
    .await
}

async fn handle_lane_b_cert_issue<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_issue_cert_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let owner_keys = Arc::clone(&state.owner_keys);
    run_lane_b_blocking(auth, session, move |tx| {
        let owner_pub = owner_keys
            .owner_pub(&tx.tenant_id())?
            .ok_or(ServerError::OwnerKeyUnavailable)?;
        verify_cert_issuance(&req, &owner_pub, &tx.tenant_id())?;
        let reply = issue_capability_cert(tx, &req)?;
        encode_issue_cert_reply(&reply)
    })
    .await
}

async fn handle_lane_b_cert_revoke<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_revoke_cert_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_blocking(auth, session, move |tx| {
        let reply = revoke_capability_cert(tx, &req)?;
        encode_revoke_cert_reply(&reply)
    })
    .await
}
