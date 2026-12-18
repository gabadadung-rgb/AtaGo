//! Axum HTTP handlers for `/v1/b/ai/{policy/upsert,extract-lines,usage/status}` (ADR-0173).
//!
//! Enforces TLS 1.3, Owner Jalur B session, closed CBOR allowlist, opt-in default OFF,
//! `HeavyBrainAdapterRegistry` fail-closed Production guard, and zero raw receipt logging.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::api_error::ServerError;
use crate::heavy_brain_db::{
    begin_ai_extract, commit_ai_extract, get_tenant_ai_usage_status, upsert_tenant_ai_policy,
};
use crate::heavy_brain_error::HeavyBrainError;
use crate::heavy_brain_port::HeavyBrainAdapterRegistry;
use crate::heavy_brain_types::{AiExtractLinesReply, AiExtractLinesRequest, HeavyBrainExtractCall};
use crate::heavy_brain_wire::{
    decode_ai_extract_lines_request, decode_ai_policy_upsert_request,
    decode_ai_usage_status_request, decode_cached_extracted_lines, encode_ai_extract_lines_reply,
    encode_ai_policy_reply, encode_ai_usage_status_reply, encode_cached_extracted_lines,
};
use crate::http_transport::{
    cbor_response, error_response, extract_api_session, ApiDbConnector, ServerAppState,
    MEDIA_TYPE_CBOR,
};
use crate::lane_b_session::{AuthDbConnector, LaneBSession};

const CONTENT_ENCODING_IDENTITY: &str = "identity";

fn current_unix_micros() -> Result<i64, ServerError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::InternalServerError)?;
    i64::try_from(elapsed.as_micros()).map_err(|_| ServerError::InternalServerError)
}

fn prepare_owner_ai_call<C: ApiDbConnector>(
    state: &ServerAppState<C>,
    headers: &HeaderMap,
    body: &[u8],
    max_body_bytes: usize,
) -> Result<(LaneBSession, Arc<dyn AuthDbConnector>), ServerError> {
    if !state.tls_enabled {
        return Err(ServerError::TlsRequiredForLaneB);
    }
    let raw_ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::UnsupportedMediaType)?;
    if !raw_ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case(MEDIA_TYPE_CBOR)
    {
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
    if body.len() > max_body_bytes {
        return Err(ServerError::LaneBPayloadTooLarge {
            actual: body.len(),
            max: max_body_bytes,
        });
    }
    let api = extract_api_session(headers)?;
    let auth = state
        .auth_connector
        .as_ref()
        .map(Arc::clone)
        .ok_or(ServerError::LaneBAuthConnectorUnavailable)?;
    Ok((
        LaneBSession {
            session_id: api.session_id,
            tenant_id: api.tenant_id,
            device_id: api.device_id,
        },
        auth,
    ))
}

async fn finish_blocking_cbor(
    handle: tokio::task::JoinHandle<Result<Vec<u8>, ServerError>>,
) -> Response {
    match handle.await {
        Ok(Ok(encoded)) => cbor_response(StatusCode::OK, encoded),
        Ok(Err(err)) => error_response(&err),
        Err(_) => error_response(&ServerError::InternalServerError),
    }
}

/// Handles `POST /v1/b/ai/policy/upsert` (Owner Jalur B session).
pub(crate) async fn handle_ai_policy_upsert<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) =
        match prepare_owner_ai_call(&state, &headers, &body, state.max_lane_b_body_bytes) {
            Ok(ctx) => ctx,
            Err(err) => return error_response(&err),
        };
    let req = match decode_ai_policy_upsert_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let registry = Arc::clone(&state.heavy_brain_registry);
    let task = tokio::task::spawn_blocking(move || {
        if req.enabled {
            let _ = registry
                .resolve(&req.provider_code)
                .map_err(ServerError::HeavyBrain)?;
        }
        let now_us = current_unix_micros()?;
        auth.run_in_lane_b_session(&session, |tx| {
            let reply = upsert_tenant_ai_policy(tx, &req, now_us)?;
            encode_ai_policy_reply(&reply)
        })
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/b/ai/usage/status` (Owner Jalur B session).
pub(crate) async fn handle_ai_usage_status<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) =
        match prepare_owner_ai_call(&state, &headers, &body, state.max_lane_b_body_bytes) {
            Ok(ctx) => ctx,
            Err(err) => return error_response(&err),
        };
    if let Err(err) = decode_ai_usage_status_request(&body) {
        return error_response(&err);
    }
    let task = tokio::task::spawn_blocking(move || {
        let now_us = current_unix_micros()?;
        auth.run_in_lane_b_session(&session, |tx| {
            let reply = get_tenant_ai_usage_status(tx, now_us)?;
            encode_ai_usage_status_reply(&reply)
        })
    });
    finish_blocking_cbor(task).await
}

fn execute_ai_extract_blocking(
    auth: &Arc<dyn AuthDbConnector>,
    registry: &Arc<HeavyBrainAdapterRegistry>,
    session: &LaneBSession,
    req: &AiExtractLinesRequest,
) -> Result<Vec<u8>, ServerError> {
    let now_us = current_unix_micros()?;
    let begin = auth.run_in_lane_b_session(session, |tx| {
        begin_ai_extract(tx, &req.request_blake3, now_us)
    })?;
    if begin.cache_hit {
        let cached_bytes = begin
            .cached_reply_cbor
            .as_deref()
            .ok_or(ServerError::InvalidDatabaseValue)?;
        let lines = decode_cached_extracted_lines(cached_bytes)?;
        let reply = AiExtractLinesReply {
            provider_code: begin.provider_id,
            request_blake3: req.request_blake3,
            cache_hit: true,
            output_tokens: begin.cached_output_tokens,
            requests_used: begin.requests_used,
            daily_request_quota: begin.daily_request_quota,
            lines,
            server_now_micros: now_us,
        };
        return encode_ai_extract_lines_reply(&reply);
    }

    let adapter = registry
        .resolve(&begin.provider_id)
        .map_err(ServerError::HeavyBrain)?;
    let call = HeavyBrainExtractCall {
        request_blake3: req.request_blake3,
        lines: &req.lines,
        crops: &req.crops,
        max_output_tokens: begin.max_output_tokens,
    };
    let extracted = adapter
        .extract_lines(&call)
        .map_err(ServerError::HeavyBrain)?;
    if extracted.output_tokens > begin.max_output_tokens {
        return Err(ServerError::HeavyBrain(
            HeavyBrainError::OutputTokenBudgetExceeded,
        ));
    }
    let cached_cbor = encode_cached_extracted_lines(&extracted.lines)?;
    let commit_now = current_unix_micros()?;
    auth.run_in_lane_b_session(session, |tx| {
        commit_ai_extract(
            tx,
            &begin.provider_id,
            &req.request_blake3,
            &cached_cbor,
            extracted.output_tokens,
            commit_now,
        )
    })?;
    let reply = AiExtractLinesReply {
        provider_code: begin.provider_id,
        request_blake3: req.request_blake3,
        cache_hit: false,
        output_tokens: extracted.output_tokens,
        requests_used: begin.requests_used,
        daily_request_quota: begin.daily_request_quota,
        lines: extracted.lines,
        server_now_micros: commit_now,
    };
    encode_ai_extract_lines_reply(&reply)
}

/// Handles `POST /v1/b/ai/extract-lines` (Owner Jalur B session, opt-in, Zero-Catalog Leakage).
pub(crate) async fn handle_ai_extract_lines<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) =
        match prepare_owner_ai_call(&state, &headers, &body, state.max_ai_body_bytes) {
            Ok(ctx) => ctx,
            Err(err) => return error_response(&err),
        };
    let req = match decode_ai_extract_lines_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let registry = Arc::clone(&state.heavy_brain_registry);
    let task = tokio::task::spawn_blocking(move || {
        execute_ai_extract_blocking(&auth, &registry, &session, &req)
    });
    finish_blocking_cbor(task).await
}
