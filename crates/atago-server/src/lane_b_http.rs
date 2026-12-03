//! Axum HTTP handlers for Jalur B control-plane and session endpoints (ADR-0125, ADR-0126).

use std::sync::Arc;

use atago_core::constants::ED25519_PUBKEY_LEN;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::api_error::ServerError;
use crate::http_transport::{
    cbor_response, error_response, extract_api_session, ApiDbConnector, ServerAppState,
    MEDIA_TYPE_CBOR,
};
use crate::lane_b_ops::{
    enqueue_quarantine_dismiss_with_keys, enqueue_quarantine_release_with_keys, enroll_actor,
    enroll_device, issue_capability_cert, issue_lane_b_challenge, login_lane_b_session,
    read_lane_b_db_owner_keys, revoke_actor, revoke_capability_cert, revoke_device,
    revoke_lane_b_session, LaneBDbOwnerKeys,
};
use crate::lane_b_protocol::verify_cert_issuance;
use crate::lane_b_session::{AuthDbConnector, LaneBSession, VerifiedLaneBTx};
use crate::lane_b_vt_events::{decode_vt_event_request, encode_vt_event_reply, execute_vt_event};
use crate::lane_b_vt_policy::{
    decode_enroll_vt_device_request, decode_register_webauthn_request,
    decode_revoke_webauthn_request, decode_set_vt_policy_request, decode_vt_challenge_request,
    encode_enroll_vt_device_reply, encode_register_webauthn_reply, encode_revoke_webauthn_reply,
    encode_set_vt_policy_reply, encode_vt_challenge_reply, enroll_virtual_terminal,
    issue_vt_fido2_challenge, register_webauthn_credential, revoke_webauthn_credential,
    set_tenant_vt_policy,
};
use crate::lane_b_wire::{
    decode_enroll_actor_request, decode_enroll_device_request, decode_issue_cert_request,
    decode_lane_b_challenge_request, decode_lane_b_login_request,
    decode_lane_b_revoke_session_request, decode_quarantine_dismiss_request,
    decode_quarantine_release_request, decode_revoke_actor_request, decode_revoke_cert_request,
    decode_revoke_device_request, encode_enroll_actor_reply, encode_enroll_device_reply,
    encode_issue_cert_reply, encode_lane_b_challenge_reply, encode_lane_b_login_reply,
    encode_lane_b_revoke_session_reply, encode_quarantine_dismiss_reply,
    encode_quarantine_release_reply, encode_revoke_actor_reply, encode_revoke_cert_reply,
    encode_revoke_device_reply,
};
use crate::owner_keys::OwnerPubResolver;

const CONTENT_ENCODING_IDENTITY: &str = "identity";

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

fn prepare_lane_b_envelope<C: ApiDbConnector>(
    state: &ServerAppState<C>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), ServerError> {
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
    Ok(())
}

fn prepare_lane_b_preauth_call<C: ApiDbConnector>(
    state: &ServerAppState<C>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Arc<dyn AuthDbConnector>, ServerError> {
    prepare_lane_b_envelope(state, headers, body)?;
    state
        .auth_connector
        .as_ref()
        .map(Arc::clone)
        .ok_or(ServerError::LaneBAuthConnectorUnavailable)
}

fn prepare_lane_b_call<C: ApiDbConnector>(
    state: &ServerAppState<C>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(LaneBSession, Arc<dyn AuthDbConnector>), ServerError> {
    prepare_lane_b_envelope(state, headers, body)?;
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
    F: FnOnce(&mut VerifiedLaneBTx<'_>) -> Result<Vec<u8>, ServerError> + Send + 'static,
{
    let res = tokio::task::spawn_blocking(move || auth.run_in_lane_b_session(&session, op)).await;
    match res {
        Ok(Ok(encoded)) => cbor_response(StatusCode::OK, encoded),
        Ok(Err(err)) => error_response(&err),
        Err(_) => error_response(&ServerError::InternalServerError),
    }
}

async fn run_lane_b_preauth_blocking<F>(auth: Arc<dyn AuthDbConnector>, op: F) -> Response
where
    F: FnOnce(&dyn AuthDbConnector) -> Result<Vec<u8>, ServerError> + Send + 'static,
{
    let res = tokio::task::spawn_blocking(move || op(auth.as_ref())).await;
    match res {
        Ok(Ok(encoded)) => cbor_response(StatusCode::OK, encoded),
        Ok(Err(err)) => error_response(&err),
        Err(_) => error_response(&ServerError::InternalServerError),
    }
}

pub(crate) async fn handle_lane_b_session_challenge<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth = match prepare_lane_b_preauth_call(&state, &headers, &body) {
        Ok(a) => a,
        Err(err) => return error_response(&err),
    };
    let req = match decode_lane_b_challenge_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_preauth_blocking(auth, move |conn| {
        let reply = issue_lane_b_challenge(conn, &req)?;
        encode_lane_b_challenge_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_session_login<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth = match prepare_lane_b_preauth_call(&state, &headers, &body) {
        Ok(a) => a,
        Err(err) => return error_response(&err),
    };
    let req = match decode_lane_b_login_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_preauth_blocking(auth, move |conn| {
        let reply = login_lane_b_session(conn, &req)?;
        encode_lane_b_login_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_session_revoke<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    if let Err(err) = decode_lane_b_revoke_session_request(&body) {
        return error_response(&err);
    }
    run_lane_b_blocking(auth, session, |tx| {
        let reply = revoke_lane_b_session(tx)?;
        encode_lane_b_revoke_session_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_device_enroll<C: ApiDbConnector>(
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

pub(crate) async fn handle_lane_b_device_revoke<C: ApiDbConnector>(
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

pub(crate) async fn handle_lane_b_actor_enroll<C: ApiDbConnector>(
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

pub(crate) async fn handle_lane_b_actor_revoke<C: ApiDbConnector>(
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

pub(crate) async fn handle_lane_b_cert_issue<C: ApiDbConnector>(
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
        let owner_pub = match read_lane_b_db_owner_keys(tx)? {
            LaneBDbOwnerKeys::Authoritative { active, .. } => {
                active.ok_or(ServerError::OwnerKeyUnavailable)?
            }
            LaneBDbOwnerKeys::NotProvisioned => owner_keys
                .owner_pub(&tx.tenant_id())?
                .ok_or(ServerError::OwnerKeyUnavailable)?,
        };
        verify_cert_issuance(&req, &owner_pub, &tx.tenant_id())?;
        let reply = issue_capability_cert(tx, &req)?;
        encode_issue_cert_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_cert_revoke<C: ApiDbConnector>(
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

fn resolve_lane_b_trusted_owner_pubs(
    tx: &mut VerifiedLaneBTx<'_>,
    owner_keys: &dyn OwnerPubResolver,
) -> Result<Vec<[u8; ED25519_PUBKEY_LEN]>, ServerError> {
    let owner_pubs = match read_lane_b_db_owner_keys(tx)? {
        LaneBDbOwnerKeys::Authoritative { trusted, .. } => trusted,
        LaneBDbOwnerKeys::NotProvisioned => owner_keys.trusted_owner_pubs(&tx.tenant_id())?,
    };
    if owner_pubs.is_empty() {
        return Err(ServerError::OwnerKeyUnavailable);
    }
    Ok(owner_pubs)
}

pub(crate) async fn handle_lane_b_quarantine_release<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_quarantine_release_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let owner_keys = Arc::clone(&state.owner_keys);
    run_lane_b_blocking(auth, session, move |tx| {
        let owner_pubs = resolve_lane_b_trusted_owner_pubs(tx, owner_keys.as_ref())?;
        let reply = enqueue_quarantine_release_with_keys(tx, &owner_pubs, &req)?;
        encode_quarantine_release_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_quarantine_dismiss<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_quarantine_dismiss_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let owner_keys = Arc::clone(&state.owner_keys);
    run_lane_b_blocking(auth, session, move |tx| {
        let owner_pubs = resolve_lane_b_trusted_owner_pubs(tx, owner_keys.as_ref())?;
        let reply = enqueue_quarantine_dismiss_with_keys(tx, &owner_pubs, &req)?;
        encode_quarantine_dismiss_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_vt_policy<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_set_vt_policy_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_blocking(auth, session, move |tx| {
        let reply = set_tenant_vt_policy(tx, &req)?;
        encode_set_vt_policy_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_vt_device_enroll<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_enroll_vt_device_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_blocking(auth, session, move |tx| {
        let reply = enroll_virtual_terminal(tx, &req)?;
        encode_enroll_vt_device_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_webauthn_register<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_register_webauthn_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_blocking(auth, session, move |tx| {
        let reply = register_webauthn_credential(tx, &req)?;
        encode_register_webauthn_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_webauthn_revoke<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_lane_b_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_revoke_webauthn_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_blocking(auth, session, move |tx| {
        let reply = revoke_webauthn_credential(tx, &req)?;
        encode_revoke_webauthn_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_vt_challenge<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth = match prepare_lane_b_preauth_call(&state, &headers, &body) {
        Ok(a) => a,
        Err(err) => return error_response(&err),
    };
    let req = match decode_vt_challenge_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_preauth_blocking(auth, move |conn| {
        let reply = issue_vt_fido2_challenge(conn, &req)?;
        encode_vt_challenge_reply(&reply)
    })
    .await
}

pub(crate) async fn handle_lane_b_vt_events<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.tls_enabled {
        return error_response(&ServerError::TlsRequiredForLaneB);
    }
    if let Err(err) = validate_lane_b_headers(&headers) {
        return error_response(&err);
    }
    if body.len() > state.max_vt_event_body_bytes {
        return error_response(&ServerError::LaneBPayloadTooLarge {
            actual: body.len(),
            max: state.max_vt_event_body_bytes,
        });
    }
    let auth = match state.auth_connector.as_ref() {
        Some(a) => Arc::clone(a),
        None => return error_response(&ServerError::LaneBAuthConnectorUnavailable),
    };
    let signer = match state.vt_signer.as_ref() {
        Some(s) => Arc::clone(s),
        None => return error_response(&ServerError::VtKmsSignerUnavailable),
    };
    let origin = match state.vt_webauthn_origin.clone() {
        Some(o) => o,
        None => return error_response(&ServerError::VtKmsSignerUnavailable),
    };
    let req = match decode_vt_event_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_lane_b_preauth_blocking(auth, move |conn| {
        let reply = execute_vt_event(conn, signer.as_ref(), &origin, &req)?;
        encode_vt_event_reply(&reply)
    })
    .await
}
