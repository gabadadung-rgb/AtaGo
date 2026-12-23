//! Axum HTTP handlers for device enrollment and Owner Jalur B approval routes (`ADR-0182`, `RFC §4-§6`).

use std::sync::Arc;

use atago_core::capability_check::validate_capability_cert_for_issuance;
use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::Response;

use crate::api_error::ServerError;
use crate::enrollment_db::{
    ApproveRequestParams, EnrollmentStore, InitialClaimCommitParams, JoinCodeLookupRow,
    RenewRequestCreateParams,
};
use crate::genesis_constants::{
    CERT_MAX_VALIDITY_DAYS, HASH32_LEN, JOIN_CODE_MAX_ATTEMPTS, MICROS_PER_SEC, SECS_PER_DAY,
};
use crate::genesis_crypto::{
    compute_enroll_mldsa_ctx, generate_uuid_v7, validate_display_name, validate_reject_code,
    validate_role_name, verify_actor_pop, verify_claim_status_sig, verify_device_mldsa65_pop,
    verify_device_pop, verify_renew_request_sigs, RenewRequestSigInput,
};
use crate::genesis_error::GenesisError;
use crate::genesis_gate::{
    compute_join_secret_hash, format_display_code, format_join_qr, normalize_human_code,
    verify_dummy_join_hash, verify_secret_hash_ct,
};
use crate::genesis_http::{
    now_micros, now_millis, resolve_request_ip_bucket, run_genesis_blocking,
    validate_cbor_genesis_request,
};
use crate::genesis_wire::{
    decode_approve_request, decode_claim_status_request, decode_create_join_code_request,
    decode_enrollment_claim_request, decode_join_prepare_request, decode_list_requests_request,
    decode_reject_request, decode_renew_request, decode_revoke_join_code_request,
    encode_approve_reply, encode_claim_status_reply, encode_create_join_code_reply,
    encode_enrollment_claim_reply, encode_join_prepare_reply, encode_list_requests_reply,
    encode_reject_reply, encode_renew_request_reply, encode_revoke_join_code_reply,
    ApproveEnrollmentReply, ClaimStatusReply, CreateJoinCodeReply, EnrollmentClaimReply,
    EnrollmentClaimRequest, JoinPrepareReply, ListEnrollmentRequestsReply, RejectEnrollmentReply,
    RenewRequestReply, RevokeJoinCodeReply,
};
use crate::http_transport::{error_response, extract_api_session, ApiDbConnector, ServerAppState};
use crate::lane_b_ops::{read_lane_b_db_owner_keys, LaneBDbOwnerKeys};
use crate::lane_b_session::{AuthDbConnector, LaneBSession};
use crate::owner_keys::OwnerPubResolver;
use crate::tls_server::PeerSocketAddr;

const STATUS_EXPIRED: &str = "EXPIRED";
const STATUS_PENDING_APPROVAL: &str = "PENDING_OWNER_APPROVAL";
const KEY_NOT_BEFORE: &str = "not_before";
const KEY_NOT_AFTER: &str = "not_after";

fn require_enrollment_store<C: ApiDbConnector>(
    state: &ServerAppState<C>,
) -> Result<Arc<dyn EnrollmentStore>, ServerError> {
    state
        .enrollment_store
        .as_ref()
        .map(Arc::clone)
        .ok_or(ServerError::LaneBAuthConnectorUnavailable)
}

fn prepare_owner_enrollment_call<C: ApiDbConnector>(
    state: &ServerAppState<C>,
    headers: &HeaderMap,
    body_len: usize,
) -> Result<(LaneBSession, Arc<dyn EnrollmentStore>), ServerError> {
    validate_cbor_genesis_request(state.tls_enabled, headers, body_len)?;
    let api = extract_api_session(headers)?;
    let session = LaneBSession {
        session_id: api.session_id,
        tenant_id: api.tenant_id,
        device_id: api.device_id,
    };
    let store = require_enrollment_store(state)?;
    Ok((session, store))
}

fn lookup_and_verify_join_code(
    store: &dyn EnrollmentStore,
    join_code: &str,
    ip_bucket: &[u8; HASH32_LEN],
) -> Result<(JoinCodeLookupRow, [u8; HASH32_LEN]), ServerError> {
    let (lookup, secret) = normalize_human_code(join_code).map_err(ServerError::Genesis)?;
    let candidate_hash = compute_join_secret_hash(&lookup, &secret);
    let Some(found) = store.lookup_join_code(&lookup, ip_bucket)? else {
        let _ = verify_dummy_join_hash(&candidate_hash);
        return Err(ServerError::Genesis(GenesisError::JoinCodeInvalidOrExpired));
    };
    if !verify_secret_hash_ct(&found.join_secret_hash, &candidate_hash) {
        let failure = store.record_join_code_failure(&found.join_code_id)?;
        let exhausted = failure.is_some_and(|f| {
            f.failed_attempts >= JOIN_CODE_MAX_ATTEMPTS || f.status == STATUS_EXPIRED
        });
        let err = if exhausted {
            GenesisError::JoinCodeAttemptsExceeded
        } else {
            GenesisError::JoinCodeInvalidOrExpired
        };
        return Err(ServerError::Genesis(err));
    }
    Ok((found, candidate_hash))
}

fn verify_enrollment_claim_pops(
    req: &EnrollmentClaimRequest,
    found: &JoinCodeLookupRow,
    join_secret_hash: &[u8; HASH32_LEN],
) -> Result<(), ServerError> {
    let ctx = compute_enroll_mldsa_ctx(join_secret_hash, &req.actor_id, &req.actor_ed25519_pub);
    verify_device_pop(
        &req.device_ed25519_pub,
        &found.tenant_id,
        &req.device_id,
        &found.owner_ed25519_pub,
        &ctx,
        &req.sig_device_pop,
    )
    .map_err(ServerError::Genesis)?;
    let mldsa_pub = <[u8; MLDSA65_PUBKEY_LEN]>::try_from(req.device_mldsa65_pub.as_slice())
        .map_err(|_| ServerError::Genesis(GenesisError::DeviceKeyInvalidOrPopFailed))?;
    let mldsa_sig = <[u8; MLDSA65_SIG_LEN]>::try_from(req.sig_device_mldsa65_pop.as_slice())
        .map_err(|_| ServerError::Genesis(GenesisError::DeviceKeyInvalidOrPopFailed))?;
    verify_device_mldsa65_pop(
        &mldsa_pub,
        &found.tenant_id,
        &req.device_id,
        &req.device_ed25519_pub,
        &ctx,
        &mldsa_sig,
    )
    .map_err(ServerError::Genesis)?;
    verify_actor_pop(
        &req.actor_ed25519_pub,
        join_secret_hash,
        &req.device_id,
        &req.actor_id,
        &req.sig_actor_pop,
    )
    .map_err(ServerError::Genesis)
}

fn read_cert_time(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<i64, ServerError> {
    let val = entries
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
        .ok_or(ServerError::InvalidCapabilityCertificate)?;
    match val {
        CborValue::Uint(v) => {
            i64::try_from(*v).map_err(|_| ServerError::InvalidCapabilityCertificate)
        }
        _ => Err(ServerError::InvalidCapabilityCertificate),
    }
}

fn check_cert_validity_window(cert_cbor: &[u8], now_us: i64) -> Result<(), ServerError> {
    let root =
        decode_deterministic(cert_cbor).map_err(|_| ServerError::InvalidCapabilityCertificate)?;
    let entries = match &root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(ServerError::InvalidCapabilityCertificate),
    };
    let not_before = read_cert_time(entries, KEY_NOT_BEFORE)?;
    let not_after = read_cert_time(entries, KEY_NOT_AFTER)?;
    if not_before > now_us || now_us > not_after {
        return Err(ServerError::InvalidCapabilityCertificate);
    }
    let min_dur = SECS_PER_DAY
        .checked_mul(MICROS_PER_SEC)
        .ok_or(ServerError::InvalidCapabilityCertificate)?;
    let max_dur = CERT_MAX_VALIDITY_DAYS
        .checked_mul(min_dur)
        .ok_or(ServerError::InvalidCapabilityCertificate)?;
    let dur = not_after
        .checked_sub(not_before)
        .ok_or(ServerError::InvalidCapabilityCertificate)?;
    if dur < min_dur || dur > max_dur {
        return Err(ServerError::InvalidCapabilityCertificate);
    }
    Ok(())
}

fn resolve_owner_pub(
    auth: Option<&Arc<dyn AuthDbConnector>>,
    session: &LaneBSession,
    fallback: &dyn OwnerPubResolver,
) -> Result<[u8; ED25519_PUBKEY_LEN], ServerError> {
    if let Some(conn) = auth {
        let fallback_opt = fallback.owner_pub(&session.tenant_id)?;
        return conn.run_in_lane_b_session(session, move |tx| {
            match read_lane_b_db_owner_keys(tx)? {
                LaneBDbOwnerKeys::Authoritative { active, .. } => {
                    active.ok_or(ServerError::OwnerKeyUnavailable)
                }
                LaneBDbOwnerKeys::NotProvisioned => {
                    fallback_opt.ok_or(ServerError::OwnerKeyUnavailable)
                }
            }
        });
    }
    fallback
        .owner_pub(&session.tenant_id)?
        .ok_or(ServerError::OwnerKeyUnavailable)
}

/// `POST /v1/enrollment/prepare` — validates join code read-only without consuming it (0 PII).
/// Returns `(tenant_id, owner_ed25519_pub, expires_at_us)` from `JoinCodeLookupRow` (`0057`)
/// so an `UNENROLLED` device can construct valid `sig_device_pop` / `sig_device_mldsa65_pop`
/// from the 12-char zero-hex join code alone.
pub(crate) async fn handle_enrollment_prepare<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    peer: Option<Extension<PeerSocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_cbor_genesis_request(state.tls_enabled, &headers, body.len()) {
        return error_response(&err);
    }
    let ip_bucket = match resolve_request_ip_bucket(
        peer.as_ref().map(|e| &e.0),
        &headers,
        &state.trusted_proxies,
    ) {
        Ok(b) => b,
        Err(err) => return error_response(&err),
    };
    let req = match decode_join_prepare_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let store = match require_enrollment_store(&state) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    run_genesis_blocking(move || {
        let (found, _) = lookup_and_verify_join_code(store.as_ref(), &req.join_code, &ip_bucket)?;
        encode_join_prepare_reply(&JoinPrepareReply {
            tenant_id: found.tenant_id,
            owner_ed25519_pub: found.owner_ed25519_pub,
            expires_at_us: found.expires_at_us,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/enrollment/claim` — validates join code + 3-key PoP, creates `CASHIER` request.
pub(crate) async fn handle_enrollment_claim<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    peer: Option<Extension<PeerSocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_cbor_genesis_request(state.tls_enabled, &headers, body.len()) {
        return error_response(&err);
    }
    let ip_bucket = match resolve_request_ip_bucket(
        peer.as_ref().map(|e| &e.0),
        &headers,
        &state.trusted_proxies,
    ) {
        Ok(b) => b,
        Err(err) => return error_response(&err),
    };
    let req = match decode_enrollment_claim_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let display_name = match validate_display_name(&req.display_name).map_err(ServerError::Genesis)
    {
        Ok(d) => d,
        Err(err) => return error_response(&err),
    };
    let store = match require_enrollment_store(&state) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    run_genesis_blocking(move || {
        let (found, join_secret_hash) =
            lookup_and_verify_join_code(store.as_ref(), &req.join_code, &ip_bucket)?;
        verify_enrollment_claim_pops(&req, &found, &join_secret_hash)?;
        let out = store.commit_initial_claim(&InitialClaimCommitParams {
            join_code_id: found.join_code_id,
            join_secret_hash,
            request_id: req.request_id,
            device_id: req.device_id,
            device_ed25519_pub: req.device_ed25519_pub,
            device_mldsa65_pub: req.device_mldsa65_pub,
            actor_id: req.actor_id,
            actor_ed25519_pub: req.actor_ed25519_pub,
            display_name,
        })?;
        encode_enrollment_claim_reply(&EnrollmentClaimReply {
            request_id: out.request_id,
            tenant_id: out.tenant_id,
            status: out.status,
            expires_at_us: out.expires_at_us,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/enrollment/claim-status` — device-signed status polling for pending/approved/rejected requests.
pub(crate) async fn handle_enrollment_claim_status<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    peer: Option<Extension<PeerSocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_cbor_genesis_request(state.tls_enabled, &headers, body.len()) {
        return error_response(&err);
    }
    let ip_bucket = match resolve_request_ip_bucket(
        peer.as_ref().map(|e| &e.0),
        &headers,
        &state.trusted_proxies,
    ) {
        Ok(b) => b,
        Err(err) => return error_response(&err),
    };
    let req = match decode_claim_status_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let store = match require_enrollment_store(&state) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    run_genesis_blocking(move || {
        let Some(found) = store.lookup_request_status(&req.request_id, &ip_bucket)? else {
            return Err(ServerError::Genesis(
                GenesisError::DeviceKeyInvalidOrPopFailed,
            ));
        };
        verify_claim_status_sig(
            &found.device_ed25519_pub,
            &req.request_id,
            req.ts_micros,
            now_micros()?,
            &req.sig_status_pop,
        )
        .map_err(ServerError::Genesis)?;
        encode_claim_status_reply(&ClaimStatusReply {
            request_id: req.request_id,
            status: found.status,
            issued_cert_id: found.issued_cert_id,
            cert_cbor: found.cert_cbor,
            owner_sig_ed25519: found.owner_sig_ed25519,
            reject_code: found.reject_code,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/enrollment/renew-request` — 3-key signed renewal request for active devices/actors.
pub(crate) async fn handle_enrollment_renew_request<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    peer: Option<Extension<PeerSocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_cbor_genesis_request(state.tls_enabled, &headers, body.len()) {
        return error_response(&err);
    }
    let ip_bucket = match resolve_request_ip_bucket(
        peer.as_ref().map(|e| &e.0),
        &headers,
        &state.trusted_proxies,
    ) {
        Ok(b) => b,
        Err(err) => return error_response(&err),
    };
    let req = match decode_renew_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let display_name = match validate_display_name(&req.display_name).map_err(ServerError::Genesis)
    {
        Ok(d) => d,
        Err(err) => return error_response(&err),
    };
    let store = match require_enrollment_store(&state) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    run_genesis_blocking(move || {
        let Some(keys) =
            store.load_renew_keys(&req.tenant_id, &req.device_id, &req.actor_id, &ip_bucket)?
        else {
            return Err(ServerError::Genesis(
                GenesisError::DeviceKeyInvalidOrPopFailed,
            ));
        };
        let mldsa_pub = <[u8; MLDSA65_PUBKEY_LEN]>::try_from(keys.device_mldsa65_pub.as_slice())
            .map_err(|_| ServerError::Genesis(GenesisError::DeviceKeyInvalidOrPopFailed))?;
        let mldsa_sig = <[u8; MLDSA65_SIG_LEN]>::try_from(req.sig_device_mldsa65.as_slice())
            .map_err(|_| ServerError::Genesis(GenesisError::DeviceKeyInvalidOrPopFailed))?;
        verify_renew_request_sigs(&RenewRequestSigInput {
            device_ed25519_pub: &keys.device_ed25519_pub,
            device_mldsa65_pub: &mldsa_pub,
            actor_ed25519_pub: &keys.actor_ed25519_pub,
            tenant_id: &req.tenant_id,
            device_id: &req.device_id,
            actor_id: &req.actor_id,
            request_id: &req.request_id,
            ts_micros: req.ts_micros,
            now_micros: now_micros()?,
            sig_device_ed25519: &req.sig_device_ed25519,
            sig_device_mldsa65: &mldsa_sig,
            sig_actor_ed25519: &req.sig_actor_ed25519,
        })
        .map_err(ServerError::Genesis)?;
        let out = store.create_renew_request(&RenewRequestCreateParams {
            request_id: req.request_id,
            tenant_id: req.tenant_id,
            device_id: req.device_id,
            device_ed25519_pub: keys.device_ed25519_pub,
            device_mldsa65_pub: keys.device_mldsa65_pub,
            actor_id: req.actor_id,
            actor_ed25519_pub: keys.actor_ed25519_pub,
            display_name,
            role_name: keys.role_name,
        })?;
        encode_renew_request_reply(&RenewRequestReply {
            request_id: out.request_id,
            status: out.status,
            expires_at_us: out.expires_at_us,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/b/enrollment/join-codes/create` (Owner Jalur B).
pub(crate) async fn handle_enrollment_join_code_create<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, store) = match prepare_owner_enrollment_call(&state, &headers, body.len()) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    if let Err(err) = decode_create_join_code_request(&body).map_err(ServerError::Genesis) {
        return error_response(&err);
    }
    run_genesis_blocking(move || {
        let join_code_id = generate_uuid_v7(now_millis()?)?;
        let (out, secret) = store.create_join_code_with_retry(&session, &join_code_id)?;
        let join_code =
            format_display_code(&out.lookup_code, &secret).map_err(ServerError::Genesis)?;
        let qr_payload = format_join_qr(&out.lookup_code, &secret).map_err(ServerError::Genesis)?;
        encode_create_join_code_reply(&CreateJoinCodeReply {
            join_code_id: out.join_code_id,
            join_code,
            qr_payload,
            expires_at_us: out.expires_at_us,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/b/enrollment/join-codes/revoke` (Owner Jalur B).
pub(crate) async fn handle_enrollment_join_code_revoke<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, store) = match prepare_owner_enrollment_call(&state, &headers, body.len()) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_revoke_join_code_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_genesis_blocking(move || {
        let out = store.revoke_join_code(&session, &req.join_code_id)?;
        encode_revoke_join_code_reply(&RevokeJoinCodeReply {
            join_code_id: out.join_code_id,
            status: out.status,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/b/enrollment/requests/list` (Owner Jalur B).
pub(crate) async fn handle_enrollment_requests_list<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, store) = match prepare_owner_enrollment_call(&state, &headers, body.len()) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    if let Err(err) = decode_list_requests_request(&body).map_err(ServerError::Genesis) {
        return error_response(&err);
    }
    run_genesis_blocking(move || {
        let items = store.list_requests(&session)?;
        encode_list_requests_reply(&ListEnrollmentRequestsReply { items })
            .map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/b/enrollment/requests/approve` (Owner Jalur B).
pub(crate) async fn handle_enrollment_requests_approve<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, store) = match prepare_owner_enrollment_call(&state, &headers, body.len()) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_approve_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let role_name = match validate_role_name(&req.role_name).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let auth = state.auth_connector.as_ref().map(Arc::clone);
    let owner_keys = Arc::clone(&state.owner_keys);
    run_genesis_blocking(move || {
        let owner_pub = resolve_owner_pub(auth.as_ref(), &session, owner_keys.as_ref())?;
        let requests = store.list_requests(&session)?;
        let target = requests
            .iter()
            .find(|item| {
                item.request_id == req.request_id && item.status == STATUS_PENDING_APPROVAL
            })
            .ok_or(ServerError::ResourceNotFound)?;
        let target_actor_id: [u8; UUID_LEN] = target.actor_id;
        validate_capability_cert_for_issuance(
            &req.cert_cbor,
            &req.owner_sig_ed25519,
            &owner_pub,
            &session.tenant_id,
            &target_actor_id,
        )
        .map_err(|_| ServerError::InvalidCapabilityCertificate)?;
        check_cert_validity_window(&req.cert_cbor, now_micros()?)?;
        let out = store.approve_request(
            &session,
            &ApproveRequestParams {
                request_id: req.request_id,
                cert_id: req.cert_id,
                cert_cbor: req.cert_cbor,
                owner_sig_ed25519: req.owner_sig_ed25519,
                role_name: role_name.to_owned(),
            },
        )?;
        encode_approve_reply(&ApproveEnrollmentReply {
            request_id: out.request_id,
            status: out.status,
            issued_cert_id: out.issued_cert_id,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/b/enrollment/requests/reject` (Owner Jalur B).
pub(crate) async fn handle_enrollment_requests_reject<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, store) = match prepare_owner_enrollment_call(&state, &headers, body.len()) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_reject_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let reject_code = match validate_reject_code(&req.reject_code).map_err(ServerError::Genesis) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    run_genesis_blocking(move || {
        let out = store.reject_request(&session, &req.request_id, &reject_code)?;
        encode_reject_reply(&RejectEnrollmentReply {
            request_id: out.request_id,
            status: out.status,
            reject_code: out.reject_code,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}
