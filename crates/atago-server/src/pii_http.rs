//! Axum HTTP handlers for `POST /v1/pii/sync` (Jalur A) and `POST /v1/b/pii/erase` (Jalur B).
//!
//! Anti-compression (`K-3`, `E-06`, `EVID-H5-19`): both routes reject any `Content-Encoding`
//! other than absent/`identity`, never call `zstd`, and emit `Cache-Control: no-store`.

use std::sync::Arc;

use atago_core::constants::{ED25519_SIG_LEN, UUID_LEN};
use atago_core::pii_envelope::{
    encode_tombstone, frame_envelope, tombstone_preimage, unframe_envelope, verify, PiiChannel,
    PiiOp, PiiRejectCode, PiiServerKey, PiiTombstone,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;

use crate::api_error::ServerError;
use crate::http_transport::{
    cbor_response, error_response, extract_api_session, ApiDbConnector, ServerAppState,
    MEDIA_TYPE_CBOR,
};
use crate::lane_b_session::LaneBSession;
use crate::pii_store_db::{
    call_pii_api_erase, call_pii_api_pull, call_pii_api_upsert, check_targeted_sync_not_settled,
    find_offline_devices, load_pii_trust, read_db_now_us, OfflineDevice, PiiEraseArgs,
    PiiPullDbRow, PiiUpsertArgs, PiiUpsertDbOutcome, PII_OFFLINE_WARN_THRESHOLD_US,
};
use crate::pii_tombstone_signer::PiiTombstoneSigner;
use crate::pii_wire::{
    decode_pii_erase_request, decode_pii_sync_request, encode_offline_devices_warning,
    encode_pii_erase_response, encode_pii_sync_response, PiiEraseResponse, PiiPullItem,
    PiiSyncRequest, PiiSyncResponse, PiiUploadResult, MAX_PII_ERASE_BODY_BYTES,
    MAX_PII_SYNC_BODY_BYTES,
};

const CONTENT_ENCODING_IDENTITY: &str = "identity";
const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// Validates `Content-Type: application/cbor` and forbids compressed `Content-Encoding`.
pub fn validate_pii_headers(headers: &HeaderMap) -> Result<(), ServerError> {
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
            .map_err(|_| ServerError::UnsupportedContentEncoding)?
            .trim();
        if !ce.eq_ignore_ascii_case(CONTENT_ENCODING_IDENTITY) {
            return Err(ServerError::UnsupportedContentEncoding);
        }
    }
    Ok(())
}

fn no_store_cbor(status: StatusCode, body: Vec<u8>) -> Response {
    let mut resp = cbor_response(status, body);
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static(CACHE_CONTROL_NO_STORE),
    );
    resp
}

fn no_store_error(err: &ServerError) -> Response {
    let mut resp = error_response(err);
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static(CACHE_CONTROL_NO_STORE),
    );
    resp
}

/// Axum handler for `POST /v1/pii/sync` (Jalur A).
pub async fn handle_pii_sync<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_pii_headers(&headers) {
        return no_store_error(&err);
    }
    if body.len() > MAX_PII_SYNC_BODY_BYTES {
        return no_store_error(&ServerError::MalformedWirePayload);
    }
    let session = match extract_api_session(&headers) {
        Ok(s) => s,
        Err(err) => return no_store_error(&err),
    };
    let req = match decode_pii_sync_request(&body) {
        Ok(r) => r,
        Err(err) => return no_store_error(&err),
    };
    let server_keys = state
        .pii_tombstone_signer
        .as_ref()
        .map(|s| s.public_keys().to_vec())
        .unwrap_or_default();
    let owner_keys = Arc::clone(&state.owner_keys);
    let result = state.connector.run_in_session(&session, |vtx| {
        execute_pii_sync(
            vtx.transaction(),
            session.tenant_id,
            &req,
            owner_keys.as_ref(),
            server_keys,
        )
    });
    match result {
        Ok(reply) => match encode_pii_sync_response(&reply) {
            Ok(bytes) => no_store_cbor(StatusCode::OK, bytes),
            Err(err) => no_store_error(&err),
        },
        Err(err) => no_store_error(&err),
    }
}

fn execute_pii_sync(
    tx: &mut postgres::Transaction<'_>,
    tenant_id: [u8; UUID_LEN],
    req: &PiiSyncRequest,
    owner_keys: &dyn crate::owner_keys::OwnerPubResolver,
    server_verify_keys: Vec<PiiServerKey>,
) -> Result<PiiSyncResponse, ServerError> {
    let now_us = read_db_now_us(tx)?;
    let loaded = load_pii_trust(tx, tenant_id, owner_keys)?;
    let cert_refs = loaded.cert_refs();
    let trust = loaded.as_trust(
        tenant_id,
        PiiChannel::JalurA,
        &cert_refs,
        &server_verify_keys,
    );
    let uploads = req
        .upload_frames
        .iter()
        .map(|frame| process_upload_frame(tx, tenant_id, frame, &trust, now_us))
        .collect();
    let limit_i32 = i32::try_from(req.limit).map_err(|_| ServerError::MalformedWirePayload)?;
    let rows = call_pii_api_pull(tx, tenant_id, req.after_seq, limit_i32)?;
    let (items, next_seq, has_more) =
        filter_pull_rows(&rows, req.after_seq, req.limit, req.upload_only)?;
    Ok(PiiSyncResponse {
        uploads,
        items,
        next_seq,
        has_more,
        server_verify_keys,
    })
}

fn process_upload_frame(
    tx: &mut postgres::Transaction<'_>,
    tenant_id: [u8; UUID_LEN],
    frame: &[u8],
    trust: &atago_core::pii_envelope::PiiTrust<'_>,
    now_us: i64,
) -> PiiUploadResult {
    let envelope = match unframe_envelope(frame) {
        Ok(env) => env,
        Err(code) => return reject_upload(None, code),
    };
    let verified = match verify(envelope, trust, now_us) {
        Ok(v) => v,
        Err(code) => return reject_upload(None, code),
    };
    if verified.op == PiiOp::Erase {
        return reject_upload(
            Some(verified.envelope_hash),
            PiiRejectCode::EraseMustBeOnline,
        );
    }
    let args = PiiUpsertArgs {
        tenant_id,
        party_ref: verified.party_ref,
        actor_id: verified.actor_id,
        device_id: verified.device_id,
        occurred_at_us: verified.occurred_at_us,
        envelope_hash: verified.envelope_hash,
        envelope,
    };
    map_upsert_db_outcome(verified.envelope_hash, call_pii_api_upsert(tx, &args))
}

fn map_upsert_db_outcome(
    hash: [u8; 32],
    res: Result<PiiUpsertDbOutcome, ServerError>,
) -> PiiUploadResult {
    match res {
        Ok(PiiUpsertDbOutcome::Applied { sync_seq }) => ok_upload(hash, "APPLIED", None, sync_seq),
        Ok(PiiUpsertDbOutcome::Noop { sync_seq }) => ok_upload(hash, "NOOP", None, sync_seq),
        Ok(PiiUpsertDbOutcome::StaleVersion { sync_seq }) => ok_upload(
            hash,
            "REJECTED",
            Some(PiiRejectCode::StaleVersion),
            sync_seq,
        ),
        Ok(PiiUpsertDbOutcome::PartyRefErased { sync_seq }) => ok_upload(
            hash,
            "REJECTED",
            Some(PiiRejectCode::PartyRefErased),
            sync_seq,
        ),
        Err(_) => reject_upload(Some(hash), PiiRejectCode::MalformedEnvelope),
    }
}

fn ok_upload(
    hash: [u8; 32],
    outcome: &'static str,
    reject_code: Option<PiiRejectCode>,
    sync_seq: i64,
) -> PiiUploadResult {
    PiiUploadResult {
        envelope_hash: Some(hash),
        outcome,
        reject_code,
        sync_seq: Some(sync_seq),
    }
}

fn reject_upload(hash: Option<[u8; 32]>, code: PiiRejectCode) -> PiiUploadResult {
    PiiUploadResult {
        envelope_hash: hash,
        outcome: "REJECTED",
        reject_code: Some(code),
        sync_seq: None,
    }
}

fn filter_pull_rows(
    rows: &[PiiPullDbRow],
    after_seq: i64,
    limit: u32,
    upload_only: bool,
) -> Result<(Vec<PiiPullItem>, i64, bool), ServerError> {
    let mut items = Vec::with_capacity(rows.len());
    let mut next_seq = after_seq;
    for row in rows {
        next_seq = next_seq.max(row.sync_seq);
        if let (Some(erased_at_us), Some(tombstone)) = (row.erased_at_us, row.tombstone.as_ref()) {
            items.push(PiiPullItem::Tombstone {
                sync_seq: row.sync_seq,
                party_ref: row.party_ref,
                erased_at_us,
                tombstone: tombstone.clone(),
            });
        } else if !upload_only {
            let env = row
                .envelope
                .as_ref()
                .ok_or(ServerError::InvalidDatabaseValue)?;
            let framed = frame_envelope(env).map_err(ServerError::PiiRejected)?;
            items.push(PiiPullItem::Active {
                sync_seq: row.sync_seq,
                party_ref: row.party_ref,
                envelope_frame: framed,
            });
        }
    }
    let has_more = rows.len() == limit as usize;
    Ok((items, next_seq, has_more))
}

/// Axum handler for `POST /v1/b/pii/erase` (Jalur B OWNER-only).
pub async fn handle_pii_erase<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_pii_headers(&headers) {
        return no_store_error(&err);
    }
    if body.len() > MAX_PII_ERASE_BODY_BYTES {
        return no_store_error(&ServerError::MalformedWirePayload);
    }
    let Some(auth_connector) = state.auth_connector.as_ref() else {
        return no_store_error(&ServerError::LaneBAuthConnectorUnavailable);
    };
    let Some(signer) = state.pii_tombstone_signer.as_ref() else {
        return no_store_error(&ServerError::PiiSignerUnavailable);
    };
    let api_session = match extract_api_session(&headers) {
        Ok(s) => s,
        Err(err) => return no_store_error(&err),
    };
    let req = match decode_pii_erase_request(&body) {
        Ok(r) => r,
        Err(err) => return no_store_error(&err),
    };
    let lane_b_session = LaneBSession {
        session_id: api_session.session_id,
        tenant_id: api_session.tenant_id,
        device_id: api_session.device_id,
    };
    let resp = run_erase_flow(
        auth_connector.as_ref(),
        state.owner_keys.as_ref(),
        signer.as_ref(),
        &lane_b_session,
        &req.erase_envelope_frame,
        req.confirm_offline_devices,
    );
    resp
}

fn run_erase_flow(
    auth: &dyn crate::lane_b_session::AuthDbConnector,
    owner_keys: &dyn crate::owner_keys::OwnerPubResolver,
    signer: &dyn PiiTombstoneSigner,
    session: &LaneBSession,
    frame: &[u8],
    confirm_offline: bool,
) -> Response {
    let envelope = match unframe_envelope(frame) {
        Ok(env) => env,
        Err(code) => return no_store_error(&ServerError::PiiRejected(code)),
    };
    let preflight = match erase_preflight(auth, owner_keys, signer, session, envelope) {
        Ok(p) => p,
        Err(err) => return no_store_error(&err),
    };
    if !preflight.offline_devices.is_empty() && !confirm_offline {
        return match encode_offline_devices_warning(&preflight.offline_devices) {
            Ok(bytes) => no_store_cbor(StatusCode::CONFLICT, bytes),
            Err(err) => no_store_error(&err),
        };
    }
    let tombstone = match sign_tombstone_outside_db(signer, &preflight, envelope) {
        Ok(t) => t,
        Err(err) => return no_store_error(&err),
    };
    commit_erase(auth, session, &preflight, &tombstone, signer.public_keys())
}

struct ErasePreflight {
    verified: atago_core::pii_envelope::VerifiedPii,
    erased_at_us: i64,
    offline_devices: Vec<OfflineDevice>,
}

fn erase_preflight(
    auth: &dyn crate::lane_b_session::AuthDbConnector,
    owner_keys: &dyn crate::owner_keys::OwnerPubResolver,
    signer: &dyn PiiTombstoneSigner,
    session: &LaneBSession,
    envelope: &[u8],
) -> Result<ErasePreflight, ServerError> {
    auth.run_in_lane_b_session(session, |vtx| {
        let tenant_id = vtx.tenant_id();
        let tx = vtx.transaction();
        let now_us = read_db_now_us(tx)?;
        let loaded = load_pii_trust(tx, tenant_id, owner_keys)?;
        let cert_refs = loaded.cert_refs();
        let trust = loaded.as_trust(
            tenant_id,
            PiiChannel::JalurB,
            &cert_refs,
            signer.public_keys(),
        );
        let verified = verify(envelope, &trust, now_us).map_err(ServerError::PiiRejected)?;
        if verified.op != PiiOp::Erase {
            return Err(ServerError::PiiRejected(PiiRejectCode::MalformedEnvelope));
        }
        check_targeted_sync_not_settled(tx, tenant_id, verified.party_ref)?;
        let offline_devices =
            find_offline_devices(tx, tenant_id, now_us, PII_OFFLINE_WARN_THRESHOLD_US)?;
        Ok(ErasePreflight {
            verified,
            erased_at_us: now_us,
            offline_devices,
        })
    })
}

fn sign_tombstone_outside_db(
    signer: &dyn PiiTombstoneSigner,
    preflight: &ErasePreflight,
    envelope: &[u8],
) -> Result<Vec<u8>, ServerError> {
    let mut tomb = PiiTombstone {
        tenant_id: preflight.verified.tenant_id,
        party_ref: preflight.verified.party_ref,
        erase_envelope_hash: preflight.verified.envelope_hash,
        erased_at: preflight.erased_at_us,
        server_key_id: signer.active_key_id(),
        erase_envelope_cbor: envelope.to_vec(),
        sig_server: [0u8; ED25519_SIG_LEN],
    };
    let preimage = tombstone_preimage(&tomb);
    let (key_id, sig) = signer.sign_tombstone(&preimage)?;
    tomb.server_key_id = key_id;
    tomb.sig_server = sig;
    encode_tombstone(&tomb).map_err(ServerError::PiiRejected)
}

fn commit_erase(
    auth: &dyn crate::lane_b_session::AuthDbConnector,
    session: &LaneBSession,
    preflight: &ErasePreflight,
    local_tombstone: &[u8],
    server_keys: &[PiiServerKey],
) -> Response {
    let db_res = auth.run_in_lane_b_session(session, |vtx| {
        let args = PiiEraseArgs {
            tenant_id: preflight.verified.tenant_id,
            party_ref: preflight.verified.party_ref,
            actor_id: preflight.verified.actor_id,
            device_id: preflight.verified.device_id,
            occurred_at_us: preflight.verified.occurred_at_us,
            erase_envelope_hash: preflight.verified.envelope_hash,
            erased_at_us: preflight.erased_at_us,
            tombstone: local_tombstone,
        };
        call_pii_api_erase(vtx.transaction(), &args)
    });
    match db_res {
        Ok(res) => {
            let reply = PiiEraseResponse {
                outcome: if res.is_noop { "NOOP" } else { "APPLIED" },
                sync_seq: res.sync_seq,
                erased_at_us: res.erased_at_us,
                tombstone: res.tombstone,
                server_verify_keys: server_keys.to_vec(),
            };
            match encode_pii_erase_response(&reply) {
                Ok(bytes) => no_store_cbor(StatusCode::OK, bytes),
                Err(err) => no_store_error(&err),
            }
        }
        Err(err) => no_store_error(&err),
    }
}
