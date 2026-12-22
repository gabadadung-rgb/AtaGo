//! Axum HTTP handlers for pre-tenant genesis routes (`ADR-0182`, `RFC §3-§4`).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use atago_core::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::api_error::ServerError;
use crate::genesis_constants::{
    CLAIM_CODE_MAX_ATTEMPTS, CLAIM_CODE_TTL_SECS, GENESIS_MAX_BODY_BYTES, GENESIS_MODE_DIRECT,
    GENESIS_MODE_PENDING, HASH32_LEN, MICROS_PER_SEC,
};
use crate::genesis_crypto::{
    blake3_32, generate_uuid_v7, validate_billing_email, validate_industry_preset_id,
    validate_store_name, validate_whatsapp_e164, verify_device_mldsa65_pop, verify_device_pop,
    verify_initial_owner_cert, verify_owner_pop,
};
use crate::genesis_db::{
    ClaimCommitParams, DirectGenesisCommitParams, GenesisClaimLookupRow, GenesisStore,
    PendingGenesisCreateParams,
};
use crate::genesis_error::{GenesisError, REPLAY_PENDING_NOTICE};
use crate::genesis_gate::{
    compute_claim_secret_hash, format_claim_qr, format_display_code, hash_ip_bucket,
    issue_stateless_challenge, normalize_human_code, verify_dummy_claim_hash,
    verify_secret_hash_ct, verify_stateless_challenge, PowMacKeyRing, PowProof,
    RegistrationGateMode, RegistrationGatePort, TrustedProxies,
};
use crate::genesis_wire::{
    compute_direct_request_digest, compute_pending_request_digest, decode_claim_commit_request,
    decode_claim_prepare_request, decode_direct_genesis_request, decode_genesis_challenge_request,
    decode_pending_genesis_request, encode_claim_commit_reply, encode_claim_prepare_reply,
    encode_direct_genesis_reply, encode_genesis_challenge_reply, encode_pending_genesis_reply,
    ClaimCommitReply, ClaimCommitRequest, ClaimPrepareReply, DirectGenesisDigestInput,
    DirectGenesisReply, DirectGenesisRequest, GenesisChallengeReply, PendingGenesisReply,
    PendingGenesisRequest,
};
use crate::http_transport::{
    cbor_response, error_response, ApiDbConnector, ServerAppState, MEDIA_TYPE_CBOR,
};
use crate::payment_gateway_port::constant_time_eq;
use crate::tls_server::PeerSocketAddr;

const CONTENT_ENCODING_IDENTITY: &str = "identity";
const HEADER_X_FORWARDED_FOR: &str = "x-forwarded-for";
const STATUS_EXPIRED: &str = "EXPIRED";

/// `PowOnly` anti-abuse gate backed by an in-memory rotating `PowMacKeyRing`.
pub struct PowOnlyRegistrationGate {
    keys: Arc<Mutex<PowMacKeyRing>>,
    min_target_bits: u8,
}

impl PowOnlyRegistrationGate {
    /// Constructs a `PowOnlyRegistrationGate` enforcing at least `min_target_bits`.
    pub fn new(keys: Arc<Mutex<PowMacKeyRing>>, min_target_bits: u8) -> Self {
        Self {
            keys,
            min_target_bits,
        }
    }
}

impl RegistrationGatePort for PowOnlyRegistrationGate {
    fn mode(&self) -> RegistrationGateMode {
        RegistrationGateMode::PowOnly
    }

    fn target_bits(&self) -> u8 {
        self.min_target_bits
    }

    fn verify_proof(
        &self,
        proof: &PowProof,
        ip_bucket_hash: &[u8; HASH32_LEN],
        now_us: i64,
    ) -> Result<(), GenesisError> {
        let guard = self
            .keys
            .lock()
            .map_err(|_| GenesisError::PowInvalidOrExpired)?;
        verify_stateless_challenge(&guard, self.min_target_bits, proof, ip_bucket_hash, now_us)
    }
}

pub(crate) fn now_micros() -> Result<i64, ServerError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::InternalServerError)?;
    i64::try_from(dur.as_micros()).map_err(|_| ServerError::InternalServerError)
}

pub(crate) fn now_secs() -> Result<i64, ServerError> {
    Ok(now_micros()? / MICROS_PER_SEC)
}

pub(crate) fn now_millis() -> Result<u64, ServerError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::InternalServerError)?;
    u64::try_from(dur.as_millis()).map_err(|_| ServerError::InternalServerError)
}

/// Validates TLS, body cap (`16_384`), `Content-Type: application/cbor`, and `Content-Encoding`.
pub(crate) fn validate_cbor_genesis_request(
    tls_enabled: bool,
    headers: &HeaderMap,
    body_len: usize,
) -> Result<(), ServerError> {
    if !tls_enabled {
        return Err(ServerError::TlsRequiredForLaneB);
    }
    if body_len > GENESIS_MAX_BODY_BYTES {
        return Err(ServerError::LaneBPayloadTooLarge {
            actual: body_len,
            max: GENESIS_MAX_BODY_BYTES,
        });
    }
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

/// Resolves the normalized IP bucket hash fail-closed from `PeerSocketAddr` and `TrustedProxies`.
pub(crate) fn resolve_request_ip_bucket(
    peer: Option<&PeerSocketAddr>,
    headers: &HeaderMap,
    trusted: &TrustedProxies,
) -> Result<[u8; HASH32_LEN], ServerError> {
    let socket = peer.ok_or(ServerError::InternalServerError)?;
    let xff = headers
        .get(HEADER_X_FORWARDED_FOR)
        .and_then(|v| v.to_str().ok());
    let effective_ip = trusted.resolve_client_ip(socket.0.ip(), xff);
    Ok(hash_ip_bucket(effective_ip))
}

pub(crate) async fn run_genesis_blocking<F>(op: F) -> Response
where
    F: FnOnce() -> Result<Vec<u8>, ServerError> + Send + 'static,
{
    match tokio::task::spawn_blocking(op).await {
        Ok(Ok(encoded)) => cbor_response(StatusCode::OK, encoded),
        Ok(Err(err)) => error_response(&err),
        Err(_) => error_response(&ServerError::InternalServerError),
    }
}

fn require_genesis_store<C: ApiDbConnector>(
    state: &ServerAppState<C>,
) -> Result<Arc<dyn GenesisStore>, ServerError> {
    state
        .genesis_store
        .as_ref()
        .map(Arc::clone)
        .ok_or(ServerError::LaneBAuthConnectorUnavailable)
}

fn require_genesis_gate<C: ApiDbConnector>(
    state: &ServerAppState<C>,
) -> Result<Arc<dyn RegistrationGatePort>, ServerError> {
    state
        .genesis_gate
        .as_ref()
        .map(Arc::clone)
        .ok_or(ServerError::LaneBAuthConnectorUnavailable)
}

fn to_fixed_mldsa_pub(bytes: &[u8]) -> Result<[u8; MLDSA65_PUBKEY_LEN], ServerError> {
    <[u8; MLDSA65_PUBKEY_LEN]>::try_from(bytes)
        .map_err(|_| ServerError::Genesis(GenesisError::DeviceKeyInvalidOrPopFailed))
}

fn to_fixed_mldsa_sig(bytes: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], ServerError> {
    <[u8; MLDSA65_SIG_LEN]>::try_from(bytes)
        .map_err(|_| ServerError::Genesis(GenesisError::DeviceKeyInvalidOrPopFailed))
}

fn verify_direct_crypto(
    req: &DirectGenesisRequest,
    gate: &dyn RegistrationGatePort,
    ip_bucket: &[u8; HASH32_LEN],
    now_us: i64,
) -> Result<(), ServerError> {
    gate.verify_proof(&req.pow, ip_bucket, now_us)
        .map_err(ServerError::Genesis)?;
    verify_initial_owner_cert(
        &req.cert_cbor,
        &req.owner_sig_ed25519,
        &req.owner_ed25519_pub,
        &req.pow.reserved_tenant_id,
        &req.owner_actor_id,
        now_us,
    )
    .map_err(ServerError::Genesis)?;
    let cert_hash = blake3_32(&req.cert_cbor);
    verify_owner_pop(
        &req.owner_ed25519_pub,
        &req.pow.reserved_tenant_id,
        &req.owner_actor_id,
        &req.device_id,
        &cert_hash,
        &req.sig_owner_pop,
    )
    .map_err(ServerError::Genesis)?;
    verify_device_pop(
        &req.device_ed25519_pub,
        &req.pow.reserved_tenant_id,
        &req.device_id,
        &req.owner_ed25519_pub,
        &cert_hash,
        &req.sig_device_pop,
    )
    .map_err(ServerError::Genesis)?;
    let mldsa_pub = to_fixed_mldsa_pub(&req.device_mldsa65_pub)?;
    let mldsa_sig = to_fixed_mldsa_sig(&req.sig_device_mldsa65_pop)?;
    verify_device_mldsa65_pop(
        &mldsa_pub,
        &req.pow.reserved_tenant_id,
        &req.device_id,
        &req.device_ed25519_pub,
        &cert_hash,
        &mldsa_sig,
    )
    .map_err(ServerError::Genesis)
}

fn verify_claim_commit_crypto(
    req: &ClaimCommitRequest,
    reserved_tenant_id: &[u8; UUID_LEN],
    now_us: i64,
) -> Result<(), ServerError> {
    verify_initial_owner_cert(
        &req.cert_cbor,
        &req.owner_sig_ed25519,
        &req.owner_ed25519_pub,
        reserved_tenant_id,
        &req.owner_actor_id,
        now_us,
    )
    .map_err(ServerError::Genesis)?;
    let cert_hash = blake3_32(&req.cert_cbor);
    verify_owner_pop(
        &req.owner_ed25519_pub,
        reserved_tenant_id,
        &req.owner_actor_id,
        &req.device_id,
        &cert_hash,
        &req.sig_owner_pop,
    )
    .map_err(ServerError::Genesis)?;
    verify_device_pop(
        &req.device_ed25519_pub,
        reserved_tenant_id,
        &req.device_id,
        &req.owner_ed25519_pub,
        &cert_hash,
        &req.sig_device_pop,
    )
    .map_err(ServerError::Genesis)?;
    let mldsa_pub = to_fixed_mldsa_pub(&req.device_mldsa65_pub)?;
    let mldsa_sig = to_fixed_mldsa_sig(&req.sig_device_mldsa65_pop)?;
    verify_device_mldsa65_pop(
        &mldsa_pub,
        reserved_tenant_id,
        &req.device_id,
        &req.device_ed25519_pub,
        &cert_hash,
        &mldsa_sig,
    )
    .map_err(ServerError::Genesis)
}

fn lookup_and_verify_claim(
    store: &dyn GenesisStore,
    claim_code: &str,
    ip_bucket: &[u8; HASH32_LEN],
) -> Result<(GenesisClaimLookupRow, [u8; HASH32_LEN]), ServerError> {
    let (lookup, secret) = normalize_human_code(claim_code).map_err(ServerError::Genesis)?;
    let candidate_hash = compute_claim_secret_hash(&lookup, &secret);
    let Some(found) = store.lookup_claim(&lookup, ip_bucket)? else {
        let _ = verify_dummy_claim_hash(&candidate_hash);
        return Err(ServerError::Genesis(
            GenesisError::ClaimCodeInvalidOrExpired,
        ));
    };
    if !verify_secret_hash_ct(&found.claim_secret_hash, &candidate_hash) {
        let failure = store.record_claim_failure(&found.claim_id)?;
        let exhausted = failure.is_some_and(|f| {
            f.failed_attempts >= CLAIM_CODE_MAX_ATTEMPTS || f.status == STATUS_EXPIRED
        });
        let err = if exhausted {
            GenesisError::ClaimCodeAttemptsExceeded
        } else {
            GenesisError::ClaimCodeInvalidOrExpired
        };
        return Err(ServerError::Genesis(err));
    }
    Ok((found, candidate_hash))
}

struct ValidatedGenesisFields {
    store_name: String,
    preset: String,
    whatsapp_e164: String,
    email: Option<String>,
    digest: [u8; HASH32_LEN],
}

fn validate_direct_fields(
    req: &DirectGenesisRequest,
) -> Result<ValidatedGenesisFields, ServerError> {
    let store_name = validate_store_name(&req.store_name).map_err(ServerError::Genesis)?;
    let preset =
        validate_industry_preset_id(&req.industry_preset_id).map_err(ServerError::Genesis)?;
    let whatsapp_e164 = validate_whatsapp_e164(&req.whatsapp_e164).map_err(ServerError::Genesis)?;
    let email = validate_billing_email(req.email.as_deref()).map_err(ServerError::Genesis)?;
    let digest = compute_direct_request_digest(&DirectGenesisDigestInput {
        store_name: &store_name,
        industry_preset_id: &preset,
        whatsapp_e164: &whatsapp_e164,
        email: email.as_deref(),
        owner_key_id: &req.owner_key_id,
        owner_ed25519_pub: &req.owner_ed25519_pub,
        owner_actor_id: &req.owner_actor_id,
        device_id: &req.device_id,
        device_ed25519_pub: &req.device_ed25519_pub,
        device_mldsa65_pub: &req.device_mldsa65_pub,
        cert_id: &req.cert_id,
        cert_cbor: &req.cert_cbor,
    })
    .map_err(ServerError::Genesis)?;
    Ok(ValidatedGenesisFields {
        store_name,
        preset,
        whatsapp_e164,
        email,
        digest,
    })
}

fn validate_pending_fields(
    req: &PendingGenesisRequest,
) -> Result<ValidatedGenesisFields, ServerError> {
    let store_name = validate_store_name(&req.store_name).map_err(ServerError::Genesis)?;
    let preset =
        validate_industry_preset_id(&req.industry_preset_id).map_err(ServerError::Genesis)?;
    let whatsapp_e164 = validate_whatsapp_e164(&req.whatsapp_e164).map_err(ServerError::Genesis)?;
    let email = validate_billing_email(req.email.as_deref()).map_err(ServerError::Genesis)?;
    let digest =
        compute_pending_request_digest(&store_name, &preset, &whatsapp_e164, email.as_deref())
            .map_err(ServerError::Genesis)?;
    Ok(ValidatedGenesisFields {
        store_name,
        preset,
        whatsapp_e164,
        email,
        digest,
    })
}

/// `POST /v1/genesis/challenge` — issues a stateless PoW challenge (0 DB writes).
pub(crate) async fn handle_genesis_challenge<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    peer: Option<Extension<PeerSocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_cbor_genesis_request(state.tls_enabled, &headers, body.len()) {
        return error_response(&err);
    }
    if let Err(err) = decode_genesis_challenge_request(&body).map_err(ServerError::Genesis) {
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
    let Some(pow_keys) = state.pow_keys.as_ref().map(Arc::clone) else {
        return error_response(&ServerError::LaneBAuthConnectorUnavailable);
    };
    let target_bits = state.min_pow_target_bits;
    let now_us = match now_micros() {
        Ok(v) => v,
        Err(err) => return error_response(&err),
    };
    let now_ms = match now_millis() {
        Ok(v) => v,
        Err(err) => return error_response(&err),
    };
    let challenge_id = match generate_uuid_v7(now_ms) {
        Ok(id) => id,
        Err(err) => return error_response(&err),
    };
    let reserved_tenant_id = match generate_uuid_v7(now_ms) {
        Ok(id) => id,
        Err(err) => return error_response(&err),
    };
    let challenge = {
        let Ok(mut guard) = pow_keys.lock() else {
            return error_response(&ServerError::InternalServerError);
        };
        if let Err(err) = guard.maybe_rotate(now_us / MICROS_PER_SEC) {
            return error_response(&err);
        }
        match issue_stateless_challenge(
            &guard,
            challenge_id,
            reserved_tenant_id,
            target_bits,
            &ip_bucket,
            now_us,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        }
    };
    let reply = GenesisChallengeReply {
        challenge_id: challenge.challenge_id,
        nonce: challenge.nonce,
        target_bits: challenge.target_bits,
        reserved_tenant_id: challenge.reserved_tenant_id,
        expires_at_us: challenge.expires_at_us,
        challenge_token: challenge.challenge_token,
    };
    match encode_genesis_challenge_reply(&reply).map_err(ServerError::Genesis) {
        Ok(encoded) => cbor_response(StatusCode::OK, encoded),
        Err(err) => error_response(&err),
    }
}

/// `POST /v1/genesis/direct` — idempotency check first, then PoW/PoP/cert, then atomic commit.
pub(crate) async fn handle_genesis_direct<C: ApiDbConnector>(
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
    let req = match decode_direct_genesis_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let fields = match validate_direct_fields(&req) {
        Ok(v) => v,
        Err(err) => return error_response(&err),
    };
    let store = match require_genesis_store(&state) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let gate = match require_genesis_gate(&state) {
        Ok(g) => g,
        Err(err) => return error_response(&err),
    };
    run_genesis_blocking(move || {
        if let Some(existing) = store.lookup_idempotency(&req.registration_id)? {
            if existing.mode == GENESIS_MODE_DIRECT
                && constant_time_eq(&existing.request_digest, &fields.digest)
            {
                let tid = existing
                    .tenant_id
                    .ok_or(ServerError::InvalidDatabaseValue)?;
                return encode_direct_genesis_reply(&DirectGenesisReply {
                    tenant_id: tid,
                    replayed: true,
                })
                .map_err(ServerError::Genesis);
            }
            return Err(ServerError::Genesis(
                GenesisError::GenesisIdempotencyConflict,
            ));
        }
        verify_direct_crypto(&req, gate.as_ref(), &ip_bucket, now_micros()?)?;
        let response_cbor = encode_direct_genesis_reply(&DirectGenesisReply {
            tenant_id: req.pow.reserved_tenant_id,
            replayed: false,
        })
        .map_err(ServerError::Genesis)?;
        let out = store.commit_direct(&DirectGenesisCommitParams {
            registration_id: req.registration_id,
            request_digest: fields.digest,
            challenge_id: req.pow.challenge_id,
            challenge_expires_us: req.pow.expires_at_us,
            ip_bucket_hash: ip_bucket,
            tenant_id: req.pow.reserved_tenant_id,
            store_name: fields.store_name,
            industry_preset_id: fields.preset,
            whatsapp_e164: fields.whatsapp_e164,
            email: fields.email,
            owner_key_id: req.owner_key_id,
            owner_ed25519_pub: req.owner_ed25519_pub,
            owner_actor_id: req.owner_actor_id,
            device_id: req.device_id,
            device_ed25519_pub: req.device_ed25519_pub,
            device_mldsa65_pub: req.device_mldsa65_pub,
            cert_id: req.cert_id,
            cert_cbor: req.cert_cbor,
            owner_sig_ed25519: req.owner_sig_ed25519,
            response_cbor,
        })?;
        encode_direct_genesis_reply(&DirectGenesisReply {
            tenant_id: out.tenant_id,
            replayed: out.replayed,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/genesis/pending` — idempotency check first (redacted replay), then PoW, then claim creation.
pub(crate) async fn handle_genesis_pending<C: ApiDbConnector>(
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
    let req = match decode_pending_genesis_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let fields = match validate_pending_fields(&req) {
        Ok(v) => v,
        Err(err) => return error_response(&err),
    };
    let store = match require_genesis_store(&state) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let gate = match require_genesis_gate(&state) {
        Ok(g) => g,
        Err(err) => return error_response(&err),
    };
    run_genesis_blocking(move || {
        if let Some(existing) = store.lookup_idempotency(&req.registration_id)? {
            if existing.mode == GENESIS_MODE_PENDING
                && constant_time_eq(&existing.request_digest, &fields.digest)
            {
                let cid = existing.claim_id.ok_or(ServerError::InvalidDatabaseValue)?;
                let tid = existing
                    .tenant_id
                    .ok_or(ServerError::InvalidDatabaseValue)?;
                return encode_pending_genesis_reply(&PendingGenesisReply {
                    claim_id: cid,
                    tenant_id: tid,
                    claim_code: None,
                    qr_payload: None,
                    expires_at_us: existing.expires_at_us,
                    code_already_issued: true,
                    notice: Some(REPLAY_PENDING_NOTICE.to_owned()),
                })
                .map_err(ServerError::Genesis);
            }
            return Err(ServerError::Genesis(
                GenesisError::GenesisIdempotencyConflict,
            ));
        }
        let now_us = now_micros()?;
        gate.verify_proof(&req.pow, &ip_bucket, now_us)
            .map_err(ServerError::Genesis)?;
        let claim_id = generate_uuid_v7(now_millis()?)?;
        let expires_at_us = now_us
            .checked_add(CLAIM_CODE_TTL_SECS.saturating_mul(MICROS_PER_SEC))
            .ok_or(ServerError::InternalServerError)?;
        let out = store.create_pending(&PendingGenesisCreateParams {
            registration_id: req.registration_id,
            request_digest: fields.digest,
            challenge_id: req.pow.challenge_id,
            challenge_expires_us: req.pow.expires_at_us,
            ip_bucket_hash: ip_bucket,
            claim_id,
            reserved_tenant_id: req.pow.reserved_tenant_id,
            store_name: fields.store_name,
            industry_preset_id: fields.preset,
            whatsapp_e164: fields.whatsapp_e164,
            email: fields.email,
            expires_at_us,
        })?;
        let reply = if out.replayed {
            PendingGenesisReply {
                claim_id: out.claim_id,
                tenant_id: out.tenant_id,
                claim_code: None,
                qr_payload: None,
                expires_at_us: out.expires_at_us,
                code_already_issued: true,
                notice: Some(REPLAY_PENDING_NOTICE.to_owned()),
            }
        } else {
            let (lookup, secret) = out.issued_code.ok_or(ServerError::InternalServerError)?;
            PendingGenesisReply {
                claim_id: out.claim_id,
                tenant_id: out.tenant_id,
                claim_code: Some(
                    format_display_code(&lookup, &secret).map_err(ServerError::Genesis)?,
                ),
                qr_payload: Some(format_claim_qr(&lookup, &secret).map_err(ServerError::Genesis)?),
                expires_at_us: out.expires_at_us,
                code_already_issued: false,
                notice: None,
            }
        };
        encode_pending_genesis_reply(&reply).map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/genesis/claim/prepare` — validates claim code with non-rolling-back failure counter (0 PII).
pub(crate) async fn handle_genesis_claim_prepare<C: ApiDbConnector>(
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
    let req = match decode_claim_prepare_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let store = match require_genesis_store(&state) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    run_genesis_blocking(move || {
        let (found, _) = lookup_and_verify_claim(store.as_ref(), &req.claim_code, &ip_bucket)?;
        encode_claim_prepare_reply(&ClaimPrepareReply {
            claim_id: found.claim_id,
            tenant_id: found.reserved_tenant_id,
            store_name: found.store_name,
            industry_preset_id: found.industry_preset_id,
            expires_at_us: found.expires_at_us,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}

/// `POST /v1/genesis/claim/commit` — validates claim code, Owner cert & PoPs, then commits tenant.
pub(crate) async fn handle_genesis_claim_commit<C: ApiDbConnector>(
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
    let req = match decode_claim_commit_request(&body).map_err(ServerError::Genesis) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let store = match require_genesis_store(&state) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    run_genesis_blocking(move || {
        let (found, claim_secret_hash) =
            lookup_and_verify_claim(store.as_ref(), &req.claim_code, &ip_bucket)?;
        verify_claim_commit_crypto(&req, &found.reserved_tenant_id, now_micros()?)?;
        let out = store.commit_claim(&ClaimCommitParams {
            claim_id: found.claim_id,
            claim_secret_hash,
            ip_bucket_hash: ip_bucket,
            owner_key_id: req.owner_key_id,
            owner_ed25519_pub: req.owner_ed25519_pub,
            owner_actor_id: req.owner_actor_id,
            device_id: req.device_id,
            device_ed25519_pub: req.device_ed25519_pub,
            device_mldsa65_pub: req.device_mldsa65_pub,
            cert_id: req.cert_id,
            cert_cbor: req.cert_cbor,
            owner_sig_ed25519: req.owner_sig_ed25519,
        })?;
        encode_claim_commit_reply(&ClaimCommitReply {
            tenant_id: out.tenant_id,
            store_name: out.store_name,
            industry_preset_id: out.industry_preset_id,
        })
        .map_err(ServerError::Genesis)
    })
    .await
}
