//! Typed Jalur B enrollment, revocation, and certificate issuance structures and validators (ADR-0125).

use std::collections::BTreeSet;

use atago_core::admit_stages_authorize::CertificateInput;
use atago_core::capability_check::{check_certificate, validate_capability_cert_for_issuance};
use atago_core::clock_drift_check::check_clock_drift;
use atago_core::constants::{
    DISMISS_QUARANTINE_ACTION, ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MAX_CAPABILITY_CERT_BYTES,
    MLDSA65_PUBKEY_LEN, RELEASE_QUARANTINE_ACTION, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, EventId};
use atago_core::mldsa_signature::validate_mldsa65_enrollment_key;
use atago_core::quarantine_release::{
    verify_quarantine_dismiss_signature, verify_quarantine_release_signature,
    QuarantineDismissCommand, QuarantineReleaseCommand,
};
use atago_core::signature::{validate_ed25519_enrollment_key, verify_ed25519};
use openssl::rand::rand_bytes;

use crate::api_error::ServerError;

/// Validated `POST /v1/b/devices/enroll` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollDeviceRequest {
    pub device_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub mldsa65_pub: Vec<u8>,
    pub lease_expires_at_us: i64,
}

/// Reply for `POST /v1/b/devices/enroll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollDeviceReply {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub status: String,
    pub lease_expires_at_us: i64,
    pub server_now_micros: i64,
}

/// Validated `POST /v1/b/devices/revoke` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeDeviceRequest {
    pub device_id: [u8; UUID_LEN],
}

/// Reply for `POST /v1/b/devices/revoke`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeDeviceReply {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub status: String,
    pub revoked_at_us: i64,
    pub server_now_micros: i64,
}

/// Validated `POST /v1/b/actors/enroll` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollActorRequest {
    pub actor_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
}

/// Reply for `POST /v1/b/actors/enroll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollActorReply {
    pub tenant_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub status: String,
    pub created_at_us: i64,
    pub server_now_micros: i64,
}

/// Validated `POST /v1/b/actors/revoke` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeActorRequest {
    pub actor_id: [u8; UUID_LEN],
}

/// Reply for `POST /v1/b/actors/revoke`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeActorReply {
    pub tenant_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub status: String,
    pub server_now_micros: i64,
}

/// Validated `POST /v1/b/certs/issue` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueCapCertRequest {
    pub cert_id: [u8; UUID_LEN],
    pub subject_actor_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
}

/// Reply for `POST /v1/b/certs/issue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueCapCertReply {
    pub tenant_id: [u8; UUID_LEN],
    pub cert_id: [u8; UUID_LEN],
    pub subject_actor_id: [u8; UUID_LEN],
    pub issued_at_us: i64,
    pub server_now_micros: i64,
}

/// Validated `POST /v1/b/certs/revoke` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeCapCertRequest {
    pub cert_id: [u8; UUID_LEN],
}

/// Reply for `POST /v1/b/certs/revoke`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeCapCertReply {
    pub tenant_id: [u8; UUID_LEN],
    pub cert_id: [u8; UUID_LEN],
    pub revoked_by_actor_id: [u8; UUID_LEN],
    pub revoked_at_us: i64,
    pub server_now_micros: i64,
}

/// Maps `atago-core` key validation errors for enrollment fields.
fn map_key_domain_error(err: DomainError) -> ServerError {
    match err {
        DomainError::InvalidLength { field, .. } => ServerError::InvalidFieldLength { field },
        DomainError::InvalidPublicKey => ServerError::InvalidEnrollmentPublicKey,
        _ => ServerError::InvalidEnrollmentPublicKey,
    }
}

/// Maps `atago-core` capability certificate issuance validation errors.
fn map_cert_domain_error(err: DomainError) -> ServerError {
    match err {
        DomainError::InvalidLength { field, .. } => ServerError::InvalidFieldLength { field },
        _ => ServerError::InvalidCapabilityCertificate,
    }
}

/// Validates a device enrollment payload (Ed25519 weak-key check, ML-DSA-65 anti-degenerate
/// FIPS 204 check, and positive lease timestamp).
pub fn build_enroll_device_request(
    device_id: &[u8],
    ed25519_pub: &[u8],
    mldsa65_pub: &[u8],
    lease_expires_at_us: i64,
) -> Result<EnrollDeviceRequest, ServerError> {
    let device_fixed = <[u8; UUID_LEN]>::try_from(device_id)
        .map_err(|_| ServerError::InvalidFieldLength { field: "device_id" })?;
    let ed_fixed = validate_ed25519_enrollment_key(ed25519_pub).map_err(map_key_domain_error)?;
    let mldsa_fixed = validate_mldsa65_enrollment_key(mldsa65_pub).map_err(map_key_domain_error)?;
    if mldsa_fixed.len() != MLDSA65_PUBKEY_LEN {
        return Err(ServerError::InvalidFieldLength {
            field: "mldsa65_pub",
        });
    }
    if lease_expires_at_us <= 0 {
        return Err(ServerError::DomainRuleRejected);
    }
    Ok(EnrollDeviceRequest {
        device_id: device_fixed,
        ed25519_pub: ed_fixed,
        mldsa65_pub: mldsa_fixed.to_vec(),
        lease_expires_at_us,
    })
}

/// Validates an actor enrollment payload (16-byte actor ID and strict Ed25519 public key).
pub fn build_enroll_actor_request(
    actor_id: &[u8],
    ed25519_pub: &[u8],
) -> Result<EnrollActorRequest, ServerError> {
    let actor_fixed = <[u8; UUID_LEN]>::try_from(actor_id)
        .map_err(|_| ServerError::InvalidFieldLength { field: "actor_id" })?;
    let ed_fixed = validate_ed25519_enrollment_key(ed25519_pub).map_err(map_key_domain_error)?;
    Ok(EnrollActorRequest {
        actor_id: actor_fixed,
        ed25519_pub: ed_fixed,
    })
}

/// Validates structural lengths on a capability certificate issuance request.
pub fn build_issue_cert_request(
    cert_id: &[u8],
    subject_actor_id: &[u8],
    cert_cbor: &[u8],
    owner_sig_ed25519: &[u8],
) -> Result<IssueCapCertRequest, ServerError> {
    let cert_fixed = <[u8; UUID_LEN]>::try_from(cert_id)
        .map_err(|_| ServerError::InvalidFieldLength { field: "cert_id" })?;
    let actor_fixed = <[u8; UUID_LEN]>::try_from(subject_actor_id).map_err(|_| {
        ServerError::InvalidFieldLength {
            field: "subject_actor_id",
        }
    })?;
    if cert_cbor.is_empty() || cert_cbor.len() > MAX_CAPABILITY_CERT_BYTES {
        return Err(ServerError::InvalidFieldLength { field: "cert_cbor" });
    }
    let sig_fixed = <[u8; ED25519_SIG_LEN]>::try_from(owner_sig_ed25519).map_err(|_| {
        ServerError::InvalidFieldLength {
            field: "owner_sig_ed25519",
        }
    })?;
    Ok(IssueCapCertRequest {
        cert_id: cert_fixed,
        subject_actor_id: actor_fixed,
        cert_cbor: cert_cbor.to_vec(),
        owner_sig_ed25519: sig_fixed,
    })
}

/// Verifies the owner Ed25519 signature, deterministic CBOR shape, and tenant/actor binding
/// before inserting a capability certificate into PostgreSQL.
pub fn verify_cert_issuance(
    req: &IssueCapCertRequest,
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<(), ServerError> {
    let _ = validate_capability_cert_for_issuance(
        &req.cert_cbor,
        &req.owner_sig_ed25519,
        owner_pub,
        tenant_id,
        &req.subject_actor_id,
    )
    .map_err(map_cert_domain_error)?;
    Ok(())
}

/// Raw challenge entropy length in bytes (ADR-0126).
pub const LANE_B_CHALLENGE_LEN: usize = 32;
/// Challenge time-to-live in seconds (ADR-0126).
pub const LANE_B_CHALLENGE_TTL_SECS: i32 = 60;
/// Jalur B `OWNER` session time-to-live in seconds (15 minutes, ADR-0126).
pub const LANE_B_SESSION_TTL_SECS: i32 = 900;
/// Consecutive failed Ed25519 login attempts before actor lockout (ADR-0126).
pub const LANE_B_MAX_LOGIN_ATTEMPTS: i32 = 5;
/// Actor lockout window duration in seconds (15 minutes, ADR-0126).
pub const LANE_B_LOCKOUT_SECS: i32 = 900;
/// Domain-separation prefix for Jalur B dual-signature login preimages (ADR-0126).
pub const LANE_B_LOGIN_PREIMAGE_PREFIX: &[u8] = b"ATAGO_LANE_B_LOGIN_V1:";
/// Exact byte length of a Jalur B login signature preimage (118 bytes).
pub const LANE_B_LOGIN_PREIMAGE_LEN: usize =
    LANE_B_LOGIN_PREIMAGE_PREFIX.len() + (UUID_LEN * 4) + LANE_B_CHALLENGE_LEN;

const UUID_VERSION_BYTE_INDEX: usize = 6;
const UUID_VARIANT_BYTE_INDEX: usize = 8;

/// Validated `POST /v1/b/session/challenge` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneBChallengeRequest {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
}

/// Reply for `POST /v1/b/session/challenge`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneBChallengeReply {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub challenge_id: [u8; UUID_LEN],
    pub challenge: [u8; LANE_B_CHALLENGE_LEN],
    pub expires_at_us: i64,
    pub server_now_micros: i64,
}

/// Validated `POST /v1/b/session/login` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneBLoginRequest {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub challenge_id: [u8; UUID_LEN],
    pub sig_device_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_actor_ed25519: [u8; ED25519_SIG_LEN],
}

/// Reply for `POST /v1/b/session/login`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneBLoginReply {
    pub session_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub expires_at_us: i64,
    pub server_now_micros: i64,
}

/// Reply for `POST /v1/b/session/revoke`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneBRevokeSessionReply {
    pub session_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub revoked_at_us: i64,
    pub server_now_micros: i64,
}

/// Generates an RFC 4122 UUID v4 using OpenSSL CSPRNG (`RAND_bytes`).
pub fn generate_csprng_uuid_v4() -> Result<[u8; UUID_LEN], ServerError> {
    let mut out = [0u8; UUID_LEN];
    rand_bytes(&mut out).map_err(|_| ServerError::InternalServerError)?;
    let ver = out
        .get_mut(UUID_VERSION_BYTE_INDEX)
        .ok_or(ServerError::InternalServerError)?;
    *ver = (*ver & 0x0f) | 0x40;
    let var = out
        .get_mut(UUID_VARIANT_BYTE_INDEX)
        .ok_or(ServerError::InternalServerError)?;
    *var = (*var & 0x3f) | 0x80;
    Ok(out)
}

/// Generates 32-byte random challenge entropy using OpenSSL CSPRNG (`RAND_bytes`).
pub fn generate_challenge_bytes() -> Result<[u8; LANE_B_CHALLENGE_LEN], ServerError> {
    let mut out = [0u8; LANE_B_CHALLENGE_LEN];
    rand_bytes(&mut out).map_err(|_| ServerError::InternalServerError)?;
    Ok(out)
}

/// Builds the domain-separated Jalur B login signature preimage (ADR-0126).
pub fn build_lane_b_login_preimage(
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    challenge_id: &[u8; UUID_LEN],
    challenge: &[u8; LANE_B_CHALLENGE_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(LANE_B_LOGIN_PREIMAGE_LEN);
    out.extend_from_slice(LANE_B_LOGIN_PREIMAGE_PREFIX);
    out.extend_from_slice(tenant_id);
    out.extend_from_slice(device_id);
    out.extend_from_slice(actor_id);
    out.extend_from_slice(challenge_id);
    out.extend_from_slice(challenge);
    out
}

/// Strictly verifies both device and actor Ed25519 signatures over the login preimage.
pub fn verify_lane_b_login_signatures(
    device_pub: &[u8; ED25519_PUBKEY_LEN],
    actor_pub: &[u8; ED25519_PUBKEY_LEN],
    req: &LaneBLoginRequest,
    challenge: &[u8; LANE_B_CHALLENGE_LEN],
) -> Result<(), ServerError> {
    let preimage = build_lane_b_login_preimage(
        &req.tenant_id,
        &req.device_id,
        &req.actor_id,
        &req.challenge_id,
        challenge,
    );
    verify_ed25519(device_pub, &preimage, &req.sig_device_ed25519)
        .map_err(|_| ServerError::LaneBAuthFailed)?;
    verify_ed25519(actor_pub, &preimage, &req.sig_actor_ed25519)
        .map_err(|_| ServerError::LaneBAuthFailed)?;
    Ok(())
}

/// Maximum number of event IDs allowed in a single `POST /v1/b/quarantine/release` command (ADR-0127).
pub const MAX_QUARANTINE_RELEASE_EVENT_IDS: usize = 64;

/// Validated `POST /v1/b/quarantine/release` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineReleaseRequest {
    pub release_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub issued_at_us: i64,
    pub event_ids: Vec<[u8; UUID_LEN]>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
}

/// Per-item status inside `QuarantineReleaseReply`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineReleaseItemReply {
    pub ord: i32,
    pub event_id: [u8; UUID_LEN],
    pub status: String,
    pub reject_code: Option<String>,
}

/// Reply for `POST /v1/b/quarantine/release`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineReleaseReply {
    pub tenant_id: [u8; UUID_LEN],
    pub release_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub status: String,
    pub auth_error: Option<String>,
    pub enqueued_at_us: i64,
    pub items: Vec<QuarantineReleaseItemReply>,
    pub server_now_micros: i64,
}

/// Maximum number of event IDs allowed in a single `POST /v1/b/quarantine/dismiss` command (ADR-0135).
pub const MAX_QUARANTINE_DISMISS_EVENT_IDS: usize = 64;
/// Only quarantine dismiss reason accepted by Jalur B (ADR-0041, ADR-0135).
pub const DISMISS_REASON_DUPLICATE_REVERSAL: &str = "DUPLICATE_REVERSAL";

/// Validated `POST /v1/b/quarantine/dismiss` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineDismissRequest {
    pub dismiss_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub issued_at_us: i64,
    pub reason: String,
    pub event_ids: Vec<[u8; UUID_LEN]>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
}

/// Per-item status inside `QuarantineDismissReply`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineDismissItemReply {
    pub ord: i32,
    pub event_id: [u8; UUID_LEN],
    pub status: String,
}

/// Reply for `POST /v1/b/quarantine/dismiss`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineDismissReply {
    pub tenant_id: [u8; UUID_LEN],
    pub dismiss_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub reason: String,
    pub status: String,
    pub auth_error: Option<String>,
    pub enqueued_at_us: i64,
    pub items: Vec<QuarantineDismissItemReply>,
    pub server_now_micros: i64,
}

fn parse_unique_packed_event_ids(
    event_ids_packed: &[u8],
    max_count: usize,
    invalid_err: ServerError,
) -> Result<Vec<[u8; UUID_LEN]>, ServerError> {
    let (chunks, rem) = event_ids_packed.as_chunks::<UUID_LEN>();
    if !rem.is_empty() {
        return Err(ServerError::InvalidFieldLength { field: "event_ids" });
    }
    if chunks.is_empty() || chunks.len() > max_count {
        return Err(invalid_err);
    }
    let mut seen = BTreeSet::new();
    let mut event_ids = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        if !seen.insert(*chunk) {
            return Err(invalid_err);
        }
        event_ids.push(*chunk);
    }
    Ok(event_ids)
}

fn has_active_cert_for_action(
    certs: &[(&[u8], &[u8; ED25519_SIG_LEN])],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    action: &str,
    issued_at_us: i64,
) -> bool {
    certs.iter().any(|&(cert_cbor, owner_sig)| {
        check_certificate(
            CertificateInput {
                bytes: cert_cbor,
                owner_sig,
                revoked: false,
            },
            owner_pub,
            tenant_id,
            actor_id,
            action,
            issued_at_us,
        )
        .is_ok()
    })
}

/// Validates wire field lengths, uniqueness, and bounds on `POST /v1/b/quarantine/release`.
pub fn build_quarantine_release_request(
    release_id: &[u8],
    actor_id: &[u8],
    issued_at_us: i64,
    event_ids_packed: &[u8],
    owner_sig_ed25519: &[u8],
) -> Result<QuarantineReleaseRequest, ServerError> {
    let release_fixed =
        <[u8; UUID_LEN]>::try_from(release_id).map_err(|_| ServerError::InvalidFieldLength {
            field: "release_id",
        })?;
    let actor_fixed = <[u8; UUID_LEN]>::try_from(actor_id)
        .map_err(|_| ServerError::InvalidFieldLength { field: "actor_id" })?;
    let sig_fixed = <[u8; ED25519_SIG_LEN]>::try_from(owner_sig_ed25519).map_err(|_| {
        ServerError::InvalidFieldLength {
            field: "owner_sig_ed25519",
        }
    })?;
    if issued_at_us < 0 {
        return Err(ServerError::InvalidQuarantineRelease);
    }
    let event_ids = parse_unique_packed_event_ids(
        event_ids_packed,
        MAX_QUARANTINE_RELEASE_EVENT_IDS,
        ServerError::InvalidQuarantineRelease,
    )?;
    Ok(QuarantineReleaseRequest {
        release_id: release_fixed,
        actor_id: actor_fixed,
        issued_at_us,
        event_ids,
        owner_sig_ed25519: sig_fixed,
    })
}

/// Validates wire field lengths, uniqueness, reason, and bounds on `POST /v1/b/quarantine/dismiss`.
pub fn build_quarantine_dismiss_request(
    dismiss_id: &[u8],
    actor_id: &[u8],
    issued_at_us: i64,
    reason: &str,
    event_ids_packed: &[u8],
    owner_sig_ed25519: &[u8],
) -> Result<QuarantineDismissRequest, ServerError> {
    let dismiss_fixed =
        <[u8; UUID_LEN]>::try_from(dismiss_id).map_err(|_| ServerError::InvalidFieldLength {
            field: "dismiss_id",
        })?;
    let actor_fixed = <[u8; UUID_LEN]>::try_from(actor_id)
        .map_err(|_| ServerError::InvalidFieldLength { field: "actor_id" })?;
    let sig_fixed = <[u8; ED25519_SIG_LEN]>::try_from(owner_sig_ed25519).map_err(|_| {
        ServerError::InvalidFieldLength {
            field: "owner_sig_ed25519",
        }
    })?;
    if issued_at_us < 0 || reason != DISMISS_REASON_DUPLICATE_REVERSAL {
        return Err(ServerError::InvalidQuarantineDismiss);
    }
    let event_ids = parse_unique_packed_event_ids(
        event_ids_packed,
        MAX_QUARANTINE_DISMISS_EVENT_IDS,
        ServerError::InvalidQuarantineDismiss,
    )?;
    Ok(QuarantineDismissRequest {
        dismiss_id: dismiss_fixed,
        actor_id: actor_fixed,
        issued_at_us,
        reason: reason.to_owned(),
        event_ids,
        owner_sig_ed25519: sig_fixed,
    })
}

/// Verifies clock drift, capability certificate (`release_quarantine`), and strict Ed25519 signature
/// over `ATAGO_QUARANTINE_RELEASE_V1:` before enqueuing a quarantine release command (ADR-0127).
pub fn verify_quarantine_release_request(
    req: &QuarantineReleaseRequest,
    tenant_id: &[u8; UUID_LEN],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    actor_pub: &[u8; ED25519_PUBKEY_LEN],
    certs: &[(&[u8], &[u8; ED25519_SIG_LEN])],
    clock_now_micros: i64,
) -> Result<(), ServerError> {
    if check_clock_drift(req.issued_at_us, clock_now_micros).is_err() {
        return Err(ServerError::InvalidQuarantineRelease);
    }
    if !has_active_cert_for_action(
        certs,
        owner_pub,
        tenant_id,
        &req.actor_id,
        RELEASE_QUARANTINE_ACTION,
        req.issued_at_us,
    ) {
        return Err(ServerError::InvalidQuarantineRelease);
    }
    let actor_id = ActorId::from_bytes(req.actor_id);
    let event_ids: Vec<EventId> = req
        .event_ids
        .iter()
        .copied()
        .map(EventId::from_bytes)
        .collect();
    let cmd = QuarantineReleaseCommand {
        tenant_id,
        release_id: &req.release_id,
        actor_id: &actor_id,
        issued_at_micros: req.issued_at_us,
        event_ids: &event_ids,
    };
    verify_quarantine_release_signature(&cmd, actor_pub, &req.owner_sig_ed25519)
        .map_err(|_| ServerError::InvalidQuarantineRelease)
}

/// Verifies clock drift, capability certificate (`dismiss_quarantine`), and strict Ed25519 signature
/// over `ATAGO_QUARANTINE_DISMISS_V1:` before enqueuing a quarantine dismiss command (ADR-0135).
pub fn verify_quarantine_dismiss_request(
    req: &QuarantineDismissRequest,
    tenant_id: &[u8; UUID_LEN],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    actor_pub: &[u8; ED25519_PUBKEY_LEN],
    certs: &[(&[u8], &[u8; ED25519_SIG_LEN])],
    clock_now_micros: i64,
) -> Result<(), ServerError> {
    if req.reason != DISMISS_REASON_DUPLICATE_REVERSAL
        || check_clock_drift(req.issued_at_us, clock_now_micros).is_err()
    {
        return Err(ServerError::InvalidQuarantineDismiss);
    }
    if !has_active_cert_for_action(
        certs,
        owner_pub,
        tenant_id,
        &req.actor_id,
        DISMISS_QUARANTINE_ACTION,
        req.issued_at_us,
    ) {
        return Err(ServerError::InvalidQuarantineDismiss);
    }
    let actor_id = ActorId::from_bytes(req.actor_id);
    let event_ids: Vec<EventId> = req
        .event_ids
        .iter()
        .copied()
        .map(EventId::from_bytes)
        .collect();
    let cmd = QuarantineDismissCommand {
        tenant_id,
        dismiss_id: &req.dismiss_id,
        actor_id: &actor_id,
        issued_at_micros: req.issued_at_us,
        reason: &req.reason,
        event_ids: &event_ids,
    };
    verify_quarantine_dismiss_signature(&cmd, actor_pub, &req.owner_sig_ed25519)
        .map_err(|_| ServerError::InvalidQuarantineDismiss)
}
