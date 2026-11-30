//! Typed Jalur B enrollment, revocation, and certificate issuance structures and validators (ADR-0125).

use atago_core::capability_check::validate_capability_cert_for_issuance;
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MAX_CAPABILITY_CERT_BYTES, MLDSA65_PUBKEY_LEN, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::mldsa_signature::validate_mldsa65_enrollment_key;
use atago_core::signature::validate_ed25519_enrollment_key;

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
