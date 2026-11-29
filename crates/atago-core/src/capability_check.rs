//! admit() check #11, capability certificate (SAD 4.7, section 5 row 11; ADR-0021).
//!
//! Pure check. The owner signature is verified over the raw certificate bytes first, then the
//! certificate is read, then bound to the tenant and actor, the validity window and the action.
//! Every failure is FORBIDDEN_CAPABILITY (ADR-0021 item 7). Nothing in `body` is read except the
//! actor id that check #2 already extracted: roles claimed in the payload are never trusted
//! (SAD section 5, CLAUDE.md 5.3).

use crate::cbor::{decode_deterministic, CborValue};
use crate::clock_drift_check::CertValidityWindow;
use crate::constants::{
    CAP_CERT_ROOT_KEY_COUNT, CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX,
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE,
    KEY_SCHEMA, KEY_TENANT_ID, UUID_LEN,
};
use crate::decision::RejectCode;
use crate::error::DomainError;
use crate::payload_shape::{lookup, PayloadView};
use crate::signature::verify_ed25519;

const FORBIDDEN: RejectCode = RejectCode::ForbiddenCapability;

type Entries<'v, 'a> = &'v [(&'a str, CborValue<'a>)];

/// A raw capability certificate, the owner signature over it, and its revocation state
/// (SAD section 5; ADR-0117).
#[derive(Debug, Clone, Copy)]
pub struct CertificateInput<'a> {
    pub bytes: &'a [u8],
    pub owner_sig: &'a [u8; ED25519_SIG_LEN],
    pub revoked: bool,
}

/// A certificate that passed the shape rules (SAD 4.7, ADR-0021 item 4).
#[derive(Debug)]
struct Cert {
    tenant_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    actions: Vec<String>,
    not_before: i64,
    not_after: i64,
}

/// Action an event type requires (ADR-0021 item 1): the type name itself. Kept as one function
/// so a different mapping later changes a single place.
pub fn required_action(event_type: &str) -> &str {
    event_type
}

/// Every domain error from certificate bytes or keys is FORBIDDEN_CAPABILITY (ADR-0021 item 7).
/// No wildcard arm: a new `DomainError` variant must break compilation here (ADR-0012 pattern).
fn map_cert_error(error: DomainError) -> RejectCode {
    match error {
        DomainError::MalformedCbor
        | DomainError::DuplicateMapKey
        | DomainError::CborLengthOverflow
        | DomainError::InvalidPublicKey
        | DomainError::BadSignature
        | DomainError::InvalidLength { .. }
        | DomainError::InvalidSchemaVersion
        | DomainError::DuplicateTypeRegistration
        | DomainError::EmptySchemaVersions
        | DomainError::EmptyEventType
        | DomainError::ReservedEventType
        // Vault errors (ADR-0054) never come from certificate checks; fail closed anyway.
        | DomainError::VaultLocked
        | DomainError::InvalidIdleTimeout
        | DomainError::PinWipeRequired
        // Store errors (ADR-0059) never come from certificate checks; fail closed anyway.
        | DomainError::PinStoreUnavailable
        // KDF errors (ADR-0062) never come from certificate checks either.
        | DomainError::InvalidKdfParams
        | DomainError::KdfFailed
        | DomainError::InvalidVaultBlob
        | DomainError::DeviceSecretUnavailable
        | DomainError::EntropyUnavailable
        | DomainError::VaultSealFailed
        | DomainError::VaultWipeFailed
        | DomainError::VaultAlreadyProvisioned => FORBIDDEN,
        // Local chain errors (Irisan 4E-2) never come from certificate checks; fail closed anyway.
        DomainError::DatabaseUnavailable
        | DomainError::DatabaseCorrupt
        | DomainError::DatabaseFailed
        | DomainError::LocalDeviceHeadMismatch
        | DomainError::EventIdMismatch
        | DomainError::LocalDeviceIdMismatch
        | DomainError::ActorKeyUnavailable
        | DomainError::SameActorAndApprover
        | DomainError::InvalidTimestamp
        | DomainError::DeviceMldsaKeyUnavailable
        | DomainError::MldsaSigningFailed
        | DomainError::PinTooShort { .. }
        | DomainError::HardwareKeystoreRequired
        | DomainError::InsufficientDeviceMemory { .. }
        | DomainError::DevicePasscodeRequired
        | DomainError::ProtectionDowngradeRejected
        | DomainError::InvalidVaultMeta
        | DomainError::InvalidOfflinePolicy
        | DomainError::EmptyReleaseEventList
        | DomainError::OutsideCertificateWindow
        | DomainError::LocalClockSkewTooLarge
        | DomainError::LocalChainRecoveryRequired
        | DomainError::LocalChainRecoveryMismatch
        | DomainError::RecoveryReversalTargetRejected
        | DomainError::RecoverySourceNotRecoverable
        | DomainError::WindowsFallbackReasonRequired
        | DomainError::InconsistentProtectionReport
        | DomainError::InvalidPosPayload => FORBIDDEN,
    }
}

/// Owner signature over UTF-8 prefix || raw certificate bytes, strict mode (SAD 4.7, 4.9).
fn verify_signature(
    cert_bytes: &[u8],
    cert_sig: &[u8; ED25519_SIG_LEN],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
) -> Result<(), RejectCode> {
    let message = [CAP_CERT_SIGNATURE_PREFIX, cert_bytes].concat();
    verify_ed25519(owner_pub, &message, cert_sig).map_err(map_cert_error)
}

fn check_schema(entries: Entries<'_, '_>) -> Result<(), RejectCode> {
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(version)) if *version == CAP_CERT_SCHEMA_VERSION => Ok(()),
        _ => Err(FORBIDDEN),
    }
}

fn read_id(entries: Entries<'_, '_>, key: &str) -> Result<[u8; UUID_LEN], RejectCode> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| FORBIDDEN),
        _ => Err(FORBIDDEN),
    }
}

/// Times are unsigned in CBOR and must fit `i64` (ADR-0021 item 4).
fn read_time(entries: Entries<'_, '_>, key: &str) -> Result<i64, RejectCode> {
    match lookup(entries, key) {
        Some(CborValue::Uint(value)) => i64::try_from(*value).map_err(|_| FORBIDDEN),
        _ => Err(FORBIDDEN),
    }
}

/// An empty list is read as an empty text list (ADR-0020 item 3) and grants nothing.
fn read_actions(entries: Entries<'_, '_>) -> Result<Vec<String>, RejectCode> {
    match lookup(entries, KEY_ACTIONS) {
        Some(CborValue::TextList(items)) => {
            Ok(items.iter().map(|item| String::from(*item)).collect())
        }
        _ => Err(FORBIDDEN),
    }
}

/// Root holds exactly six keys, all present (so no other key can exist), each of the right type.
fn parse_cert(bytes: &[u8]) -> Result<Cert, RejectCode> {
    let root = decode_deterministic(bytes).map_err(map_cert_error)?;
    let entries = match &root {
        CborValue::Map(entries) => entries.as_slice(),
        _ => return Err(FORBIDDEN),
    };
    if entries.len() != CAP_CERT_ROOT_KEY_COUNT {
        return Err(FORBIDDEN);
    }
    check_schema(entries)?;
    let cert = Cert {
        tenant_id: read_id(entries, KEY_TENANT_ID)?,
        actor_id: read_id(entries, KEY_ACTOR_ID)?,
        actions: read_actions(entries)?,
        not_before: read_time(entries, KEY_NOT_BEFORE)?,
        not_after: read_time(entries, KEY_NOT_AFTER)?,
    };
    if cert.not_before > cert.not_after {
        return Err(FORBIDDEN);
    }
    Ok(cert)
}

fn check_binding(
    cert: &Cert,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
) -> Result<(), RejectCode> {
    if cert.tenant_id == *tenant_id && cert.actor_id == *actor_id {
        Ok(())
    } else {
        Err(FORBIDDEN)
    }
}

/// `not_before <= occurred_at <= not_after`, both ends inclusive, compared with the event's
/// `occurred_at` and not with `clock_now` (SAD 4.7).
fn check_validity(cert: &Cert, occurred_at: i64) -> Result<(), RejectCode> {
    if (cert.not_before..=cert.not_after).contains(&occurred_at) {
        Ok(())
    } else {
        Err(FORBIDDEN)
    }
}

/// Exact, case-sensitive match, no wildcard and no trimming (ADR-0021 item 1).
fn check_action(cert: &Cert, needed: &str) -> Result<(), RejectCode> {
    if cert.actions.iter().any(|action| action.as_str() == needed) {
        Ok(())
    } else {
        Err(FORBIDDEN)
    }
}

/// Shared certificate check (ADR-0023 item 2): the certificate is genuine, bound to this tenant
/// and actor, valid at `occurred_at`, and grants `action`. Used by #11 and #12.
pub fn check_certificate(
    cert_input: CertificateInput<'_>,
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    action: &str,
    occurred_at: i64,
) -> Result<(), RejectCode> {
    if cert_input.revoked {
        return Err(FORBIDDEN);
    }
    verify_signature(cert_input.bytes, cert_input.owner_sig, owner_pub)?;
    let cert = parse_cert(cert_input.bytes)?;
    check_binding(&cert, tenant_id, actor_id)?;
    check_validity(&cert, occurred_at)?;
    check_action(&cert, action)
}

/// admit() check #11. Call after checks #1 to #10 have passed. `tenant_id` comes from the
/// session, not from the payload (ADR-0021 item 2).
pub fn check_capability(
    cert_input: CertificateInput<'_>,
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    tenant_id: &[u8; UUID_LEN],
    view: &PayloadView<'_>,
    occurred_at: i64,
) -> Result<(), RejectCode> {
    check_certificate(
        cert_input,
        owner_pub,
        tenant_id,
        view.actor_id.as_bytes(),
        required_action(view.event_type),
        occurred_at,
    )
}

/// Extracts the validated `(not_before..=not_after)` window from a deterministic CBOR
/// capability certificate for client-side clock checks (ADR-0111 A5).
pub fn cert_window_from_cbor(cert_bytes: &[u8]) -> Result<CertValidityWindow, DomainError> {
    let cert = parse_cert(cert_bytes).map_err(|_| DomainError::MalformedCbor)?;
    CertValidityWindow::new(cert.not_before, cert.not_after)
}
