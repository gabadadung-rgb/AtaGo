//! admit() check #2, required-keys part (SAD 4.1, section 5; ADR-0011).
//!
//! Pure shape check on an already decoded payload. Bytes are read by
//! `cbor::decode_deterministic`; every failure here is MALFORMED.

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{
    FORBIDDEN_BODY_KEYS, FORBIDDEN_BODY_KEY_PREFIX, KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE,
    MAX_EVENT_PAYLOAD_BYTES, MIN_SCHEMA_VERSION, REQUIRED_ROOT_KEYS,
};
use crate::decision::RejectCode;
use crate::error::DomainError;
use crate::ids::ActorId;

/// Payload shape that passed check #2 (required keys).
#[derive(Debug, PartialEq, Eq)]
pub struct PayloadView<'a> {
    pub schema: u64,
    pub event_type: &'a str,
    pub actor_id: ActorId,
}

type Entries<'v, 'a> = &'v [(&'a str, CborValue<'a>)];

pub(crate) fn as_map<'v, 'a>(value: &'v CborValue<'a>) -> Result<Entries<'v, 'a>, RejectCode> {
    match value {
        CborValue::Map(entries) => Ok(entries.as_slice()),
        _ => Err(RejectCode::Malformed),
    }
}

pub(crate) fn lookup<'v, 'a>(entries: Entries<'v, 'a>, key: &str) -> Option<&'v CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value)
}

/// Root holds exactly the required keys (ADR-0011 item 1). With exactly as many entries
/// as required keys and every required key present, no other key can exist.
fn has_exactly_required_keys(root: Entries<'_, '_>) -> bool {
    root.len() == REQUIRED_ROOT_KEYS.len()
        && REQUIRED_ROOT_KEYS
            .iter()
            .all(|key| lookup(root, key).is_some())
}

// Unsupported schema versions are decided at check #3 as UNKNOWN_TYPE (ADR-0013).
fn read_schema(root: Entries<'_, '_>) -> Result<u64, RejectCode> {
    match lookup(root, KEY_SCHEMA) {
        Some(CborValue::Uint(version)) if *version >= MIN_SCHEMA_VERSION => Ok(*version),
        _ => Err(RejectCode::Malformed),
    }
}

fn read_event_type<'a>(root: Entries<'_, 'a>) -> Result<&'a str, RejectCode> {
    match lookup(root, KEY_TYPE) {
        Some(CborValue::Text(text)) => Ok(*text),
        _ => Err(RejectCode::Malformed),
    }
}

/// Case-sensitive match, like every other payload key (ADR-0011 item 3).
fn is_forbidden_body_key(key: &str) -> bool {
    FORBIDDEN_BODY_KEYS.contains(&key) || key.starts_with(FORBIDDEN_BODY_KEY_PREFIX)
}

/// Only keys directly under `body` are checked; nested maps belong to modules.
fn check_body_keys(body: Entries<'_, '_>) -> Result<(), RejectCode> {
    if body.iter().any(|(name, _)| is_forbidden_body_key(name)) {
        return Err(RejectCode::Malformed);
    }
    Ok(())
}

fn read_actor_id(root: Entries<'_, '_>) -> Result<ActorId, RejectCode> {
    let body_value = lookup(root, KEY_BODY).ok_or(RejectCode::Malformed)?;
    let body = as_map(body_value)?;
    check_body_keys(body)?;
    match lookup(body, KEY_ACTOR_ID) {
        Some(CborValue::Bytes(raw)) => {
            ActorId::try_from_slice(raw).map_err(|_| RejectCode::Malformed)
        }
        _ => Err(RejectCode::Malformed),
    }
}

/// admit() check #2, required-keys part. Every failure is MALFORMED.
pub fn check_required_keys<'a>(root: &CborValue<'a>) -> Result<PayloadView<'a>, RejectCode> {
    let entries = as_map(root)?;
    if !has_exactly_required_keys(entries) {
        return Err(RejectCode::Malformed);
    }
    Ok(PayloadView {
        schema: read_schema(entries)?,
        event_type: read_event_type(entries)?,
        actor_id: read_actor_id(entries)?,
    })
}

/// Maps a decoder error to a reject code (ADR-0012). No wildcard arm: a new `DomainError`
/// variant must break compilation here and force a decision.
fn map_decode_error(error: DomainError) -> RejectCode {
    match error {
        DomainError::MalformedCbor
        | DomainError::DuplicateMapKey
        | DomainError::CborLengthOverflow => RejectCode::Malformed,
        // Unreachable from `decode_deterministic`: its only call into the encoder wraps every
        // error as `MalformedCbor` (cbor.rs). Mapped to MALFORMED per ADR-0012 option B+.
        DomainError::InvalidLength { .. }
        | DomainError::InvalidSchemaVersion
        | DomainError::InvalidPublicKey
        | DomainError::BadSignature
        | DomainError::DuplicateTypeRegistration
        | DomainError::EmptySchemaVersions
        | DomainError::EmptyEventType
        | DomainError::ReservedEventType
        // Vault errors (ADR-0054) never come from the decoder either.
        | DomainError::VaultLocked
        | DomainError::InvalidIdleTimeout
        | DomainError::PinWipeRequired
        // Store errors (ADR-0059) never come from the decoder either.
        | DomainError::PinStoreUnavailable
        // KDF errors (ADR-0062) never come from the decoder either.
        | DomainError::InvalidKdfParams
        | DomainError::KdfFailed
        | DomainError::InvalidVaultBlob
        | DomainError::DeviceSecretUnavailable
        | DomainError::EntropyUnavailable
        | DomainError::VaultSealFailed
        | DomainError::VaultWipeFailed
        | DomainError::VaultAlreadyProvisioned => RejectCode::Malformed,
        // Local chain errors (Irisan 4E-2) never come from the decoder either.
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
        | DomainError::LinuxFallbackReasonRequired
        | DomainError::InconsistentProtectionReport
        | DomainError::InvalidPosPayload => RejectCode::Malformed,
    }
}

/// admit() check #2 from raw payload bytes, keeping the decoded tree for later checks
/// (#10, #13) so the payload is decoded once (ADR-0026). Every failure is MALFORMED.
pub fn decode_payload(bytes: &[u8]) -> Result<(CborValue<'_>, PayloadView<'_>), RejectCode> {
    if bytes.len() > MAX_EVENT_PAYLOAD_BYTES {
        return Err(RejectCode::Malformed);
    }
    let root = decode_deterministic(bytes).map_err(map_decode_error)?;
    let view = check_required_keys(&root)?;
    Ok((root, view))
}

/// admit() check #2 from raw payload bytes: decode, then check shape. Every failure is MALFORMED.
pub fn check_payload_bytes(bytes: &[u8]) -> Result<PayloadView<'_>, RejectCode> {
    decode_payload(bytes).map(|(_, view)| view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::encode;

    fn make_payload_with_note_len(note_len: usize) -> Result<Vec<u8>, DomainError> {
        let actor = [0x11u8; 16];
        let note = vec![0x41u8; note_len];
        let root = CborValue::Map(vec![
            (KEY_SCHEMA, CborValue::Uint(1)),
            (KEY_TYPE, CborValue::Text("sale")),
            (
                KEY_BODY,
                CborValue::Map(vec![
                    (KEY_ACTOR_ID, CborValue::Bytes(&actor)),
                    ("note", CborValue::Bytes(&note)),
                ]),
            ),
        ]);
        encode(&root)
    }

    #[test]
    fn payload_size_boundary_65536_ok_65537_malformed() -> Result<(), DomainError> {
        let probe_len = 65_000;
        let probe = make_payload_with_note_len(probe_len)?;
        let overhead = probe.len() - probe_len;

        let exact = make_payload_with_note_len(MAX_EVENT_PAYLOAD_BYTES - overhead)?;
        assert_eq!(exact.len(), MAX_EVENT_PAYLOAD_BYTES);
        assert!(decode_payload(&exact).is_ok());

        let over = make_payload_with_note_len(MAX_EVENT_PAYLOAD_BYTES - overhead + 1)?;
        assert_eq!(over.len(), MAX_EVENT_PAYLOAD_BYTES + 1);
        assert_eq!(decode_payload(&over), Err(RejectCode::Malformed));
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(14)]
    fn kani_payload_decode_bounded_no_panic() {
        let buf: [u8; 10] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let _ = decode_payload(buf.get(..len).unwrap_or(&[]));
    }

    #[kani::proof]
    fn kani_payload_oversize_rejected_before_decode() {
        let oversize = [0u8; MAX_EVENT_PAYLOAD_BYTES + 1];
        kani::assert(
            decode_payload(&oversize) == Err(RejectCode::Malformed),
            "payload > 65536 rejected immediately",
        );
    }
}
