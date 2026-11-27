//! Sealed owner quarantine release command preimage and strict Ed25519 verification
//! (ADR-0111 A4.3).
//!
//! Preimage:
//! `"ATAGO_QUARANTINE_RELEASE_V1:" || deterministic_cbor({ schema: 1, tenant_id, release_id,
//! actor_id, issued_at, event_ids })`.

use crate::cbor::{encode_bytes_list, encode_bytes_slice, encode_preencoded_map, encode_uint};
use crate::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, KEY_ACTOR_ID, KEY_EVENT_IDS, KEY_ISSUED_AT,
    KEY_RELEASE_ID, KEY_SCHEMA, KEY_TENANT_ID, QUARANTINE_RELEASE_PREFIX,
    QUARANTINE_RELEASE_SCHEMA_VERSION, UUID_LEN,
};
use crate::error::DomainError;
use crate::ids::{ActorId, EventId};
use crate::signature::verify_ed25519;

/// Signed owner command to release one or more quarantined events into the ledger (ADR-0111).
#[derive(Debug, Clone, Copy)]
pub struct QuarantineReleaseCommand<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub release_id: &'a [u8; UUID_LEN],
    pub actor_id: &'a ActorId,
    pub issued_at_micros: i64,
    pub event_ids: &'a [EventId],
}

/// Builds the domain-separated deterministic CBOR preimage for a release command (ADR-0111 A4.3).
pub fn quarantine_release_preimage(
    cmd: &QuarantineReleaseCommand<'_>,
) -> Result<Vec<u8>, DomainError> {
    if cmd.event_ids.is_empty() {
        return Err(DomainError::EmptyReleaseEventList);
    }
    let issued_at =
        u64::try_from(cmd.issued_at_micros).map_err(|_| DomainError::InvalidTimestamp)?;
    let id_slices: Vec<&[u8]> = cmd
        .event_ids
        .iter()
        .map(|id| id.as_bytes().as_slice())
        .collect();
    let entries = vec![
        (KEY_SCHEMA, encode_uint(QUARANTINE_RELEASE_SCHEMA_VERSION)),
        (KEY_TENANT_ID, encode_bytes_slice(cmd.tenant_id)?),
        (KEY_RELEASE_ID, encode_bytes_slice(cmd.release_id)?),
        (KEY_ACTOR_ID, encode_bytes_slice(cmd.actor_id.as_bytes())?),
        (KEY_ISSUED_AT, encode_uint(issued_at)),
        (KEY_EVENT_IDS, encode_bytes_list(&id_slices)?),
    ];
    let cbor = encode_preencoded_map(entries)?;
    let mut out = Vec::with_capacity(QUARANTINE_RELEASE_PREFIX.len() + cbor.len());
    out.extend_from_slice(QUARANTINE_RELEASE_PREFIX);
    out.extend_from_slice(&cbor);
    Ok(out)
}

/// Verifies the strict Ed25519 signature over the release command preimage (ADR-0008, ADR-0111).
pub fn verify_quarantine_release_signature(
    cmd: &QuarantineReleaseCommand<'_>,
    actor_pub: &[u8; ED25519_PUBKEY_LEN],
    signature: &[u8; ED25519_SIG_LEN],
) -> Result<(), DomainError> {
    let message = quarantine_release_preimage(cmd)?;
    verify_ed25519(actor_pub, &message, signature)
}
