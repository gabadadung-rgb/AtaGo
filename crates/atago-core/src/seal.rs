//! Process seal preimage (SAD 4.4; ADR-0005, ADR-0073, ADR-0075).
//!
//! The seal is an Ed25519 signature over this preimage, made by the server seal key (KMS or HSM
//! in production). `atago.apply_admitted()` rebuilds the same bytes in SQL and verifies the
//! signature, so the worker must sign exactly these bytes. Pure: no signing, no key, no SQL and
//! no clock. Vektor Emas 006 pins the bytes.

use crate::constants::{
    ADMIT_SEAL_LABEL_END, ADMIT_SEAL_PREFIX, SEAL_PREIMAGE_FIXED_LEN, UUID_LEN,
};
use crate::decision::Decision;
use crate::ids::{DeviceId, EventId, Hash32};

/// Builds the bytes that the seal signs:
/// `"ATAGO_ADMIT_SEAL_V1:" || decision || ":" || tenant_id (16) || device_id (16) ||
/// event_id (16) || prev_event_hash (32) || event_hash (32)`.
///
/// Returns `None` for `Decision::Reject`: REJECT is never sealed (SAD 4.4).
///
/// The SAD allows "32 or 32 zero" for both hashes (SAD 4.4). For `PENDING_CAUSAL` and
/// `QUARANTINE` nothing joins the chain, so the caller passes `Hash32::ZERO` for both. This
/// function does not decide that: it writes the hashes it is given.
pub fn seal_preimage(
    decision: Decision,
    tenant_id: &[u8; UUID_LEN],
    device_id: &DeviceId,
    event_id: &EventId,
    prev_event_hash: &Hash32,
    event_hash: &Hash32,
) -> Option<Vec<u8>> {
    let label = decision.seal_label()?;
    let mut out = Vec::with_capacity(SEAL_PREIMAGE_FIXED_LEN + label.len());
    out.extend_from_slice(ADMIT_SEAL_PREFIX);
    out.extend_from_slice(label.as_bytes());
    out.push(ADMIT_SEAL_LABEL_END);
    out.extend_from_slice(tenant_id);
    out.extend_from_slice(device_id.as_bytes());
    out.extend_from_slice(event_id.as_bytes());
    out.extend_from_slice(prev_event_hash.as_bytes());
    out.extend_from_slice(event_hash.as_bytes());
    Some(out)
}
