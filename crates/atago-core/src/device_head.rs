//! Device chain head (ADR-0004): device_prev_hash of event N+1
//! = BLAKE3("ATAGO_DEVICE_HEAD_V1:" || signed device preimage of event N).
//! Signatures are never part of the head.

use crate::constants::{DEVICE_HEAD_PREFIX, DEVICE_PREIMAGE_FIXED_LEN};
use crate::error::DomainError;
use crate::ids::Hash32;

// TODO(spec): device recovery after one event is REJECTed (ADR-0004, open).
// TODO(spec): meaning of "already accepted" (inbox vs ledger) is decided with admit()/schema.

/// Computes the head that the next event of the same device must carry as `device_prev_hash`.
/// Never call this for the genesis event: use `GENESIS_DEVICE_HEAD`.
pub fn next_device_head(signed_preimage: &[u8]) -> Result<Hash32, DomainError> {
    if signed_preimage.len() < DEVICE_PREIMAGE_FIXED_LEN {
        return Err(DomainError::InvalidLength {
            field: "device_preimage",
            expected: DEVICE_PREIMAGE_FIXED_LEN,
            actual: signed_preimage.len(),
        });
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEVICE_HEAD_PREFIX);
    hasher.update(signed_preimage);
    Ok(Hash32::from_bytes(*hasher.finalize().as_bytes()))
}
