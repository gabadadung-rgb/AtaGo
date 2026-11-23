//! The two preimages that must never be swapped (SAD 4.2 and 4.3).

use crate::constants::{
    APPROVE_SIGNATURE_PREFIX, CHAIN_PREIMAGE_FIXED_LEN, DEVICE_PREIMAGE_FIXED_LEN,
};
use crate::ids::{DeviceId, EventId, Hash32};

// A negative occurred_at (before 1970) is not checked here. It is encoded as int64 big-endian
// two's complement. admit() check #9 rejects it as CLOCK_DRIFT (SAD section 5, ADR-0008, ADR-0018).

/// Device preimage (signed by device and actor):
/// device_id (16) || event_id (16) || device_prev_hash (32) || occurred_at (8) || payload.
pub fn device_preimage(
    device_id: &DeviceId,
    event_id: &EventId,
    device_prev_hash: &Hash32,
    occurred_at_micros: i64,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(DEVICE_PREIMAGE_FIXED_LEN + payload.len());
    out.extend_from_slice(device_id.as_bytes());
    out.extend_from_slice(event_id.as_bytes());
    out.extend_from_slice(device_prev_hash.as_bytes());
    out.extend_from_slice(&occurred_at_micros.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Chain preimage (input of BLAKE3):
/// prev_event_hash (32) || device_prev_hash (32) || event_id (16) || payload || occurred_at (8).
pub fn chain_preimage(
    prev_event_hash: &Hash32,
    device_prev_hash: &Hash32,
    event_id: &EventId,
    payload: &[u8],
    occurred_at_micros: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHAIN_PREIMAGE_FIXED_LEN + payload.len());
    out.extend_from_slice(prev_event_hash.as_bytes());
    out.extend_from_slice(device_prev_hash.as_bytes());
    out.extend_from_slice(event_id.as_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&occurred_at_micros.to_be_bytes());
    out
}

/// Approver signature preimage (SAD 4.8, ADR-0007):
/// UTF-8 "ATAGO_APPROVE_V1:" || device_preimage.
pub fn approve_preimage(device_preimage_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(APPROVE_SIGNATURE_PREFIX.len() + device_preimage_bytes.len());
    out.extend_from_slice(APPROVE_SIGNATURE_PREFIX);
    out.extend_from_slice(device_preimage_bytes);
    out
}
