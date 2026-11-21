//! Reader for the fixed part of the device preimage (SAD 4.2).
//!
//! Layout: device_id (16) || event_id (16) || device_prev_hash (32) || occurred_at (8) || payload.
//! Pure: no SQL, no network, no clock. The payload is never read here.
//!
//! This reader only reports what the preimage says. Comparing `device_prev_hash` with the stored
//! head and `event_id` with the caller's id is the caller's job (Irisan 4E-2c).

use crate::constants::{DEVICE_PREIMAGE_FIXED_LEN, HASH_LEN, UUID_LEN};
use crate::error::DomainError;
use crate::ids::{EventId, Hash32};

/// `event_id` starts right after `device_id` (SAD 4.2).
const EVENT_ID_OFFSET: usize = UUID_LEN;
/// `device_prev_hash` starts right after `event_id` (SAD 4.2).
const DEVICE_PREV_HASH_OFFSET: usize = EVENT_ID_OFFSET + UUID_LEN;

const _: () = assert!(DEVICE_PREV_HASH_OFFSET + HASH_LEN + 8 == DEVICE_PREIMAGE_FIXED_LEN);

/// The two fields of a device preimage that the local chain check needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePreimageHeader {
    pub event_id: EventId,
    pub device_prev_hash: Hash32,
}

fn field<const N: usize>(preimage: &[u8], start: usize) -> Result<[u8; N], DomainError> {
    let too_short = || DomainError::InvalidLength {
        field: "device_preimage",
        expected: DEVICE_PREIMAGE_FIXED_LEN,
        actual: preimage.len(),
    };
    let end = start.checked_add(N).ok_or_else(too_short)?;
    preimage
        .get(start..end)
        .and_then(|slice| <[u8; N]>::try_from(slice).ok())
        .ok_or_else(too_short)
}

/// Reads `event_id` and `device_prev_hash`. A preimage shorter than the fixed part is refused
/// with `InvalidLength`, even when the two fields would fit (the whole fixed part must exist).
pub fn parse_device_preimage_header(preimage: &[u8]) -> Result<DevicePreimageHeader, DomainError> {
    if preimage.len() < DEVICE_PREIMAGE_FIXED_LEN {
        return Err(DomainError::InvalidLength {
            field: "device_preimage",
            expected: DEVICE_PREIMAGE_FIXED_LEN,
            actual: preimage.len(),
        });
    }
    Ok(DevicePreimageHeader {
        event_id: EventId::from_bytes(field::<UUID_LEN>(preimage, EVENT_ID_OFFSET)?),
        device_prev_hash: Hash32::from_bytes(field::<HASH_LEN>(preimage, DEVICE_PREV_HASH_OFFSET)?),
    })
}
