//! admit() check #8, device chain continuity (SAD 4.2, 4.6, section 5; ADR-0017).
//!
//! Pure comparison: the caller supplies the device head (SAD 4.6). The head is 32 zero bytes
//! for a device with no accepted event, otherwise the K14 value of its last accepted event.
//! `admit()` does not compute the head itself.

use crate::decision::RejectCode;
use crate::ids::Hash32;

/// admit() check #8. The `device_prev_hash` of the envelope must equal the device head.
/// Any difference is `DEVICE_CHAIN_GAP`. Recovery after a rejected event is not decided
/// by the SAD yet (ADR-0004, ADR-0017).
pub fn check_device_chain(
    device_prev_hash: &Hash32,
    device_head: &Hash32,
) -> Result<(), RejectCode> {
    if device_prev_hash == device_head {
        Ok(())
    } else {
        Err(RejectCode::DeviceChainGap)
    }
}
