//! admit() check #7, device registered in the tenant (SAD section 5; ADR-0016).
//!
//! Pure function: the caller looks the device up. Status is not decided here: STALE and
//! REVOKED pass #7 and are handled by check #14 (QUARANTINE).

use crate::decision::RejectCode;
use crate::device_record::DeviceRecord;
use crate::ids::DeviceId;

/// admit() check #7. A missing record, or a record that belongs to another device,
/// is `UNKNOWN_DEVICE`. The second case is a guard against a caller passing the wrong record.
pub fn check_device_registered(
    device_id: &DeviceId,
    record: Option<&DeviceRecord>,
) -> Result<(), RejectCode> {
    match record {
        Some(found) if found.device_id == *device_id => Ok(()),
        _ => Err(RejectCode::UnknownDevice),
    }
}
