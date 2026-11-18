//! admit() check #14, device standing (SAD section 5 row 14, 8.1; ADR-0025).
//!
//! Pure. Runs after the cryptographic checks have passed: a REVOKED or STALE device with a
//! valid event is quarantined, while the same device with a broken signature is rejected by
//! #4 or #6 earlier (SAD section 9). The status is the one on the record the caller passes,
//! that is, the current status. The assembly of `admit()` maps `Quarantine` to
//! `Decision::Quarantine`; this module never builds a `Decision`.

use crate::device_record::{DeviceRecord, DeviceStatus};

/// Verdict of check #14.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStanding {
    Clear,
    Quarantine,
}

/// admit() check #14. Call after checks #1 to #13 have passed and check #7 accepted `record`.
// TODO(spec): status is the current one, not the one at `occurred_at` (ADR-0025).
pub fn check_device_status(record: &DeviceRecord) -> DeviceStanding {
    match record.status {
        DeviceStatus::Active => DeviceStanding::Clear,
        DeviceStatus::Stale | DeviceStatus::Revoked => DeviceStanding::Quarantine,
    }
}
