//! Device registry record as seen by `admit()` (SAD section 5 inputs, section 8.1).
//!
//! Only what check #7 needs. The public keys and the lease belong to the assembly of
//! `admit()`, and STALE is set by a job outside `admit()` (SAD 8.1).

use crate::ids::DeviceId;

/// Device lifecycle status (SAD 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    Active,
    Stale,
    Revoked,
}

/// A device registered in the tenant, looked up by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: DeviceId,
    pub status: DeviceStatus,
}
