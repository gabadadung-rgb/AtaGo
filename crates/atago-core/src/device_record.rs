//! Device registry record as seen by `admit()` (SAD section 5 inputs, section 8.1).
//!
//! What checks #7 and #4 need: identity, status and the device Ed25519 public key (ADR-0027).
//! The ML-DSA-65 key comes with check #5, and the lease is outside `admit()`: STALE is set by
//! a job (SAD 8.1).

use crate::constants::ED25519_PUBKEY_LEN;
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
    /// Device Ed25519 public key, read from the registry record (ADR-0027 item 1).
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
}
