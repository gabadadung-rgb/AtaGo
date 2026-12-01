//! Device registry record as seen by `admit()` (SAD section 5 inputs, section 8.1).
//!
//! What the checks need: identity, status and the two device public keys (Ed25519 for #4,
//! ML-DSA-65 for #5; ADR-0027, ADR-0036). The lease is outside `admit()`: STALE is set by a
//! job (SAD 8.1).

use crate::constants::{ED25519_PUBKEY_LEN, MLDSA65_PUBKEY_LEN};
use crate::ids::DeviceId;

/// Device lifecycle status (SAD 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    Active,
    Stale,
    Revoked,
}

/// Terminal operational class (SAD 6.2, 8.1; ADR-0122, ADR-0128).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceKind {
    #[default]
    OfflineVault,
    WebVirtualTerminal,
}

impl DeviceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfflineVault => "OFFLINE_VAULT",
            Self::WebVirtualTerminal => "WEB_VIRTUAL_TERMINAL",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "OFFLINE_VAULT" => Some(Self::OfflineVault),
            "WEB_VIRTUAL_TERMINAL" => Some(Self::WebVirtualTerminal),
            _ => None,
        }
    }
}

/// A device registered in the tenant, looked up by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: DeviceId,
    pub status: DeviceStatus,
    /// Device Ed25519 public key, read from the registry record (ADR-0027 item 1).
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    /// Device ML-DSA-65 public key (ADR-0035 item 3). Read by check #5 under `Production` only.
    pub mldsa65_pub: [u8; MLDSA65_PUBKEY_LEN],
}
