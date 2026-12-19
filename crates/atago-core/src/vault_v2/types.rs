//! Core value types for `vault_v2` (no raw secrets exposed in `Debug`).

use crate::argon2id::KdfParams;
use crate::constants::{UUID_LEN, VAULT_NONCE_LEN, VAULT_SALT_LEN};
use crate::vault_v2::consts::{
    ROLE_CLASS_CASHIER, ROLE_CLASS_OWNER, SLOT_STATUS_ACTIVE, SLOT_STATUS_REVOKED,
};
use crate::vault_v2::error::VaultV2Error;

/// Raw 16-byte tenant identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TenantId(pub [u8; UUID_LEN]);

/// Raw 16-byte device identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceId(pub [u8; UUID_LEN]);

/// Raw 16-byte actor identifier (never reused once revoked).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ActorId(pub [u8; UUID_LEN]);

/// Role class stored in each `KeySlot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleClass {
    Cashier,
    Owner,
}

impl RoleClass {
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Cashier => ROLE_CLASS_CASHIER,
            Self::Owner => ROLE_CLASS_OWNER,
        }
    }

    pub fn from_wire(value: u8) -> Result<Self, VaultV2Error> {
        match value {
            ROLE_CLASS_CASHIER => Ok(Self::Cashier),
            ROLE_CLASS_OWNER => Ok(Self::Owner),
            _ => Err(VaultV2Error::InvalidKeyring),
        }
    }
}

/// Lifecycle status of a `KeySlot` (Revoked slots cannot be reactivated).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotStatus {
    Active,
    Revoked,
}

impl SlotStatus {
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Active => SLOT_STATUS_ACTIVE,
            Self::Revoked => SLOT_STATUS_REVOKED,
        }
    }

    pub fn from_wire(value: u8) -> Result<Self, VaultV2Error> {
        match value {
            SLOT_STATUS_ACTIVE => Ok(Self::Active),
            SLOT_STATUS_REVOKED => Ok(Self::Revoked),
            _ => Err(VaultV2Error::InvalidKeyring),
        }
    }
}

/// One actor key slot inside `VaultKeyringV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySlot {
    pub actor_id: ActorId,
    pub role: RoleClass,
    pub status: SlotStatus,
    pub salt: [u8; VAULT_SALT_LEN],
    pub kdf_params: KdfParams,
    pub nonce: [u8; VAULT_NONCE_LEN],
    pub wrapped_bundle: Vec<u8>,
}

/// In-memory representation of `vault_keyring_v2.bin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeyringV2 {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub generation: u64,
    pub slots: Vec<KeySlot>,
}

/// Persistent monotonic backoff timer (33 bytes on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackoffTimer {
    pub backoff_ms: u64,
    pub lock_started_mono_ms: u64,
    pub last_seen_mono_ms: u64,
    pub server_flag: u8,
    pub lock_started_server_us: i64,
}

/// Result of evaluating a `BackoffTimer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerEval {
    Unlocked,
    Locked { remaining_ms: u64 },
    RebootReset { remaining_ms: u64 },
}

/// Per-actor PIN failure tracking entry in `pin_state.bin` v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorPinState {
    pub actor_id: ActorId,
    pub failed_count: u16,
    pub actor_timer: BackoffTimer,
}

/// In-memory representation of `pin_state.bin` v2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinStateV2 {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub device_failed_count: u16,
    pub device_timer: BackoffTimer,
    pub owner_pin_change_timer: BackoffTimer,
    pub actors: Vec<ActorPinState>,
}

impl PinStateV2 {
    pub fn new_empty(tenant_id: TenantId, device_id: DeviceId) -> Self {
        Self {
            tenant_id,
            device_id,
            device_failed_count: 0,
            device_timer: BackoffTimer::default(),
            owner_pin_change_timer: BackoffTimer::default(),
            actors: Vec::new(),
        }
    }
}

/// Outcome of decoding raw `pin_state.bin` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadedPinState {
    Valid(PinStateV2),
    LegacyV1,
    UnsupportedVersion,
    Corrupt,
}

/// Non-error outcomes returned by `DeviceSecretDestroyPort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestroyOutcome {
    Destroyed,
    AlreadyAbsent,
    Unsupported,
}

/// Summary of an idempotent wipe sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WipeOutcome {
    pub destroy_outcome: DestroyOutcome,
}

/// Result of `PinGate::unlock_into`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinGateOutcome {
    Unlocked { len: usize },
    WrongPin { backoff_ms: u64 },
    Locked { remaining_ms: u64 },
    Wiped(WipeOutcome),
    NotEnrolled,
}
