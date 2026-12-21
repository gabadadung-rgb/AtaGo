//! Pure platform/storage ports for `vault_v2` (zero OS/filesystem I/O in `atago-core`).

use crate::vault_v2::error::{ClockError, DestroyError, StoreError};
use crate::vault_v2::types::DestroyOutcome;
use crate::vault_v2::vault_recovery::RECOVERY_FILE_LEN;
use crate::vault_v2::wipe_state::WIPE_STATE_FILE_LEN;

/// Storage port for `vault_keyring_v2.bin`.
pub trait KeyringV2StorePort {
    fn load_bytes(&self) -> Result<Option<Vec<u8>>, StoreError>;
    fn persist_bytes(&mut self, bytes: &[u8]) -> Result<(), StoreError>;
    fn zero_and_delete(&mut self) -> Result<(), StoreError>;
}

/// Storage port for `pin_state.bin` v2 (never deleted during wipe).
pub trait PinStateStoreV2Port {
    fn load_bytes(&self) -> Result<Option<Vec<u8>>, StoreError>;
    fn persist_bytes(&mut self, bytes: &[u8]) -> Result<(), StoreError>;
}

/// Storage port for `vault_recovery.bin` (190 B, never deleted during wipe).
pub trait RecoveryStorePort {
    fn load_bytes(&self) -> Result<Option<[u8; RECOVERY_FILE_LEN]>, StoreError>;
    fn persist_bytes(&mut self, bytes: &[u8; RECOVERY_FILE_LEN]) -> Result<(), StoreError>;
    fn exists(&self) -> bool;
}

/// Storage port for `vault_wipe_state.bin` (71 B, never deleted during wipe).
pub trait WipeStateStorePort {
    fn load_bytes(&self) -> Result<Option<[u8; WIPE_STATE_FILE_LEN]>, StoreError>;
    fn persist_bytes(&mut self, bytes: &[u8; WIPE_STATE_FILE_LEN]) -> Result<(), StoreError>;
}

/// Destroys the device-bound secret during HighValue wipe reconciliation.
pub trait DeviceSecretDestroyPort {
    fn destroy_device_secret(&mut self) -> Result<DestroyOutcome, DestroyError>;
}

/// Monotonic clock that continues advancing during device suspend/sleep.
pub trait MonotonicClockPort {
    fn now_mono_ms(&self) -> Result<u64, ClockError>;
}

/// Optional TLS 1.3 anchored server timestamp in Unix microseconds.
pub trait AnchoredServerTimePort {
    fn anchored_server_now_micros(&self) -> Option<i64> {
        None
    }
}

/// Reports whether a recovery file (`vault_recovery.bin`, added in H4) is registered.
pub trait RecoveryRegistration {
    fn is_registered(&self) -> bool;
}

/// Marker used in H1-alpha where recovery registration is not yet available.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRecoveryRegistered;

impl RecoveryRegistration for NoRecoveryRegistered {
    fn is_registered(&self) -> bool {
        false
    }
}
