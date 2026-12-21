//! Deterministic recovery mode resolver (`docs/rfc/vault-recovery-v1.md` §5.4)
//! and `RecoveryStorePort`-backed [`RecoveryRegistration`] adapter.

use crate::vault_policy::VaultTierPolicy;
use crate::vault_v2::ports::{RecoveryRegistration, RecoveryStorePort};
use crate::vault_v2::vault_recovery::inspect_recovery_header;
use crate::vault_v2::wipe_state::WipeState;

/// [`RecoveryRegistration`] backed by a [`RecoveryStorePort`].
pub struct StoreRecoveryRegistration<'a, R: RecoveryStorePort> {
    store: &'a R,
}

impl<'a, R: RecoveryStorePort> StoreRecoveryRegistration<'a, R> {
    pub const fn new(store: &'a R) -> Self {
        Self { store }
    }
}

impl<R: RecoveryStorePort> RecoveryRegistration for StoreRecoveryRegistration<'_, R> {
    fn is_registered(&self) -> bool {
        matches!(self.store.load_bytes(), Ok(Some(bytes)) if inspect_recovery_header(&bytes).is_ok())
    }
}

/// Verified status of `vault_wipe_state.bin` (`AGWS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipeStateStatus {
    Absent,
    Valid(WipeState),
    Corrupt,
}

/// Verified status of `vault_keyring_v2.bin` (`AGKR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringStatus {
    Absent,
    ValidOwnerActive,
    InvalidOrNoActiveOwner,
}

/// Inputs for the deterministic §5.4 recovery mode matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryModeInput {
    pub tier: VaultTierPolicy,
    pub device_secret_present: bool,
    pub wipe_state_status: WipeStateStatus,
    pub keyring_status: KeyringStatus,
    pub recovery_file_present: bool,
    pub vault_db_present: bool,
}

/// Fail-closed mode decision produced by [`resolve_recovery_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryModeDecision {
    Normal,
    ResetPinAndContinueAllowed,
    RecoveryDrainOnly,
    ReEnrollRequired,
    WipedLocked,
    NotProvisioned,
    HighValueRecoveryForbidden,
}

/// Resolves the allowed vault mode according to RFC `vault-recovery-v1` §5.4 (anti-downgrade).
pub fn resolve_recovery_mode(input: RecoveryModeInput) -> RecoveryModeDecision {
    if input.tier == VaultTierPolicy::HighValue && input.recovery_file_present {
        return RecoveryModeDecision::HighValueRecoveryForbidden;
    }
    if input.wipe_state_status == WipeStateStatus::Valid(WipeState::ReEnrollRequired) {
        return RecoveryModeDecision::ReEnrollRequired;
    }
    if !input.device_secret_present {
        return resolve_without_device_secret(input);
    }
    resolve_with_device_secret(input)
}

fn resolve_without_device_secret(input: RecoveryModeInput) -> RecoveryModeDecision {
    if input.recovery_file_present {
        RecoveryModeDecision::RecoveryDrainOnly
    } else if input.vault_db_present {
        RecoveryModeDecision::WipedLocked
    } else {
        RecoveryModeDecision::NotProvisioned
    }
}

fn resolve_with_device_secret(input: RecoveryModeInput) -> RecoveryModeDecision {
    match input.wipe_state_status {
        WipeStateStatus::Valid(WipeState::ReEnrollRequired) => {
            RecoveryModeDecision::ReEnrollRequired
        }
        WipeStateStatus::Valid(WipeState::RecoveryDrainOnly) | WipeStateStatus::Corrupt => {
            drain_or_locked(input.recovery_file_present)
        }
        WipeStateStatus::Absent | WipeStateStatus::Valid(WipeState::None) => {
            resolve_clean_wipe_state(input)
        }
    }
}

fn resolve_clean_wipe_state(input: RecoveryModeInput) -> RecoveryModeDecision {
    match input.keyring_status {
        KeyringStatus::ValidOwnerActive => {
            if input.recovery_file_present {
                RecoveryModeDecision::ResetPinAndContinueAllowed
            } else {
                RecoveryModeDecision::Normal
            }
        }
        KeyringStatus::Absent => {
            if input.recovery_file_present {
                RecoveryModeDecision::RecoveryDrainOnly
            } else if input.vault_db_present {
                RecoveryModeDecision::WipedLocked
            } else {
                RecoveryModeDecision::NotProvisioned
            }
        }
        KeyringStatus::InvalidOrNoActiveOwner => drain_or_locked(input.recovery_file_present),
    }
}

fn drain_or_locked(recovery_file_present: bool) -> RecoveryModeDecision {
    if recovery_file_present {
        RecoveryModeDecision::RecoveryDrainOnly
    } else {
        RecoveryModeDecision::WipedLocked
    }
}
