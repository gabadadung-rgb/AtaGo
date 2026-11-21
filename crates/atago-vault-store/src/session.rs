//! Disk-backed vault session combining `FilePinStateStore` and `VaultSession` (ADR-0066).
//!
//! Responsibilities:
//! - Reads `vault_dek.blob` from disk only after checking that the session is not already in the
//!   permanent wipe state (so pre-flight failures never spend a PIN attempt, ADR-0065).
//! - Automatically runs `reconcile_wipe` on `vault_dek.blob` whenever `WipeRequired` or
//!   `PinWipeRequired` occurs, keeping `pin_state.bin` (`failures = 5`) intact so the permanent
//!   lock survives a restart.
//! - Enforces error precedence: if wiping the blob fails after `PinWipeRequired`,
//!   `Err(DomainError::VaultWipeFailed)` wins (fail closed).

use atago_core::constants::VAULT_DEK_LEN;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ports::DeviceSecretPort;
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_unlock::VaultSession;

use crate::io::StoreIo;
use crate::state_store::FilePinStateStore;

/// Durable vault orchestrator over `pin_state.bin` and `vault_dek.blob`.
#[derive(Debug)]
pub struct DiskVault<I: StoreIo> {
    store: FilePinStateStore<I>,
    session: VaultSession<FilePinStateStore<I>>,
}

impl<I: StoreIo> DiskVault<I> {
    /// Opens a locked vault session backed by `store`. Performs no mutating disk I/O.
    pub fn open(store: FilePinStateStore<I>, timeout_secs: u64) -> Result<Self, DomainError> {
        let session = VaultSession::open(store.clone(), timeout_secs)?;
        Ok(Self { store, session })
    }

    /// Attempts to unlock the vault with `pin`. Automatically wipes `vault_dek.blob` when the
    /// failure limit is reached or already exceeded.
    pub fn unlock_with_pin<S: DeviceSecretPort>(
        &mut self,
        pin: &[u8],
        ctx: &VaultContext<'_>,
        secret_port: &S,
        now: MonotonicMicros,
    ) -> Result<SubmitPinOutcome, DomainError> {
        if self.session.is_wipe_required() {
            self.store.reconcile_blob_wipe()?;
            return Err(DomainError::PinWipeRequired);
        }
        let blob = self.store.read_dek_blob()?;
        let outcome = self
            .session
            .unlock_with_pin(blob.as_bytes(), pin, ctx, secret_port, now);
        self.handle_unlock_outcome(outcome)
    }

    fn handle_unlock_outcome(
        &self,
        outcome: Result<SubmitPinOutcome, DomainError>,
    ) -> Result<SubmitPinOutcome, DomainError> {
        match outcome {
            Ok(SubmitPinOutcome::WipeRequired) => {
                self.store.reconcile_blob_wipe()?;
                Ok(SubmitPinOutcome::WipeRequired)
            }
            Err(DomainError::PinWipeRequired) => {
                self.store.reconcile_blob_wipe()?;
                Err(DomainError::PinWipeRequired)
            }
            other => other,
        }
    }

    /// Runs `f` with the decrypted DEK while the vault is unlocked.
    pub fn with_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        self.session.with_dek(now, f)
    }

    /// Returns the effective lock state, dropping the DEK in RAM if locked.
    pub fn state(&mut self, now: MonotonicMicros) -> LockState {
        self.session.state(now)
    }

    /// Verifies that the vault is unlocked at `now`.
    pub fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.session.require_unlocked(now)
    }

    /// Records user activity on an open vault to extend the idle timer.
    pub fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.session.touch(now)
    }

    /// Locks the vault immediately on a shift change and drops the DEK from RAM.
    pub fn lock_on_shift_change(&mut self) {
        self.session.lock_on_shift_change();
    }

    /// True once five consecutive failed PIN attempts occurred or `pin_state.bin` is unreadable.
    pub fn is_wipe_required(&self) -> bool {
        self.session.is_wipe_required()
    }

    /// One-shot signal indicating the caller must wipe any derived actor key from RAM.
    #[must_use]
    pub fn take_key_wipe_request(&mut self) -> bool {
        self.session.take_key_wipe_request()
    }

    /// Explicitly reconciles deletion of `vault_dek.blob` on disk (idempotent).
    pub fn reconcile_wipe(&self) -> Result<(), DomainError> {
        self.store.reconcile_blob_wipe()
    }
}
