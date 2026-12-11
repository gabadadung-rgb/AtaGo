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
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    evaluate_device_protection_with_options, ProtectionAssessment, VaultPolicyOptions,
};
use atago_core::vault_unlock::{VaultSession, VaultSessionPort};

use crate::io::StoreIo;
use crate::state_store::FilePinStateStore;
use crate::vault_meta::VaultProtectionMeta;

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

    /// Reads and verifies the pre-login protection metadata (`vault_meta.bin`) for lock-screen UI.
    pub fn read_protection_meta(
        &self,
        ctx: &VaultContext<'_>,
    ) -> Result<VaultProtectionMeta, DomainError> {
        self.store.read_vault_meta(ctx)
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

    /// Policy-enforced unlock (ADR-0104): verifies `vault_meta.bin`, active device protection,
    /// and anti-downgrade KDF parity during pre-flight before spending any PIN attempt.
    pub fn unlock_with_policy<S: DeviceSecretPort, P: DeviceSecurityPort>(
        &mut self,
        pin: &[u8],
        ctx: &VaultContext<'_>,
        secret_port: &S,
        security_port: &P,
        now: MonotonicMicros,
    ) -> Result<(SubmitPinOutcome, ProtectionAssessment), DomainError> {
        self.unlock_with_options(
            pin,
            ctx,
            secret_port,
            security_port,
            VaultPolicyOptions::default(),
            now,
        )
    }

    /// Policy-enforced unlock under explicit tenant tier and Windows fallback audit options
    /// (`ADR-0116`), verifying `vault_meta.bin` parity before spending any PIN attempt.
    pub fn unlock_with_options<S: DeviceSecretPort, P: DeviceSecurityPort>(
        &mut self,
        pin: &[u8],
        ctx: &VaultContext<'_>,
        secret_port: &S,
        security_port: &P,
        options: VaultPolicyOptions,
        now: MonotonicMicros,
    ) -> Result<(SubmitPinOutcome, ProtectionAssessment), DomainError> {
        if self.session.is_wipe_required() {
            self.store.reconcile_blob_wipe()?;
            return Err(DomainError::PinWipeRequired);
        }
        let meta = self.store.read_vault_meta(ctx)?;
        let assessment = evaluate_device_protection_with_options(security_port, options)?;
        if meta.platform != assessment.platform
            || meta.level != assessment.level
            || meta.tier_policy != assessment.tier_policy
            || meta.windows_fallback_reason != assessment.windows_fallback_reason
            || meta.linux_fallback_reason != assessment.linux_fallback_reason
        {
            return Err(DomainError::ProtectionDowngradeRejected);
        }
        let blob = self.store.read_dek_blob()?;
        let outcome = self.session.unlock_with_options(
            blob.as_bytes(),
            pin,
            ctx,
            secret_port,
            security_port,
            options,
            now,
        );
        match outcome {
            Ok((submit_outcome, out_assessment)) => {
                let settled = self.handle_unlock_outcome(Ok(submit_outcome))?;
                Ok((settled, out_assessment))
            }
            Err(err) => {
                let settled = self.handle_unlock_outcome(Err(err))?;
                Ok((settled, assessment))
            }
        }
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

    /// Transfers the decrypted DEK out of `DiskVault` into an OS-locked key page (`ADR-0165`).
    pub fn take_dek_for_locked_page(
        &mut self,
        now: MonotonicMicros,
    ) -> Result<zeroize::Zeroizing<[u8; VAULT_DEK_LEN]>, DomainError> {
        self.session.take_dek_for_locked_page(now)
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

impl<I: StoreIo> VaultSessionPort for DiskVault<I> {
    fn with_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        DiskVault::with_dek(self, now, f)
    }

    fn state(&mut self, now: MonotonicMicros) -> LockState {
        DiskVault::state(self, now)
    }

    fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        DiskVault::require_unlocked(self, now)
    }

    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        DiskVault::touch(self, now)
    }

    fn lock_on_shift_change(&mut self) {
        DiskVault::lock_on_shift_change(self);
    }

    fn take_key_wipe_request(&mut self) -> bool {
        DiskVault::take_key_wipe_request(self)
    }
}
