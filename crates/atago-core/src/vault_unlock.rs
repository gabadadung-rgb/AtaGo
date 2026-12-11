//! Vault session: `open_vault` wired into `VaultGate::submit_pin` (ADR-0064; ADR-0063 item 4,
//! ADR-0059 items 4 and 6, ADR-0055 item 8). The session owns the opened DEK so that the gate
//! (and its `Debug`) never holds key material, and so the DEK follows the lock state.
//!
//! Mapping (K5, ADR-0063): `Opened` is a correct PIN and `WrongCredentials` is a wrong PIN.
//! Pre-flight (ADR-0065): blob parsing, KDF bounds and the device secret run before the gate, so
//! their errors never spend an attempt. Only `open_parsed` runs inside the gate verifier, after
//! the write-ahead, so an `Err` from it still spends one attempt (ADR-0059 item 6).
//!
//! Limits:
//! - The DEK is dropped when the gate is seen locked. Idle expiry is only seen when a method of
//!   the session is called with a clock reading (TODO(spec), same limit as `VaultGate`): the
//!   caller must poll `state(now)` or `touch(now)`.
//! - Dropping zeroizes through `Zeroizing`. That the bytes are gone from RAM is not provable here
//!   without `unsafe` or `miri` (ADR-0062).
//! - The wipe signal is passed on to the caller, never swallowed: the actor key must still be
//!   wiped by the caller (ADR-0055 item 8).

use core::fmt;

use zeroize::Zeroizing;

use crate::constants::{KDF_SECRET_LEN, VAULT_DEK_LEN};
use crate::error::DomainError;
use crate::idle_lock::{LockState, MonotonicMicros};
use crate::pin_attempt_store::PinAttemptStore;
use crate::ports::{DeviceSecretPort, DeviceSecurityPort};
use crate::vault_blob::{open_parsed, parse_vault_blob, OpenOutcome, ParsedBlob, VaultContext};
use crate::vault_gate::{PinAttempt, SubmitPinOutcome, VaultGate};
use crate::vault_policy::{
    evaluate_device_protection_with_options, verify_blob_kdf_matches_policy, ProtectionAssessment,
    VaultPolicyOptions,
};

type Dek = Zeroizing<[u8; VAULT_DEK_LEN]>;

/// A `VaultGate` plus the DEK that a correct PIN opened. Not `Clone`: one session per device.
pub struct VaultSession<S: PinAttemptStore> {
    gate: VaultGate<S>,
    dek: Option<Dek>,
}

impl<S: PinAttemptStore> fmt::Debug for VaultSession<S> {
    // Manual impl: the DEK must never be printed, and the store need not be `Debug`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dek = if self.dek.is_some() {
            "<redacted>"
        } else {
            "<none>"
        };
        f.debug_struct("VaultSession")
            .field("dek", &format_args!("{dek}"))
            .finish_non_exhaustive()
    }
}

impl<S: PinAttemptStore> Drop for VaultSession<S> {
    // `Zeroizing` already wipes on drop. This is explicit so the intent is visible and survives a
    // later change of the field type; it adds no wiping of its own.
    fn drop(&mut self) {
        if let Some(dek) = self.dek.take() {
            drop(dek);
        }
    }
}

/// A tag mismatch is a wrong PIN; the opened DEK goes to the slot, never through the verdict.
fn judge(outcome: OpenOutcome, slot: &mut Option<Dek>) -> PinAttempt {
    match outcome {
        OpenOutcome::Opened(dek) => {
            *slot = Some(dek);
            PinAttempt::Correct
        }
        OpenOutcome::WrongCredentials => PinAttempt::Wrong,
    }
}

impl<S: PinAttemptStore> VaultSession<S> {
    /// Starts locked, without a DEK. See `VaultGate::open` for the store and timeout rules.
    pub fn open(store: S, timeout_secs: u64) -> Result<Self, DomainError> {
        Ok(Self {
            gate: VaultGate::open(store, timeout_secs)?,
            dek: None,
        })
    }

    /// The only way to open the vault. Pre-flight first (see `preflight`), then the gate: the
    /// write-ahead `persist(next)` happens inside `submit_pin`, before the verifier runs. Errors
    /// from pre-flight spend no attempt; an `Err` from `open_parsed` does (ADR-0065).
    pub fn unlock_with_pin(
        &mut self,
        blob: &[u8],
        pin: &[u8],
        ctx: &VaultContext<'_>,
        secret_port: &impl DeviceSecretPort,
        now: MonotonicMicros,
    ) -> Result<SubmitPinOutcome, DomainError> {
        let (parsed, secret) = self.preflight(blob, secret_port, now)?;
        self.run_gate_with_parsed(parsed, pin, ctx, &secret, now)
    }

    /// Evaluates device protection and anti-downgrade policy during pre-flight (ADR-0104),
    /// then runs `submit_pin`. Platform or downgrade failures never spend a PIN attempt.
    pub fn unlock_with_policy(
        &mut self,
        blob: &[u8],
        pin: &[u8],
        ctx: &VaultContext<'_>,
        secret_port: &impl DeviceSecretPort,
        security_port: &impl DeviceSecurityPort,
        now: MonotonicMicros,
    ) -> Result<(SubmitPinOutcome, ProtectionAssessment), DomainError> {
        self.unlock_with_options(
            blob,
            pin,
            ctx,
            secret_port,
            security_port,
            VaultPolicyOptions::default(),
            now,
        )
    }

    /// Evaluates device protection, high-value tenant policy, and Windows fallback audit policy
    /// during pre-flight (ADR-0116) before spending any PIN attempt.
    #[allow(clippy::too_many_arguments)]
    pub fn unlock_with_options(
        &mut self,
        blob: &[u8],
        pin: &[u8],
        ctx: &VaultContext<'_>,
        secret_port: &impl DeviceSecretPort,
        security_port: &impl DeviceSecurityPort,
        options: VaultPolicyOptions,
        now: MonotonicMicros,
    ) -> Result<(SubmitPinOutcome, ProtectionAssessment), DomainError> {
        let (parsed, secret, assessment) =
            self.preflight_with_options(blob, secret_port, security_port, options, now)?;
        let outcome = self.run_gate_with_parsed(parsed, pin, ctx, &secret, now)?;
        Ok((outcome, assessment))
    }

    fn run_gate_with_parsed(
        &mut self,
        parsed: ParsedBlob,
        pin: &[u8],
        ctx: &VaultContext<'_>,
        secret: &Zeroizing<[u8; KDF_SECRET_LEN]>,
        now: MonotonicMicros,
    ) -> Result<SubmitPinOutcome, DomainError> {
        let mut opened: Option<Dek> = None;
        let result = self.gate.submit_pin(
            || open_parsed(parsed, pin, ctx, secret).map(|o| judge(o, &mut opened)),
            now,
        );
        self.settle(result, opened, now)
    }

    fn preflight_with_options(
        &mut self,
        blob: &[u8],
        secret_port: &impl DeviceSecretPort,
        security_port: &impl DeviceSecurityPort,
        options: VaultPolicyOptions,
        now: MonotonicMicros,
    ) -> Result<
        (
            ParsedBlob,
            Zeroizing<[u8; KDF_SECRET_LEN]>,
            ProtectionAssessment,
        ),
        DomainError,
    > {
        self.drop_dek_if_locked(now);
        if self.gate.is_wipe_required() {
            return Err(DomainError::PinWipeRequired);
        }
        let assessment = evaluate_device_protection_with_options(security_port, options)?;
        let parsed = parse_vault_blob(blob)?;
        verify_blob_kdf_matches_policy(parsed.params(), &assessment)?;
        let secret = secret_port.device_secret()?;
        Ok((parsed, secret, assessment))
    }

    /// Everything that runs before PIN material is used, in this order (ADR-0065 item 2):
    /// 1. drop an expired DEK, so a failing pre-flight cannot leave it in RAM;
    /// 2. refuse in the wipe state, before parsing and before the port is called;
    /// 3. parse the blob and check KDF bounds;
    /// 4. fetch the device secret, exactly once per unlock.
    ///
    /// A failed `persist(next)` later drops the returned secret unused (`Zeroizing`).
    fn preflight(
        &mut self,
        blob: &[u8],
        secret_port: &impl DeviceSecretPort,
        now: MonotonicMicros,
    ) -> Result<(ParsedBlob, Zeroizing<[u8; KDF_SECRET_LEN]>), DomainError> {
        self.drop_dek_if_locked(now);
        if self.gate.is_wipe_required() {
            return Err(DomainError::PinWipeRequired);
        }
        let parsed = parse_vault_blob(blob)?;
        let secret = secret_port.device_secret()?;
        Ok((parsed, secret))
    }

    /// Keeps the DEK only when the gate agrees the vault is open.
    fn settle(
        &mut self,
        result: Result<SubmitPinOutcome, DomainError>,
        opened: Option<Dek>,
        now: MonotonicMicros,
    ) -> Result<SubmitPinOutcome, DomainError> {
        let outcome = match (result, opened) {
            (Ok(SubmitPinOutcome::Unlocked), Some(dek)) => {
                self.dek = Some(dek);
                Ok(SubmitPinOutcome::Unlocked)
            }
            // Unreachable by construction (`Correct` only comes from `Opened`). Fail closed
            // rather than leave an open gate without a key. The wipe signal that the lock raises
            // is left for the caller.
            (Ok(SubmitPinOutcome::Unlocked), None) => {
                self.gate.lock_on_shift_change();
                Err(DomainError::VaultLocked)
            }
            // Not unlocked: a DEK opened by the verifier (persist of the reset failed) must go.
            (other, leftover) => {
                drop(leftover);
                other
            }
        };
        self.drop_dek_if_locked(now);
        outcome
    }

    /// Uses `state(now)` on purpose: it is idempotent and leaves the one-shot wipe signal alone.
    /// `take_key_wipe_request` here would swallow the caller's signal (ADR-0055 item 9).
    fn drop_dek_if_locked(&mut self, now: MonotonicMicros) {
        if self.gate.state(now) == LockState::Locked {
            self.dek = None;
        }
    }

    /// Runs `f` with the DEK while the vault is open. Do not copy the bytes out: use them inside
    /// the closure. Does not count as activity (see `VaultGate::require_unlocked`).
    pub fn with_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        if let Err(error) = self.gate.require_unlocked(now) {
            self.dek = None;
            return Err(error);
        }
        // An open gate without a DEK cannot be built through this API; fail closed anyway.
        let dek: &[u8; VAULT_DEK_LEN] = self.dek.as_deref().ok_or(DomainError::VaultLocked)?;
        Ok(f(dek))
    }

    /// Moves the decrypted DEK out of `VaultSession` for storage inside an OS-locked key page
    /// (`ADR-0165`), leaving zero unlocked DEK copies in `VaultSession` while retaining idle-lock
    /// and wipe tracking on the inner gate.
    pub fn take_dek_for_locked_page(&mut self, now: MonotonicMicros) -> Result<Dek, DomainError> {
        if let Err(error) = self.gate.require_unlocked(now) {
            self.dek = None;
            return Err(error);
        }
        self.dek.take().ok_or(DomainError::VaultLocked)
    }

    /// Effective lock state. Drops the DEK when the vault is found locked.
    pub fn state(&mut self, now: MonotonicMicros) -> LockState {
        self.drop_dek_if_locked(now);
        self.gate.state(now)
    }

    /// Gate for `record_*`. Drops the DEK when the vault is found locked.
    pub fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        let result = self.gate.require_unlocked(now);
        self.drop_dek_if_locked(now);
        result
    }

    /// Records activity on an open vault. Drops the DEK when the vault is found locked.
    pub fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        let result = self.gate.touch(now);
        self.drop_dek_if_locked(now);
        result
    }

    /// Locks the vault on a shift change and drops the DEK at once. Does not reset the PIN count.
    pub fn lock_on_shift_change(&mut self) {
        self.gate.lock_on_shift_change();
        self.dek = None;
    }

    /// True once the PIN limit is reached or the stored count was unusable. Final.
    pub fn is_wipe_required(&self) -> bool {
        self.gate.is_wipe_required()
    }

    /// Passes the gate's one-shot signal to the caller, who must wipe the actor key. A pending
    /// signal can be stale if the vault was reopened since (`IdleLock::unlock` does not clear it,
    /// TODO(spec) upstream). Then the fresh DEK is dropped and the gate re-locked: the cashier
    /// enters the PIN once more. Fail closed; an open gate without a DEK would be worse.
    #[must_use]
    pub fn take_key_wipe_request(&mut self) -> bool {
        let signal = self.gate.take_key_wipe_request();
        if signal {
            self.dek = None;
            self.gate.lock_on_shift_change();
            // Consume the signal we may have raised ourselves through lock_on_shift_change.
            // If last_activity is already None this is a no-op.
            let _ = self.gate.take_key_wipe_request();
        }
        signal
    }

    /// Test aid, not a stable API: whether a DEK is currently held.
    #[doc(hidden)]
    pub fn has_dek(&self) -> bool {
        self.dek.is_some()
    }
}

/// Session interface implemented by `VaultSession` and durable wrappers such as `DiskVault`.
pub trait VaultSessionPort {
    fn with_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError>;
    fn state(&mut self, now: MonotonicMicros) -> LockState;
    fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError>;
    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError>;
    fn lock_on_shift_change(&mut self);
    fn take_key_wipe_request(&mut self) -> bool;
}

impl<S: PinAttemptStore> VaultSessionPort for VaultSession<S> {
    fn with_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        VaultSession::with_dek(self, now, f)
    }

    fn state(&mut self, now: MonotonicMicros) -> LockState {
        VaultSession::state(self, now)
    }

    fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        VaultSession::require_unlocked(self, now)
    }

    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        VaultSession::touch(self, now)
    }

    fn lock_on_shift_change(&mut self) {
        VaultSession::lock_on_shift_change(self);
    }

    fn take_key_wipe_request(&mut self) -> bool {
        VaultSession::take_key_wipe_request(self)
    }
}
