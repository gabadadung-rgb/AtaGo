//! Vault gate (ADR-0055): the PIN is the only way to open the vault.
//!
//! Owns an `IdleLock` and a `PinGuard`. `IdleLock::unlock` is `pub(crate)`, so outside this
//! crate the vault opens only through `submit_pin`. Pure: no I/O, no hidden clock.
//!
//! Limit: `PinAttempt::Correct` is sent by the caller. A type cannot verify a PIN. The value must
//! come straight from the real vault opening the DEK (Argon2id), not from a home-made comparison.
//! Wiping the DEK and the actor key is the caller's job (TODO(spec): vault proper, ADR-0055).
//!
//! The vault opens through the gate:
//!
//! ```
//! use atago_core::idle_lock::{LockState, MonotonicMicros};
//! use atago_core::vault_gate::{PinAttempt, SubmitPinOutcome, VaultGate};
//!
//! let mut gate = VaultGate::new(300)?;
//! let now = MonotonicMicros(0);
//! assert_eq!(gate.submit_pin(PinAttempt::Correct, now), Ok(SubmitPinOutcome::Unlocked));
//! assert_eq!(gate.state(now), LockState::Unlocked);
//! # Ok::<(), atago_core::error::DomainError>(())
//! ```
//!
//! Opening it without the gate does not compile (`unlock` is not public):
//!
//! ```compile_fail,E0624
//! use atago_core::idle_lock::{IdleLock, MonotonicMicros};
//!
//! let mut lock = IdleLock::new(300)?;
//! lock.unlock(MonotonicMicros(0));
//! # Ok::<(), atago_core::error::DomainError>(())
//! ```

use crate::error::DomainError;
use crate::idle_lock::{IdleLock, LockState, MonotonicMicros};
use crate::pin_guard::{PinGuard, PinOutcome};

/// One PIN entry, already judged by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinAttempt {
    Correct,
    Wrong,
}

/// Result of one PIN entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitPinOutcome {
    /// Correct PIN: the vault is open and the idle period restarted.
    Unlocked,
    /// Wrong PIN, but attempts remain. The lock state is unchanged.
    Rejected { remaining: u8 },
    /// The limit is reached: the wrapped DEK must be wiped and the vault is locked.
    WipeRequired,
}

/// Idle lock and PIN counter behind one door.
#[derive(Debug, Clone)]
pub struct VaultGate {
    idle: IdleLock,
    pin: PinGuard,
}

impl VaultGate {
    /// Starts locked. The timeout rules are those of `IdleLock::new` (ADR-0054 item 5).
    pub fn new(timeout_secs: u64) -> Result<Self, DomainError> {
        Ok(Self {
            idle: IdleLock::new(timeout_secs)?,
            pin: PinGuard::new(),
        })
    }

    /// The only way to open the vault. A wrong PIN never counts as activity. After the wipe
    /// state even a correct PIN is refused with `PinWipeRequired` (ADR-0054 item 8).
    pub fn submit_pin(
        &mut self,
        attempt: PinAttempt,
        now: MonotonicMicros,
    ) -> Result<SubmitPinOutcome, DomainError> {
        // Evaluate time first so an idle expiry that nobody checked yet is not missed (item 10).
        let _ = self.idle.state(now);
        match attempt {
            PinAttempt::Wrong => Ok(self.reject_pin()),
            PinAttempt::Correct => self.accept_pin(now),
        }
    }

    fn reject_pin(&mut self) -> SubmitPinOutcome {
        match self.pin.record_failure() {
            PinOutcome::Rejected { remaining } => SubmitPinOutcome::Rejected { remaining },
            PinOutcome::WipeRequired => {
                self.idle.force_lock();
                SubmitPinOutcome::WipeRequired
            }
        }
    }

    fn accept_pin(&mut self, now: MonotonicMicros) -> Result<SubmitPinOutcome, DomainError> {
        self.pin.record_success()?;
        self.idle.unlock(now);
        Ok(SubmitPinOutcome::Unlocked)
    }

    /// Effective lock state (see `IdleLock::state`).
    pub fn state(&mut self, now: MonotonicMicros) -> LockState {
        self.idle.state(now)
    }

    /// Gate for `record_*` (see `IdleLock::require_unlocked`).
    pub fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.idle.require_unlocked(now)
    }

    /// Records user activity on an open vault (see `IdleLock::touch`).
    pub fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.idle.touch(now)
    }

    /// Locks the vault on a shift change. Does not reset the PIN count (ADR-0054 item 8).
    pub fn lock_on_shift_change(&mut self) {
        self.idle.lock_on_shift_change();
    }

    /// True once five consecutive wrong PINs were entered. Final.
    pub fn is_wipe_required(&self) -> bool {
        self.pin.is_wipe_required()
    }

    /// True once per open -> locked transition (idle, backwards clock, shift change, PIN limit):
    /// the open DEK and the actor key must now be wiped from RAM. Not the same signal as
    /// `PinOutcome::WipeRequired`, which concerns the stored wrapped DEK (ADR-0055 item 8).
    /// Idle is only noticed when a method of the gate is called (TODO(spec): the real vault must
    /// call `state(now)` periodically). Opening again does not clear a pending signal
    /// (TODO(spec): blocking the open until the signal is taken would be a new rule).
    #[must_use]
    pub fn take_key_wipe_request(&mut self) -> bool {
        self.idle.take_key_wipe_request()
    }
}
