//! Vault gate: the PIN is the only way to open the vault (ADR-0055 items 1 to 7). The PIN attempt
//! counter is written ahead of every verification and survives a restart (ADR-0059).
//! No hidden clock: the clock is an argument. The only I/O is the injected `PinAttemptStore`.
//! Locking on idle and shift change is covered by `vault_idle_lock.rs`; the PIN counter alone by
//! `vault_pin_guard.rs`; persistence by `vault_pin_persistence.rs`.
//!
//! Limit: the verdict comes from the `verify` closure given by the caller. A type cannot verify a
//! PIN. The closure must open the real DEK (Argon2id), not compare strings by hand.
//! TODO(spec): a verifier that opened the DEK in RAM and then lost the race (persist of the reset
//! failed, or an error is returned) leaves that key with the caller. Every `Err` from
//! `submit_pin` obliges the caller to zeroize what the verifier opened (Step 4 item 2).
//! Wiping the DEK and the actor key is the caller's job (TODO(spec): vault proper, ADR-0055).
//!
//! The vault opens through the gate (the store below is a non-durable demo, never for production):
//!
//! ```
//! use atago_core::error::DomainError;
//! use atago_core::idle_lock::{LockState, MonotonicMicros};
//! use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
//! use atago_core::vault_gate::{PinAttempt, SubmitPinOutcome, VaultGate};
//!
//! struct Memory(StoredPinState);
//!
//! impl PinAttemptStore for Memory {
//!     fn load(&self) -> Result<StoredPinState, DomainError> {
//!         Ok(self.0)
//!     }
//!     fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
//!         self.0 = StoredPinState::Provisioned { failures };
//!         Ok(())
//!     }
//! }
//!
//! let mut gate = VaultGate::open(Memory(StoredPinState::NotProvisioned), 300)?;
//! let now = MonotonicMicros(0);
//! assert_eq!(
//!     gate.submit_pin(|| Ok(PinAttempt::Correct), now),
//!     Ok(SubmitPinOutcome::Unlocked)
//! );
//! assert_eq!(gate.state(now), LockState::Unlocked);
//! # Ok::<(), DomainError>(())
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

use crate::constants::MAX_PIN_ATTEMPTS;
use crate::error::DomainError;
use crate::idle_lock::{IdleLock, LockState, MonotonicMicros};
use crate::pin_attempt_store::{PinAttemptStore, StoredPinState};
use crate::pin_guard::{PinGuard, PinOutcome};

/// One PIN entry, already judged by the verifier.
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

/// Idle lock, PIN counter, and its durable store behind one door. One gate per device: two gates
/// on one store are not protected (TODO(spec), ADR-0059). Not `Clone` for that reason.
#[derive(Debug)]
pub struct VaultGate<S: PinAttemptStore> {
    idle: IdleLock,
    pin: PinGuard,
    store: S,
}

impl<S: PinAttemptStore> VaultGate<S> {
    /// Starts locked and loads the count. A load error fails the open without a wipe; an
    /// unreadable count means the limit is reached (ADR-0059). No constructor without a store.
    pub fn open(store: S, timeout_secs: u64) -> Result<Self, DomainError> {
        let idle = IdleLock::new(timeout_secs)?;
        let pin = match store.load()? {
            StoredPinState::NotProvisioned => PinGuard::new(),
            StoredPinState::Provisioned { failures } => PinGuard::from_persisted(failures),
            StoredPinState::Unreadable => PinGuard::from_persisted(MAX_PIN_ATTEMPTS),
        };
        Ok(Self { idle, pin, store })
    }

    /// The only way to open the vault. Order (ADR-0059): refuse in the wipe state without running
    /// `verify`; persist count + 1; run `verify`; on a correct PIN persist 0 and unlock. A failed
    /// persist refuses the attempt. A wrong PIN never counts as activity.
    pub fn submit_pin(
        &mut self,
        verify: impl FnOnce() -> Result<PinAttempt, DomainError>,
        now: MonotonicMicros,
    ) -> Result<SubmitPinOutcome, DomainError> {
        // Evaluate time first so an idle expiry that nobody checked yet is not missed (item 10).
        let _ = self.idle.state(now);
        if self.pin.is_wipe_required() {
            return Err(DomainError::PinWipeRequired);
        }
        let next = self.pin.count_after_next_failure();
        self.store.persist(next)?;
        match verify() {
            Err(error) => {
                self.sync_to(next);
                Err(error)
            }
            Ok(PinAttempt::Wrong) => Ok(self.reject_pin()),
            Ok(PinAttempt::Correct) => self.accept_pin(now, next),
        }
    }

    /// Memory must never lag behind the store once `persist(next)` succeeded.
    fn sync_to(&mut self, count: u8) {
        self.pin = PinGuard::from_persisted(count);
        if self.pin.is_wipe_required() {
            self.idle.force_lock();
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

    fn accept_pin(
        &mut self,
        now: MonotonicMicros,
        next: u8,
    ) -> Result<SubmitPinOutcome, DomainError> {
        if let Err(error) = self.store.persist(0) {
            self.sync_to(next);
            return Err(error);
        }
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

    /// True once five consecutive wrong PINs were entered, or the stored count was unusable. Final.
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

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    struct KaniPinStore {
        state: Result<StoredPinState, DomainError>,
        persist_fails: bool,
    }

    impl PinAttemptStore for KaniPinStore {
        fn load(&self) -> Result<StoredPinState, DomainError> {
            self.state.clone()
        }

        fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
            if self.persist_fails {
                return Err(DomainError::PinStoreUnavailable);
            }
            self.state = Ok(StoredPinState::Provisioned { failures });
            Ok(())
        }
    }

    #[kani::proof]
    fn kani_vault_gate_write_ahead_and_adr0065() {
        let initial_mode: u8 = kani::any();
        kani::assume(initial_mode < 4);
        let initial_failures: u8 = kani::any();
        let init_state = match initial_mode {
            0 => Ok(StoredPinState::NotProvisioned),
            1 => Ok(StoredPinState::Provisioned {
                failures: initial_failures,
            }),
            2 => Ok(StoredPinState::Unreadable),
            _ => Err(DomainError::PinStoreUnavailable),
        };
        let store = KaniPinStore {
            state: init_state,
            persist_fails: kani::any(),
        };
        let opened = VaultGate::open(store, 60);
        if initial_mode == 3 {
            kani::assert(opened.is_err(), "load failure fails open");
            return;
        }
        let Ok(mut gate) = opened else {
            kani::assert(false, "valid store opens");
            return;
        };
        if initial_mode == 2 {
            kani::assert(gate.is_wipe_required(), "unreadable fails closed");
        }

        let was_wipe = gate.is_wipe_required();
        let mut verifier_called = false;
        let verify_kind: u8 = kani::any();
        kani::assume(verify_kind < 3);
        let now = MonotonicMicros(kani::any());
        let outcome = gate.submit_pin(
            || {
                verifier_called = true;
                match verify_kind {
                    0 => Ok(PinAttempt::Correct),
                    1 => Ok(PinAttempt::Wrong),
                    _ => Err(DomainError::DeviceSecretUnavailable),
                }
            },
            now,
        );

        if was_wipe {
            kani::assert(!verifier_called, "wipe state skips verifier");
            kani::assert(outcome == Err(DomainError::PinWipeRequired), "wipe error");
            return;
        }
        if gate.store.persist_fails {
            kani::assert(!verifier_called, "write-ahead failure skips verifier");
            kani::assert(outcome.is_err(), "persist failure refuses attempt");
            return;
        }

        kani::assert(verifier_called, "verifier runs after durable write-ahead");
        match verify_kind {
            0 => {
                kani::assert(
                    outcome == Ok(SubmitPinOutcome::Unlocked),
                    "correct pin unlocks",
                );
                kani::assert(!gate.is_wipe_required(), "reset on success");
                kani::assert(gate.state(now) == LockState::Unlocked, "gate unlocked");
            }
            1 => {
                kani::assert(
                    matches!(
                        outcome,
                        Ok(SubmitPinOutcome::Rejected { .. } | SubmitPinOutcome::WipeRequired)
                    ),
                    "wrong pin rejected or wiped",
                );
                kani::assert(
                    gate.state(now) == LockState::Locked,
                    "wrong pin never unlocks",
                );
            }
            _ => {
                // ADR-0065: keystore failure returns Err, never Rejected, and syncs count to store.
                kani::assert(
                    outcome == Err(DomainError::DeviceSecretUnavailable),
                    "keystore error surfaced",
                );
                kani::assert(
                    gate.state(now) == LockState::Locked,
                    "stays locked on error",
                );
            }
        }
    }
}
