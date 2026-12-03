//! Idle lock state machine (ADR-0054, SAD 6, section 9 scenario 15).
//!
//! Pure: no I/O, no hidden clock. The caller passes a monotonic clock reading. Once locked
//! (idle, shift change, or a clock that went backwards) the vault stays locked until `unlock`
//! is called after a correct PIN. Wiping the DEK and the actor key from RAM is the caller's job
//! (TODO(spec): vault proper, ADR-0054); this module only produces the lock decision.

use crate::constants::{IDLE_LOCK_TIMEOUT_SECS, MICROS_PER_SEC};
use crate::error::DomainError;

/// A monotonic clock reading in microseconds, supplied by the caller (ADR-0054 item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonotonicMicros(pub u64);

/// Effective lock state at a given clock reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
    Locked,
    Unlocked,
}

/// Idle lock. `last_activity == None` means locked (the latch); `Some(t)` means unlocked with
/// the last activity at `t`. A locked vault with a stale timestamp cannot be represented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdleLock {
    timeout_micros: u64,
    last_activity: Option<u64>,
    /// Raised once per open -> locked transition, kept until taken (ADR-0055 item 9).
    key_wipe_pending: bool,
}

impl IdleLock {
    /// Starts locked. The timeout may be lowered per tenant but never switched off or exceeded
    /// (SAD 6, ADR-0054 item 5).
    pub fn new(timeout_secs: u64) -> Result<Self, DomainError> {
        if timeout_secs == 0 || timeout_secs > IDLE_LOCK_TIMEOUT_SECS {
            return Err(DomainError::InvalidIdleTimeout);
        }
        let timeout_micros = timeout_secs
            .checked_mul(MICROS_PER_SEC)
            .ok_or(DomainError::InvalidIdleTimeout)?;
        Ok(Self {
            timeout_micros,
            last_activity: None,
            key_wipe_pending: false,
        })
    }

    /// Opens the vault. `pub(crate)` since ADR-0055: outside the crate the only way to open
    /// the vault is `VaultGate::submit_pin`.
    pub(crate) fn unlock(&mut self, now: MonotonicMicros) {
        self.last_activity = Some(now.0);
    }

    /// Locks the vault on a shift change (SAD 6).
    pub fn lock_on_shift_change(&mut self) {
        self.force_lock();
    }

    /// Locks the vault now, for example when the PIN limit is reached (ADR-0055).
    ///
    /// The only place where the key-wipe signal is raised, and only when the vault was open:
    /// a locked vault holds no open DEK, so there is nothing to wipe (ADR-0055 item 9).
    pub(crate) fn force_lock(&mut self) {
        if self.last_activity.take().is_some() {
            self.key_wipe_pending = true;
        }
    }

    /// Returns true once per open -> locked transition and clears the flag. `unlock` never
    /// clears it, so a wipe request is never lost (ADR-0055 item 9).
    pub(crate) fn take_key_wipe_request(&mut self) -> bool {
        core::mem::take(&mut self.key_wipe_pending)
    }

    /// Effective state. Latches the lock when idle time reaches the limit or the clock went
    /// backwards, so a clock that moves forward again cannot reopen the vault.
    pub fn state(&mut self, now: MonotonicMicros) -> LockState {
        let Some(last) = self.last_activity else {
            return LockState::Locked;
        };
        match now.0.checked_sub(last) {
            Some(idle) if idle < self.timeout_micros => LockState::Unlocked,
            _ => {
                self.force_lock();
                LockState::Locked
            }
        }
    }

    /// Records user activity and restarts the idle period. Never unlocks a locked vault.
    pub fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.require_unlocked(now)?;
        self.last_activity = Some(now.0);
        Ok(())
    }

    /// Gate for `record_*`. Does not count as activity: only `touch` restarts the idle period.
    pub fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        match self.state(now) {
            LockState::Unlocked => Ok(()),
            LockState::Locked => Err(DomainError::VaultLocked),
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_idle_lock_timeout_and_backwards_clock() {
        let timeout_secs: u64 = kani::any();
        let created = IdleLock::new(timeout_secs);
        if timeout_secs == 0 || timeout_secs > IDLE_LOCK_TIMEOUT_SECS {
            kani::assert(
                created == Err(DomainError::InvalidIdleTimeout),
                "invalid timeout rejected",
            );
            return;
        }
        let Ok(mut lock) = created else {
            kani::assert(false, "valid timeout must construct");
            return;
        };
        let t0: u64 = kani::any();
        let t1: u64 = kani::any();
        let t2: u64 = kani::any();
        kani::assert(
            lock.state(MonotonicMicros(t0)) == LockState::Locked,
            "starts locked",
        );
        kani::assert(!lock.take_key_wipe_request(), "no initial wipe request");

        lock.unlock(MonotonicMicros(t0));
        let timeout_us = timeout_secs.saturating_mul(MICROS_PER_SEC);
        let expired_or_backwards = t1 < t0 || (t1 - t0) >= timeout_us;
        let s1 = lock.state(MonotonicMicros(t1));
        if expired_or_backwards {
            kani::assert(
                s1 == LockState::Locked,
                "latches locked on expiry or backwards clock",
            );
            kani::assert(lock.take_key_wipe_request(), "single wipe request raised");
            kani::assert(
                !lock.take_key_wipe_request(),
                "wipe request cleared after take",
            );
            kani::assert(
                lock.state(MonotonicMicros(t2)) == LockState::Locked,
                "stays locked even if clock advances again",
            );
        } else {
            kani::assert(s1 == LockState::Unlocked, "remains unlocked within timeout");
            kani::assert(!lock.take_key_wipe_request(), "no wipe while unlocked");
        }
    }
}
