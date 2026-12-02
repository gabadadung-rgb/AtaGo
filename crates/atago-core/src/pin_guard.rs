//! Consecutive wrong-PIN counter (ADR-0054 item 8, SAD 6).
//!
//! Pure: no I/O, no storage. Five consecutive failures require wiping the wrapped DEK; after
//! that the state is final and even a correct PIN is refused. A correct PIN resets the count
//! ("consecutive"). Idle lock never resets it. Performing the wipe is the caller's job.
//! Persistence (ADR-0059): `VaultGate` writes the count ahead of every attempt and restores it
//! with `from_persisted`. A rollback of the store file is not defended against (ADR-0059).

use crate::constants::MAX_PIN_ATTEMPTS;
use crate::error::DomainError;

/// Result of recording one wrong PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinOutcome {
    /// Wrong PIN, but attempts remain.
    Rejected { remaining: u8 },
    /// The limit is reached: the wrapped DEK must be wiped.
    WipeRequired,
}

/// Counter of consecutive wrong PINs.
#[derive(Debug, Clone, Default)]
pub struct PinGuard {
    consecutive_failures: u8,
}

impl PinGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuilds the guard from a stored count. Values above the limit are clamped to it, so a
    /// damaged count fails closed (ADR-0059).
    pub fn from_persisted(consecutive_failures: u8) -> Self {
        Self {
            consecutive_failures: consecutive_failures.min(MAX_PIN_ATTEMPTS),
        }
    }

    /// Current count of consecutive wrong PINs. Read only: nothing lowers it except a correct PIN.
    pub fn consecutive_failures(&self) -> u8 {
        self.consecutive_failures
    }

    /// Count after one more wrong PIN, capped at the limit. Used to write ahead of a verification.
    pub fn count_after_next_failure(&self) -> u8 {
        self.consecutive_failures
            .checked_add(1)
            .map_or(MAX_PIN_ATTEMPTS, |n| n.min(MAX_PIN_ATTEMPTS))
    }

    /// True once the limit is reached. Final: nothing resets it.
    pub fn is_wipe_required(&self) -> bool {
        self.consecutive_failures >= MAX_PIN_ATTEMPTS
    }

    /// Records one wrong PIN. The count stops at the limit and never wraps around.
    pub fn record_failure(&mut self) -> PinOutcome {
        self.consecutive_failures = self
            .consecutive_failures
            .saturating_add(1)
            .min(MAX_PIN_ATTEMPTS);
        match MAX_PIN_ATTEMPTS.checked_sub(self.consecutive_failures) {
            Some(remaining) if remaining > 0 => PinOutcome::Rejected { remaining },
            _ => PinOutcome::WipeRequired,
        }
    }

    /// Records a correct PIN and resets the count. Refused once a wipe is required.
    pub fn record_success(&mut self) -> Result<(), DomainError> {
        if self.is_wipe_required() {
            return Err(DomainError::PinWipeRequired);
        }
        self.consecutive_failures = 0;
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pin_guard_bounds_and_latch() {
        let initial: u8 = kani::any();
        let mut guard = PinGuard::from_persisted(initial);
        kani::assert(guard.consecutive_failures() <= MAX_PIN_ATTEMPTS, "clamped");
        kani::assert(
            guard.count_after_next_failure() <= MAX_PIN_ATTEMPTS,
            "next capped",
        );

        for _ in 0..3 {
            let was_wipe = guard.is_wipe_required();
            if kani::any::<bool>() {
                let outcome = guard.record_failure();
                kani::assert(
                    guard.consecutive_failures() <= MAX_PIN_ATTEMPTS,
                    "bounded after fail",
                );
                match outcome {
                    PinOutcome::Rejected { remaining } => {
                        kani::assert(
                            remaining > 0 && remaining < MAX_PIN_ATTEMPTS,
                            "valid remaining",
                        );
                        kani::assert(!guard.is_wipe_required(), "not wiped yet");
                    }
                    PinOutcome::WipeRequired => {
                        kani::assert(guard.is_wipe_required(), "wipe state matches");
                    }
                }
            } else {
                let res = guard.record_success();
                if was_wipe {
                    kani::assert(res == Err(DomainError::PinWipeRequired), "wipe is final");
                    kani::assert(guard.is_wipe_required(), "wipe stays latched");
                } else {
                    kani::assert(res.is_ok(), "success resets");
                    kani::assert(guard.consecutive_failures() == 0, "counter reset");
                }
            }
        }
    }
}
