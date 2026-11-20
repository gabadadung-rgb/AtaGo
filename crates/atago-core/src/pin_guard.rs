//! Consecutive wrong-PIN counter (ADR-0054 item 8, SAD 6).
//!
//! Pure: no I/O, no storage. Five consecutive failures require wiping the wrapped DEK; after
//! that the state is final and even a correct PIN is refused. A correct PIN resets the count
//! ("consecutive"). Idle lock never resets it. Performing the wipe is the caller's job.
//! TODO(spec): the counter must survive an app restart, otherwise an attacker can guess PINs
//! without limit by restarting the app; persistence belongs to the real vault (ADR-0054).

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
