//! admit() check #9, clock drift (SAD section 5 row 9, section 9; ADR-0008, ADR-0018).
//!
//! Pure comparison: the clock enters only through the `clock_now` argument.

use crate::constants::MAX_CLOCK_DRIFT_MICROS;
use crate::decision::RejectCode;

/// admit() check #9. Both arguments are Unix microseconds UTC.
///
/// A negative `occurred_at` is `CLOCK_DRIFT` whatever `clock_now` is (ADR-0018).
/// Otherwise drift is measured in both directions and the limit is inclusive:
/// exactly 15 minutes passes, 15 minutes + 1 microsecond is `CLOCK_DRIFT`.
/// `abs_diff` cannot overflow for any pair of `i64`.
pub fn check_clock_drift(occurred_at: i64, clock_now: i64) -> Result<(), RejectCode> {
    if occurred_at < 0 || occurred_at.abs_diff(clock_now) > MAX_CLOCK_DRIFT_MICROS {
        Err(RejectCode::ClockDrift)
    } else {
        Ok(())
    }
}
