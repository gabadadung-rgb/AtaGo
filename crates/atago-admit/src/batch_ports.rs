//! Ports of the batch loop (Step 6D-3, ADR-0085). No dependency is added: the caller
//! supplies its own `ServerClock` and `RejectLog`. `atago-admit` has no log crate.

use atago_core::decision::RejectCode;

use std::time::{Duration, SystemTime, SystemTimeError, UNIX_EPOCH};

use crate::error::WorkerError;

/// Wall clock for `claimed_at`, the stale cutoff, `processed_at`, and `clock_now_micros`.
/// Production must supply server time only (SAD 5 #9, SAD 5.5).
pub trait ServerClock {
    fn now_micros(&self) -> Result<i64, WorkerError>;
}

/// Records a reject code before the row is marked processed (SAD 7.3 item 2, keputusan 1 = A).
/// A failure here stops the mark, so the code can never be lost.
pub trait RejectLog {
    fn record_reject(
        &self,
        tenant_id: &[u8; 16],
        event_id: &[u8; 16],
        code: RejectCode,
    ) -> Result<(), WorkerError>;
}

/// Wall clock backed by `SystemTime`. Used by callers that do not need a fake clock.
/// Production callers may replace it with an NTP-synchronised source; the SAD forbids client
/// time for `clock_now` (SAD 5).
pub struct SystemClock;

impl ServerClock for SystemClock {
    fn now_micros(&self) -> Result<i64, WorkerError> {
        micros_from_system_time(SystemTime::now().duration_since(UNIX_EPOCH))
    }
}

/// Converts the time since the Unix epoch into microseconds. A clock before the epoch, or one
/// beyond `i64`, is an error: an invented value would make `CLOCK_DRIFT` reject valid events
/// for good (SAD 7.3 item 2). Never clamps and never falls back to zero (ADR-0088).
pub fn micros_from_system_time(
    since_epoch: Result<Duration, SystemTimeError>,
) -> Result<i64, WorkerError> {
    let elapsed = since_epoch.map_err(|_| WorkerError::ClockUnavailable)?;
    i64::try_from(elapsed.as_micros()).map_err(|_| WorkerError::ClockUnavailable)
}
