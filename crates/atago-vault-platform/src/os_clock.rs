//! OS suspend-aware monotonic clock adapter (`ADR-0176` Rev. 3, D3b).

use atago_core::vault_v2::error::ClockError;
use atago_core::vault_v2::ports::MonotonicClockPort;

/// Monotonic clock backed by `atago_clock_sys::monotonic_boottime_ms`.
///
/// Fails closed to `ClockError::Unavailable` on any OS error or unsupported target
/// (Android/iOS must use `HostMonotonicClock`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsMonotonicClock;

impl MonotonicClockPort for OsMonotonicClock {
    fn now_mono_ms(&self) -> Result<u64, ClockError> {
        atago_clock_sys::monotonic_boottime_ms().map_err(|_| ClockError::Unavailable)
    }
}
