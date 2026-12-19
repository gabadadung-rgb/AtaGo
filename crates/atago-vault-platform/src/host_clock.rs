//! Host-injected monotonic clock adapter for Android/iOS (`ADR-0176` Rev. 3, Q4).

use std::sync::Arc;

use atago_core::vault_v2::error::ClockError;
use atago_core::vault_v2::ports::MonotonicClockPort;

/// Provider callback supplied by the mobile HAL (Kotlin `elapsedRealtime()` or
/// Swift `mach_continuous_time()` / `CLOCK_MONOTONIC_RAW`).
pub type HostClockFn = dyn Fn() -> Result<u64, ClockError> + Send + Sync;

/// Monotonic clock delegating to a host-supplied callback, failing closed on error.
#[derive(Clone)]
pub struct HostMonotonicClock {
    provider: Arc<HostClockFn>,
}

impl HostMonotonicClock {
    pub fn new<F>(provider: F) -> Self
    where
        F: Fn() -> Result<u64, ClockError> + Send + Sync + 'static,
    {
        Self {
            provider: Arc::new(provider),
        }
    }
}

impl MonotonicClockPort for HostMonotonicClock {
    fn now_mono_ms(&self) -> Result<u64, ClockError> {
        (self.provider)()
    }
}
