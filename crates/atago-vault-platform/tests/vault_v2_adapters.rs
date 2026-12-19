//! Integration tests for `OsMonotonicClock`, `HostMonotonicClock`, and `UnsupportedDeviceSecretDestroyer`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use atago_core::vault_v2::error::ClockError;
use atago_core::vault_v2::ports::{DeviceSecretDestroyPort, MonotonicClockPort};
use atago_core::vault_v2::types::DestroyOutcome;
use atago_vault_platform::{
    HostMonotonicClock, OsMonotonicClock, UnsupportedDeviceSecretDestroyer,
};

#[cfg(target_os = "linux")]
#[test]
fn os_monotonic_clock_is_non_decreasing() {
    let clock = OsMonotonicClock;
    let t1 = clock.now_mono_ms();
    let t2 = clock.now_mono_ms();
    assert!(t1.is_ok(), "t1 failed: {t1:?}");
    assert!(t2.is_ok(), "t2 failed: {t2:?}");
    if let (Ok(a), Ok(b)) = (t1, t2) {
        assert!(b >= a, "clock went backward: {a} -> {b}");
    }
}

#[test]
fn host_monotonic_clock_forwards_values_and_errors() {
    let tick = Arc::new(AtomicU64::new(500));
    let tick_clone = Arc::clone(&tick);
    let clock = HostMonotonicClock::new(move || Ok(tick_clone.fetch_add(250, Ordering::Relaxed)));
    assert_eq!(clock.now_mono_ms(), Ok(500));
    assert_eq!(clock.now_mono_ms(), Ok(750));

    let failing = HostMonotonicClock::new(|| Err(ClockError::Unavailable));
    assert_eq!(failing.now_mono_ms(), Err(ClockError::Unavailable));
}

#[test]
fn unsupported_destroyer_returns_unsupported() {
    let mut destroyer = UnsupportedDeviceSecretDestroyer;
    assert_eq!(
        destroyer.destroy_device_secret(),
        Ok(DestroyOutcome::Unsupported)
    );
}
