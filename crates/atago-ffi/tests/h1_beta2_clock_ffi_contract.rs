//! Contract tests for `FfiMonotonicClockBridge` and `FfiPinBackoffStatus` (`ADR-0176` Rev. 3).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use atago_core::vault_v2::error::ClockError;
use atago_core::vault_v2::ports::MonotonicClockPort;
use atago_ffi::clock::{
    bridge_to_host_clock, read_mono_ms_or_fail_closed, FfiMonotonicClockBridge, FfiPinBackoffStatus,
};
use atago_ffi::types::{FfiEngineEvent, FfiProtectionLevel};
use atago_ffi::{FfiClientError, FfiEngineHandle, FfiEngineObserver};

struct NoopObserver;
impl FfiEngineObserver for NoopObserver {
    fn on_event(&self, _event: FfiEngineEvent) {}
}

struct FakeBridge {
    now_ms: AtomicU64,
    fail: AtomicBool,
}

impl FfiMonotonicClockBridge for FakeBridge {
    fn now_mono_ms(&self) -> Result<u64, FfiClientError> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(FfiClientError::EngineFailure {
                message: "clock unavailable".to_owned(),
            });
        }
        Ok(self.now_ms.load(Ordering::Relaxed))
    }
}

#[test]
fn missing_bridge_fails_closed_never_falls_back_to_wall_clock() {
    assert_eq!(
        read_mono_ms_or_fail_closed(None),
        Err(ClockError::Unavailable)
    );
    let handle = FfiEngineHandle::new(
        "Toko".to_owned(),
        "11".repeat(16),
        FfiProtectionLevel::Hardware,
        Arc::new(NoopObserver),
    );
    assert!(handle.is_ok());
    if let Ok(h) = handle {
        assert!(h.sample_monotonic_clock_ms().is_err());
    }
}

#[test]
fn bridge_forwards_values_and_maps_errors_fail_closed() {
    let bridge = Arc::new(FakeBridge {
        now_ms: AtomicU64::new(42_000),
        fail: AtomicBool::new(false),
    });
    let dyn_bridge: Arc<dyn FfiMonotonicClockBridge> = bridge.clone();
    let host_clock = bridge_to_host_clock(dyn_bridge.clone());
    assert_eq!(host_clock.now_mono_ms(), Ok(42_000));

    bridge.now_ms.store(99_000, Ordering::Relaxed);
    assert_eq!(host_clock.now_mono_ms(), Ok(99_000));

    bridge.fail.store(true, Ordering::Relaxed);
    assert_eq!(host_clock.now_mono_ms(), Err(ClockError::Unavailable));

    let handle = FfiEngineHandle::new(
        "Toko".to_owned(),
        "22".repeat(16),
        FfiProtectionLevel::Hardware,
        Arc::new(NoopObserver),
    );
    assert!(handle.is_ok());
    if let Ok(h) = handle {
        assert!(h.set_monotonic_clock_bridge(dyn_bridge).is_ok());
        assert!(h.sample_monotonic_clock_ms().is_err());
        bridge.fail.store(false, Ordering::Relaxed);
        assert_eq!(h.sample_monotonic_clock_ms().ok(), Some(99_000));
    }
}

#[test]
fn pin_backoff_status_debug_contains_no_hpp_tokens() {
    let statuses = [
        FfiPinBackoffStatus::Unlocked,
        FfiPinBackoffStatus::WrongPin { backoff_ms: 30_000 },
        FfiPinBackoffStatus::Locked {
            remaining_ms: 120_000,
        },
        FfiPinBackoffStatus::Wiped,
    ];
    for st in statuses {
        let dbg = format!("{st:?}").to_lowercase();
        assert!(!dbg.contains("dek_owner"));
        assert!(!dbg.contains("cost"));
        assert!(!dbg.contains("margin"));
        assert!(!dbg.contains("hpp"));
    }
}
