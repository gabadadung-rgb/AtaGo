//! Host-injected monotonic clock UniFFI boundary (`ADR-0176` Rev. 3, D3a + Q4).
//!
//! Mobile hosts supply `SystemClock.elapsedRealtime()` (Android) or
//! `CLOCK_MONOTONIC_RAW` / `mach_continuous_time()` (iOS). Fails closed to
//! `ClockError::Unavailable` when absent or when the host callback returns an error.

use std::sync::Arc;

use atago_client_engine::HostMonotonicClock;
use atago_core::vault_v2::error::ClockError;

use crate::FfiClientError;

/// Foreign trait implemented by Kotlin/Swift host layers to supply a suspend-aware monotonic clock.
#[uniffi::export(with_foreign)]
pub trait FfiMonotonicClockBridge: Send + Sync {
    fn now_mono_ms(&self) -> Result<u64, FfiClientError>;
}

/// Zero-HPP PIN backoff status exposed to thin mobile UIs (never leaks owner encryption keys or slot counts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPinBackoffStatus {
    Unlocked,
    WrongPin { backoff_ms: u64 },
    Locked { remaining_ms: u64 },
    Wiped,
}

/// Adapts an optional `FfiMonotonicClockBridge` into a fail-closed `HostMonotonicClock`.
pub fn bridge_to_host_clock(bridge: Arc<dyn FfiMonotonicClockBridge>) -> HostMonotonicClock {
    HostMonotonicClock::new(move || bridge.now_mono_ms().map_err(|_| ClockError::Unavailable))
}

/// Fails closed when no mobile host monotonic clock bridge is installed (never falls back to wall clock).
pub fn read_mono_ms_or_fail_closed(
    bridge: Option<&Arc<dyn FfiMonotonicClockBridge>>,
) -> Result<u64, ClockError> {
    let Some(b) = bridge else {
        return Err(ClockError::Unavailable);
    };
    b.now_mono_ms().map_err(|_| ClockError::Unavailable)
}

pub(crate) fn default_neuro_status() -> crate::neuro_types::FfiNeuroRuntimeStatusView {
    crate::neuro_types::FfiNeuroRuntimeStatusView {
        fsm_state: crate::neuro_types::FfiNeuroFsmState::Idle,
        operating_mode: crate::neuro_types::FfiNeuroOperatingMode::Active,
        epoch_session_gen: 1,
        consecutive_crashes: 0,
        degraded_to_manual: false,
    }
}

/// Maps `read_mono_ms_or_fail_closed` directly into a neutral Indonesian `FfiClientError`.
pub(crate) fn sample_mono_ms_ffi(
    bridge: Option<&Arc<dyn FfiMonotonicClockBridge>>,
) -> Result<u64, FfiClientError> {
    read_mono_ms_or_fail_closed(bridge).map_err(|_| FfiClientError::EngineFailure {
        message: "Jam monotonik perangkat belum tersedia.".to_string(),
    })
}
