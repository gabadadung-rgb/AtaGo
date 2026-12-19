//! Isolated OS suspend-aware monotonic clock FFI boundary (`ADR-0176` Rev. 3, D3b).
//!
//! Raw `extern` declarations and `unsafe` calls are confined exclusively to `linux.rs` and
//! `windows.rs` so `atago-core`, `atago-vault-store`, `atago-vault-platform`, and
//! `atago-client-engine` retain `#![forbid(unsafe_code)]`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

/// Errors returned by the OS monotonic boottime clock boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockSysError {
    CallFailed(i32),
    NegativeTimestamp,
    Overflow,
    UnsupportedTarget,
}

/// Converts a POSIX `(tv_sec, tv_nsec)` pair to milliseconds with strict overflow checks.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn timespec_to_ms(tv_sec: i64, tv_nsec: i64) -> Result<u64, ClockSysError> {
    if tv_sec < 0 || !(0..1_000_000_000).contains(&tv_nsec) {
        return Err(ClockSysError::NegativeTimestamp);
    }
    let sec = u64::try_from(tv_sec).map_err(|_| ClockSysError::Overflow)?;
    let nsec = u64::try_from(tv_nsec).map_err(|_| ClockSysError::Overflow)?;
    let sec_ms = sec.checked_mul(1_000).ok_or(ClockSysError::Overflow)?;
    let sub_ms = nsec / 1_000_000;
    sec_ms.checked_add(sub_ms).ok_or(ClockSysError::Overflow)
}

/// Returns milliseconds elapsed since boot, including time spent suspended.
///
/// - Linux: `clock_gettime(CLOCK_BOOTTIME)` (`CLOCK_BOOTTIME = 7`).
/// - Windows: `GetTickCount64()`.
/// - Android/iOS/macOS/wasm/other: `Err(ClockSysError::UnsupportedTarget)`.
pub fn monotonic_boottime_ms() -> Result<u64, ClockSysError> {
    #[cfg(target_os = "linux")]
    {
        linux::monotonic_boottime_ms()
    }
    #[cfg(target_os = "windows")]
    {
        windows::monotonic_boottime_ms()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(ClockSysError::UnsupportedTarget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timespec_normal_conversion() {
        assert_eq!(timespec_to_ms(0, 0), Ok(0));
        assert_eq!(timespec_to_ms(12, 345_999_999), Ok(12_345));
        assert_eq!(timespec_to_ms(1, 999_999_999), Ok(1_999));
    }

    #[test]
    fn timespec_rejects_negative_and_invalid_nsec() {
        assert_eq!(timespec_to_ms(-1, 0), Err(ClockSysError::NegativeTimestamp));
        assert_eq!(timespec_to_ms(0, -1), Err(ClockSysError::NegativeTimestamp));
        assert_eq!(
            timespec_to_ms(0, 1_000_000_000),
            Err(ClockSysError::NegativeTimestamp)
        );
    }

    #[test]
    fn timespec_overflow_and_max_safe_boundary() {
        let max_sec = i64::try_from(u64::MAX / 1_000).unwrap_or(0);
        assert_eq!(
            timespec_to_ms(max_sec, 0),
            Ok(u64::MAX - (u64::MAX % 1_000))
        );
        assert_eq!(
            timespec_to_ms(max_sec, 616_000_000),
            Err(ClockSysError::Overflow)
        );
        assert_eq!(timespec_to_ms(i64::MAX, 0), Err(ClockSysError::Overflow));
    }
}
