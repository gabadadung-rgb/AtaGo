//! Integration tests for `atago-clock-sys`.

use atago_clock_sys::monotonic_boottime_ms;

#[cfg(target_os = "linux")]
#[test]
fn linux_boottime_is_non_decreasing() {
    let t1 = monotonic_boottime_ms();
    assert!(t1.is_ok(), "first read failed: {t1:?}");
    let t2 = monotonic_boottime_ms();
    assert!(t2.is_ok(), "second read failed: {t2:?}");
    if let (Ok(a), Ok(b)) = (t1, t2) {
        assert!(b >= a, "clock went backward: {a} -> {b}");
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
#[test]
fn unsupported_target_fails_closed() {
    assert_eq!(
        monotonic_boottime_ms(),
        Err(atago_clock_sys::ClockSysError::UnsupportedTarget)
    );
}
