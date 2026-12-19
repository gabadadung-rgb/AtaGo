//! Linux `clock_gettime(CLOCK_BOOTTIME)` FFI implementation.

use core::ffi::c_int;

use crate::{timespec_to_ms, ClockSysError};

const CLOCK_BOOTTIME: c_int = 7;
const UNKNOWN_OS_ERROR_CODE: i32 = -1;

#[cfg(not(target_pointer_width = "64"))]
compile_error!(
    "atago-clock-sys: Linux 32-bit targets have ambiguous time_t ABI (32-bit vs 64-bit musl/time64); \
     only 64-bit Linux targets are supported in H1-beta1"
);

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[cfg(target_pointer_width = "64")]
extern "C" {
    fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
}

#[cfg(target_pointer_width = "64")]
pub(crate) fn monotonic_boottime_ms() -> Result<u64, ClockSysError> {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, properly aligned, writable `Timespec` matching the 64-bit Linux ABI.
    let ret = unsafe { clock_gettime(CLOCK_BOOTTIME, &mut ts) };
    if ret != 0 {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(UNKNOWN_OS_ERROR_CODE);
        return Err(ClockSysError::CallFailed(code));
    }
    timespec_to_ms(ts.tv_sec, ts.tv_nsec)
}
