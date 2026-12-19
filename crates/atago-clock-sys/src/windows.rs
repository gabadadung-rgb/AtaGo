//! Windows `GetTickCount64` FFI implementation.

use crate::ClockSysError;

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount64() -> u64;
}

pub(crate) fn monotonic_boottime_ms() -> Result<u64, ClockSysError> {
    // SAFETY: `GetTickCount64` takes no arguments, cannot fail, and has no memory safety preconditions.
    let ms = unsafe { GetTickCount64() };
    Ok(ms)
}
