//! Isolated POSIX `mlock`/`munlock` and Win32 `VirtualLock`/`VirtualUnlock` FFI boundary (`ADR-0165`).
//!
//! Safety isolation (`CLAUDE.md §3`, `SAD v0.5.0 §6.1`): raw `extern` declarations and `unsafe`
//! OS memory-locking calls are confined exclusively to this boundary crate so `atago-core`,
//! `atago-vault-platform`, `atago-vault-sql`, and `atago-client-engine` retain `#![forbid(unsafe_code)]`.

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

/// Low-level OS memory-locking errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemlockRawError {
    EmptyRegion,
    QuotaExceeded(i32),
    PermissionDenied(i32),
    UnsupportedPlatform,
    OsError(i32),
}

#[cfg(unix)]
mod unix_ffi {
    use super::MemlockRawError;
    use core::ffi::{c_int, c_void};
    use std::io::ErrorKind;

    const POSIX_EAGAIN: i32 = 11;
    const POSIX_ENOMEM: i32 = 12;
    const UNKNOWN_OS_ERROR_CODE: i32 = -1;

    extern "C" {
        fn mlock(addr: *const c_void, len: usize) -> c_int;
        fn munlock(addr: *const c_void, len: usize) -> c_int;
    }

    fn classify_last_os_error() -> MemlockRawError {
        let err = std::io::Error::last_os_error();
        let code = err.raw_os_error().unwrap_or(UNKNOWN_OS_ERROR_CODE);
        if matches!(err.kind(), ErrorKind::OutOfMemory | ErrorKind::WouldBlock)
            || code == POSIX_ENOMEM
            || code == POSIX_EAGAIN
        {
            MemlockRawError::QuotaExceeded(code)
        } else if err.kind() == ErrorKind::PermissionDenied {
            MemlockRawError::PermissionDenied(code)
        } else {
            MemlockRawError::OsError(code)
        }
    }

    pub fn lock_region(region: &[u8]) -> Result<(), MemlockRawError> {
        // SAFETY: `region.as_ptr()` and `region.len()` describe a live, readable slice of memory.
        let rc = unsafe { mlock(region.as_ptr().cast::<c_void>(), region.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(classify_last_os_error())
        }
    }

    pub fn unlock_region(region: &[u8]) -> Result<(), MemlockRawError> {
        // SAFETY: `region.as_ptr()` and `region.len()` describe a live, readable slice of memory.
        let rc = unsafe { munlock(region.as_ptr().cast::<c_void>(), region.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(classify_last_os_error())
        }
    }
}

#[cfg(windows)]
mod win32_ffi {
    use super::MemlockRawError;
    use core::ffi::c_void;

    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
    const ERROR_WORKING_SET_QUOTA: i32 = 1453;
    const UNKNOWN_OS_ERROR_CODE: i32 = -1;

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualLock(lp_address: *const c_void, dw_size: usize) -> i32;
        fn VirtualUnlock(lp_address: *const c_void, dw_size: usize) -> i32;
    }

    fn classify_last_os_error() -> MemlockRawError {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(UNKNOWN_OS_ERROR_CODE);
        match code {
            ERROR_WORKING_SET_QUOTA => MemlockRawError::QuotaExceeded(code),
            ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD => {
                MemlockRawError::PermissionDenied(code)
            }
            _ => MemlockRawError::OsError(code),
        }
    }

    pub fn lock_region(region: &[u8]) -> Result<(), MemlockRawError> {
        // SAFETY: `region.as_ptr()` and `region.len()` describe a live, readable slice of memory.
        let ok = unsafe { VirtualLock(region.as_ptr().cast::<c_void>(), region.len()) };
        if ok != 0 {
            Ok(())
        } else {
            Err(classify_last_os_error())
        }
    }

    pub fn unlock_region(region: &[u8]) -> Result<(), MemlockRawError> {
        // SAFETY: `region.as_ptr()` and `region.len()` describe a live, readable slice of memory.
        let ok = unsafe { VirtualUnlock(region.as_ptr().cast::<c_void>(), region.len()) };
        if ok != 0 {
            Ok(())
        } else {
            Err(classify_last_os_error())
        }
    }
}

/// Locks the virtual memory pages backing `region` in RAM (`mlock` on Unix, `VirtualLock` on Windows).
pub fn raw_lock_region(region: &[u8]) -> Result<(), MemlockRawError> {
    if region.is_empty() {
        return Err(MemlockRawError::EmptyRegion);
    }
    #[cfg(unix)]
    {
        unix_ffi::lock_region(region)
    }
    #[cfg(windows)]
    {
        win32_ffi::lock_region(region)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(MemlockRawError::UnsupportedPlatform)
    }
}

/// Unlocks the virtual memory pages backing `region` (`munlock` on Unix, `VirtualUnlock` on Windows).
pub fn raw_unlock_region(region: &[u8]) -> Result<(), MemlockRawError> {
    if region.is_empty() {
        return Err(MemlockRawError::EmptyRegion);
    }
    #[cfg(unix)]
    {
        unix_ffi::unlock_region(region)
    }
    #[cfg(windows)]
    {
        win32_ffi::unlock_region(region)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(MemlockRawError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(4096))]
    struct AlignedPage([u8; 4096]);

    #[test]
    fn empty_region_is_rejected() {
        assert_eq!(raw_lock_region(&[]), Err(MemlockRawError::EmptyRegion));
        assert_eq!(raw_unlock_region(&[]), Err(MemlockRawError::EmptyRegion));
    }

    #[test]
    fn aligned_page_lock_and_unlock_roundtrip_or_reports_os_quota() -> Result<(), MemlockRawError> {
        let page = Box::new(AlignedPage([0xA5; 4096]));
        match raw_lock_region(&page.0) {
            Ok(()) => raw_unlock_region(&page.0),
            Err(MemlockRawError::QuotaExceeded(_) | MemlockRawError::PermissionDenied(_)) => Ok(()),
            Err(other) => Err(other),
        }
    }
}
