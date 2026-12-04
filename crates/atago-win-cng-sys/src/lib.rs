//! Isolated Win32 CNG (`ncrypt.dll`) and `GlobalMemoryStatusEx` FFI boundary (`ADR-0139`).
//!
//! Safety isolation (`CLAUDE.md §3`): raw `extern "system"` declarations and `unsafe` calls
//! are confined exclusively to this boundary crate so `atago-vault-platform` and `atago-agent`
//! enforce `#![forbid(unsafe_code)]`.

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

/// Physical and available system memory in MiB queried from Win32 `GlobalMemoryStatusEx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Win32MemoryMib {
    pub total_mib: u64,
    pub available_mib: u64,
}

/// Win32 CNG storage provider selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CngProviderKind {
    /// `Microsoft Platform Crypto Provider` (hardware TPM 2.0 KSP).
    PlatformTpm,
    /// `Microsoft Software Key Storage Provider` (software KSP fallback).
    SoftwareKsp,
}

/// Low-level Win32 CNG / memory status errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinCngRawError {
    UnsupportedPlatform,
    ProviderUnavailable(i32),
    KeyOperationFailed(i32),
    CryptoOperationFailed(i32),
    MemoryQueryFailed,
}

#[cfg(windows)]
mod win32_ffi {
    use super::{CngProviderKind, Win32MemoryMib, WinCngRawError};
    use core::ffi::c_void;
    use core::ptr;

    const ERROR_SUCCESS: i32 = 0;
    const NCRYPT_ALLOW_DECRYPT_FLAG: u32 = 0x0000_0001;
    const NCRYPT_PAD_PKCS1_FLAG: u32 = 0x0000_0002;
    const NCRYPT_SILENT_FLAG: u32 = 0x0000_0040;
    const BYTES_PER_MIB: u64 = 1024 * 1024;

    // UTF-16 null-terminated Win32 CNG identifiers.
    const PROVIDER_PLATFORM_TPM_UTF16: &[u16] = &[
        0x004D, 0x0069, 0x0063, 0x0072, 0x006F, 0x0073, 0x006F, 0x0066, 0x0074, 0x0020, 0x0050,
        0x006C, 0x0061, 0x0074, 0x0066, 0x006F, 0x0072, 0x006D, 0x0020, 0x0043, 0x0072, 0x0079,
        0x0070, 0x0074, 0x006F, 0x0020, 0x0050, 0x0072, 0x006F, 0x0076, 0x0069, 0x0064, 0x0065,
        0x0072, 0x0000,
    ];
    const PROVIDER_SOFTWARE_KSP_UTF16: &[u16] = &[
        0x004D, 0x0069, 0x0063, 0x0072, 0x006F, 0x0073, 0x006F, 0x0066, 0x0074, 0x0020, 0x0053,
        0x006F, 0x0066, 0x0074, 0x0077, 0x0061, 0x0072, 0x0065, 0x0020, 0x004B, 0x0065, 0x0079,
        0x0020, 0x0053, 0x0074, 0x006F, 0x0072, 0x0061, 0x0067, 0x0065, 0x0020, 0x0050, 0x0072,
        0x006F, 0x0076, 0x0069, 0x0064, 0x0065, 0x0072, 0x0000,
    ];
    const ALG_RSA_UTF16: &[u16] = &[0x0052, 0x0053, 0x0041, 0x0000];
    const PROP_KEY_USAGE_UTF16: &[u16] = &[
        0x004B, 0x0065, 0x0079, 0x0020, 0x0055, 0x0073, 0x0061, 0x0067, 0x0065, 0x0000,
    ];

    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    }

    #[link(name = "ncrypt")]
    extern "system" {
        fn NCryptOpenStorageProvider(
            ph_provider: *mut usize,
            psz_provider_name: *const u16,
            dw_flags: u32,
        ) -> i32;
        fn NCryptCreatePersistedKey(
            h_provider: usize,
            ph_key: *mut usize,
            psz_alg_id: *const u16,
            psz_key_name: *const u16,
            dw_legacy_key_spec: u32,
            dw_flags: u32,
        ) -> i32;
        fn NCryptSetProperty(
            h_object: usize,
            psz_property: *const u16,
            pb_input: *const u8,
            cb_input: u32,
            dw_flags: u32,
        ) -> i32;
        fn NCryptFinalizeKey(h_key: usize, dw_flags: u32) -> i32;
        fn NCryptOpenKey(
            h_provider: usize,
            ph_key: *mut usize,
            psz_key_name: *const u16,
            dw_legacy_key_spec: u32,
            dw_flags: u32,
        ) -> i32;
        fn NCryptEncrypt(
            h_key: usize,
            pb_input: *const u8,
            cb_input: u32,
            p_padding_info: *const c_void,
            pb_output: *mut u8,
            cb_output: u32,
            pcb_result: *mut u32,
            dw_flags: u32,
        ) -> i32;
        fn NCryptDecrypt(
            h_key: usize,
            pb_input: *const u8,
            cb_input: u32,
            p_padding_info: *const c_void,
            pb_output: *mut u8,
            cb_output: u32,
            pcb_result: *mut u32,
            dw_flags: u32,
        ) -> i32;
        fn NCryptFreeObject(h_object: usize) -> i32;
    }

    struct OwnedNcryptHandle(usize);

    impl Drop for OwnedNcryptHandle {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: `self.0` was obtained from a successful `NCryptOpen*`/`NCryptCreate*` call.
                unsafe {
                    let _ = NCryptFreeObject(self.0);
                }
            }
        }
    }

    fn provider_utf16(kind: CngProviderKind) -> *const u16 {
        match kind {
            CngProviderKind::PlatformTpm => PROVIDER_PLATFORM_TPM_UTF16.as_ptr(),
            CngProviderKind::SoftwareKsp => PROVIDER_SOFTWARE_KSP_UTF16.as_ptr(),
        }
    }

    fn encode_utf16_nul(name: &str) -> Vec<u16> {
        let mut out: Vec<u16> = name.encode_utf16().collect();
        out.push(0);
        out
    }

    fn open_provider(kind: CngProviderKind) -> Result<OwnedNcryptHandle, WinCngRawError> {
        let mut handle: usize = 0;
        // SAFETY: `handle` is valid aligned out-pointer and provider string is static NUL-terminated UTF-16.
        let status = unsafe { NCryptOpenStorageProvider(&mut handle, provider_utf16(kind), 0) };
        if status != ERROR_SUCCESS || handle == 0 {
            return Err(WinCngRawError::ProviderUnavailable(status));
        }
        Ok(OwnedNcryptHandle(handle))
    }

    pub fn query_memory_mib() -> Result<Win32MemoryMib, WinCngRawError> {
        let struct_len = u32::try_from(core::mem::size_of::<MemoryStatusEx>())
            .map_err(|_| WinCngRawError::MemoryQueryFailed)?;
        let mut mem = MemoryStatusEx {
            dw_length: struct_len,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        // SAFETY: `mem` has `dw_length` initialized to `size_of::<MemoryStatusEx>()`.
        let ok = unsafe { GlobalMemoryStatusEx(&mut mem) };
        if ok == 0 {
            return Err(WinCngRawError::MemoryQueryFailed);
        }
        Ok(Win32MemoryMib {
            total_mib: mem.ull_total_phys / BYTES_PER_MIB,
            available_mib: mem.ull_avail_phys / BYTES_PER_MIB,
        })
    }

    pub fn probe_provider(kind: CngProviderKind) -> Result<(), WinCngRawError> {
        let _provider = open_provider(kind)?;
        Ok(())
    }

    pub fn create_key_and_seal(
        kind: CngProviderKind,
        key_name: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, WinCngRawError> {
        let provider = open_provider(kind)?;
        let key_w = encode_utf16_nul(key_name);
        let mut key_handle: usize = 0;
        // SAFETY: `provider.0` is valid, `ALG_RSA_UTF16` and `key_w` are NUL-terminated UTF-16.
        let create_st = unsafe {
            NCryptCreatePersistedKey(
                provider.0,
                &mut key_handle,
                ALG_RSA_UTF16.as_ptr(),
                key_w.as_ptr(),
                0,
                NCRYPT_SILENT_FLAG,
            )
        };
        if create_st != ERROR_SUCCESS || key_handle == 0 {
            return Err(WinCngRawError::KeyOperationFailed(create_st));
        }
        let key = OwnedNcryptHandle(key_handle);
        let usage_bytes = NCRYPT_ALLOW_DECRYPT_FLAG.to_ne_bytes();
        let usage_len =
            u32::try_from(usage_bytes.len()).map_err(|_| WinCngRawError::KeyOperationFailed(-1))?;
        // SAFETY: `key.0` is valid unfinalized key handle and `usage_bytes` is a 4-byte DWORD.
        let prop_st = unsafe {
            NCryptSetProperty(
                key.0,
                PROP_KEY_USAGE_UTF16.as_ptr(),
                usage_bytes.as_ptr(),
                usage_len,
                0,
            )
        };
        if prop_st != ERROR_SUCCESS {
            return Err(WinCngRawError::KeyOperationFailed(prop_st));
        }
        // SAFETY: `key.0` is ready to be finalized in the CNG provider.
        let fin_st = unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) };
        if fin_st != ERROR_SUCCESS {
            return Err(WinCngRawError::KeyOperationFailed(fin_st));
        }
        encrypt_with_key(key.0, plaintext)
    }

    pub fn open_key_and_unseal(
        kind: CngProviderKind,
        key_name: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, WinCngRawError> {
        let provider = open_provider(kind)?;
        let key_w = encode_utf16_nul(key_name);
        let mut key_handle: usize = 0;
        // SAFETY: `provider.0` is valid and `key_w` is NUL-terminated UTF-16.
        let open_st = unsafe {
            NCryptOpenKey(
                provider.0,
                &mut key_handle,
                key_w.as_ptr(),
                0,
                NCRYPT_SILENT_FLAG,
            )
        };
        if open_st != ERROR_SUCCESS || key_handle == 0 {
            return Err(WinCngRawError::KeyOperationFailed(open_st));
        }
        let key = OwnedNcryptHandle(key_handle);
        decrypt_with_key(key.0, ciphertext)
    }

    fn encrypt_with_key(key_handle: usize, plaintext: &[u8]) -> Result<Vec<u8>, WinCngRawError> {
        let in_len = u32::try_from(plaintext.len())
            .map_err(|_| WinCngRawError::CryptoOperationFailed(-1))?;
        let mut out_len: u32 = 0;
        // SAFETY: Querying required output buffer length with null output pointer per Win32 CNG spec.
        let size_st = unsafe {
            NCryptEncrypt(
                key_handle,
                plaintext.as_ptr(),
                in_len,
                ptr::null(),
                ptr::null_mut(),
                0,
                &mut out_len,
                NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
            )
        };
        if size_st != ERROR_SUCCESS || out_len == 0 {
            return Err(WinCngRawError::CryptoOperationFailed(size_st));
        }
        let alloc_len =
            usize::try_from(out_len).map_err(|_| WinCngRawError::CryptoOperationFailed(-1))?;
        let mut out = vec![0u8; alloc_len];
        let mut written: u32 = 0;
        // SAFETY: `out` has `out_len` writable bytes allocated.
        let enc_st = unsafe {
            NCryptEncrypt(
                key_handle,
                plaintext.as_ptr(),
                in_len,
                ptr::null(),
                out.as_mut_ptr(),
                out_len,
                &mut written,
                NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
            )
        };
        if enc_st != ERROR_SUCCESS {
            return Err(WinCngRawError::CryptoOperationFailed(enc_st));
        }
        let final_len =
            usize::try_from(written).map_err(|_| WinCngRawError::CryptoOperationFailed(-1))?;
        out.truncate(final_len);
        Ok(out)
    }

    fn decrypt_with_key(key_handle: usize, ciphertext: &[u8]) -> Result<Vec<u8>, WinCngRawError> {
        let in_len = u32::try_from(ciphertext.len())
            .map_err(|_| WinCngRawError::CryptoOperationFailed(-1))?;
        let mut out_len: u32 = 0;
        // SAFETY: Querying required plaintext buffer length with null output pointer per Win32 CNG spec.
        let size_st = unsafe {
            NCryptDecrypt(
                key_handle,
                ciphertext.as_ptr(),
                in_len,
                ptr::null(),
                ptr::null_mut(),
                0,
                &mut out_len,
                NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
            )
        };
        if size_st != ERROR_SUCCESS || out_len == 0 {
            return Err(WinCngRawError::CryptoOperationFailed(size_st));
        }
        let alloc_len =
            usize::try_from(out_len).map_err(|_| WinCngRawError::CryptoOperationFailed(-1))?;
        let mut out = vec![0u8; alloc_len];
        let mut written: u32 = 0;
        // SAFETY: `out` has `out_len` writable bytes allocated.
        let dec_st = unsafe {
            NCryptDecrypt(
                key_handle,
                ciphertext.as_ptr(),
                in_len,
                ptr::null(),
                out.as_mut_ptr(),
                out_len,
                &mut written,
                NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
            )
        };
        if dec_st != ERROR_SUCCESS {
            return Err(WinCngRawError::CryptoOperationFailed(dec_st));
        }
        let final_len =
            usize::try_from(written).map_err(|_| WinCngRawError::CryptoOperationFailed(-1))?;
        out.truncate(final_len);
        Ok(out)
    }
}

/// Queries physical and available RAM in MiB via Win32 `GlobalMemoryStatusEx`.
pub fn query_windows_memory_mib() -> Result<Win32MemoryMib, WinCngRawError> {
    #[cfg(windows)]
    {
        win32_ffi::query_memory_mib()
    }
    #[cfg(not(windows))]
    {
        Err(WinCngRawError::UnsupportedPlatform)
    }
}

/// Probes whether a Win32 CNG storage provider can be opened on this host.
pub fn probe_cng_provider(kind: CngProviderKind) -> Result<(), WinCngRawError> {
    #[cfg(windows)]
    {
        win32_ffi::probe_provider(kind)
    }
    #[cfg(not(windows))]
    {
        let _ = kind;
        Err(WinCngRawError::UnsupportedPlatform)
    }
}

/// Creates a persisted CNG key and seals `plaintext` under the selected provider.
pub fn cng_create_and_seal(
    kind: CngProviderKind,
    key_name: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, WinCngRawError> {
    #[cfg(windows)]
    {
        win32_ffi::create_key_and_seal(kind, key_name, plaintext)
    }
    #[cfg(not(windows))]
    {
        let _ = (kind, key_name, plaintext);
        Err(WinCngRawError::UnsupportedPlatform)
    }
}

/// Opens an existing persisted CNG key and unseals `ciphertext`.
pub fn cng_open_and_unseal(
    kind: CngProviderKind,
    key_name: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, WinCngRawError> {
    #[cfg(windows)]
    {
        win32_ffi::open_key_and_unseal(kind, key_name, ciphertext)
    }
    #[cfg(not(windows))]
    {
        let _ = (kind, key_name, ciphertext);
        Err(WinCngRawError::UnsupportedPlatform)
    }
}
