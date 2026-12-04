//! Windows CNG / TPM 2.0 platform security and device-secret sealing adapter (`SAD §6.1`, `ADR-0116`, `ADR-0139`).
//!
//! Uses `Microsoft Platform Crypto Provider` (hardware TPM 2.0 KSP) when available, and falls back
//! to `Microsoft Software Key Storage Provider` ("perlindungan kasual") with an auditable
//! [`WindowsFallbackReason`] for `Standard` tenants when hardware TPM is unavailable.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use atago_core::constants::KDF_SECRET_LEN;
use atago_core::error::DomainError;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, WindowsFallbackReason,
};
use zeroize::Zeroizing;

use crate::secret_io;

const WIN_CNG_SEALED_MAGIC: [u8; 8] = *b"ATAGOCNG";
const WIN_CNG_SEALED_VERSION: u8 = 1;
const MAX_CNG_BLOB_BYTES: usize = 4096;
const PROVIDER_TAG_TPM: u8 = 1;
const PROVIDER_TAG_SOFTWARE_KSP: u8 = 2;
const U16_BYTES: usize = 2;
const FILE_MODE_MASK_GROUP_OTHER: u32 = 0o077;

/// CNG key storage provider tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinCngProviderTier {
    /// `Microsoft Platform Crypto Provider` (TPM 2.0 hardware KSP).
    PlatformTpm,
    /// `Microsoft Software Key Storage Provider` (software KSP fallback).
    SoftwareKsp,
}

/// Low-level CNG backend errors mapped into auditable [`WindowsFallbackReason`] or [`DomainError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinCngBackendError {
    ProviderUnavailable,
    KeyOperationFailed,
    CryptoOperationFailed,
}

/// Abstract CNG backend allowing deterministic unit tests on non-Windows hosts as well as real Win32 FFI.
pub trait WinCngBackend {
    fn probe_provider(&self, tier: WinCngProviderTier) -> Result<(), WinCngBackendError>;
    fn create_and_seal(
        &self,
        tier: WinCngProviderTier,
        key_name: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, WinCngBackendError>;
    fn open_and_unseal(
        &self,
        tier: WinCngProviderTier,
        key_name: &str,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, WinCngBackendError>;
    fn query_memory_mib(&self) -> Option<DeviceMemoryMib>;
}

impl<T: WinCngBackend + ?Sized> WinCngBackend for &T {
    fn probe_provider(&self, tier: WinCngProviderTier) -> Result<(), WinCngBackendError> {
        (**self).probe_provider(tier)
    }

    fn create_and_seal(
        &self,
        tier: WinCngProviderTier,
        key_name: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, WinCngBackendError> {
        (**self).create_and_seal(tier, key_name, plaintext)
    }

    fn open_and_unseal(
        &self,
        tier: WinCngProviderTier,
        key_name: &str,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, WinCngBackendError> {
        (**self).open_and_unseal(tier, key_name, ciphertext)
    }

    fn query_memory_mib(&self) -> Option<DeviceMemoryMib> {
        (**self).query_memory_mib()
    }
}

/// Native Win32 CNG backend delegating FFI calls to `atago-win-cng-sys`.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostWinCngBackend;

impl WinCngBackend for HostWinCngBackend {
    fn probe_provider(&self, tier: WinCngProviderTier) -> Result<(), WinCngBackendError> {
        #[cfg(windows)]
        {
            let kind = map_tier_to_sys(tier);
            atago_win_cng_sys::probe_cng_provider(kind)
                .map_err(|_| WinCngBackendError::ProviderUnavailable)
        }
        #[cfg(not(windows))]
        {
            let _ = tier;
            Err(WinCngBackendError::ProviderUnavailable)
        }
    }

    fn create_and_seal(
        &self,
        tier: WinCngProviderTier,
        key_name: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, WinCngBackendError> {
        #[cfg(windows)]
        {
            let kind = map_tier_to_sys(tier);
            atago_win_cng_sys::cng_create_and_seal(kind, key_name, plaintext)
                .map_err(|_| WinCngBackendError::KeyOperationFailed)
        }
        #[cfg(not(windows))]
        {
            let _ = (tier, key_name, plaintext);
            Err(WinCngBackendError::ProviderUnavailable)
        }
    }

    fn open_and_unseal(
        &self,
        tier: WinCngProviderTier,
        key_name: &str,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, WinCngBackendError> {
        #[cfg(windows)]
        {
            let kind = map_tier_to_sys(tier);
            let plain = atago_win_cng_sys::cng_open_and_unseal(kind, key_name, ciphertext)
                .map_err(|_| WinCngBackendError::CryptoOperationFailed)?;
            Ok(Zeroizing::new(plain))
        }
        #[cfg(not(windows))]
        {
            let _ = (tier, key_name, ciphertext);
            Err(WinCngBackendError::ProviderUnavailable)
        }
    }

    fn query_memory_mib(&self) -> Option<DeviceMemoryMib> {
        #[cfg(windows)]
        {
            let mem = atago_win_cng_sys::query_windows_memory_mib().ok()?;
            Some(DeviceMemoryMib {
                total_mib: mem.total_mib,
                available_mib: mem.available_mib,
            })
        }
        #[cfg(not(windows))]
        {
            None
        }
    }
}

#[cfg(windows)]
const fn map_tier_to_sys(tier: WinCngProviderTier) -> atago_win_cng_sys::CngProviderKind {
    match tier {
        WinCngProviderTier::PlatformTpm => atago_win_cng_sys::CngProviderKind::PlatformTpm,
        WinCngProviderTier::SoftwareKsp => atago_win_cng_sys::CngProviderKind::SoftwareKsp,
    }
}

/// Windows device security adapter probing CNG TPM 2.0 KSP, Software KSP, and physical RAM (`ADR-0116`, `ADR-0139`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsCngSecurityAdapter {
    level: ProtectionLevel,
    passcode: DevicePasscodeStatus,
    memory: Option<DeviceMemoryMib>,
    windows_fallback_reason: Option<WindowsFallbackReason>,
}

impl WindowsCngSecurityAdapter {
    /// Probes the host Windows CNG providers and `GlobalMemoryStatusEx`.
    pub fn probe_system() -> Self {
        Self::probe_with_backend(&HostWinCngBackend)
    }

    /// Probes an explicit [`WinCngBackend`] (used by tests across Linux and Windows).
    pub fn probe_with_backend(backend: &impl WinCngBackend) -> Self {
        let memory = backend.query_memory_mib();
        match backend.probe_provider(WinCngProviderTier::PlatformTpm) {
            Ok(()) => Self {
                level: ProtectionLevel::Hardware,
                passcode: DevicePasscodeStatus::Enabled,
                memory,
                windows_fallback_reason: None,
            },
            Err(_) => match backend.probe_provider(WinCngProviderTier::SoftwareKsp) {
                Ok(()) => Self {
                    level: ProtectionLevel::Software,
                    passcode: DevicePasscodeStatus::Unknown,
                    memory,
                    windows_fallback_reason: Some(WindowsFallbackReason::TpmAbsentOrDisabled),
                },
                Err(_) => Self {
                    level: ProtectionLevel::Unavailable,
                    passcode: DevicePasscodeStatus::Unknown,
                    memory,
                    windows_fallback_reason: None,
                },
            },
        }
    }

    /// Constructs a Windows security adapter from explicit probe results.
    pub const fn from_probe_result(
        level: ProtectionLevel,
        fallback_reason: Option<WindowsFallbackReason>,
        memory: Option<DeviceMemoryMib>,
    ) -> Self {
        let passcode = match level {
            ProtectionLevel::Hardware => DevicePasscodeStatus::Enabled,
            _ => DevicePasscodeStatus::Unknown,
        };
        Self {
            level,
            passcode,
            memory,
            windows_fallback_reason: fallback_reason,
        }
    }

    /// Overrides the reported Windows Hello / OS session lock status.
    pub const fn with_passcode_status(mut self, passcode: DevicePasscodeStatus) -> Self {
        self.passcode = passcode;
        self
    }
}

impl DeviceSecurityPort for WindowsCngSecurityAdapter {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Windows
    }

    fn protection_level(&self) -> ProtectionLevel {
        self.level
    }

    fn passcode_status(&self) -> DevicePasscodeStatus {
        self.passcode
    }

    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        self.memory
    }

    fn windows_fallback_reason(&self) -> Option<WindowsFallbackReason> {
        self.windows_fallback_reason
    }
}

/// Windows CNG sealed-blob backed [`DeviceSecretPort`].
pub struct WindowsCngDeviceSecret<B: WinCngBackend> {
    sealed_blob_path: PathBuf,
    backend: B,
}

impl<B: WinCngBackend> std::fmt::Debug for WindowsCngDeviceSecret<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsCngDeviceSecret")
            .field("sealed_blob_path", &self.sealed_blob_path)
            .finish_non_exhaustive()
    }
}

impl<B: WinCngBackend> WindowsCngDeviceSecret<B> {
    /// Opens an existing CNG-sealed device secret file. Never creates a new blob.
    pub fn open(sealed_blob_path: PathBuf, backend: B) -> Result<Self, DomainError> {
        let meta =
            fs::metadata(&sealed_blob_path).map_err(|_| DomainError::DeviceSecretUnavailable)?;
        let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if !meta.is_file()
            || file_len <= WIN_CNG_SEALED_MAGIC.len()
            || file_len > MAX_CNG_BLOB_BYTES
        {
            return Err(DomainError::DeviceSecretUnavailable);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & FILE_MODE_MASK_GROUP_OTHER != 0 {
                return Err(DomainError::DeviceSecretUnavailable);
            }
        }
        Ok(Self {
            sealed_blob_path,
            backend,
        })
    }
}

impl<B: WinCngBackend> DeviceSecretPort for WindowsCngDeviceSecret<B> {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        let mut file =
            File::open(&self.sealed_blob_path).map_err(|_| DomainError::DeviceSecretUnavailable)?;
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)
            .map_err(|_| DomainError::DeviceSecretUnavailable)?;
        let (tier, key_name, ciphertext) = parse_cng_sealed_blob(&raw)?;
        let plain = self
            .backend
            .open_and_unseal(tier, &key_name, ciphertext)
            .map_err(|_| DomainError::DeviceSecretUnavailable)?;
        let fixed: [u8; KDF_SECRET_LEN] = plain
            .as_slice()
            .try_into()
            .map_err(|_| DomainError::DeviceSecretUnavailable)?;
        Ok(Zeroizing::new(fixed))
    }
}

/// Generates a 32-byte device secret, seals it with Windows CNG (`PlatformTpm` or `SoftwareKsp`),
/// and writes the sealed blob atomically.
pub fn provision_windows_cng_secret<B: WinCngBackend, E: EntropyPort>(
    sealed_blob_path: PathBuf,
    tier: WinCngProviderTier,
    key_name: &str,
    backend: &B,
    entropy: &mut E,
) -> Result<(), DomainError> {
    if key_name.is_empty() || key_name.contains('\0') {
        return Err(DomainError::DeviceSecretUnavailable);
    }
    let mut file = secret_io::create_new_secret_file(&sealed_blob_path)
        .map_err(|_| DomainError::DeviceSecretUnavailable)?;
    let mut secret = Zeroizing::new([0u8; KDF_SECRET_LEN]);
    if let Err(err) = entropy.fill(secret.as_mut_slice()) {
        secret_io::abort_and_wipe_file(&sealed_blob_path, file);
        return Err(err);
    }
    let ciphertext = match backend.create_and_seal(tier, key_name, secret.as_slice()) {
        Ok(ct) => ct,
        Err(_) => {
            secret_io::abort_and_wipe_file(&sealed_blob_path, file);
            return Err(DomainError::DeviceSecretUnavailable);
        }
    };
    let encoded = match encode_cng_sealed_blob(tier, key_name, &ciphertext) {
        Ok(bytes) => bytes,
        Err(err) => {
            secret_io::abort_and_wipe_file(&sealed_blob_path, file);
            return Err(err);
        }
    };
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(&encoded)?;
        file.sync_all()?;
        sync_parent_dir(&sealed_blob_path)?;
        Ok(())
    })();
    if write_res.is_err() {
        secret_io::abort_and_wipe_file(&sealed_blob_path, file);
        return Err(DomainError::DeviceSecretUnavailable);
    }
    Ok(())
}

fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let dir_path = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    #[cfg(unix)]
    {
        File::open(dir_path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir_path;
        Ok(())
    }
}

fn encode_cng_sealed_blob(
    tier: WinCngProviderTier,
    key_name: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, DomainError> {
    let name_bytes = key_name.as_bytes();
    let name_len =
        u16::try_from(name_bytes.len()).map_err(|_| DomainError::DeviceSecretUnavailable)?;
    let ct_len =
        u16::try_from(ciphertext.len()).map_err(|_| DomainError::DeviceSecretUnavailable)?;
    let tier_tag = match tier {
        WinCngProviderTier::PlatformTpm => PROVIDER_TAG_TPM,
        WinCngProviderTier::SoftwareKsp => PROVIDER_TAG_SOFTWARE_KSP,
    };
    let total = WIN_CNG_SEALED_MAGIC.len()
        + 1
        + 1
        + U16_BYTES
        + name_bytes.len()
        + U16_BYTES
        + ciphertext.len();
    if total > MAX_CNG_BLOB_BYTES || ciphertext.is_empty() {
        return Err(DomainError::DeviceSecretUnavailable);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&WIN_CNG_SEALED_MAGIC);
    out.push(WIN_CNG_SEALED_VERSION);
    out.push(tier_tag);
    out.extend_from_slice(&name_len.to_be_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(ciphertext);
    Ok(out)
}

fn parse_cng_sealed_blob(raw: &[u8]) -> Result<(WinCngProviderTier, String, &[u8]), DomainError> {
    if raw.len() > MAX_CNG_BLOB_BYTES {
        return Err(DomainError::DeviceSecretUnavailable);
    }
    let mut offset = 0usize;
    let magic = read_slice(raw, &mut offset, WIN_CNG_SEALED_MAGIC.len())?;
    if magic != WIN_CNG_SEALED_MAGIC {
        return Err(DomainError::DeviceSecretUnavailable);
    }
    let version = read_u8(raw, &mut offset)?;
    if version != WIN_CNG_SEALED_VERSION {
        return Err(DomainError::DeviceSecretUnavailable);
    }
    let tier = match read_u8(raw, &mut offset)? {
        PROVIDER_TAG_TPM => WinCngProviderTier::PlatformTpm,
        PROVIDER_TAG_SOFTWARE_KSP => WinCngProviderTier::SoftwareKsp,
        _ => return Err(DomainError::DeviceSecretUnavailable),
    };
    let name_len = usize::from(read_u16(raw, &mut offset)?);
    let name_bytes = read_slice(raw, &mut offset, name_len)?;
    let key_name = std::str::from_utf8(name_bytes)
        .map_err(|_| DomainError::DeviceSecretUnavailable)?
        .to_owned();
    let ct_len = usize::from(read_u16(raw, &mut offset)?);
    let ciphertext = read_slice(raw, &mut offset, ct_len)?;
    if offset != raw.len() || key_name.is_empty() || ciphertext.is_empty() {
        return Err(DomainError::DeviceSecretUnavailable);
    }
    Ok((tier, key_name, ciphertext))
}

fn read_slice<'a>(buf: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8], DomainError> {
    let end = offset
        .checked_add(len)
        .ok_or(DomainError::DeviceSecretUnavailable)?;
    let slice = buf
        .get(*offset..end)
        .ok_or(DomainError::DeviceSecretUnavailable)?;
    *offset = end;
    Ok(slice)
}

fn read_u8(buf: &[u8], offset: &mut usize) -> Result<u8, DomainError> {
    let s = read_slice(buf, offset, 1)?;
    s.first()
        .copied()
        .ok_or(DomainError::DeviceSecretUnavailable)
}

fn read_u16(buf: &[u8], offset: &mut usize) -> Result<u16, DomainError> {
    let s = read_slice(buf, offset, U16_BYTES)?;
    let arr: [u8; U16_BYTES] = s
        .try_into()
        .map_err(|_| DomainError::DeviceSecretUnavailable)?;
    Ok(u16::from_be_bytes(arr))
}

/// Deterministic in-memory Windows CNG simulator for testing TPM 2.0 and Software KSP fallback.
#[doc(hidden)]
#[derive(Debug)]
pub struct VirtualWinCngBackend {
    state: Mutex<VirtualWinCngState>,
}

#[derive(Debug)]
struct VirtualWinCngState {
    hardware_key_seed: [u8; KDF_SECRET_LEN],
    software_key_seed: [u8; KDF_SECRET_LEN],
    tpm_available: bool,
    software_ksp_available: bool,
    memory: Option<DeviceMemoryMib>,
    persisted_keys: Vec<(WinCngProviderTier, String)>,
}

impl VirtualWinCngBackend {
    pub fn new(
        tpm_available: bool,
        software_ksp_available: bool,
        memory: Option<DeviceMemoryMib>,
    ) -> Self {
        Self {
            state: Mutex::new(VirtualWinCngState {
                hardware_key_seed: [0xA5; KDF_SECRET_LEN],
                software_key_seed: [0x5A; KDF_SECRET_LEN],
                tpm_available,
                software_ksp_available,
                memory,
                persisted_keys: Vec::new(),
            }),
        }
    }
}

impl WinCngBackend for VirtualWinCngBackend {
    fn probe_provider(&self, tier: WinCngProviderTier) -> Result<(), WinCngBackendError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| WinCngBackendError::ProviderUnavailable)?;
        let ok = match tier {
            WinCngProviderTier::PlatformTpm => guard.tpm_available,
            WinCngProviderTier::SoftwareKsp => guard.software_ksp_available,
        };
        if ok {
            Ok(())
        } else {
            Err(WinCngBackendError::ProviderUnavailable)
        }
    }

    fn create_and_seal(
        &self,
        tier: WinCngProviderTier,
        key_name: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, WinCngBackendError> {
        self.probe_provider(tier)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| WinCngBackendError::KeyOperationFailed)?;
        if guard
            .persisted_keys
            .iter()
            .any(|(t, k)| *t == tier && k == key_name)
        {
            return Err(WinCngBackendError::KeyOperationFailed);
        }
        guard.persisted_keys.push((tier, key_name.to_owned()));
        let seed = match tier {
            WinCngProviderTier::PlatformTpm => guard.hardware_key_seed,
            WinCngProviderTier::SoftwareKsp => guard.software_key_seed,
        };
        let sealed: Vec<u8> = plaintext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ seed.get(i % KDF_SECRET_LEN).copied().unwrap_or(0))
            .collect();
        Ok(sealed)
    }

    fn open_and_unseal(
        &self,
        tier: WinCngProviderTier,
        key_name: &str,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, WinCngBackendError> {
        self.probe_provider(tier)?;
        let guard = self
            .state
            .lock()
            .map_err(|_| WinCngBackendError::CryptoOperationFailed)?;
        if !guard
            .persisted_keys
            .iter()
            .any(|(t, k)| *t == tier && k == key_name)
        {
            return Err(WinCngBackendError::KeyOperationFailed);
        }
        let seed = match tier {
            WinCngProviderTier::PlatformTpm => guard.hardware_key_seed,
            WinCngProviderTier::SoftwareKsp => guard.software_key_seed,
        };
        let plain: Vec<u8> = ciphertext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ seed.get(i % KDF_SECRET_LEN).copied().unwrap_or(0))
            .collect();
        Ok(Zeroizing::new(plain))
    }

    fn query_memory_mib(&self) -> Option<DeviceMemoryMib> {
        self.state.lock().ok().and_then(|g| g.memory)
    }
}
