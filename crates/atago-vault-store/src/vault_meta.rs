//! Authenticated pre-login protection metadata (`vault_meta.bin`, ADR-0104, ADR-0116, ADR-0136).
//!
//! Layout v1 (44 bytes, legacy Standard without fallback):
//! - `[0..8]`: `VAULT_META_MAGIC` (`ATAGOMTA`)
//! - `[8]`: `VAULT_META_VERSION` (`1`)
//! - `[9]`: platform tag (`1` = Android, `2` = iOS, `3` = Windows, `4` = Linux)
//! - `[10]`: protection level tag (`1` = Hardware, `2` = Software)
//! - `[11]`: device passcode status tag (`1` = Enabled, `2` = Disabled, `3` = Unknown)
//! - `[12..44]`: 32-byte BLAKE3 tag over `VAULT_META_HASH_DOMAIN || device_id || tenant_id || header`
//!
//! Layout v2 (46 bytes, ADR-0116, ADR-0136):
//! - `[0..12]`: same header prefix with version `2` at `[8]`
//! - `[12]`: `tier_policy` tag (`1` = Standard, `2` = HighValue)
//! - `[13]`: `fallback_reason` tag (`0` = None, `1`..=`3` = Windows, `4`..=`6` = Linux)
//! - `[14..46]`: 32-byte BLAKE3 tag over `VAULT_META_HASH_DOMAIN || device_id || tenant_id || header`

use atago_core::constants::CASUAL_PROTECTION_LABEL_ID;
use atago_core::error::DomainError;
use atago_core::vault_blob::VaultContext;
use atago_core::vault_policy::{
    DevicePasscodeStatus, LinuxFallbackReason, ProtectionAssessment, ProtectionLevel,
    VaultPlatform, VaultTierPolicy, WindowsFallbackReason,
};

use crate::constants::{
    SLOT_HASH_LEN, VAULT_META_HASH_DOMAIN, VAULT_META_HEADER_LEN, VAULT_META_HEADER_V2_LEN,
    VAULT_META_LEN, VAULT_META_MAGIC, VAULT_META_V2_LEN, VAULT_META_VERSION, VAULT_META_VERSION_V2,
};

const TAG_PLATFORM_ANDROID: u8 = 1;
const TAG_PLATFORM_IOS: u8 = 2;
const TAG_PLATFORM_WINDOWS: u8 = 3;
const TAG_PLATFORM_LINUX: u8 = 4;

const TAG_LEVEL_HARDWARE: u8 = 1;
const TAG_LEVEL_SOFTWARE: u8 = 2;

const TAG_PASSCODE_ENABLED: u8 = 1;
const TAG_PASSCODE_DISABLED: u8 = 2;
const TAG_PASSCODE_UNKNOWN: u8 = 3;

const TAG_TIER_STANDARD: u8 = 1;
const TAG_TIER_HIGH_VALUE: u8 = 2;

const TAG_FALLBACK_NONE: u8 = 0;
const TAG_FALLBACK_TPM_ABSENT: u8 = 1;
const TAG_FALLBACK_CNG_UNAVAILABLE: u8 = 2;
const TAG_FALLBACK_TPM_KEY_FAILED: u8 = 3;
const TAG_FALLBACK_LINUX_TPM_ABSENT: u8 = 4;
const TAG_FALLBACK_LINUX_TPM_PERMISSION: u8 = 5;
const TAG_FALLBACK_LINUX_TPM_KEY_FAILED: u8 = 6;

const OFF_MAGIC_END: usize = 8;
const OFF_VERSION: usize = 8;
const OFF_PLATFORM: usize = 9;
const OFF_LEVEL: usize = 10;
const OFF_PASSCODE: usize = 11;
const OFF_TIER: usize = 12;
const OFF_FALLBACK: usize = 13;

/// Pre-login device protection metadata stored alongside `pin_state.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultProtectionMeta {
    pub platform: VaultPlatform,
    pub level: ProtectionLevel,
    pub passcode: DevicePasscodeStatus,
    pub tier_policy: VaultTierPolicy,
    pub windows_fallback_reason: Option<WindowsFallbackReason>,
    pub linux_fallback_reason: Option<LinuxFallbackReason>,
}

impl VaultProtectionMeta {
    /// Builds metadata from a validated [`ProtectionAssessment`].
    pub fn from_assessment(assessment: &ProtectionAssessment) -> Self {
        Self {
            platform: assessment.platform,
            level: assessment.level,
            passcode: assessment.passcode,
            tier_policy: assessment.tier_policy,
            windows_fallback_reason: assessment.windows_fallback_reason,
            linux_fallback_reason: assessment.linux_fallback_reason,
        }
    }

    /// True when Windows or Linux software fallback is active ("perlindungan kasual").
    pub fn is_casual_protection(&self) -> bool {
        matches!(self.platform, VaultPlatform::Windows | VaultPlatform::Linux)
            && matches!(self.level, ProtectionLevel::Software)
    }

    /// Returns `"perlindungan kasual"` when casual software protection is active.
    pub fn casual_label(&self) -> Option<&'static str> {
        if self.is_casual_protection() {
            Some(CASUAL_PROTECTION_LABEL_ID)
        } else {
            None
        }
    }

    /// Encodes and authenticates metadata bound to `ctx` (`device_id` + `tenant_id`).
    /// Keeps v1 44-byte encoding for legacy `Standard` without fallback, and writes v2 (46 bytes)
    /// when `HighValue` or a Windows/Linux fallback reason is recorded.
    pub fn encode(&self, ctx: &VaultContext<'_>) -> Result<Vec<u8>, DomainError> {
        validate_meta_consistency(self)?;
        if self.tier_policy == VaultTierPolicy::Standard
            && self.windows_fallback_reason.is_none()
            && self.linux_fallback_reason.is_none()
        {
            let header = self.build_header_v1()?;
            let tag = compute_meta_tag(&header, ctx);
            let mut out = Vec::with_capacity(VAULT_META_LEN);
            out.extend_from_slice(&header);
            out.extend_from_slice(&tag);
            Ok(out)
        } else {
            let header = self.build_header_v2()?;
            let tag = compute_meta_tag(&header, ctx);
            let mut out = Vec::with_capacity(VAULT_META_V2_LEN);
            out.extend_from_slice(&header);
            out.extend_from_slice(&tag);
            Ok(out)
        }
    }

    /// Parses and verifies the BLAKE3 tag bound to `ctx`. Fails closed with `InvalidVaultMeta`.
    pub fn decode(bytes: &[u8], ctx: &VaultContext<'_>) -> Result<Self, DomainError> {
        let header_len = match bytes.len() {
            VAULT_META_LEN => VAULT_META_HEADER_LEN,
            VAULT_META_V2_LEN => VAULT_META_HEADER_V2_LEN,
            _ => return Err(DomainError::InvalidVaultMeta),
        };
        let header = bytes
            .get(..header_len)
            .ok_or(DomainError::InvalidVaultMeta)?;
        let tag: [u8; SLOT_HASH_LEN] = bytes
            .get(header_len..bytes.len())
            .and_then(|s| s.try_into().ok())
            .ok_or(DomainError::InvalidVaultMeta)?;
        let expected_tag = compute_meta_tag(header, ctx);
        if !constant_time_eq_32(&tag, &expected_tag) {
            return Err(DomainError::InvalidVaultMeta);
        }
        let meta = if header_len == VAULT_META_HEADER_LEN {
            parse_header_v1(header)?
        } else {
            parse_header_v2(header)?
        };
        validate_meta_consistency(&meta)?;
        Ok(meta)
    }

    fn build_header_v1(&self) -> Result<[u8; VAULT_META_HEADER_LEN], DomainError> {
        let platform_tag = encode_platform(self.platform)?;
        let level_tag = encode_level(self.level)?;
        let passcode_tag = encode_passcode(self.passcode);
        let mut header = [0u8; VAULT_META_HEADER_LEN];
        let (magic_dst, rest) = header.split_at_mut(OFF_MAGIC_END);
        magic_dst.copy_from_slice(&VAULT_META_MAGIC);
        let [ver, plat, lvl, pass] = rest else {
            return Err(DomainError::InvalidVaultMeta);
        };
        *ver = VAULT_META_VERSION;
        *plat = platform_tag;
        *lvl = level_tag;
        *pass = passcode_tag;
        Ok(header)
    }

    fn build_header_v2(&self) -> Result<[u8; VAULT_META_HEADER_V2_LEN], DomainError> {
        let platform_tag = encode_platform(self.platform)?;
        let level_tag = encode_level(self.level)?;
        let passcode_tag = encode_passcode(self.passcode);
        let tier_tag = encode_tier(self.tier_policy)?;
        let fallback_tag = encode_fallback(
            self.platform,
            self.windows_fallback_reason,
            self.linux_fallback_reason,
        )?;
        let mut header = [0u8; VAULT_META_HEADER_V2_LEN];
        let (magic_dst, rest) = header.split_at_mut(OFF_MAGIC_END);
        magic_dst.copy_from_slice(&VAULT_META_MAGIC);
        let [ver, plat, lvl, pass, tier, fb] = rest else {
            return Err(DomainError::InvalidVaultMeta);
        };
        *ver = VAULT_META_VERSION_V2;
        *plat = platform_tag;
        *lvl = level_tag;
        *pass = passcode_tag;
        *tier = tier_tag;
        *fb = fallback_tag;
        Ok(header)
    }
}

fn validate_meta_consistency(meta: &VaultProtectionMeta) -> Result<(), DomainError> {
    if meta.tier_policy == VaultTierPolicy::HighValue && meta.level != ProtectionLevel::Hardware {
        return Err(DomainError::InvalidVaultMeta);
    }
    if meta.windows_fallback_reason.is_some()
        && (meta.platform != VaultPlatform::Windows || meta.level != ProtectionLevel::Software)
    {
        return Err(DomainError::InvalidVaultMeta);
    }
    if meta.linux_fallback_reason.is_some()
        && (meta.platform != VaultPlatform::Linux || meta.level != ProtectionLevel::Software)
    {
        return Err(DomainError::InvalidVaultMeta);
    }
    Ok(())
}

fn encode_platform(platform: VaultPlatform) -> Result<u8, DomainError> {
    match platform {
        VaultPlatform::Android => Ok(TAG_PLATFORM_ANDROID),
        VaultPlatform::Ios => Ok(TAG_PLATFORM_IOS),
        VaultPlatform::Windows => Ok(TAG_PLATFORM_WINDOWS),
        VaultPlatform::Linux => Ok(TAG_PLATFORM_LINUX),
        _ => Err(DomainError::InvalidVaultMeta),
    }
}

fn encode_level(level: ProtectionLevel) -> Result<u8, DomainError> {
    match level {
        ProtectionLevel::Hardware => Ok(TAG_LEVEL_HARDWARE),
        ProtectionLevel::Software => Ok(TAG_LEVEL_SOFTWARE),
        _ => Err(DomainError::InvalidVaultMeta),
    }
}

fn encode_passcode(passcode: DevicePasscodeStatus) -> u8 {
    match passcode {
        DevicePasscodeStatus::Enabled => TAG_PASSCODE_ENABLED,
        DevicePasscodeStatus::Disabled => TAG_PASSCODE_DISABLED,
        DevicePasscodeStatus::Unknown => TAG_PASSCODE_UNKNOWN,
    }
}

fn encode_tier(tier: VaultTierPolicy) -> Result<u8, DomainError> {
    match tier {
        VaultTierPolicy::Standard => Ok(TAG_TIER_STANDARD),
        VaultTierPolicy::HighValue => Ok(TAG_TIER_HIGH_VALUE),
        _ => Err(DomainError::InvalidVaultMeta),
    }
}

fn encode_fallback(
    platform: VaultPlatform,
    windows_reason: Option<WindowsFallbackReason>,
    linux_reason: Option<LinuxFallbackReason>,
) -> Result<u8, DomainError> {
    match (platform, windows_reason, linux_reason) {
        (_, None, None) => Ok(TAG_FALLBACK_NONE),
        (VaultPlatform::Windows, Some(WindowsFallbackReason::TpmAbsentOrDisabled), None) => {
            Ok(TAG_FALLBACK_TPM_ABSENT)
        }
        (
            VaultPlatform::Windows,
            Some(WindowsFallbackReason::CngPlatformProviderUnavailable),
            None,
        ) => Ok(TAG_FALLBACK_CNG_UNAVAILABLE),
        (VaultPlatform::Windows, Some(WindowsFallbackReason::TpmKeyStorageFailed), None) => {
            Ok(TAG_FALLBACK_TPM_KEY_FAILED)
        }
        (VaultPlatform::Linux, None, Some(LinuxFallbackReason::TpmAbsentOrDisabled)) => {
            Ok(TAG_FALLBACK_LINUX_TPM_ABSENT)
        }
        (VaultPlatform::Linux, None, Some(LinuxFallbackReason::TpmDevicePermissionDenied)) => {
            Ok(TAG_FALLBACK_LINUX_TPM_PERMISSION)
        }
        (VaultPlatform::Linux, None, Some(LinuxFallbackReason::TpmKeyStorageFailed)) => {
            Ok(TAG_FALLBACK_LINUX_TPM_KEY_FAILED)
        }
        _ => Err(DomainError::InvalidVaultMeta),
    }
}

fn parse_common_prefix(
    header: &[u8],
    expected_version: u8,
) -> Result<(VaultPlatform, ProtectionLevel, DevicePasscodeStatus), DomainError> {
    if header.get(..OFF_MAGIC_END) != Some(VAULT_META_MAGIC.as_slice()) {
        return Err(DomainError::InvalidVaultMeta);
    }
    if header.get(OFF_VERSION) != Some(&expected_version) {
        return Err(DomainError::InvalidVaultMeta);
    }
    let platform = match header.get(OFF_PLATFORM) {
        Some(&TAG_PLATFORM_ANDROID) => VaultPlatform::Android,
        Some(&TAG_PLATFORM_IOS) => VaultPlatform::Ios,
        Some(&TAG_PLATFORM_WINDOWS) => VaultPlatform::Windows,
        Some(&TAG_PLATFORM_LINUX) => VaultPlatform::Linux,
        _ => return Err(DomainError::InvalidVaultMeta),
    };
    let level = match header.get(OFF_LEVEL) {
        Some(&TAG_LEVEL_HARDWARE) => ProtectionLevel::Hardware,
        Some(&TAG_LEVEL_SOFTWARE) => ProtectionLevel::Software,
        _ => return Err(DomainError::InvalidVaultMeta),
    };
    let passcode = match header.get(OFF_PASSCODE) {
        Some(&TAG_PASSCODE_ENABLED) => DevicePasscodeStatus::Enabled,
        Some(&TAG_PASSCODE_DISABLED) => DevicePasscodeStatus::Disabled,
        Some(&TAG_PASSCODE_UNKNOWN) => DevicePasscodeStatus::Unknown,
        _ => return Err(DomainError::InvalidVaultMeta),
    };
    Ok((platform, level, passcode))
}

fn parse_header_v1(header: &[u8]) -> Result<VaultProtectionMeta, DomainError> {
    let (platform, level, passcode) = parse_common_prefix(header, VAULT_META_VERSION)?;
    Ok(VaultProtectionMeta {
        platform,
        level,
        passcode,
        tier_policy: VaultTierPolicy::Standard,
        windows_fallback_reason: None,
        linux_fallback_reason: None,
    })
}

fn parse_header_v2(header: &[u8]) -> Result<VaultProtectionMeta, DomainError> {
    let (platform, level, passcode) = parse_common_prefix(header, VAULT_META_VERSION_V2)?;
    let tier_policy = match header.get(OFF_TIER) {
        Some(&TAG_TIER_STANDARD) => VaultTierPolicy::Standard,
        Some(&TAG_TIER_HIGH_VALUE) => VaultTierPolicy::HighValue,
        _ => return Err(DomainError::InvalidVaultMeta),
    };
    let (windows_fallback_reason, linux_fallback_reason) =
        match (platform, header.get(OFF_FALLBACK)) {
            (_, Some(&TAG_FALLBACK_NONE)) => (None, None),
            (VaultPlatform::Windows, Some(&TAG_FALLBACK_TPM_ABSENT)) => {
                (Some(WindowsFallbackReason::TpmAbsentOrDisabled), None)
            }
            (VaultPlatform::Windows, Some(&TAG_FALLBACK_CNG_UNAVAILABLE)) => (
                Some(WindowsFallbackReason::CngPlatformProviderUnavailable),
                None,
            ),
            (VaultPlatform::Windows, Some(&TAG_FALLBACK_TPM_KEY_FAILED)) => {
                (Some(WindowsFallbackReason::TpmKeyStorageFailed), None)
            }
            (VaultPlatform::Linux, Some(&TAG_FALLBACK_LINUX_TPM_ABSENT)) => {
                (None, Some(LinuxFallbackReason::TpmAbsentOrDisabled))
            }
            (VaultPlatform::Linux, Some(&TAG_FALLBACK_LINUX_TPM_PERMISSION)) => {
                (None, Some(LinuxFallbackReason::TpmDevicePermissionDenied))
            }
            (VaultPlatform::Linux, Some(&TAG_FALLBACK_LINUX_TPM_KEY_FAILED)) => {
                (None, Some(LinuxFallbackReason::TpmKeyStorageFailed))
            }
            _ => return Err(DomainError::InvalidVaultMeta),
        };
    Ok(VaultProtectionMeta {
        platform,
        level,
        passcode,
        tier_policy,
        windows_fallback_reason,
        linux_fallback_reason,
    })
}

fn compute_meta_tag(header: &[u8], ctx: &VaultContext<'_>) -> [u8; SLOT_HASH_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(VAULT_META_HASH_DOMAIN);
    hasher.update(ctx.device_id);
    hasher.update(ctx.tenant_id);
    hasher.update(header);
    *hasher.finalize().as_bytes()
}

fn constant_time_eq_32(a: &[u8; SLOT_HASH_LEN], b: &[u8; SLOT_HASH_LEN]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
