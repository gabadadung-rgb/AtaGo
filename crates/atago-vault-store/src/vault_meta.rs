//! Authenticated pre-login protection metadata (`vault_meta.bin`, ADR-0104).
//!
//! Layout (44 bytes):
//! - `[0..8]`: `VAULT_META_MAGIC` (`ATAGOMTA`)
//! - `[8]`: `VAULT_META_VERSION` (`1`)
//! - `[9]`: platform tag (`1` = Android, `2` = iOS, `3` = Windows)
//! - `[10]`: protection level tag (`1` = Hardware, `2` = Software)
//! - `[11]`: device passcode status tag (`1` = Enabled, `2` = Disabled, `3` = Unknown)
//! - `[12..44]`: 32-byte BLAKE3 tag over `VAULT_META_HASH_DOMAIN || device_id || tenant_id || header`

use atago_core::constants::CASUAL_PROTECTION_LABEL_ID;
use atago_core::error::DomainError;
use atago_core::vault_blob::VaultContext;
use atago_core::vault_policy::{
    DevicePasscodeStatus, ProtectionAssessment, ProtectionLevel, VaultPlatform,
};

use crate::constants::{
    SLOT_HASH_LEN, VAULT_META_HASH_DOMAIN, VAULT_META_HEADER_LEN, VAULT_META_LEN, VAULT_META_MAGIC,
    VAULT_META_VERSION,
};

const TAG_PLATFORM_ANDROID: u8 = 1;
const TAG_PLATFORM_IOS: u8 = 2;
const TAG_PLATFORM_WINDOWS: u8 = 3;

const TAG_LEVEL_HARDWARE: u8 = 1;
const TAG_LEVEL_SOFTWARE: u8 = 2;

const TAG_PASSCODE_ENABLED: u8 = 1;
const TAG_PASSCODE_DISABLED: u8 = 2;
const TAG_PASSCODE_UNKNOWN: u8 = 3;

const OFF_MAGIC_END: usize = 8;
const OFF_VERSION: usize = 8;
const OFF_PLATFORM: usize = 9;
const OFF_LEVEL: usize = 10;
const OFF_PASSCODE: usize = 11;

/// Pre-login device protection metadata stored alongside `pin_state.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultProtectionMeta {
    pub platform: VaultPlatform,
    pub level: ProtectionLevel,
    pub passcode: DevicePasscodeStatus,
}

impl VaultProtectionMeta {
    /// Builds metadata from a validated [`ProtectionAssessment`].
    pub fn from_assessment(assessment: &ProtectionAssessment) -> Self {
        Self {
            platform: assessment.platform,
            level: assessment.level,
            passcode: assessment.passcode,
        }
    }

    /// True when Windows software KSP fallback is active ("perlindungan kasual").
    pub fn is_casual_protection(&self) -> bool {
        matches!(self.platform, VaultPlatform::Windows)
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
    pub fn encode(&self, ctx: &VaultContext<'_>) -> Result<[u8; VAULT_META_LEN], DomainError> {
        let header = self.build_header()?;
        let tag = compute_meta_tag(&header, ctx);
        let mut out = [0u8; VAULT_META_LEN];
        let (head_dst, tag_dst) = out.split_at_mut(VAULT_META_HEADER_LEN);
        head_dst.copy_from_slice(&header);
        tag_dst.copy_from_slice(&tag);
        Ok(out)
    }

    /// Parses and verifies the BLAKE3 tag bound to `ctx`. Fails closed with `InvalidVaultMeta`.
    pub fn decode(bytes: &[u8], ctx: &VaultContext<'_>) -> Result<Self, DomainError> {
        if bytes.len() != VAULT_META_LEN {
            return Err(DomainError::InvalidVaultMeta);
        }
        let header: [u8; VAULT_META_HEADER_LEN] = bytes
            .get(..VAULT_META_HEADER_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(DomainError::InvalidVaultMeta)?;
        let tag: [u8; SLOT_HASH_LEN] = bytes
            .get(VAULT_META_HEADER_LEN..VAULT_META_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(DomainError::InvalidVaultMeta)?;
        let expected_tag = compute_meta_tag(&header, ctx);
        if !constant_time_eq_32(&tag, &expected_tag) {
            return Err(DomainError::InvalidVaultMeta);
        }
        parse_header(&header)
    }

    fn build_header(&self) -> Result<[u8; VAULT_META_HEADER_LEN], DomainError> {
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
}

fn encode_platform(platform: VaultPlatform) -> Result<u8, DomainError> {
    match platform {
        VaultPlatform::Android => Ok(TAG_PLATFORM_ANDROID),
        VaultPlatform::Ios => Ok(TAG_PLATFORM_IOS),
        VaultPlatform::Windows => Ok(TAG_PLATFORM_WINDOWS),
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

fn parse_header(header: &[u8; VAULT_META_HEADER_LEN]) -> Result<VaultProtectionMeta, DomainError> {
    let magic = header
        .get(..OFF_MAGIC_END)
        .ok_or(DomainError::InvalidVaultMeta)?;
    if magic != VAULT_META_MAGIC {
        return Err(DomainError::InvalidVaultMeta);
    }
    let version = *header
        .get(OFF_VERSION)
        .ok_or(DomainError::InvalidVaultMeta)?;
    if version != VAULT_META_VERSION {
        return Err(DomainError::InvalidVaultMeta);
    }
    let platform = match *header
        .get(OFF_PLATFORM)
        .ok_or(DomainError::InvalidVaultMeta)?
    {
        TAG_PLATFORM_ANDROID => VaultPlatform::Android,
        TAG_PLATFORM_IOS => VaultPlatform::Ios,
        TAG_PLATFORM_WINDOWS => VaultPlatform::Windows,
        _ => return Err(DomainError::InvalidVaultMeta),
    };
    let level = match *header.get(OFF_LEVEL).ok_or(DomainError::InvalidVaultMeta)? {
        TAG_LEVEL_HARDWARE => ProtectionLevel::Hardware,
        TAG_LEVEL_SOFTWARE => ProtectionLevel::Software,
        _ => return Err(DomainError::InvalidVaultMeta),
    };
    let passcode = match *header
        .get(OFF_PASSCODE)
        .ok_or(DomainError::InvalidVaultMeta)?
    {
        TAG_PASSCODE_ENABLED => DevicePasscodeStatus::Enabled,
        TAG_PASSCODE_DISABLED => DevicePasscodeStatus::Disabled,
        TAG_PASSCODE_UNKNOWN => DevicePasscodeStatus::Unknown,
        _ => return Err(DomainError::InvalidVaultMeta),
    };
    Ok(VaultProtectionMeta {
        platform,
        level,
        passcode,
    })
}

fn compute_meta_tag(
    header: &[u8; VAULT_META_HEADER_LEN],
    ctx: &VaultContext<'_>,
) -> [u8; SLOT_HASH_LEN] {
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
