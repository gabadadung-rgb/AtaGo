//! Pure device protection policy for the local vault (SAD 6, ADR-0060, ADR-0104, ADR-0116, ADR-0136).

use crate::argon2id::KdfParams;
use crate::constants::{
    MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB, MIN_SOFTWARE_VAULT_RAM_MIB, MIN_VAULT_PIN_LEN,
};
use crate::error::DomainError;
use crate::ports::DeviceSecurityPort;

/// Target operating system family for local vault protection (ADR-0060 P2-D, ADR-0104, ADR-0122).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VaultPlatform {
    Android,
    Ios,
    Windows,
    Linux,
}

/// Hardware or software protection tier reported by the platform adapter (ADR-0104).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtectionLevel {
    Hardware,
    Software,
    Unavailable,
}

/// Device screen-lock passcode status reported by the OS (ADR-0060 P4-C).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicePasscodeStatus {
    Enabled,
    Disabled,
    Unknown,
}

/// Tenant-level hardware requirement policy for local vaults (SAD 14, ADR-0060, ADR-0116, ADR-0122).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum VaultTierPolicy {
    /// Standard tenant: Windows and Linux may use `Software` ("perlindungan kasual") if RAM >= threshold.
    #[default]
    Standard,
    /// High-value tenant: Hardware keystore/TPM is required on all platforms, including Windows and Linux.
    HighValue,
}

/// Auditable trigger explaining why Windows CNG/TPM fell back to software KSP (ADR-0116).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WindowsFallbackReason {
    /// No TPM 2.0 is present or TPM is disabled in firmware.
    TpmAbsentOrDisabled,
    /// Windows Platform Crypto Provider (PCP/CNG) is unavailable or denied.
    CngPlatformProviderUnavailable,
    /// TPM key storage or health attestation failed during setup/unlock.
    TpmKeyStorageFailed,
}

/// Auditable trigger explaining why Linux TPM 2.0 (`/dev/tpmrm0`) fell back to software protection (ADR-0122, ADR-0136).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinuxFallbackReason {
    /// `/dev/tpmrm0` is absent or TPM 2.0 is disabled in firmware/kernel.
    TpmAbsentOrDisabled,
    /// `/dev/tpmrm0` exists, but the OS user lacks read/write access permissions.
    TpmDevicePermissionDenied,
    /// TPM 2.0 probe, resource manager communication, or key seal/unseal failed.
    TpmKeyStorageFailed,
}

/// Policy knobs controlling strict fallback audit and high-value tenant enforcement (ADR-0116, ADR-0136).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VaultPolicyOptions {
    pub tier_policy: VaultTierPolicy,
    pub require_auditable_fallback: bool,
}

impl VaultPolicyOptions {
    /// Standard tenant requiring an explicit auditable reason whenever Windows or Linux uses software mode.
    pub const fn strict_standard() -> Self {
        Self {
            tier_policy: VaultTierPolicy::Standard,
            require_auditable_fallback: true,
        }
    }

    /// High-value tenant requiring hardware keystore/TPM across all platforms.
    pub const fn high_value() -> Self {
        Self {
            tier_policy: VaultTierPolicy::HighValue,
            require_auditable_fallback: true,
        }
    }
}

/// Physical and currently available RAM in MiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceMemoryMib {
    pub total_mib: u64,
    pub available_mib: u64,
}

/// Validated protection policy result for the active device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectionAssessment {
    pub platform: VaultPlatform,
    pub level: ProtectionLevel,
    pub passcode: DevicePasscodeStatus,
    pub is_casual_protection: bool,
    pub required_kdf: KdfParams,
    pub tier_policy: VaultTierPolicy,
    pub windows_fallback_reason: Option<WindowsFallbackReason>,
    pub linux_fallback_reason: Option<LinuxFallbackReason>,
}

/// Enforces `MIN_VAULT_PIN_LEN` when provisioning or changing a vault PIN (ADR-0104).
pub fn validate_new_pin_length(pin: &[u8]) -> Result<(), DomainError> {
    if pin.len() < MIN_VAULT_PIN_LEN {
        return Err(DomainError::PinTooShort {
            min_len: MIN_VAULT_PIN_LEN,
            actual_len: pin.len(),
        });
    }
    Ok(())
}

fn verify_software_memory(mem: Option<DeviceMemoryMib>) -> Result<(), DomainError> {
    let stats = mem.unwrap_or(DeviceMemoryMib {
        total_mib: 0,
        available_mib: 0,
    });
    if stats.total_mib < MIN_SOFTWARE_VAULT_RAM_MIB
        || stats.available_mib < MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB
    {
        return Err(DomainError::InsufficientDeviceMemory {
            required_total_mib: MIN_SOFTWARE_VAULT_RAM_MIB,
            required_avail_mib: MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB,
            actual_total_mib: stats.total_mib,
            actual_avail_mib: stats.available_mib,
        });
    }
    Ok(())
}

fn validate_fallback_consistency(
    platform: VaultPlatform,
    level: ProtectionLevel,
    windows_fallback: Option<WindowsFallbackReason>,
    linux_fallback: Option<LinuxFallbackReason>,
) -> Result<(), DomainError> {
    if windows_fallback.is_some()
        && (platform != VaultPlatform::Windows || level != ProtectionLevel::Software)
    {
        return Err(DomainError::InconsistentProtectionReport);
    }
    if linux_fallback.is_some()
        && (platform != VaultPlatform::Linux || level != ProtectionLevel::Software)
    {
        return Err(DomainError::InconsistentProtectionReport);
    }
    Ok(())
}

fn evaluate_windows(
    level: ProtectionLevel,
    passcode: DevicePasscodeStatus,
    memory: Option<DeviceMemoryMib>,
    fallback: Option<WindowsFallbackReason>,
    options: VaultPolicyOptions,
) -> Result<ProtectionAssessment, DomainError> {
    match level {
        ProtectionLevel::Hardware => Ok(ProtectionAssessment {
            platform: VaultPlatform::Windows,
            level,
            passcode,
            is_casual_protection: false,
            required_kdf: KdfParams::hardware_tier(),
            tier_policy: options.tier_policy,
            windows_fallback_reason: None,
            linux_fallback_reason: None,
        }),
        ProtectionLevel::Software => {
            if options.tier_policy == VaultTierPolicy::HighValue {
                return Err(DomainError::HardwareKeystoreRequired);
            }
            if options.require_auditable_fallback && fallback.is_none() {
                return Err(DomainError::WindowsFallbackReasonRequired);
            }
            verify_software_memory(memory)?;
            Ok(ProtectionAssessment {
                platform: VaultPlatform::Windows,
                level,
                passcode,
                is_casual_protection: true,
                required_kdf: KdfParams::software_tier(),
                tier_policy: options.tier_policy,
                windows_fallback_reason: fallback,
                linux_fallback_reason: None,
            })
        }
        _ => Err(DomainError::HardwareKeystoreRequired),
    }
}

fn evaluate_linux(
    level: ProtectionLevel,
    passcode: DevicePasscodeStatus,
    memory: Option<DeviceMemoryMib>,
    fallback: Option<LinuxFallbackReason>,
    options: VaultPolicyOptions,
) -> Result<ProtectionAssessment, DomainError> {
    match level {
        ProtectionLevel::Hardware => Ok(ProtectionAssessment {
            platform: VaultPlatform::Linux,
            level,
            passcode,
            is_casual_protection: false,
            required_kdf: KdfParams::hardware_tier(),
            tier_policy: options.tier_policy,
            windows_fallback_reason: None,
            linux_fallback_reason: None,
        }),
        ProtectionLevel::Software => {
            if options.tier_policy == VaultTierPolicy::HighValue {
                return Err(DomainError::HardwareKeystoreRequired);
            }
            if options.require_auditable_fallback && fallback.is_none() {
                return Err(DomainError::LinuxFallbackReasonRequired);
            }
            verify_software_memory(memory)?;
            Ok(ProtectionAssessment {
                platform: VaultPlatform::Linux,
                level,
                passcode,
                is_casual_protection: true,
                required_kdf: KdfParams::software_tier(),
                tier_policy: options.tier_policy,
                windows_fallback_reason: None,
                linux_fallback_reason: fallback,
            })
        }
        _ => Err(DomainError::HardwareKeystoreRequired),
    }
}

/// Evaluates platform protection level, passcode status, and RAM thresholds with standard policy.
pub fn evaluate_device_protection(
    port: &impl DeviceSecurityPort,
) -> Result<ProtectionAssessment, DomainError> {
    evaluate_device_protection_with_options(port, VaultPolicyOptions::default())
}

/// Evaluates device protection under explicit tenant tier and OS fallback audit policy (ADR-0116, ADR-0136).
pub fn evaluate_device_protection_with_options(
    port: &impl DeviceSecurityPort,
    options: VaultPolicyOptions,
) -> Result<ProtectionAssessment, DomainError> {
    let platform = port.platform();
    let level = port.protection_level();
    let passcode = port.passcode_status();
    let windows_fallback = port.windows_fallback_reason();
    let linux_fallback = port.linux_fallback_reason();
    validate_fallback_consistency(platform, level, windows_fallback, linux_fallback)?;

    match platform {
        VaultPlatform::Android => match level {
            ProtectionLevel::Hardware => Ok(ProtectionAssessment {
                platform,
                level,
                passcode,
                is_casual_protection: false,
                required_kdf: KdfParams::hardware_tier(),
                tier_policy: options.tier_policy,
                windows_fallback_reason: None,
                linux_fallback_reason: None,
            }),
            _ => Err(DomainError::HardwareKeystoreRequired),
        },
        VaultPlatform::Ios => match level {
            ProtectionLevel::Hardware if passcode == DevicePasscodeStatus::Enabled => {
                Ok(ProtectionAssessment {
                    platform,
                    level,
                    passcode,
                    is_casual_protection: false,
                    required_kdf: KdfParams::hardware_tier(),
                    tier_policy: options.tier_policy,
                    windows_fallback_reason: None,
                    linux_fallback_reason: None,
                })
            }
            ProtectionLevel::Hardware => Err(DomainError::DevicePasscodeRequired),
            _ => Err(DomainError::HardwareKeystoreRequired),
        },
        VaultPlatform::Windows => evaluate_windows(
            level,
            passcode,
            port.memory_stats(),
            windows_fallback,
            options,
        ),
        VaultPlatform::Linux => evaluate_linux(
            level,
            passcode,
            port.memory_stats(),
            linux_fallback,
            options,
        ),
    }
}

/// Rejects KDF tier mismatches between the sealed blob header and active device policy (ADR-0104).
pub fn verify_blob_kdf_matches_policy(
    blob_params: KdfParams,
    assessment: &ProtectionAssessment,
) -> Result<(), DomainError> {
    if blob_params != assessment.required_kdf {
        return Err(DomainError::ProtectionDowngradeRejected);
    }
    Ok(())
}
