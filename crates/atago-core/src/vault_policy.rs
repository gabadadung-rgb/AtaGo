//! Pure device protection policy for the local vault (SAD 6, ADR-0060, ADR-0104).

use crate::argon2id::KdfParams;
use crate::constants::{
    MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB, MIN_SOFTWARE_VAULT_RAM_MIB, MIN_VAULT_PIN_LEN,
};
use crate::error::DomainError;
use crate::ports::DeviceSecurityPort;

/// Target operating system family for local vault protection (ADR-0060 P2-D, ADR-0104).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VaultPlatform {
    Android,
    Ios,
    Windows,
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

fn evaluate_windows(
    level: ProtectionLevel,
    passcode: DevicePasscodeStatus,
    memory: Option<DeviceMemoryMib>,
) -> Result<ProtectionAssessment, DomainError> {
    match level {
        ProtectionLevel::Hardware => Ok(ProtectionAssessment {
            platform: VaultPlatform::Windows,
            level,
            passcode,
            is_casual_protection: false,
            required_kdf: KdfParams::hardware_tier(),
        }),
        ProtectionLevel::Software => {
            verify_software_memory(memory)?;
            Ok(ProtectionAssessment {
                platform: VaultPlatform::Windows,
                level,
                passcode,
                is_casual_protection: true,
                required_kdf: KdfParams::software_tier(),
            })
        }
        _ => Err(DomainError::HardwareKeystoreRequired),
    }
}

/// Evaluates platform protection level, passcode status, and RAM thresholds (ADR-0104).
pub fn evaluate_device_protection(
    port: &impl DeviceSecurityPort,
) -> Result<ProtectionAssessment, DomainError> {
    let platform = port.platform();
    let level = port.protection_level();
    let passcode = port.passcode_status();
    match platform {
        VaultPlatform::Android => match level {
            ProtectionLevel::Hardware => Ok(ProtectionAssessment {
                platform,
                level,
                passcode,
                is_casual_protection: false,
                required_kdf: KdfParams::hardware_tier(),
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
                })
            }
            ProtectionLevel::Hardware => Err(DomainError::DevicePasscodeRequired),
            _ => Err(DomainError::HardwareKeystoreRequired),
        },
        VaultPlatform::Windows => evaluate_windows(level, passcode, port.memory_stats()),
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
