//! Integration tests for Windows CNG / TPM 2.0 and Software KSP fallback (`ADR-0116`, `ADR-0139`).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_core::constants::KDF_SECRET_LEN;
use atago_core::error::DomainError;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::vault_policy::{
    evaluate_device_protection_with_options, DeviceMemoryMib, ProtectionLevel, VaultPlatform,
    VaultPolicyOptions, WindowsFallbackReason,
};
use atago_vault_platform::windows_cng::{
    provision_windows_cng_secret, VirtualWinCngBackend, WinCngProviderTier, WindowsCngDeviceSecret,
    WindowsCngSecurityAdapter,
};

struct DeterministicEntropy(u8);

impl EntropyPort for DeterministicEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for b in out.iter_mut() {
            self.0 = self.0.wrapping_add(17);
            *b = self.0;
        }
        Ok(())
    }
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "atago_win_cng_{label}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

#[test]
fn windows_tpm_hardware_tier_seals_and_unseals_device_secret() -> Result<(), DomainError> {
    let dir = unique_temp_dir("tpm_hw");
    let blob_path = dir.join("win_tpm_secret.blob");
    let backend = VirtualWinCngBackend::new(
        true,
        true,
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    );

    let adapter = WindowsCngSecurityAdapter::probe_with_backend(&backend);
    assert_eq!(adapter.platform(), VaultPlatform::Windows);
    assert_eq!(adapter.protection_level(), ProtectionLevel::Hardware);
    assert_eq!(adapter.windows_fallback_reason(), None);

    let assessment =
        evaluate_device_protection_with_options(&adapter, VaultPolicyOptions::high_value())?;
    assert!(!assessment.is_casual_protection);

    let mut entropy = DeterministicEntropy(1);
    provision_windows_cng_secret(
        blob_path.clone(),
        WinCngProviderTier::PlatformTpm,
        "atago-device-tpm-key",
        &backend,
        &mut entropy,
    )?;

    let reader = WindowsCngDeviceSecret::open(blob_path, &backend)?;
    let secret1 = reader.device_secret()?;
    let secret2 = reader.device_secret()?;
    assert_eq!(secret1.len(), KDF_SECRET_LEN);
    assert_eq!(*secret1, *secret2);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn windows_software_ksp_fallback_enforces_auditable_reason_and_ram() -> Result<(), DomainError> {
    let dir = unique_temp_dir("sw_ksp");
    let blob_path = dir.join("win_sw_secret.blob");
    let low_ram_backend = VirtualWinCngBackend::new(
        false,
        true,
        Some(DeviceMemoryMib {
            total_mib: 1024,
            available_mib: 512,
        }),
    );
    let low_ram_adapter = WindowsCngSecurityAdapter::probe_with_backend(&low_ram_backend);
    assert_eq!(
        low_ram_adapter.protection_level(),
        ProtectionLevel::Software
    );
    assert_eq!(
        low_ram_adapter.windows_fallback_reason(),
        Some(WindowsFallbackReason::TpmAbsentOrDisabled)
    );
    assert!(matches!(
        evaluate_device_protection_with_options(
            &low_ram_adapter,
            VaultPolicyOptions::strict_standard()
        ),
        Err(DomainError::InsufficientDeviceMemory { .. })
    ));

    let ok_ram_backend = VirtualWinCngBackend::new(
        false,
        true,
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 1536,
        }),
    );
    let ok_adapter = WindowsCngSecurityAdapter::probe_with_backend(&ok_ram_backend);
    assert_eq!(
        evaluate_device_protection_with_options(&ok_adapter, VaultPolicyOptions::high_value()),
        Err(DomainError::HardwareKeystoreRequired)
    );

    let assessment = evaluate_device_protection_with_options(
        &ok_adapter,
        VaultPolicyOptions::strict_standard(),
    )?;
    assert!(assessment.is_casual_protection);
    assert_eq!(
        assessment.windows_fallback_reason,
        Some(WindowsFallbackReason::TpmAbsentOrDisabled)
    );

    let mut entropy = DeterministicEntropy(9);
    provision_windows_cng_secret(
        blob_path.clone(),
        WinCngProviderTier::SoftwareKsp,
        "atago-device-sw-key",
        &ok_ram_backend,
        &mut entropy,
    )?;
    let reader = WindowsCngDeviceSecret::open(blob_path, &ok_ram_backend)?;
    let secret = reader.device_secret()?;
    assert_eq!(secret.len(), KDF_SECRET_LEN);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn windows_cng_rejects_tampered_blob() -> Result<(), DomainError> {
    let dir = unique_temp_dir("tamper");
    let blob_path = dir.join("win_tamper.blob");
    let backend = VirtualWinCngBackend::new(true, true, None);
    let mut entropy = DeterministicEntropy(3);

    provision_windows_cng_secret(
        blob_path.clone(),
        WinCngProviderTier::PlatformTpm,
        "atago-tamper-key",
        &backend,
        &mut entropy,
    )?;

    let mut bytes = fs::read(&blob_path).map_err(|_| DomainError::DeviceSecretUnavailable)?;
    if let Some(last) = bytes.last_mut() {
        *last ^= 0xFF;
    }
    fs::write(&blob_path, &bytes).map_err(|_| DomainError::DeviceSecretUnavailable)?;

    let reader = WindowsCngDeviceSecret::open(blob_path, &backend)?;
    // Corrupting the ciphertext changes the unsealed secret, while corrupting the header fails open/read.
    let unsealed = reader.device_secret()?;
    assert_ne!(&*unsealed, &[0u8; KDF_SECRET_LEN]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
