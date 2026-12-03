use std::fs;
use std::io::{Error, ErrorKind};
use std::path::PathBuf;

use atago_core::argon2id::KdfParams;
use atago_core::constants::{
    CASUAL_PROTECTION_LABEL_ID, IDLE_LOCK_TIMEOUT_SECS, MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB,
    MIN_SOFTWARE_VAULT_RAM_MIB, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ports::DeviceSecretPort;
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    evaluate_device_protection_with_options, DeviceMemoryMib, LinuxFallbackReason, ProtectionLevel,
    VaultPlatform, VaultPolicyOptions, VaultTierPolicy,
};
use atago_vault_platform::linux_tpm::{classify_open_io_error, VirtualTpm2Transport};
use atago_vault_platform::{
    parse_proc_meminfo_mib, provision_linux_tpm_secret, provision_secret, DevTpmRm0Transport,
    FileDeviceSecret, LinuxSecurityAdapter, LinuxTpmDeviceSecret, OsEntropy,
};
use atago_vault_store::constants::{DEK_BLOB_FILE_NAME, PIN_STATE_FILE_NAME};
use atago_vault_store::io::StdIo;
use atago_vault_store::{
    provision_vault_with_options, DiskVault, FilePinStateStore, VaultProtectionMeta,
};

struct CleanupDir(PathBuf);
impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    dir.push(format!("atago-linux-tpm-{pid}-{nanos}-{tag}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn virtual_tpm_seals_and_unseals_deterministically_and_flushes_handles() {
    let dir = temp_dir("virt-tpm-seal");
    let _guard = CleanupDir(dir.clone());
    let sealed_path = dir.join("tpm_device.sealed");
    let tpm = VirtualTpm2Transport::with_seed([0xA5; 32]);
    let mut entropy = OsEntropy::new();

    provision_linux_tpm_secret(sealed_path.clone(), &tpm, &mut entropy).expect("provision TPM");
    assert_eq!(tpm.open_handle_count(), 0, "all transient handles flushed");

    // Second provision on existing file fails closed.
    assert_eq!(
        provision_linux_tpm_secret(sealed_path.clone(), &tpm, &mut entropy),
        Err(DomainError::DeviceSecretUnavailable)
    );

    let port = LinuxTpmDeviceSecret::open(sealed_path.clone(), &tpm).expect("open sealed secret");
    let s1 = port.device_secret().expect("unseal #1");
    let s2 = port.device_secret().expect("unseal #2");
    assert_eq!(*s1, *s2);
    assert_eq!(tpm.open_handle_count(), 0);

    // Different TPM primary seed cannot unseal the blob.
    let other_tpm = VirtualTpm2Transport::with_seed([0x5A; 32]);
    let other_port = LinuxTpmDeviceSecret::open(sealed_path, &other_tpm).expect("open on other");
    assert_eq!(
        other_port.device_secret().err(),
        Some(DomainError::DeviceSecretUnavailable)
    );
    assert_eq!(other_tpm.open_handle_count(), 0);
}

#[test]
fn virtual_tpm_probe_and_fault_injection_map_cleanly() {
    let tpm = VirtualTpm2Transport::with_seed([0x11; 32]);
    let mem = Some(DeviceMemoryMib {
        total_mib: 4096,
        available_mib: 2048,
    });
    let hw_adapter = LinuxSecurityAdapter::probe_with_transport(&tpm, mem);
    let assessment =
        evaluate_device_protection_with_options(&hw_adapter, VaultPolicyOptions::high_value())
            .expect("healthy TPM permits HighValue");
    assert_eq!(assessment.platform, VaultPlatform::Linux);
    assert_eq!(assessment.level, ProtectionLevel::Hardware);
    assert_eq!(assessment.required_kdf, KdfParams::hardware_tier());
    assert!(!assessment.is_casual_protection);
    assert_eq!(assessment.linux_fallback_reason, None);

    tpm.set_fail_capability(true);
    let sw_adapter = LinuxSecurityAdapter::probe_with_transport(&tpm, mem);
    assert_eq!(
        evaluate_device_protection_with_options(&sw_adapter, VaultPolicyOptions::high_value()),
        Err(DomainError::HardwareKeystoreRequired)
    );
    let sw_assessment =
        evaluate_device_protection_with_options(&sw_adapter, VaultPolicyOptions::strict_standard())
            .expect("fallback permitted on Standard with enough RAM");
    assert_eq!(sw_assessment.level, ProtectionLevel::Software);
    assert!(sw_assessment.is_casual_protection);
    assert_eq!(sw_assessment.required_kdf, KdfParams::software_tier());
    assert_eq!(
        sw_assessment.linux_fallback_reason,
        Some(LinuxFallbackReason::TpmKeyStorageFailed)
    );
}

#[test]
fn dev_tpmrm0_probe_distinguishes_missing_non_char_and_permission_errors() {
    let dir = temp_dir("probe-errors");
    let _guard = CleanupDir(dir.clone());

    let missing = DevTpmRm0Transport::with_path(dir.join("missing_tpmrm0"));
    assert_eq!(
        missing.probe_availability(),
        Err(LinuxFallbackReason::TpmAbsentOrDisabled)
    );

    let regular_file = dir.join("fake_tpmrm0");
    fs::write(&regular_file, b"not a char device").expect("write regular file");
    let spoofed = DevTpmRm0Transport::with_path(regular_file);
    assert_eq!(
        spoofed.probe_availability(),
        Err(LinuxFallbackReason::TpmAbsentOrDisabled)
    );

    assert_eq!(
        classify_open_io_error(&Error::from(ErrorKind::NotFound)),
        LinuxFallbackReason::TpmAbsentOrDisabled
    );
    assert_eq!(
        classify_open_io_error(&Error::from(ErrorKind::PermissionDenied)),
        LinuxFallbackReason::TpmDevicePermissionDenied
    );
    assert_eq!(
        classify_open_io_error(&Error::from(ErrorKind::TimedOut)),
        LinuxFallbackReason::TpmKeyStorageFailed
    );
}

#[test]
fn linux_disk_vault_hardware_vs_software_64_mib_and_high_value_fail_closed() {
    let dir = temp_dir("disk-vault-linux");
    let _guard = CleanupDir(dir.clone());
    let ctx = VaultContext {
        device_id: &[0x11; 16],
        tenant_id: &[0x22; 16],
    };
    let dek = [0x77; VAULT_DEK_LEN];
    let mut entropy = OsEntropy::new();

    // 1. Hardware TPM path
    let hw_tpm = VirtualTpm2Transport::with_seed([0x42; 32]);
    let sealed_path = dir.join("device_tpm.sealed");
    provision_linux_tpm_secret(sealed_path.clone(), &hw_tpm, &mut entropy)
        .expect("provision TPM secret");
    let hw_secret = LinuxTpmDeviceSecret::open(sealed_path, &hw_tpm).expect("open TPM secret");
    let hw_security = LinuxSecurityAdapter::probe_with_transport(&hw_tpm, None);

    let mut hw_store = FilePinStateStore::open(
        dir.join("hw").join(PIN_STATE_FILE_NAME),
        dir.join("hw").join(DEK_BLOB_FILE_NAME),
        StdIo,
    );
    fs::create_dir_all(dir.join("hw")).expect("hw dir");
    let (_blob, hw_assessment) = provision_vault_with_options(
        &mut hw_store,
        &dek,
        b"654321",
        &ctx,
        &hw_secret,
        &hw_security,
        VaultPolicyOptions::high_value(),
        &mut entropy,
    )
    .expect("provision linux hardware vault");
    assert_eq!(hw_assessment.tier_policy, VaultTierPolicy::HighValue);
    assert_eq!(hw_assessment.required_kdf, KdfParams::hardware_tier());

    let mut hw_vault = DiskVault::open(hw_store, IDLE_LOCK_TIMEOUT_SECS).expect("open hw vault");
    let (outcome, _) = hw_vault
        .unlock_with_options(
            b"654321",
            &ctx,
            &hw_secret,
            &hw_security,
            VaultPolicyOptions::high_value(),
            MonotonicMicros(100),
        )
        .expect("unlock hw vault");
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);

    // 2. Software fallback path ("perlindungan kasual", 64 MiB, 0600 file secret, RAM check)
    let sw_mem = parse_proc_meminfo_mib(
        "MemTotal:        2097152 kB
MemAvailable:    1048576 kB
",
    );
    let sw_security = LinuxSecurityAdapter::from_probe_result(
        Err(LinuxFallbackReason::TpmAbsentOrDisabled),
        sw_mem,
    );
    let low_ram_security = LinuxSecurityAdapter::from_probe_result(
        Err(LinuxFallbackReason::TpmAbsentOrDisabled),
        Some(DeviceMemoryMib {
            total_mib: MIN_SOFTWARE_VAULT_RAM_MIB - 1,
            available_mib: MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB,
        }),
    );

    let sw_dir = dir.join("sw");
    fs::create_dir_all(&sw_dir).expect("sw dir");
    let sw_secret_path = sw_dir.join("device.secret");
    provision_secret(sw_secret_path.clone(), &mut entropy).expect("provision 0600 secret");
    let sw_secret = FileDeviceSecret::open(sw_secret_path).expect("open 0600 secret");
    let mut sw_store = FilePinStateStore::open(
        sw_dir.join(PIN_STATE_FILE_NAME),
        sw_dir.join(DEK_BLOB_FILE_NAME),
        StdIo,
    );

    // RAM di bawah ambang atau HighValue ditolak tanpa membuat blob.
    assert!(matches!(
        provision_vault_with_options(
            &mut sw_store,
            &dek,
            b"654321",
            &ctx,
            &sw_secret,
            &low_ram_security,
            VaultPolicyOptions::strict_standard(),
            &mut entropy,
        ),
        Err(DomainError::InsufficientDeviceMemory { .. })
    ));
    assert_eq!(
        provision_vault_with_options(
            &mut sw_store,
            &dek,
            b"654321",
            &ctx,
            &sw_secret,
            &sw_security,
            VaultPolicyOptions::high_value(),
            &mut entropy,
        ),
        Err(DomainError::HardwareKeystoreRequired)
    );

    let (sw_blob, sw_assessment) = provision_vault_with_options(
        &mut sw_store,
        &dek,
        b"654321",
        &ctx,
        &sw_secret,
        &sw_security,
        VaultPolicyOptions::strict_standard(),
        &mut entropy,
    )
    .expect("provision linux casual software vault");
    assert_eq!(sw_assessment.required_kdf, KdfParams::software_tier());
    assert!(sw_assessment.is_casual_protection);
    assert_ne!(
        sw_blob.as_bytes()[2..6],
        KdfParams::hardware_tier().m_cost_kib().to_be_bytes()
    );

    let mut sw_vault = DiskVault::open(sw_store, IDLE_LOCK_TIMEOUT_SECS).expect("open sw vault");
    let meta: VaultProtectionMeta = sw_vault.read_protection_meta(&ctx).expect("read meta");
    assert!(meta.is_casual_protection());
    assert_eq!(meta.casual_label(), Some(CASUAL_PROTECTION_LABEL_ID));
    assert_eq!(
        meta.linux_fallback_reason,
        Some(LinuxFallbackReason::TpmAbsentOrDisabled)
    );

    let (sw_outcome, unlocked_assessment) = sw_vault
        .unlock_with_options(
            b"654321",
            &ctx,
            &sw_secret,
            &sw_security,
            VaultPolicyOptions::strict_standard(),
            MonotonicMicros(200),
        )
        .expect("unlock sw vault");
    assert_eq!(sw_outcome, SubmitPinOutcome::Unlocked);
    assert_eq!(
        unlocked_assessment.linux_fallback_reason,
        Some(LinuxFallbackReason::TpmAbsentOrDisabled)
    );
    assert_eq!(sw_vault.with_dek(MonotonicMicros(200), |d| *d), Ok(dek));
}
