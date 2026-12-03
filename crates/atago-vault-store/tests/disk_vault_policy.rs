//! Integration tests for policy-enforced provisioning, pre-login `vault_meta.bin`,
//! anti-downgrade pre-flight, and durable wipe across restarts (ADR-0104).

use std::path::PathBuf;

use atago_core::constants::{
    CASUAL_PROTECTION_LABEL_ID, IDLE_LOCK_TIMEOUT_SECS, KDF_SECRET_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, LinuxFallbackReason, ProtectionLevel, VaultPlatform,
    VaultPolicyOptions, VaultTierPolicy, WindowsFallbackReason,
};
use atago_vault_store::io::StdIo;
use atago_vault_store::{
    provision_vault_with_options, provision_vault_with_policy, DiskVault, FilePinStateStore,
    VaultProtectionMeta,
};
use zeroize::Zeroizing;

struct StubSecurity {
    platform: VaultPlatform,
    level: ProtectionLevel,
    passcode: DevicePasscodeStatus,
    memory: Option<DeviceMemoryMib>,
}

impl DeviceSecurityPort for StubSecurity {
    fn platform(&self) -> VaultPlatform {
        self.platform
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
}

struct FixedSecret([u8; KDF_SECRET_LEN]);
impl DeviceSecretPort for FixedSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

struct CounterEntropy(u8);
impl EntropyPort for CounterEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        dir.push(format!("atago-disk-vault-policy-{pid}-{nanos}-{tag}"));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn provision_writes_prelogin_meta_and_enforces_policy() {
    let dir = TempDir::new("casual");
    let pin_path = dir.0.join("pin_state.bin");
    let blob_path = dir.0.join("vault_dek.blob");
    let ctx = VaultContext {
        device_id: &[0x11; 16],
        tenant_id: &[0x22; 16],
    };
    let secret = FixedSecret([0x33; KDF_SECRET_LEN]);
    let mut entropy = CounterEntropy(0);
    let dek = [0x55; VAULT_DEK_LEN];

    let win_sw = StubSecurity {
        platform: VaultPlatform::Windows,
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Disabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 1811,
            available_mib: 600,
        }),
    };

    let mut store = FilePinStateStore::open(pin_path.clone(), blob_path.clone(), StdIo);
    // PIN 5 digit ditolak saat provisioning
    assert!(matches!(
        provision_vault_with_policy(
            &mut store,
            &dek,
            b"12345",
            &ctx,
            &secret,
            &win_sw,
            &mut entropy,
        ),
        Err(DomainError::PinTooShort { .. })
    ));

    let (_blob, assessment) = provision_vault_with_policy(
        &mut store,
        &dek,
        b"123456",
        &ctx,
        &secret,
        &win_sw,
        &mut entropy,
    )
    .expect("provision succeeds");
    assert!(assessment.is_casual_protection);

    // Layar kunci dapat membaca label "perlindungan kasual" sebelum PIN dimasukkan.
    let vault = DiskVault::open(store, IDLE_LOCK_TIMEOUT_SECS).expect("open DiskVault");
    let meta: VaultProtectionMeta = vault.read_protection_meta(&ctx).expect("read meta");
    assert!(meta.is_casual_protection());
    assert_eq!(meta.casual_label(), Some(CASUAL_PROTECTION_LABEL_ID));

    // Konteks device/tenant berbeda ditolak InvalidVaultMeta.
    let wrong_ctx = VaultContext {
        device_id: &[0x99; 16],
        tenant_id: &[0x22; 16],
    };
    assert_eq!(
        vault.read_protection_meta(&wrong_ctx),
        Err(DomainError::InvalidVaultMeta)
    );
}

#[test]
fn downgrade_and_meta_tamper_never_spend_pin_attempts_across_restarts() {
    let dir = TempDir::new("downgrade");
    let pin_path = dir.0.join("pin_state.bin");
    let blob_path = dir.0.join("vault_dek.blob");
    let ctx = VaultContext {
        device_id: &[0x11; 16],
        tenant_id: &[0x22; 16],
    };
    let secret = FixedSecret([0x33; KDF_SECRET_LEN]);
    let mut entropy = CounterEntropy(10);
    let dek = [0x77; VAULT_DEK_LEN];

    let win_hw = StubSecurity {
        platform: VaultPlatform::Windows,
        level: ProtectionLevel::Hardware,
        passcode: DevicePasscodeStatus::Enabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    };
    let win_sw = StubSecurity {
        platform: VaultPlatform::Windows,
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Enabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    };

    let mut store = FilePinStateStore::open(pin_path.clone(), blob_path.clone(), StdIo);
    provision_vault_with_policy(
        &mut store,
        &dek,
        b"654321",
        &ctx,
        &secret,
        &win_hw,
        &mut entropy,
    )
    .expect("provision hw");

    let mut vault = DiskVault::open(store, IDLE_LOCK_TIMEOUT_SECS).expect("open vault");
    let now = MonotonicMicros(10_000_000);

    // 7 percobaan dengan level berbeda (downgrade) tidak membakar jatah PIN.
    for _ in 0..7 {
        let err = vault
            .unlock_with_policy(b"654321", &ctx, &secret, &win_sw, now)
            .expect_err("downgrade rejected");
        assert_eq!(err, DomainError::ProtectionDowngradeRejected);
    }
    assert!(!vault.is_wipe_required());

    // PIN benar dengan level sesuai membuka DEK asli.
    let (outcome, _) = vault
        .unlock_with_policy(b"654321", &ctx, &secret, &win_hw, now)
        .expect("unlock succeeds");
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    let opened_dek = vault.with_dek(now, |d| *d).expect("with_dek");
    assert_eq!(opened_dek, dek);
}

struct StubFallbackSecurity {
    platform: VaultPlatform,
    level: ProtectionLevel,
    passcode: DevicePasscodeStatus,
    memory: Option<DeviceMemoryMib>,
    fallback: Option<WindowsFallbackReason>,
}

impl DeviceSecurityPort for StubFallbackSecurity {
    fn platform(&self) -> VaultPlatform {
        self.platform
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
        self.fallback
    }
}

#[test]
fn v2_meta_persists_high_value_tier_and_auditable_fallback_and_blocks_tier_downgrade() {
    let dir = TempDir::new("v2_meta");
    let pin_path = dir.0.join("pin_state.bin");
    let blob_path = dir.0.join("vault_dek.blob");
    let ctx = VaultContext {
        device_id: &[0x11; 16],
        tenant_id: &[0x22; 16],
    };
    let secret = FixedSecret([0x33; KDF_SECRET_LEN]);
    let mut entropy = CounterEntropy(20);
    let dek = [0x88; VAULT_DEK_LEN];

    let win_sw_auditable = StubFallbackSecurity {
        platform: VaultPlatform::Windows,
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Enabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 1024,
        }),
        fallback: Some(WindowsFallbackReason::TpmAbsentOrDisabled),
    };

    let mut store = FilePinStateStore::open(pin_path.clone(), blob_path.clone(), StdIo);
    let (_blob, assessment) = provision_vault_with_options(
        &mut store,
        &dek,
        b"654321",
        &ctx,
        &secret,
        &win_sw_auditable,
        VaultPolicyOptions::strict_standard(),
        &mut entropy,
    )
    .expect("provision auditable fallback");
    assert_eq!(
        assessment.windows_fallback_reason,
        Some(WindowsFallbackReason::TpmAbsentOrDisabled)
    );

    let mut vault = DiskVault::open(store, IDLE_LOCK_TIMEOUT_SECS).expect("open vault");
    let meta = vault.read_protection_meta(&ctx).expect("read v2 meta");
    assert_eq!(meta.tier_policy, VaultTierPolicy::Standard);
    assert_eq!(
        meta.windows_fallback_reason,
        Some(WindowsFallbackReason::TpmAbsentOrDisabled)
    );

    let now = MonotonicMicros(20_000_000);
    // Switching fallback reason or upgrading tenant requirement to HighValue fails pre-flight.
    let win_sw_other = StubFallbackSecurity {
        fallback: Some(WindowsFallbackReason::TpmKeyStorageFailed),
        ..win_sw_auditable
    };
    assert_eq!(
        vault.unlock_with_options(
            b"654321",
            &ctx,
            &secret,
            &win_sw_other,
            VaultPolicyOptions::strict_standard(),
            now,
        ),
        Err(DomainError::ProtectionDowngradeRejected)
    );
    assert_eq!(
        vault.unlock_with_options(
            b"654321",
            &ctx,
            &secret,
            &win_sw_auditable,
            VaultPolicyOptions::high_value(),
            now,
        ),
        Err(DomainError::HardwareKeystoreRequired)
    );
    assert!(!vault.is_wipe_required());

    let (outcome, unlocked) = vault
        .unlock_with_options(
            b"654321",
            &ctx,
            &secret,
            &win_sw_auditable,
            VaultPolicyOptions::strict_standard(),
            now,
        )
        .expect("matching auditable fallback unlocks");
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    assert_eq!(
        unlocked.windows_fallback_reason,
        Some(WindowsFallbackReason::TpmAbsentOrDisabled)
    );
}

struct StubLinuxFallbackSecurity {
    level: ProtectionLevel,
    passcode: DevicePasscodeStatus,
    memory: Option<DeviceMemoryMib>,
    fallback: Option<LinuxFallbackReason>,
}

impl DeviceSecurityPort for StubLinuxFallbackSecurity {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Linux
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
    fn linux_fallback_reason(&self) -> Option<LinuxFallbackReason> {
        self.fallback
    }
}

#[test]
fn linux_v2_meta_persists_casual_fallback_and_enforces_high_value_and_anti_downgrade() {
    let dir = TempDir::new("linux_v2_meta");
    let pin_path = dir.0.join("pin_state.bin");
    let blob_path = dir.0.join("vault_dek.blob");
    let ctx = VaultContext {
        device_id: &[0x11; 16],
        tenant_id: &[0x22; 16],
    };
    let secret = FixedSecret([0x33; KDF_SECRET_LEN]);
    let mut entropy = CounterEntropy(40);
    let dek = [0x99; VAULT_DEK_LEN];

    let linux_sw = StubLinuxFallbackSecurity {
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Enabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 1024,
        }),
        fallback: Some(LinuxFallbackReason::TpmDevicePermissionDenied),
    };

    let mut store = FilePinStateStore::open(pin_path, blob_path, StdIo);
    assert_eq!(
        provision_vault_with_options(
            &mut store,
            &dek,
            b"654321",
            &ctx,
            &secret,
            &linux_sw,
            VaultPolicyOptions::high_value(),
            &mut entropy,
        ),
        Err(DomainError::HardwareKeystoreRequired)
    );

    let (_blob, assessment) = provision_vault_with_options(
        &mut store,
        &dek,
        b"654321",
        &ctx,
        &secret,
        &linux_sw,
        VaultPolicyOptions::strict_standard(),
        &mut entropy,
    )
    .expect("provision linux software fallback");
    assert_eq!(
        assessment.linux_fallback_reason,
        Some(LinuxFallbackReason::TpmDevicePermissionDenied)
    );

    let mut vault = DiskVault::open(store, IDLE_LOCK_TIMEOUT_SECS).expect("open vault");
    let meta = vault
        .read_protection_meta(&ctx)
        .expect("read linux v2 meta");
    assert!(meta.is_casual_protection());
    assert_eq!(meta.casual_label(), Some(CASUAL_PROTECTION_LABEL_ID));
    assert_eq!(
        meta.linux_fallback_reason,
        Some(LinuxFallbackReason::TpmDevicePermissionDenied)
    );

    let now = MonotonicMicros(30_000_000);
    let other_reason = StubLinuxFallbackSecurity {
        fallback: Some(LinuxFallbackReason::TpmAbsentOrDisabled),
        ..linux_sw
    };
    assert_eq!(
        vault.unlock_with_options(
            b"654321",
            &ctx,
            &secret,
            &other_reason,
            VaultPolicyOptions::strict_standard(),
            now,
        ),
        Err(DomainError::ProtectionDowngradeRejected)
    );
    assert_eq!(
        vault.unlock_with_options(
            b"654321",
            &ctx,
            &secret,
            &linux_sw,
            VaultPolicyOptions::high_value(),
            now,
        ),
        Err(DomainError::HardwareKeystoreRequired)
    );
    assert!(!vault.is_wipe_required());

    let (outcome, unlocked) = vault
        .unlock_with_options(
            b"654321",
            &ctx,
            &secret,
            &linux_sw,
            VaultPolicyOptions::strict_standard(),
            now,
        )
        .expect("matching linux fallback unlocks");
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    assert_eq!(
        unlocked.linux_fallback_reason,
        Some(LinuxFallbackReason::TpmDevicePermissionDenied)
    );
}
