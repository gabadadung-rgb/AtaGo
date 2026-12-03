//! Pure unit tests for device protection policy, RAM thresholds, anti-downgrade,
//! minimum PIN length, and `VaultSession::unlock_with_policy` pre-flight (ADR-0104).

use atago_core::argon2id::KdfParams;
use atago_core::constants::{
    IDLE_LOCK_TIMEOUT_SECS, KDF_SECRET_LEN, MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB,
    MIN_SOFTWARE_VAULT_RAM_MIB, MIN_VAULT_PIN_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::vault_blob::{seal_vault, VaultContext};
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    evaluate_device_protection, evaluate_device_protection_with_options, validate_new_pin_length,
    verify_blob_kdf_matches_policy, DeviceMemoryMib, DevicePasscodeStatus, LinuxFallbackReason,
    ProtectionLevel, VaultPlatform, VaultPolicyOptions, VaultTierPolicy, WindowsFallbackReason,
};
use atago_core::vault_unlock::{VaultSession, VaultSessionPort};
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

struct StubSecurityWithFallback {
    base: StubSecurity,
    fallback: Option<WindowsFallbackReason>,
}

impl DeviceSecurityPort for StubSecurityWithFallback {
    fn platform(&self) -> VaultPlatform {
        self.base.platform
    }
    fn protection_level(&self) -> ProtectionLevel {
        self.base.level
    }
    fn passcode_status(&self) -> DevicePasscodeStatus {
        self.base.passcode
    }
    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        self.base.memory
    }
    fn windows_fallback_reason(&self) -> Option<WindowsFallbackReason> {
        self.fallback
    }
}

struct StubLinuxSecurity {
    level: ProtectionLevel,
    passcode: DevicePasscodeStatus,
    memory: Option<DeviceMemoryMib>,
    win_fallback: Option<WindowsFallbackReason>,
    linux_fallback: Option<LinuxFallbackReason>,
}

impl DeviceSecurityPort for StubLinuxSecurity {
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
    fn windows_fallback_reason(&self) -> Option<WindowsFallbackReason> {
        self.win_fallback
    }
    fn linux_fallback_reason(&self) -> Option<LinuxFallbackReason> {
        self.linux_fallback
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

struct MemStore {
    failures: Option<u8>,
}

impl PinAttemptStore for MemStore {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        Ok(match self.failures {
            None => StoredPinState::NotProvisioned,
            Some(f) => StoredPinState::Provisioned { failures: f },
        })
    }

    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        self.failures = Some(failures);
        Ok(())
    }
}

#[test]
fn new_pin_length_enforces_minimum() {
    assert_eq!(
        validate_new_pin_length(b""),
        Err(DomainError::PinTooShort {
            min_len: MIN_VAULT_PIN_LEN,
            actual_len: 0,
        })
    );
    assert_eq!(
        validate_new_pin_length(b"12345"),
        Err(DomainError::PinTooShort {
            min_len: MIN_VAULT_PIN_LEN,
            actual_len: 5,
        })
    );
    assert!(validate_new_pin_length(b"123456").is_ok());
    assert!(validate_new_pin_length(b"98765432").is_ok());
}

#[test]
fn android_requires_hardware_keystore() {
    let hw = StubSecurity {
        platform: VaultPlatform::Android,
        level: ProtectionLevel::Hardware,
        passcode: DevicePasscodeStatus::Disabled,
        memory: None,
    };
    let res = evaluate_device_protection(&hw).expect("android hardware should succeed");
    assert!(!res.is_casual_protection);
    assert_eq!(res.required_kdf, KdfParams::hardware_tier());

    for bad_level in [ProtectionLevel::Software, ProtectionLevel::Unavailable] {
        let bad = StubSecurity {
            platform: VaultPlatform::Android,
            level: bad_level,
            passcode: DevicePasscodeStatus::Enabled,
            memory: Some(DeviceMemoryMib {
                total_mib: 4096,
                available_mib: 2048,
            }),
        };
        assert_eq!(
            evaluate_device_protection(&bad),
            Err(DomainError::HardwareKeystoreRequired)
        );
    }
}

#[test]
fn ios_requires_hardware_and_enabled_passcode() {
    let ok_ios = StubSecurity {
        platform: VaultPlatform::Ios,
        level: ProtectionLevel::Hardware,
        passcode: DevicePasscodeStatus::Enabled,
        memory: None,
    };
    let res = evaluate_device_protection(&ok_ios).expect("ios hardware + passcode ok");
    assert!(!res.is_casual_protection);
    assert_eq!(res.required_kdf, KdfParams::hardware_tier());

    for bad_passcode in [
        DevicePasscodeStatus::Disabled,
        DevicePasscodeStatus::Unknown,
    ] {
        let no_pass = StubSecurity {
            platform: VaultPlatform::Ios,
            level: ProtectionLevel::Hardware,
            passcode: bad_passcode,
            memory: None,
        };
        assert_eq!(
            evaluate_device_protection(&no_pass),
            Err(DomainError::DevicePasscodeRequired)
        );
    }

    let sw_ios = StubSecurity {
        platform: VaultPlatform::Ios,
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Enabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    };
    assert_eq!(
        evaluate_device_protection(&sw_ios),
        Err(DomainError::HardwareKeystoreRequired)
    );
}

#[test]
fn windows_software_checks_ram_thresholds_and_marks_casual() {
    let ok_win = StubSecurity {
        platform: VaultPlatform::Windows,
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Unknown,
        memory: Some(DeviceMemoryMib {
            total_mib: MIN_SOFTWARE_VAULT_RAM_MIB,
            available_mib: MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB,
        }),
    };
    let res = evaluate_device_protection(&ok_win).expect("windows 1536/256 MiB ok");
    assert!(res.is_casual_protection);
    assert_eq!(res.required_kdf, KdfParams::software_tier());

    let low_total = StubSecurity {
        memory: Some(DeviceMemoryMib {
            total_mib: MIN_SOFTWARE_VAULT_RAM_MIB - 1,
            available_mib: 512,
        }),
        ..ok_win
    };
    assert!(matches!(
        evaluate_device_protection(&low_total),
        Err(DomainError::InsufficientDeviceMemory { .. })
    ));

    let low_avail = StubSecurity {
        memory: Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB - 1,
        }),
        ..ok_win
    };
    assert!(matches!(
        evaluate_device_protection(&low_avail),
        Err(DomainError::InsufficientDeviceMemory { .. })
    ));

    let no_mem = StubSecurity {
        memory: None,
        ..ok_win
    };
    assert!(matches!(
        evaluate_device_protection(&no_mem),
        Err(DomainError::InsufficientDeviceMemory { .. })
    ));
}

#[test]
fn preflight_policy_and_downgrade_never_burn_pin_attempts() {
    let ctx = VaultContext {
        device_id: &[0x11; 16],
        tenant_id: &[0x22; 16],
    };
    let secret = FixedSecret([0x33; KDF_SECRET_LEN]);
    let mut entropy = CounterEntropy(0);
    let dek = [0x44; VAULT_DEK_LEN];

    let win_sw = StubSecurity {
        platform: VaultPlatform::Windows,
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Enabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 2048,
            available_mib: 512,
        }),
    };
    let assessment = evaluate_device_protection(&win_sw).expect("assessment");
    let sw_blob = seal_vault(
        &dek,
        b"654321",
        &ctx,
        assessment.required_kdf,
        &secret,
        &mut entropy,
    )
    .expect("seal sw");
    let hw_blob = seal_vault(
        &dek,
        b"654321",
        &ctx,
        KdfParams::hardware_tier(),
        &secret,
        &mut entropy,
    )
    .expect("seal hw");

    assert_eq!(
        verify_blob_kdf_matches_policy(KdfParams::hardware_tier(), &assessment),
        Err(DomainError::ProtectionDowngradeRejected)
    );

    let mut session = VaultSession::open(MemStore { failures: None }, IDLE_LOCK_TIMEOUT_SECS)
        .expect("open session");
    let now = MonotonicMicros(1_000_000);

    // 10 kegagalan downgrade tidak boleh menghabiskan jatah 5 PIN (ADR-0065).
    for _ in 0..10 {
        let err = session
            .unlock_with_policy(hw_blob.as_bytes(), b"654321", &ctx, &secret, &win_sw, now)
            .expect_err("downgrade rejected");
        assert_eq!(err, DomainError::ProtectionDowngradeRejected);
    }
    assert!(!session.is_wipe_required());

    // PIN benar setelahnya tetap membuka vault.
    let (outcome, out_assessment) = session
        .unlock_with_policy(sw_blob.as_bytes(), b"654321", &ctx, &secret, &win_sw, now)
        .expect("unlock succeeds");
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    assert!(out_assessment.is_casual_protection);
    assert_eq!(
        VaultSessionPort::state(&mut session, now),
        LockState::Unlocked
    );
}

#[test]
fn high_value_tenant_rejects_windows_software_even_with_sufficient_ram() {
    let win_sw = StubSecurityWithFallback {
        base: StubSecurity {
            platform: VaultPlatform::Windows,
            level: ProtectionLevel::Software,
            passcode: DevicePasscodeStatus::Enabled,
            memory: Some(DeviceMemoryMib {
                total_mib: 8192,
                available_mib: 4096,
            }),
        },
        fallback: Some(WindowsFallbackReason::TpmAbsentOrDisabled),
    };
    assert_eq!(
        evaluate_device_protection_with_options(&win_sw, VaultPolicyOptions::high_value()),
        Err(DomainError::HardwareKeystoreRequired)
    );

    let win_hw = StubSecurity {
        platform: VaultPlatform::Windows,
        level: ProtectionLevel::Hardware,
        passcode: DevicePasscodeStatus::Enabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    };
    let ok = evaluate_device_protection_with_options(&win_hw, VaultPolicyOptions::high_value())
        .expect("high-value accepts Windows Hardware");
    assert_eq!(ok.tier_policy, VaultTierPolicy::HighValue);
    assert!(!ok.is_casual_protection);
}

#[test]
fn auditable_windows_fallback_requires_reason_and_rejects_inconsistent_reports() {
    let sw_no_reason = StubSecurity {
        platform: VaultPlatform::Windows,
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Disabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    };
    assert_eq!(
        evaluate_device_protection_with_options(
            &sw_no_reason,
            VaultPolicyOptions::strict_standard(),
        ),
        Err(DomainError::WindowsFallbackReasonRequired)
    );

    let sw_with_reason = StubSecurityWithFallback {
        base: sw_no_reason,
        fallback: Some(WindowsFallbackReason::CngPlatformProviderUnavailable),
    };
    let ok = evaluate_device_protection_with_options(
        &sw_with_reason,
        VaultPolicyOptions::strict_standard(),
    )
    .expect("strict standard accepts auditable fallback");
    assert_eq!(
        ok.windows_fallback_reason,
        Some(WindowsFallbackReason::CngPlatformProviderUnavailable)
    );

    let hw_with_fallback = StubSecurityWithFallback {
        base: StubSecurity {
            platform: VaultPlatform::Windows,
            level: ProtectionLevel::Hardware,
            passcode: DevicePasscodeStatus::Enabled,
            memory: None,
        },
        fallback: Some(WindowsFallbackReason::TpmKeyStorageFailed),
    };
    assert_eq!(
        evaluate_device_protection_with_options(
            &hw_with_fallback,
            VaultPolicyOptions::strict_standard(),
        ),
        Err(DomainError::InconsistentProtectionReport)
    );
}

#[test]
fn high_value_preflight_failure_never_spends_pin_attempt() {
    let ctx = VaultContext {
        device_id: &[0x11; 16],
        tenant_id: &[0x22; 16],
    };
    let secret = FixedSecret([0x33; KDF_SECRET_LEN]);
    let mut entropy = CounterEntropy(4);
    let dek = [0x44; VAULT_DEK_LEN];
    let hw = StubSecurity {
        platform: VaultPlatform::Windows,
        level: ProtectionLevel::Hardware,
        passcode: DevicePasscodeStatus::Enabled,
        memory: None,
    };
    let blob = seal_vault(
        &dek,
        b"654321",
        &ctx,
        KdfParams::hardware_tier(),
        &secret,
        &mut entropy,
    )
    .expect("seal hw blob");
    let store = MemStore { failures: Some(0) };
    let mut session = VaultSession::open(store, IDLE_LOCK_TIMEOUT_SECS).expect("open");
    let now = MonotonicMicros(5_000_000);

    let sw_fallback = StubSecurityWithFallback {
        base: StubSecurity {
            platform: VaultPlatform::Windows,
            level: ProtectionLevel::Software,
            passcode: DevicePasscodeStatus::Enabled,
            memory: Some(DeviceMemoryMib {
                total_mib: 4096,
                available_mib: 2048,
            }),
        },
        fallback: Some(WindowsFallbackReason::TpmAbsentOrDisabled),
    };
    for _ in 0..7 {
        assert_eq!(
            session.unlock_with_options(
                blob.as_bytes(),
                b"654321",
                &ctx,
                &secret,
                &sw_fallback,
                VaultPolicyOptions::high_value(),
                now,
            ),
            Err(DomainError::HardwareKeystoreRequired)
        );
    }
    assert!(!session.is_wipe_required());

    let (outcome, assessment) = session
        .unlock_with_options(
            blob.as_bytes(),
            b"654321",
            &ctx,
            &secret,
            &hw,
            VaultPolicyOptions::high_value(),
            now,
        )
        .expect("hw unlock succeeds");
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    assert_eq!(assessment.tier_policy, VaultTierPolicy::HighValue);
}

#[test]
fn linux_hardware_uses_hardware_kdf_without_casual_label_and_accepts_high_value() {
    let linux_hw = StubLinuxSecurity {
        level: ProtectionLevel::Hardware,
        passcode: DevicePasscodeStatus::Enabled,
        memory: None,
        win_fallback: None,
        linux_fallback: None,
    };
    let ok = evaluate_device_protection_with_options(&linux_hw, VaultPolicyOptions::high_value())
        .expect("linux TPM hardware succeeds on HighValue");
    assert_eq!(ok.platform, VaultPlatform::Linux);
    assert_eq!(ok.level, ProtectionLevel::Hardware);
    assert!(!ok.is_casual_protection);
    assert_eq!(ok.required_kdf, KdfParams::hardware_tier());
    assert_eq!(ok.tier_policy, VaultTierPolicy::HighValue);
    assert_eq!(ok.linux_fallback_reason, None);
}

#[test]
fn linux_software_checks_ram_64_mib_marks_casual_and_requires_auditable_fallback() {
    let linux_sw_no_reason = StubLinuxSecurity {
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Unknown,
        memory: Some(DeviceMemoryMib {
            total_mib: MIN_SOFTWARE_VAULT_RAM_MIB,
            available_mib: MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB,
        }),
        win_fallback: None,
        linux_fallback: None,
    };
    assert_eq!(
        evaluate_device_protection_with_options(
            &linux_sw_no_reason,
            VaultPolicyOptions::strict_standard(),
        ),
        Err(DomainError::LinuxFallbackReasonRequired)
    );

    let linux_sw = StubLinuxSecurity {
        linux_fallback: Some(LinuxFallbackReason::TpmAbsentOrDisabled),
        ..linux_sw_no_reason
    };
    let res =
        evaluate_device_protection_with_options(&linux_sw, VaultPolicyOptions::strict_standard())
            .expect("linux 1536/256 MiB with fallback reason ok");
    assert_eq!(res.platform, VaultPlatform::Linux);
    assert!(res.is_casual_protection);
    assert_eq!(res.required_kdf, KdfParams::software_tier());
    assert_eq!(
        res.linux_fallback_reason,
        Some(LinuxFallbackReason::TpmAbsentOrDisabled)
    );

    let low_total = StubLinuxSecurity {
        memory: Some(DeviceMemoryMib {
            total_mib: MIN_SOFTWARE_VAULT_RAM_MIB - 1,
            available_mib: 512,
        }),
        ..linux_sw
    };
    assert!(matches!(
        evaluate_device_protection(&low_total),
        Err(DomainError::InsufficientDeviceMemory { .. })
    ));

    let low_avail = StubLinuxSecurity {
        memory: Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB - 1,
        }),
        ..linux_sw
    };
    assert!(matches!(
        evaluate_device_protection(&low_avail),
        Err(DomainError::InsufficientDeviceMemory { .. })
    ));

    let no_mem = StubLinuxSecurity {
        memory: None,
        ..linux_sw
    };
    assert!(matches!(
        evaluate_device_protection(&no_mem),
        Err(DomainError::InsufficientDeviceMemory { .. })
    ));
}

#[test]
fn linux_high_value_fails_closed_without_spending_pin_attempts() {
    let ctx = VaultContext {
        device_id: &[0x11; 16],
        tenant_id: &[0x22; 16],
    };
    let secret = FixedSecret([0x33; KDF_SECRET_LEN]);
    let mut entropy = CounterEntropy(12);
    let dek = [0x44; VAULT_DEK_LEN];

    let linux_sw = StubLinuxSecurity {
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Enabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 8192,
            available_mib: 4096,
        }),
        win_fallback: None,
        linux_fallback: Some(LinuxFallbackReason::TpmDevicePermissionDenied),
    };
    assert_eq!(
        evaluate_device_protection_with_options(&linux_sw, VaultPolicyOptions::high_value()),
        Err(DomainError::HardwareKeystoreRequired)
    );

    let hw_blob = seal_vault(
        &dek,
        b"654321",
        &ctx,
        KdfParams::hardware_tier(),
        &secret,
        &mut entropy,
    )
    .expect("seal hw blob");
    let mut session = VaultSession::open(MemStore { failures: Some(0) }, IDLE_LOCK_TIMEOUT_SECS)
        .expect("open session");
    let now = MonotonicMicros(6_000_000);

    for _ in 0..7 {
        assert_eq!(
            session.unlock_with_options(
                hw_blob.as_bytes(),
                b"654321",
                &ctx,
                &secret,
                &linux_sw,
                VaultPolicyOptions::high_value(),
                now,
            ),
            Err(DomainError::HardwareKeystoreRequired)
        );
    }
    assert!(!session.is_wipe_required());

    let linux_hw = StubLinuxSecurity {
        level: ProtectionLevel::Hardware,
        passcode: DevicePasscodeStatus::Enabled,
        memory: None,
        win_fallback: None,
        linux_fallback: None,
    };
    let (outcome, assessment) = session
        .unlock_with_options(
            hw_blob.as_bytes(),
            b"654321",
            &ctx,
            &secret,
            &linux_hw,
            VaultPolicyOptions::high_value(),
            now,
        )
        .expect("linux hw unlocks");
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    assert_eq!(assessment.platform, VaultPlatform::Linux);
    assert_eq!(assessment.tier_policy, VaultTierPolicy::HighValue);
}

#[test]
fn linux_fallback_rejects_inconsistent_reports_and_kdf_downgrade() {
    let hw_with_fallback = StubLinuxSecurity {
        level: ProtectionLevel::Hardware,
        passcode: DevicePasscodeStatus::Enabled,
        memory: None,
        win_fallback: None,
        linux_fallback: Some(LinuxFallbackReason::TpmKeyStorageFailed),
    };
    assert_eq!(
        evaluate_device_protection_with_options(
            &hw_with_fallback,
            VaultPolicyOptions::strict_standard(),
        ),
        Err(DomainError::InconsistentProtectionReport)
    );

    let linux_with_win_fallback = StubLinuxSecurity {
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Enabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
        win_fallback: Some(WindowsFallbackReason::TpmAbsentOrDisabled),
        linux_fallback: Some(LinuxFallbackReason::TpmAbsentOrDisabled),
    };
    assert_eq!(
        evaluate_device_protection_with_options(
            &linux_with_win_fallback,
            VaultPolicyOptions::strict_standard(),
        ),
        Err(DomainError::InconsistentProtectionReport)
    );

    let linux_sw = StubLinuxSecurity {
        win_fallback: None,
        ..linux_with_win_fallback
    };
    let assessment =
        evaluate_device_protection_with_options(&linux_sw, VaultPolicyOptions::strict_standard())
            .expect("valid linux software");
    assert_eq!(
        verify_blob_kdf_matches_policy(KdfParams::hardware_tier(), &assessment),
        Err(DomainError::ProtectionDowngradeRejected)
    );
}
