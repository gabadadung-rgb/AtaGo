//! End-to-end integration test wiring `DiskVault` + `GuardedDb` + `local_meta` protection
//! report + 5-PIN wipe + idle lock (SAD 6, ADR-0104).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::path::PathBuf;

use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CASUAL_PROTECTION_LABEL_ID, IDLE_LOCK_TIMEOUT_SECS, KDF_SECRET_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::EventId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, LinuxFallbackReason, ProtectionLevel, VaultPlatform,
    VaultPolicyOptions, WindowsFallbackReason,
};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::record::SignedRecordInput;
use atago_vault_store::io::StdIo;
use atago_vault_store::{
    provision_vault_with_options, provision_vault_with_policy, DiskVault, FilePinStateStore,
};
use common::{
    actor_signer, device_signer, sale_body_cbor, test_actor_id, test_device_id, TENANT_BYTE,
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
        dir.push(format!("atago-disk-guarded-db-{pid}-{nanos}-{tag}"));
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
fn disk_vault_and_guarded_db_persist_report_record_events_and_wipe_on_five_wrong_pins() {
    let dir = TempDir::new("e2e");
    let pin_path = dir.0.join("pin_state.bin");
    let blob_path = dir.0.join("vault_dek.blob");
    let db_path = dir.0.join("local.sqlite");

    let device_id = test_device_id();
    let tenant_id = [TENANT_BYTE; 16];
    let ctx = VaultContext {
        device_id: device_id.as_bytes(),
        tenant_id: &tenant_id,
    };
    let secret = FixedSecret([0x33; KDF_SECRET_LEN]);
    let mut entropy = CounterEntropy(1);
    let dek = [0x66; VAULT_DEK_LEN];

    let win_sw = StubSecurity {
        platform: VaultPlatform::Windows,
        level: ProtectionLevel::Software,
        passcode: DevicePasscodeStatus::Enabled,
        memory: Some(DeviceMemoryMib {
            total_mib: 2048,
            available_mib: 512,
        }),
    };

    let mut store = FilePinStateStore::open(pin_path.clone(), blob_path.clone(), StdIo);
    provision_vault_with_policy(
        &mut store,
        &dek,
        b"123456",
        &ctx,
        &secret,
        &win_sw,
        &mut entropy,
    )
    .expect("provision");

    let mut disk_vault = DiskVault::open(store, IDLE_LOCK_TIMEOUT_SECS).expect("open DiskVault");
    let t0 = MonotonicMicros(1_000_000);
    let (outcome, assessment) = disk_vault
        .unlock_with_policy(b"123456", &ctx, &secret, &win_sw, t0)
        .expect("unlock");
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);

    let actor_id = test_actor_id();
    let actor = actor_signer();
    let dev_signer = device_signer();

    let mut guarded = GuardedDb::open_with_dek_mldsa_policy(
        &db_path,
        &mut disk_vault,
        device_id,
        actor,
        &assessment,
        &mut entropy,
        t0,
    )
    .expect("open GuardedDb");

    let report = guarded
        .protection_report()
        .expect("query report")
        .expect("report present");
    assert_eq!(report.platform, "windows");
    assert_eq!(report.level, "software");
    assert_eq!(
        report.casual_label.as_deref(),
        Some(CASUAL_PROTECTION_LABEL_ID)
    );
    assert_eq!(report.passcode_status, "enabled");
    assert_eq!(report.tier_policy, "standard");
    assert_eq!(report.windows_fallback_reason, None);
    assert_eq!(report.linux_fallback_reason, None);

    let body = sale_body_cbor(&actor_id, 15_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([0xAA; 16]),
        schema: 1,
        event_type: "sale.recorded",
        body_cbor: &body,
        occurred_at_micros: 1_700_000_000_000_000,
        cert_validity: CertValidityWindow::new(0, 1_800_000_000_000_000).expect("valid window"),
        step_up: None,
    };
    guarded
        .record(&mut disk_vault, &dev_signer, &mut entropy, t0, &input)
        .expect("record succeeds");

    // 5 kali salah PIN berturut-turut menghapus vault_dek.blob dan memutus GuardedDb.
    let mut t = t0;
    for attempt in 1..=5 {
        t = MonotonicMicros(t.0 + 1_000_000);
        let res = disk_vault
            .unlock_with_policy(b"000000", &ctx, &secret, &win_sw, t)
            .expect("pin attempt evaluated");
        if attempt < 5 {
            assert!(matches!(res.0, SubmitPinOutcome::Rejected { .. }));
        } else {
            assert_eq!(res.0, SubmitPinOutcome::WipeRequired);
        }
    }

    assert!(!blob_path.exists(), "vault_dek.blob must be wiped on disk");
    assert_eq!(guarded.sync_lock(&mut disk_vault, t), LockState::Locked);
    assert!(!guarded.is_open());
    assert!(!guarded.has_actor_key());
    assert!(!guarded.has_mldsa_key());

    // Setelah restart proses, DiskVault tetap terkunci permanen (PinWipeRequired).
    let store_after = FilePinStateStore::open(pin_path, blob_path, StdIo);
    let mut vault_after =
        DiskVault::open(store_after, IDLE_LOCK_TIMEOUT_SECS).expect("reopen after restart");
    assert!(vault_after.is_wipe_required());
    assert_eq!(
        vault_after.unlock_with_policy(b"123456", &ctx, &secret, &win_sw, t),
        Err(DomainError::PinWipeRequired)
    );
}

#[test]
fn guarded_db_persists_auditable_windows_fallback_and_high_value_enforces_hardware() {
    let dir = TempDir::new("adr0116");
    let pin_path = dir.0.join("pin_state.bin");
    let blob_path = dir.0.join("vault_dek.blob");
    let db_path = dir.0.join("local.sqlite");

    let device_id = test_device_id();
    let tenant_id = [TENANT_BYTE; 16];
    let ctx = VaultContext {
        device_id: device_id.as_bytes(),
        tenant_id: &tenant_id,
    };
    let secret = FixedSecret([0x33; KDF_SECRET_LEN]);
    let mut entropy = CounterEntropy(9);
    let dek = [0x99; VAULT_DEK_LEN];

    struct StubFallbackSecurity {
        fallback: Option<WindowsFallbackReason>,
    }
    impl DeviceSecurityPort for StubFallbackSecurity {
        fn platform(&self) -> VaultPlatform {
            VaultPlatform::Windows
        }
        fn protection_level(&self) -> ProtectionLevel {
            ProtectionLevel::Software
        }
        fn passcode_status(&self) -> DevicePasscodeStatus {
            DevicePasscodeStatus::Enabled
        }
        fn memory_stats(&self) -> Option<DeviceMemoryMib> {
            Some(DeviceMemoryMib {
                total_mib: 4096,
                available_mib: 1024,
            })
        }
        fn windows_fallback_reason(&self) -> Option<WindowsFallbackReason> {
            self.fallback
        }
    }

    let win_sw = StubFallbackSecurity {
        fallback: Some(WindowsFallbackReason::CngPlatformProviderUnavailable),
    };

    let mut store = FilePinStateStore::open(pin_path, blob_path, StdIo);
    // HighValue tenant strictly forbids Windows Software fallback during provisioning.
    assert_eq!(
        provision_vault_with_options(
            &mut store,
            &dek,
            b"654321",
            &ctx,
            &secret,
            &win_sw,
            VaultPolicyOptions::high_value(),
            &mut entropy,
        ),
        Err(DomainError::HardwareKeystoreRequired)
    );

    // Strict standard provisioning records the auditable fallback reason into vault_meta.bin & local_meta.
    provision_vault_with_options(
        &mut store,
        &dek,
        b"654321",
        &ctx,
        &secret,
        &win_sw,
        VaultPolicyOptions::strict_standard(),
        &mut entropy,
    )
    .expect("strict standard provision");

    let mut disk_vault = DiskVault::open(store, IDLE_LOCK_TIMEOUT_SECS).expect("open DiskVault");
    let t0 = MonotonicMicros(2_000_000);
    let (_outcome, assessment) = disk_vault
        .unlock_with_options(
            b"654321",
            &ctx,
            &secret,
            &win_sw,
            VaultPolicyOptions::strict_standard(),
            t0,
        )
        .expect("unlock");

    let guarded = GuardedDb::open_with_dek_mldsa_policy(
        &db_path,
        &mut disk_vault,
        device_id,
        actor_signer(),
        &assessment,
        &mut entropy,
        t0,
    )
    .expect("open GuardedDb");
    let report = guarded
        .protection_report()
        .expect("query report")
        .expect("report present");
    assert_eq!(report.tier_policy, "standard");
    assert_eq!(
        report.windows_fallback_reason.as_deref(),
        Some("cng_platform_provider_unavailable")
    );
}

#[test]
fn guarded_db_persists_linux_casual_fallback_and_high_value_enforces_hardware() {
    let dir = TempDir::new("linux_1b");
    let pin_path = dir.0.join("pin_state.bin");
    let blob_path = dir.0.join("vault_dek.blob");
    let db_path = dir.0.join("local.sqlite");

    let device_id = test_device_id();
    let tenant_id = [TENANT_BYTE; 16];
    let ctx = VaultContext {
        device_id: device_id.as_bytes(),
        tenant_id: &tenant_id,
    };
    let secret = FixedSecret([0x33; KDF_SECRET_LEN]);
    let mut entropy = CounterEntropy(17);
    let dek = [0xAA; VAULT_DEK_LEN];

    struct StubLinuxFallback {
        fallback: Option<LinuxFallbackReason>,
    }
    impl DeviceSecurityPort for StubLinuxFallback {
        fn platform(&self) -> VaultPlatform {
            VaultPlatform::Linux
        }
        fn protection_level(&self) -> ProtectionLevel {
            ProtectionLevel::Software
        }
        fn passcode_status(&self) -> DevicePasscodeStatus {
            DevicePasscodeStatus::Unknown
        }
        fn memory_stats(&self) -> Option<DeviceMemoryMib> {
            Some(DeviceMemoryMib {
                total_mib: 4096,
                available_mib: 1024,
            })
        }
        fn linux_fallback_reason(&self) -> Option<LinuxFallbackReason> {
            self.fallback
        }
    }

    let linux_sw = StubLinuxFallback {
        fallback: Some(LinuxFallbackReason::TpmAbsentOrDisabled),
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

    provision_vault_with_options(
        &mut store,
        &dek,
        b"654321",
        &ctx,
        &secret,
        &linux_sw,
        VaultPolicyOptions::strict_standard(),
        &mut entropy,
    )
    .expect("strict standard provision on linux");

    let mut disk_vault = DiskVault::open(store, IDLE_LOCK_TIMEOUT_SECS).expect("open DiskVault");
    let t0 = MonotonicMicros(3_000_000);
    let (_outcome, assessment) = disk_vault
        .unlock_with_options(
            b"654321",
            &ctx,
            &secret,
            &linux_sw,
            VaultPolicyOptions::strict_standard(),
            t0,
        )
        .expect("unlock linux vault");

    let guarded = GuardedDb::open_with_dek_mldsa_policy(
        &db_path,
        &mut disk_vault,
        device_id,
        actor_signer(),
        &assessment,
        &mut entropy,
        t0,
    )
    .expect("open GuardedDb");

    let report = guarded
        .protection_report()
        .expect("query report")
        .expect("report present");
    assert_eq!(report.platform, "linux");
    assert_eq!(report.level, "software");
    assert_eq!(
        report.casual_label.as_deref(),
        Some(CASUAL_PROTECTION_LABEL_ID)
    );
    assert_eq!(report.tier_policy, "standard");
    assert_eq!(report.windows_fallback_reason, None);
    assert_eq!(
        report.linux_fallback_reason.as_deref(),
        Some("tpm_absent_or_disabled")
    );
}
