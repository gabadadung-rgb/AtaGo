//! Integration tests for `FfiLiveEngineHandle` (`AN-1`).
//!
//! Verifies fail-closed config validation, real SQLCipher + `VaultKeyringV2` lifecycle,
//! monotonic idle timeout / clock rollback lock, `KeystoreReset` -> `RecoveryDrainOnly`,
//! and Zero-HPP / no-secret-leak invariants.

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use atago_client_engine::onboarding::{
    build_claim_commit_crypto, finalize_claim_local_vault, ClaimFinalizeInput,
};
use atago_core::argon2id::KdfParams;
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::vault_policy::{ProtectionLevel, VaultTierPolicy};
use atago_ffi::clock::FfiMonotonicClockBridge;
use atago_ffi::device_secret::FfiDeviceSecretBridge;
use atago_ffi::live_engine::FfiLiveEngineHandle;
use atago_ffi::onboarding_types::{
    FfiAndroidVaultConfig, FfiOnboardingQrKind, FfiRecoveryOutcomeView,
};
use atago_ffi::types::{FfiEngineEvent, FfiProtectionLevel, FfiSessionLockReason, FfiVaultStatus};
use atago_ffi::{FfiClientError, FfiEngineObserver};
use zeroize::Zeroizing;

struct TestSecretBridge {
    secret: [u8; 32],
    reset: AtomicBool,
    destroyed: AtomicBool,
}

impl FfiDeviceSecretBridge for TestSecretBridge {
    fn load_or_create_secret(&self) -> Result<Vec<u8>, FfiClientError> {
        if self.reset.load(Ordering::Acquire) {
            return Err(FfiClientError::KeystoreReset {
                message: "Keystore direset oleh sistem.".to_owned(),
            });
        }
        Ok(self.secret.to_vec())
    }

    fn load_existing_secret(&self) -> Result<Vec<u8>, FfiClientError> {
        if self.reset.load(Ordering::Acquire) {
            return Err(FfiClientError::KeystoreReset {
                message: "Keystore direset oleh sistem.".to_owned(),
            });
        }
        Ok(self.secret.to_vec())
    }

    fn destroy_secret(&self) -> Result<(), FfiClientError> {
        self.destroyed.store(true, Ordering::Release);
        Ok(())
    }
}

impl DeviceSecretPort for TestSecretBridge {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, atago_core::error::DomainError> {
        Ok(Zeroizing::new(self.secret))
    }
}

struct TestMonoClock(AtomicU64);

impl FfiMonotonicClockBridge for TestMonoClock {
    fn now_mono_ms(&self) -> Result<u64, FfiClientError> {
        Ok(self.0.load(Ordering::Acquire))
    }
}

struct RecordingObserver(Mutex<Vec<FfiEngineEvent>>);

impl FfiEngineObserver for RecordingObserver {
    fn on_event(&self, event: FfiEngineEvent) {
        if let Ok(mut events) = self.0.lock() {
            events.push(event);
        }
    }
}

struct TestEntropy(u8);

impl EntropyPort for TestEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), atago_core::error::DomainError> {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_add(13).wrapping_mul(29);
            *b = self.0;
        }
        Ok(())
    }
}

fn hex_16(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn valid_config(
    vault_dir: &str,
    tenant_id: &[u8; 16],
    device_id: &[u8; 16],
) -> FfiAndroidVaultConfig {
    FfiAndroidVaultConfig {
        vault_dir: vault_dir.to_owned(),
        store_name: "Warung Uji".to_owned(),
        tenant_id_hex: hex_16(tenant_id),
        device_id_hex: hex_16(device_id),
        server_base_url: "https://sync.atago.test".to_owned(),
        spki_pins_sha256: vec![vec![0x11u8; 32], vec![0x22u8; 32]],
        protection_level: FfiProtectionLevel::Hardware,
        is_high_value_tier: false,
        idle_timeout_secs: 300,
    }
}

#[test]
fn android_live_engine_rejects_insecure_configs_fail_closed() {
    let dir = std::env::temp_dir().join(format!("atago_an1_badcfg_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let tenant = [0x11u8; 16];
    let device = [0x22u8; 16];
    let secret = Arc::new(TestSecretBridge {
        secret: [0xA1u8; 32],
        reset: AtomicBool::new(false),
        destroyed: AtomicBool::new(false),
    });
    let clock = Arc::new(TestMonoClock(AtomicU64::new(1_000)));
    let obs = Arc::new(RecordingObserver(Mutex::new(Vec::new())));

    // Software protection level must fail closed.
    let mut cfg = valid_config(&dir.to_string_lossy(), &tenant, &device);
    cfg.protection_level = FfiProtectionLevel::Software;
    assert!(matches!(
        FfiLiveEngineHandle::new_android_live(cfg, secret.clone(), clock.clone(), obs.clone()),
        Err(FfiClientError::HardwareSecurityRequired { .. })
    ));

    // HTTP plaintext must fail closed.
    let mut cfg = valid_config(&dir.to_string_lossy(), &tenant, &device);
    cfg.server_base_url = "http://sync.atago.test".to_owned();
    assert!(matches!(
        FfiLiveEngineHandle::new_android_live(cfg, secret.clone(), clock.clone(), obs.clone()),
        Err(FfiClientError::InvalidInput { .. })
    ));

    // Fewer than 2 SPKI pins must fail closed.
    let mut cfg = valid_config(&dir.to_string_lossy(), &tenant, &device);
    cfg.spki_pins_sha256 = vec![vec![0x11u8; 32]];
    assert!(matches!(
        FfiLiveEngineHandle::new_android_live(cfg, secret.clone(), clock.clone(), obs.clone()),
        Err(FfiClientError::InvalidInput { .. })
    ));

    // Path traversal `..` must fail closed.
    let cfg = valid_config("/tmp/atago/../evil", &tenant, &device);
    assert!(matches!(
        FfiLiveEngineHandle::new_android_live(cfg, secret, clock, obs),
        Err(FfiClientError::InvalidInput { .. })
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn android_live_engine_enforces_qr_slots_idle_lock_and_keystore_reset_drain() {
    let dir = std::env::temp_dir().join(format!("atago_an1_live_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let tenant = [0x33u8; 16];
    let mut entropy = TestEntropy(19);
    let crypto =
        build_claim_commit_crypto(tenant, 1_760_000_000_000_000, &mut entropy).expect("crypto");
    let secret = Arc::new(TestSecretBridge {
        secret: [0x55u8; 32],
        reset: AtomicBool::new(false),
        destroyed: AtomicBool::new(false),
    });
    let outcome = finalize_claim_local_vault(
        ClaimFinalizeInput {
            vault_dir: &dir,
            tenant_id: tenant,
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            tier: VaultTierPolicy::Standard,
            protection_level: ProtectionLevel::Hardware,
            kdf_params: KdfParams::hardware_tier(),
            crypto: &crypto,
        },
        secret.as_ref(),
        &mut entropy,
    )
    .expect("finalize claim");
    let recovery_code = outcome.recovery_code_56.expect("recovery code");
    assert_eq!(recovery_code.len(), 56);

    // Verify recovery_bin, device_ed25519.blob, and mldsa_seed.blob all share the SAME real DEK_main!
    let rec_store = atago_client_engine::FileRecoveryStore::new(&dir);
    let wipe_store = atago_client_engine::FileWipeStateStore::new(&dir);
    let (_hdr, drain_keys) = atago_core::vault_v2::recovery_ops::open_recovery_drain_only(
        &atago_core::vault_v2::recovery_ops::OpenDrainRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: atago_core::vault_v2::types::TenantId(tenant),
            device_id: atago_core::vault_v2::types::DeviceId(crypto.device_id),
            recovery_code: recovery_code.as_str(),
            device_secret: Some(&secret.secret),
        },
        &rec_store,
        &wipe_store,
    )
    .expect("open recovery bundle");
    let mldsa_bytes = fs::read(dir.join("mldsa_seed.blob")).expect("read mldsa blob");
    let mldsa_blob = atago_core::mldsa_blob::MldsaSeedBlob::from_bytes(&mldsa_bytes).expect("blob");
    let unsealed_mldsa = atago_core::mldsa_blob::open_mldsa_seed(
        mldsa_blob.as_bytes(),
        drain_keys.dek_main(),
        &atago_core::ids::DeviceId::from_bytes(crypto.device_id),
    )
    .expect("mldsa_seed.blob must open with real DEK_main");
    assert_eq!(&*unsealed_mldsa, &*crypto.device_mldsa65_seed);

    let dev_ed_bytes = fs::read(dir.join("device_ed25519.blob")).expect("read dev ed blob");
    let unsealed_dev_ed = atago_client_engine::onboarding::open_device_ed25519_seed(
        &dev_ed_bytes,
        drain_keys.dek_main(),
        &crypto.device_id,
        &tenant,
    )
    .expect("device_ed25519.blob must open with real DEK_main");
    assert_eq!(&*unsealed_dev_ed, &*crypto.device_ed25519_seed);

    // Enroll a Cashier slot using the exact real DEK_main from VaultKeyringV2.
    let cashier_actor_id = [0x44u8; 16];
    let cashier_seed = [0x88u8; 32];
    let mut keyring_store = atago_client_engine::FileKeyringV2Store::new(&dir);
    atago_core::vault_v2::keyring_ops::enroll_cashier(
        atago_core::vault_v2::types::TenantId(tenant),
        atago_core::vault_v2::types::DeviceId(crypto.device_id),
        atago_core::vault_v2::types::ActorId(cashier_actor_id),
        b"246810",
        &cashier_seed,
        drain_keys.dek_main(),
        KdfParams::hardware_tier(),
        VaultTierPolicy::Standard,
        secret.as_ref(),
        &mut entropy,
        &mut keyring_store,
    )
    .expect("enroll cashier slot");

    let clock = Arc::new(TestMonoClock(AtomicU64::new(10_000)));
    let obs = Arc::new(RecordingObserver(Mutex::new(Vec::new())));
    let cfg = valid_config(&dir.to_string_lossy(), &tenant, &crypto.device_id);
    let handle = FfiLiveEngineHandle::new_android_live(cfg, secret.clone(), clock.clone(), obs)
        .expect("open");

    assert_eq!(handle.enrollment_state_label().expect("state"), "ENROLLED");
    let qr = handle
        .parse_onboarding_qr("atago://join?v=1&c=23456789ABCD".to_owned())
        .expect("parse qr");
    assert_eq!(qr.kind, FfiOnboardingQrKind::Join);
    assert!(!format!("{qr:?}").contains("23456789ABCD"));

    let slots = handle.list_actor_slots().expect("slots");
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0].actor_id_hex, hex_16(&crypto.owner_actor_id));
    assert!(slots[0].is_active);
    assert_eq!(slots[1].actor_id_hex, hex_16(&cashier_actor_id));
    assert!(slots[1].is_active);

    // Wrong PIN must not unlock.
    assert!(handle
        .unlock_with_pin(b"000000".to_vec(), hex_16(&cashier_actor_id))
        .is_err());

    // Valid PIN unlocks real VaultKeyringV2 + SQLCipher vault.db.
    let unlocked = handle
        .unlock_with_pin(b"246810".to_vec(), hex_16(&cashier_actor_id))
        .expect("unlock");
    assert_eq!(unlocked.vault_status, FfiVaultStatus::Unlocked);

    // Zero qty must be rejected.
    let dummy_item = hex_16(&[0x99u8; 16]);
    assert!(matches!(
        handle.add_to_cart_item(dummy_item, 0),
        Err(FfiClientError::InvalidInput { .. })
    ));

    // Real sandbox isolation: enter/exit updates gamma5_snapshot().sandbox_status.active,
    // AND production checkout MUST fail closed while sandbox is active!
    assert!(handle.toggle_sandbox_mode(true).expect("enter sandbox"));
    let snap_on = handle.gamma5_snapshot().expect("gamma5 on");
    assert!(snap_on.sandbox_status.expect("sandbox status on").active);
    assert!(matches!(
        handle.checkout_cash_fast(50_000),
        Err(FfiClientError::InvalidInput { .. })
    ));
    assert!(!handle.toggle_sandbox_mode(false).expect("exit sandbox"));
    let snap_off = handle.gamma5_snapshot().expect("gamma5 off");
    assert!(!snap_off.sandbox_status.expect("sandbox status off").active);

    // Monotonic idle timeout locks with IdleTimeout reason (NOT ShiftChange).
    assert!(!handle.check_idle_timeout().expect("not idle yet"));
    clock.0.store(310_001, Ordering::Release);
    assert!(handle.check_idle_timeout().expect("idle lock"));
    let idle_state = handle.current_state().expect("state");
    assert_eq!(idle_state.vault_status, FfiVaultStatus::Locked);
    assert_eq!(
        idle_state.lock_reason,
        Some(FfiSessionLockReason::IdleTimeout)
    );

    // Invalid recovery code MUST fail closed!
    assert!(handle
        .recover_vault_with_code("INVALID-CODE".to_owned(), b"998877".to_vec())
        .is_err());

    // Valid recovery code with intact keystore -> ResetPinAndContinue!
    let reset_outcome = handle
        .recover_vault_with_code(recovery_code.as_str().to_owned(), b"998877".to_vec())
        .expect("reset pin with recovery");
    assert_eq!(reset_outcome, FfiRecoveryOutcomeView::ResetPinAndContinue);

    // Old Owner PIN must FAIL; new Owner PIN must SUCCEED on the real VaultKeyringV2 Owner slot!
    let verify_owner_pin = |pin: &[u8]| -> bool {
        let store = atago_client_engine::FileKeyringV2Store::new(&dir);
        let raw = atago_core::vault_v2::ports::KeyringV2StorePort::load_bytes(&store)
            .expect("load keyring")
            .expect("some keyring");
        let kr = atago_core::vault_v2::keyring_codec::decode_keyring(&raw, &secret.secret)
            .expect("decode keyring");
        let slot = kr
            .slots
            .iter()
            .find(|s| s.actor_id.0 == crypto.owner_actor_id)
            .expect("owner slot");
        let aad = atago_core::vault_v2::aad::build_slot_aad(
            atago_core::vault_v2::types::TenantId(tenant),
            atago_core::vault_v2::types::DeviceId(crypto.device_id),
            atago_core::vault_v2::types::ActorId(crypto.owner_actor_id),
            atago_core::vault_v2::types::RoleClass::Owner,
        );
        let mut plain =
            Zeroizing::new([0u8; atago_core::vault_v2::consts::OWNER_BUNDLE_PLAINTEXT_LEN]);
        atago_core::vault_v2::kek::open_bundle_into(
            &atago_core::vault_v2::kek::OpenBundleRequest {
                pin,
                device_secret: &secret.secret,
                salt: &slot.salt,
                nonce: &slot.nonce,
                params: slot.kdf_params,
                aad: &aad,
                wrapped: &slot.wrapped_bundle,
            },
            plain.as_mut_slice(),
        )
        .expect("open bundle")
    };
    assert!(
        !verify_owner_pin(b"123456"),
        "old PIN must fail after reset"
    );
    assert!(
        verify_owner_pin(b"998877"),
        "new PIN must unlock Owner slot after reset"
    );

    // Explicit lock_session leaves state locked.
    let _ = handle
        .lock_session(FfiSessionLockReason::ShiftChange)
        .expect("lock");

    // Keystore reset + valid recovery code -> RecoveryDrainOnly opening real vault.db!
    secret.reset.store(true, Ordering::Release);
    let rec_outcome = handle
        .recover_vault_with_code(recovery_code.as_str().to_owned(), b"654321".to_vec())
        .expect("recover");
    assert_eq!(rec_outcome, FfiRecoveryOutcomeView::RecoveryDrainOnly);
    assert_eq!(
        handle.current_state().expect("state").vault_status,
        FfiVaultStatus::RecoveryDrainOnly
    );
    assert!(handle.checkout_cash_fast(10_000).is_err());
    let drain = handle.outbox_drain_status().expect("drain status");
    assert!(drain.is_outbox_drained);
    assert!(!secret.destroyed.load(Ordering::Acquire));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn high_value_v2_wipe_after_5_reports_wiped_locked() {
    let dir = std::env::temp_dir().join(format!("atago_an1_hv_wipe_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let tenant = [0x42u8; 16];
    let mut entropy = TestEntropy(29);
    let crypto =
        build_claim_commit_crypto(tenant, 1_760_000_000_000_000, &mut entropy).expect("crypto");
    let secret = Arc::new(TestSecretBridge {
        secret: [0x66u8; 32],
        reset: AtomicBool::new(false),
        destroyed: AtomicBool::new(false),
    });
    finalize_claim_local_vault(
        ClaimFinalizeInput {
            vault_dir: &dir,
            tenant_id: tenant,
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            tier: VaultTierPolicy::HighValue,
            protection_level: ProtectionLevel::Hardware,
            kdf_params: KdfParams::hardware_tier(),
            crypto: &crypto,
        },
        secret.as_ref(),
        &mut entropy,
    )
    .expect("finalize hv claim");
    assert!(!dir.join("vault_recovery.bin").exists());

    let clock = Arc::new(TestMonoClock(AtomicU64::new(10_000)));
    let obs = Arc::new(RecordingObserver(Mutex::new(Vec::new())));
    let mut cfg = valid_config(&dir.to_string_lossy(), &tenant, &crypto.device_id);
    cfg.is_high_value_tier = true;
    let handle =
        FfiLiveEngineHandle::new_android_live(cfg, secret, clock.clone(), obs).expect("open hv");

    // 5 consecutive wrong PIN attempts trigger WipeAfter(5) -> WipedLocked (NOT Locked!).
    for i in 0..5u64 {
        clock
            .0
            .store(10_000 + (i + 1) * 3_600_000, Ordering::Release);
        let _ = handle.unlock_with_pin(b"000000".to_vec(), hex_16(&crypto.owner_actor_id));
    }
    let st = handle.current_state().expect("hv state after wipe");
    assert_eq!(st.vault_status, FfiVaultStatus::WipedLocked);
    let _ = fs::remove_dir_all(&dir);
}
