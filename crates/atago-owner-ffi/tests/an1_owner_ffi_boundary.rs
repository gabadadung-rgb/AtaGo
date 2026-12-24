//! Integration tests for `atago-owner-ffi` (`ADR-0183`).
//!
//! Verifies two-way fail-closed role isolation (`atago-ffi` rejects Owner slots; `atago-owner-ffi`
//! rejects Cashier slots), Owner unlock (`Standard` & `HighValue`), `WipeAfter(5)`,
//! `ADR-0180` recovery (`ResetPinAndContinue` & `RecoveryDrainOnly`), CA PEM validation on
//! `FfiOwnerOnboardingHandle`, and single-engine sharing with `FfiLiveEngineHandle`.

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
use atago_ffi::onboarding_types::{FfiAndroidVaultConfig, FfiRecoveryOutcomeView};
use atago_ffi::types::{FfiEngineEvent, FfiProtectionLevel, FfiSessionLockReason, FfiVaultStatus};
use atago_ffi::{FfiClientError, FfiEngineObserver};
use atago_owner_ffi::owner_access::FfiOwnerAccessHandle;
use atago_owner_ffi::owner_onboarding::FfiOwnerOnboardingHandle;
use atago_owner_ffi::owner_recovery::persist_owner_pub_anchor;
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
        store_name: "Warung Uji Pemilik".to_owned(),
        tenant_id_hex: hex_16(tenant_id),
        device_id_hex: hex_16(device_id),
        server_base_url: "https://sync.atago.test".to_owned(),
        spki_pins_sha256: vec![vec![0x11u8; 32], vec![0x22u8; 32]],
        ca_pem_bytes: None,
        protection_level: FfiProtectionLevel::Hardware,
        is_high_value_tier: false,
        idle_timeout_secs: 300,
    }
}

fn owner_unlock_roundtrip(tier: VaultTierPolicy, seed: u8) {
    let dir = std::env::temp_dir().join(format!(
        "atago_adr0183_owner_unlock_{}_{seed}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let tenant = [0x71u8; 16];
    let mut entropy = TestEntropy(seed);
    let crypto =
        build_claim_commit_crypto(tenant, 1_760_000_000_000_000, &mut entropy).expect("crypto");
    let secret = Arc::new(TestSecretBridge {
        secret: [0x77u8; 32],
        reset: AtomicBool::new(false),
        destroyed: AtomicBool::new(false),
    });
    persist_owner_pub_anchor(&dir, &crypto.owner_ed25519_pub).expect("persist owner pub anchor");
    finalize_claim_local_vault(
        ClaimFinalizeInput {
            vault_dir: &dir,
            tenant_id: tenant,
            owner_pin: Zeroizing::new(b"135790".to_vec()),
            tier,
            protection_level: ProtectionLevel::Hardware,
            kdf_params: KdfParams::hardware_tier(),
            crypto: &crypto,
        },
        secret.as_ref(),
        &mut entropy,
    )
    .expect("finalize claim");

    let clock = Arc::new(TestMonoClock(AtomicU64::new(10_000)));
    let obs = Arc::new(RecordingObserver(Mutex::new(Vec::new())));
    let mut cfg = valid_config(&dir.to_string_lossy(), &tenant, &crypto.device_id);
    cfg.is_high_value_tier = tier == VaultTierPolicy::HighValue;
    let handle = FfiLiveEngineHandle::new_android_live(cfg, secret, clock, obs).expect("open");
    let owner = FfiOwnerAccessHandle::new(handle.clone());
    let owner_hex = hex_16(&crypto.owner_actor_id);

    // Cashier handle MUST reject Owner slot fail-closed.
    assert!(matches!(
        handle.unlock_with_pin(b"135790".to_vec(), owner_hex.clone()),
        Err(FfiClientError::InvalidInput { .. })
    ));

    // Wrong Owner PIN must be rejected as a PIN failure, never InvalidBundle.
    let wrong = owner
        .unlock_owner_with_pin(b"000000".to_vec(), owner_hex.clone())
        .expect_err("wrong pin");
    assert!(
        !format!("{wrong:?}").contains("batas keamanan"),
        "wrong PIN must not surface InvalidBundle: {wrong:?}"
    );

    // Valid Owner PIN unlocks the shared engine via UnlockOwnerVaultV2.
    let unlocked = owner
        .unlock_owner_with_pin(b"135790".to_vec(), owner_hex)
        .expect("owner unlock");
    assert_eq!(unlocked.vault_status, FfiVaultStatus::Unlocked);
    assert_eq!(
        handle.current_state().expect("shared state").vault_status,
        FfiVaultStatus::Unlocked
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn owner_unlock_with_pin_standard_tier_regression_invalid_bundle() {
    owner_unlock_roundtrip(VaultTierPolicy::Standard, 41);
}

#[test]
fn owner_unlock_with_pin_high_value_tier_regression_invalid_bundle() {
    owner_unlock_roundtrip(VaultTierPolicy::HighValue, 43);
}

#[test]
fn owner_access_rejects_cashier_slot_and_executes_recovery_reset_and_drain() {
    let dir = std::env::temp_dir().join(format!("atago_adr0183_owner_rec_{}", std::process::id()));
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
    persist_owner_pub_anchor(&dir, &crypto.owner_ed25519_pub).expect("persist anchor");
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
    let handle =
        FfiLiveEngineHandle::new_android_live(cfg, secret.clone(), clock, obs).expect("open");
    let owner = FfiOwnerAccessHandle::new(handle.clone());

    // Owner access handle MUST reject Cashier slot fail-closed.
    assert!(matches!(
        owner.unlock_owner_with_pin(b"246810".to_vec(), hex_16(&cashier_actor_id)),
        Err(FfiClientError::InvalidInput { .. })
    ));

    // Invalid recovery code MUST fail closed.
    assert!(owner
        .recover_vault_with_code("INVALID-CODE".to_owned(), b"998877".to_vec())
        .is_err());

    // Valid recovery code with intact keystore -> ResetPinAndContinue.
    let reset_outcome = owner
        .recover_vault_with_code(recovery_code.as_str().to_owned(), b"998877".to_vec())
        .expect("reset pin with recovery");
    assert_eq!(reset_outcome, FfiRecoveryOutcomeView::ResetPinAndContinue);

    // Old PIN fails; new PIN unlocks Owner session.
    let owner_hex = hex_16(&crypto.owner_actor_id);
    assert!(owner
        .unlock_owner_with_pin(b"123456".to_vec(), owner_hex.clone())
        .is_err());
    let unlocked = owner
        .unlock_owner_with_pin(b"998877".to_vec(), owner_hex)
        .expect("new owner pin unlock");
    assert_eq!(unlocked.vault_status, FfiVaultStatus::Unlocked);
    let _ = handle
        .lock_session(FfiSessionLockReason::ShiftChange)
        .expect("lock");

    // Keystore reset + valid recovery code -> RecoveryDrainOnly opening real vault.db.
    secret.reset.store(true, Ordering::Release);
    let rec_outcome = owner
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
    let dir = std::env::temp_dir().join(format!("atago_adr0183_hv_wipe_{}", std::process::id()));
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
    persist_owner_pub_anchor(&dir, &crypto.owner_ed25519_pub).expect("persist anchor");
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
    let owner = FfiOwnerAccessHandle::new(handle.clone());

    for i in 0..5u64 {
        clock
            .0
            .store(10_000 + (i + 1) * 3_600_000, Ordering::Release);
        let _ = owner.unlock_owner_with_pin(b"000000".to_vec(), hex_16(&crypto.owner_actor_id));
    }
    let st = handle.current_state().expect("hv state after wipe");
    assert_eq!(st.vault_status, FfiVaultStatus::WipedLocked);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn owner_unlock_shares_single_engine_for_catalog_pos_and_shift_persistence() {
    let dir = std::env::temp_dir().join(format!("atago_adr0183_shared_pos_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let tenant = [0x81u8; 16];
    let mut entropy = TestEntropy(59);
    let crypto =
        build_claim_commit_crypto(tenant, 1_760_000_000_000_000, &mut entropy).expect("crypto");
    let secret = Arc::new(TestSecretBridge {
        secret: [0x91u8; 32],
        reset: AtomicBool::new(false),
        destroyed: AtomicBool::new(false),
    });
    persist_owner_pub_anchor(&dir, &crypto.owner_ed25519_pub).expect("persist owner pub anchor");
    finalize_claim_local_vault(
        ClaimFinalizeInput {
            vault_dir: &dir,
            tenant_id: tenant,
            owner_pin: Zeroizing::new(b"135790".to_vec()),
            tier: VaultTierPolicy::Standard,
            protection_level: ProtectionLevel::Hardware,
            kdf_params: KdfParams::hardware_tier(),
            crypto: &crypto,
        },
        secret.as_ref(),
        &mut entropy,
    )
    .expect("finalize claim");

    let clock = Arc::new(TestMonoClock(AtomicU64::new(10_000)));
    let obs = Arc::new(RecordingObserver(Mutex::new(Vec::new())));
    let cfg = valid_config(&dir.to_string_lossy(), &tenant, &crypto.device_id);
    let handle = FfiLiveEngineHandle::new_android_live(
        cfg.clone(),
        secret.clone(),
        clock.clone(),
        obs.clone(),
    )
    .expect("open");
    let owner = FfiOwnerAccessHandle::new(handle.clone());
    let owner_hex = hex_16(&crypto.owner_actor_id);

    // Locked session rejects catalog upsert.
    assert!(matches!(
        handle.upsert_catalog_item("Minyak Goreng 1L".to_owned(), 18_000, None),
        Err(FfiClientError::SessionLocked { .. })
    ));

    // Unlock via FfiOwnerAccessHandle, operate POS on the shared FfiLiveEngineHandle.
    owner
        .unlock_owner_with_pin(b"135790".to_vec(), owner_hex.clone())
        .expect("owner unlock");
    let created = handle
        .upsert_catalog_item(
            "Minyak Goreng 1L".to_owned(),
            18_000,
            Some("8991001000011".to_owned()),
        )
        .expect("upsert valid item");
    let found = handle.search_catalog("minyak".to_owned()).expect("search");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].item_id_hex, created.item_id_hex);

    let with_cart = handle
        .add_to_cart_item(created.item_id_hex, 10_000)
        .expect("add to cart");
    assert_eq!(with_cart.cart.total_minor, 18_000);
    let after_checkout = handle.checkout_cash_fast(20_000).expect("checkout cash");
    assert_eq!(
        after_checkout.last_receipt.expect("receipt").change_minor,
        Some(2_000)
    );

    // Shift persistence across lock/unlock and full handle restart.
    let opened = handle.open_shift(100_000, None).expect("open shift");
    assert!(matches!(
        handle.open_shift(50_000, None),
        Err(FfiClientError::InvalidInput { .. })
    ));
    handle
        .lock_session(FfiSessionLockReason::IdleTimeout)
        .expect("lock idle");
    assert!(handle.active_shift_status().expect("locked").is_none());
    owner
        .unlock_owner_with_pin(b"135790".to_vec(), owner_hex.clone())
        .expect("re-unlock");
    assert_eq!(
        handle
            .active_shift_status()
            .expect("status")
            .expect("shift survives lock")
            .shift_id_hex,
        opened.shift_id_hex
    );

    drop(owner);
    drop(handle);
    let restarted = FfiLiveEngineHandle::new_android_live(cfg, secret, clock, obs).expect("reopen");
    let restarted_owner = FfiOwnerAccessHandle::new(restarted.clone());
    restarted_owner
        .unlock_owner_with_pin(b"135790".to_vec(), owner_hex)
        .expect("unlock after restart");
    assert_eq!(
        restarted
            .active_shift_status()
            .expect("status")
            .expect("shift survives restart")
            .opening_cash_minor,
        100_000
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn owner_onboarding_validates_ca_pem_fail_closed() {
    let dir = std::env::temp_dir().join(format!("atago_adr0183_owner_ca_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let secret = Arc::new(TestSecretBridge {
        secret: [0x77u8; 32],
        reset: AtomicBool::new(false),
        destroyed: AtomicBool::new(false),
    });
    let pins = vec![vec![0x11u8; 32], vec![0x22u8; 32]];
    let err = FfiOwnerOnboardingHandle::new(
        dir.to_string_lossy().into_owned(),
        "https://127.0.0.1:8443".to_owned(),
        pins,
        Some(b"not-a-valid-x509-pem".to_vec()),
        secret,
    );
    assert!(matches!(
        err,
        Err(FfiClientError::InvalidInput { ref message })
            if message == "Bundle CA PEM X.509 tidak valid."
    ));
    let _ = fs::remove_dir_all(&dir);
}
