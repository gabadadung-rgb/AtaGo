//! Lifecycle & security integration tests for `H3-epsilon1` (Owner Vault wiring,
//! B-5 neuro/VLM key separation, 120s owner idle lock, V1 rejection, anti-swap).

mod harness;

use std::sync::atomic::Ordering;

use atago_client_engine::neuro_types::EnqueueDeferredVlmRequest;
use atago_client_engine::session::OwnerCostItemView;
use atago_client_engine::{
    ActorCredentials, ClientEngineError, Intent, SessionRoleKind, UnlockOwnerVaultRequest,
    UnlockOwnerVaultV2Request, OWNER_IDLE_LOCK_TIMEOUT_SECS,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId, ItemId};
use atago_core::signer::SoftwareEd25519ActorSigner;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_unlock::VaultSessionPort;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_neuro_core::{NeuroRoleKind, SessionEpochToken};
use atago_neuro_memory::{AppNeuroPaths, OwnerMemoryStore};
use atago_neuro_runtime::{NormalizedBox, ReceiptZoneInput, ReceiptZoneRow};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::owner_vault::{OwnerVaultDb, OWNER_VAULT_DB_FILENAME};
use zeroize::Zeroizing;

use harness::{
    assert_no_sidecars, cert_window, enroll_cashier_v2, enroll_owner_v2, make_engine, owner_proof,
    read_owner_deks_from_keyring, unlock_cashier_v2, unlock_owner_v2, TempDir, BASE_MONO_US,
    DEVICE_ID_BYTES, OWNER_ACTOR, OWNER_SEED, TENANT_ID,
};

struct RawDekPort {
    dek: [u8; 32],
}

impl VaultSessionPort for RawDekPort {
    fn with_dek<R>(
        &mut self,
        _now: MonotonicMicros,
        f: impl FnOnce(&[u8; 32]) -> R,
    ) -> Result<R, DomainError> {
        Ok(f(&self.dek))
    }
    fn state(&mut self, _now: MonotonicMicros) -> LockState {
        LockState::Unlocked
    }
    fn require_unlocked(&mut self, _now: MonotonicMicros) -> Result<(), DomainError> {
        Ok(())
    }
    fn touch(&mut self, _now: MonotonicMicros) -> Result<(), DomainError> {
        Ok(())
    }
    fn lock_on_shift_change(&mut self) {}
    fn take_key_wipe_request(&mut self) -> bool {
        false
    }
}

#[test]
fn v1_unlock_owner_vault_is_rejected_fail_closed() {
    let dir = TempDir::new("h3_eps1_v1_reject");
    let (mut engine, _, _) = make_engine(&dir);
    let actor = ActorCredentials {
        signer: SoftwareEd25519ActorSigner::new(
            ActorId::from_bytes(OWNER_ACTOR.0),
            Zeroizing::new(OWNER_SEED),
        ),
        cert_validity: cert_window(),
    };
    let res = engine.dispatch_local(Intent::UnlockOwnerVault(UnlockOwnerVaultRequest {
        pin: Zeroizing::new(b"654321".to_vec()),
        actor,
        proof: owner_proof(),
    }));
    let err = res.expect_err("V1 UnlockOwnerVault must fail").0;
    assert_eq!(err, ClientEngineError::OwnerVaultUnavailableV1);
    assert_eq!(engine.session_role(), None);
    assert!(!dir.0.join(OWNER_VAULT_DB_FILENAME).exists());
}

#[test]
fn owner_v2_unlock_binds_owner_vault_and_isolates_snapshot() {
    let dir = TempDir::new("h3_eps1_snapshot_iso");
    let (mut engine, _, _) = make_engine(&dir);
    enroll_owner_v2(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    );
    unlock_owner_v2(&mut engine);
    enroll_cashier_v2(&mut engine);

    let owner_db_path = dir.0.join(OWNER_VAULT_DB_FILENAME);
    assert!(owner_db_path.exists());

    let item = OwnerCostItemView::with_computed_margin(
        ItemId::from_bytes([0x44; 16]),
        Some(7_654_321),
        Some(9_000_000),
        7_000_000,
        1_700_000_000_000_000,
    )
    .unwrap();
    engine
        .dispatch_local(Intent::LoadOwnerCostItems { items: vec![item] })
        .expect("LoadOwnerCostItems");
    let snap = engine
        .read_owner_cost_snapshot()
        .expect("read")
        .expect("some");
    assert_eq!(snap.view().unwrap().items.len(), 1);
    assert_eq!(
        snap.view().unwrap().items[0].cost_price_minor,
        Some(7_654_321)
    );

    let _ = engine.dispatch_local(Intent::LockShiftChange);
    assert_no_sidecars(&owner_db_path);

    let (dek_main, dek_owner) = read_owner_deks_from_keyring(&dir.0, 2_000);
    assert!(OwnerVaultDb::open(&owner_db_path, &dek_main, &TENANT_ID, &DEVICE_ID_BYTES).is_err());

    let odb = OwnerVaultDb::open(&owner_db_path, &dek_owner, &TENANT_ID, &DEVICE_ID_BYTES).unwrap();
    assert_eq!(
        odb.inspect_pragma_text("PRAGMA secure_delete")
            .unwrap()
            .as_deref(),
        Some("1")
    );
    assert_eq!(
        odb.inspect_pragma_text("PRAGMA temp_store")
            .unwrap()
            .as_deref(),
        Some("2")
    );
    assert_eq!(
        odb.inspect_pragma_text("PRAGMA journal_mode")
            .unwrap()
            .as_deref(),
        Some("delete")
    );
    assert_eq!(
        odb.inspect_pragma_text("PRAGMA auto_vacuum")
            .unwrap()
            .as_deref(),
        Some("2")
    );
    assert_eq!(
        odb.inspect_pragma_text("PRAGMA foreign_keys")
            .unwrap()
            .as_deref(),
        Some("1")
    );
    drop(odb);

    let mut main_port = RawDekPort { dek: dek_main };
    let actor = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes(OWNER_ACTOR.0),
        Zeroizing::new(OWNER_SEED),
    );
    let mut entropy = harness::DetEntropy(9);
    let mut main_guard = GuardedDb::open_with_dek_mldsa(
        &dir.0.join("vault.db"),
        &mut main_port,
        DeviceId::from_bytes(DEVICE_ID_BYTES),
        actor,
        &mut entropy,
        MonotonicMicros(1),
    )
    .unwrap();
    let legacy = main_guard
        .read_owner_snapshot(&mut main_port, MonotonicMicros(1))
        .unwrap();
    assert!(
        legacy.is_none(),
        "vault.db owner_snapshot_blob must stay empty"
    );
}

#[test]
fn owner_idle_lock_120s_closes_owner_vault_zero_sidecar_and_wipes_ram() {
    assert_eq!(OWNER_IDLE_LOCK_TIMEOUT_SECS, 120);
    let dir = TempDir::new("h3_eps1_idle_120s");
    let (mut engine, mono_us, _) = make_engine(&dir);
    enroll_owner_v2(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    );
    unlock_owner_v2(&mut engine);
    enroll_cashier_v2(&mut engine);

    let owner_db_path = dir.0.join(OWNER_VAULT_DB_FILENAME);
    mono_us.store(BASE_MONO_US + 119_000_000, Ordering::Relaxed);
    assert!(engine.poll_lock_state().is_none());
    assert_eq!(engine.session_role(), Some(SessionRoleKind::Owner));

    mono_us.store(BASE_MONO_US + 120_000_000, Ordering::Relaxed);
    let locked_evt = engine.poll_lock_state();
    assert!(locked_evt.is_some());
    assert!(!engine.has_owner_dek_page());
    assert_no_sidecars(&owner_db_path);
    assert!(matches!(
        engine.read_owner_cost_snapshot(),
        Err(ClientEngineError::VaultLocked | ClientEngineError::SessionLocked(_))
    ));

    unlock_cashier_v2(&mut engine);
    mono_us.store(BASE_MONO_US + 240_000_000, Ordering::Relaxed);
    assert!(
        engine.poll_lock_state().is_none(),
        "Cashier idle must stay 300s"
    );
    assert_eq!(engine.session_role(), Some(SessionRoleKind::Cashier));
}

#[test]
fn downgrade_to_cashier_closes_owner_vault_and_owner_neuro_cleanly() {
    let dir = TempDir::new("h3_eps1_downgrade");
    let (mut engine, _, _) = make_engine(&dir);
    enroll_owner_v2(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    );
    unlock_owner_v2(&mut engine);

    let owner_db_path = dir.0.join(OWNER_VAULT_DB_FILENAME);
    let item = OwnerCostItemView::with_computed_margin(
        ItemId::from_bytes([0x55; 16]),
        Some(12_000),
        Some(15_000),
        10_000,
        1_700_000_000_000_000,
    )
    .unwrap();
    engine
        .dispatch_local(Intent::LoadOwnerCostItems { items: vec![item] })
        .unwrap();
    assert!(engine.has_owner_dek_page());

    engine.dispatch_local(Intent::DowngradeToCashier).unwrap();
    assert_eq!(engine.session_role(), Some(SessionRoleKind::Cashier));
    assert!(!engine.has_owner_dek_page());
    assert_no_sidecars(&owner_db_path);

    let err = match engine.read_owner_cost_snapshot() {
        Err(e) => e,
        Ok(_) => panic!("cashier must not read owner snapshot"),
    };
    assert_eq!(err, ClientEngineError::OwnerRoleRequired);
    assert!(matches!(
        engine.list_deferred_vlm_inbox(10),
        Err(ClientEngineError::OwnerRoleRequired)
    ));
}

#[test]
fn shift_change_and_pin_wipe_owner_vault_semantics() {
    let dir = TempDir::new("h3_eps1_shift_wipe");
    let (mut engine, _, mono_ms) = make_engine(&dir);
    enroll_owner_v2(
        &mut engine,
        VaultTierPolicy::HighValue,
        RequestedPinPolicy::WipeAfter(5),
    );
    unlock_owner_v2(&mut engine);
    let owner_db_path = dir.0.join(OWNER_VAULT_DB_FILENAME);
    assert!(owner_db_path.exists());

    let _ = engine.dispatch_local(Intent::LockShiftChange);
    assert_no_sidecars(&owner_db_path);
    assert!(
        owner_db_path.exists(),
        "ShiftChange must keep owner_vault.db"
    );

    unlock_owner_v2(&mut engine);
    let _ = engine.dispatch_local(Intent::LockShiftChange);

    let mut saw_wipe = false;
    for i in 0..5u64 {
        mono_ms.store(10_000 + i * 600_000, Ordering::Relaxed);
        let res = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: OWNER_ACTOR,
            pin: Zeroizing::new(b"000000".to_vec()),
            cert_validity: cert_window(),
            proof: owner_proof(),
        }));
        if matches!(res, Err((ClientEngineError::PinWipeRequired, _))) {
            saw_wipe = true;
            break;
        }
    }
    assert!(
        saw_wipe,
        "5 wrong PINs on HighValue must trigger PinWipeRequired"
    );
    assert!(
        !owner_db_path.exists(),
        "PinWipe must best-effort delete owner_vault.db"
    );
    assert_no_sidecars(&owner_db_path);
}

#[test]
fn b5_owner_neuro_and_deferred_vlm_isolated_from_cashier_dek() {
    let dir = TempDir::new("h3_eps1_b5_iso");
    let (mut engine, _, _) = make_engine(&dir);
    enroll_owner_v2(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    );
    unlock_owner_v2(&mut engine);
    enroll_cashier_v2(&mut engine);

    let preview_id = [0x71; 16];
    let preview = engine
        .preview_vlm_redaction(
            preview_id,
            &ReceiptZoneInput {
                line_zone_y_min: 10,
                line_zone_y_max: 200,
                rows: vec![ReceiptZoneRow {
                    row_index: 0,
                    bbox: NormalizedBox::new(10, 50, 200, 30).unwrap(),
                    item_text: "Gula 1kg".to_owned(),
                    qty_text: "1".to_owned(),
                    uom_text: "kg".to_owned(),
                    price_text: "15000".to_owned(),
                }],
                crops: Vec::new(),
            },
        )
        .expect("preview_vlm_redaction");
    let epoch = engine.active_neuro_epoch();
    engine
        .enqueue_deferred_vlm_confirmed(EnqueueDeferredVlmRequest {
            queue_id: [0x72; 16],
            preview_id,
            expected_epoch: epoch,
            cloud_opt_in_enabled: true,
            confirmed_by_human: true,
            confirmed_preview_digest: preview.preview_digest,
        })
        .expect("enqueue deferred VLM");

    let (dek_main, dek_owner) = read_owner_deks_from_keyring(&dir.0, 2_000);
    let paths = AppNeuroPaths::from_canonical_app_dir(&dir.0).unwrap();
    let mut kdf_in = [0u8; 48];
    kdf_in[..32].copy_from_slice(&dek_main);
    kdf_in[32..].copy_from_slice(&DEVICE_ID_BYTES);
    let cashier_key = blake3::derive_key("ATAGO_NEURO_CASHIER_DB_V1:", &kdf_in);
    let legacy_key = blake3::derive_key("ATAGO_NEURO_STORE_MASTER_V1", &dek_main);
    assert!(OwnerMemoryStore::open_in_app_dir(&paths, &cashier_key, TENANT_ID).is_err());
    assert!(OwnerMemoryStore::open_in_app_dir(&paths, &legacy_key, TENANT_ID).is_err());

    kdf_in[..32].copy_from_slice(&dek_owner);
    let owner_key = blake3::derive_key("ATAGO_NEURO_OWNER_DB_V1:", &kdf_in);
    let owner_store = OwnerMemoryStore::open_in_app_dir(&paths, &owner_key, TENANT_ID).unwrap();
    let tok = SessionEpochToken::new(
        TENANT_ID,
        OWNER_ACTOR.0,
        [0x01; 16],
        NeuroRoleKind::Owner,
        epoch,
        [0; 32],
    )
    .unwrap();
    let entry = owner_store
        .get_deferred_vlm_entry(&tok, &[0x72; 16])
        .unwrap()
        .unwrap();
    assert!(!entry.sealed_payload.is_empty());

    let _ = engine.dispatch_local(Intent::LockShiftChange);
    unlock_cashier_v2(&mut engine);
    assert_eq!(
        engine.open_deferred_vlm_payload([0x72; 16]).unwrap_err(),
        ClientEngineError::OwnerRoleRequired
    );
}

#[test]
fn owner_meta_swap_rejected_fail_closed_on_unlock_owner_v2() {
    let dir = TempDir::new("h3_eps1_meta_swap");
    let (mut engine, _, _) = make_engine(&dir);
    enroll_owner_v2(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    );
    unlock_owner_v2(&mut engine);
    let _ = engine.dispatch_local(Intent::LockShiftChange);

    let (_, dek_owner) = read_owner_deks_from_keyring(&dir.0, 2_000);
    let owner_db_path = dir.0.join(OWNER_VAULT_DB_FILENAME);
    let _ = std::fs::remove_file(&owner_db_path);
    let wrong_device = [0x99u8; 16];
    let _ = OwnerVaultDb::open(&owner_db_path, &dek_owner, &TENANT_ID, &wrong_device).unwrap();

    let res = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
        actor_id: OWNER_ACTOR,
        pin: Zeroizing::new(b"654321".to_vec()),
        cert_validity: cert_window(),
        proof: owner_proof(),
    }));
    assert!(res.is_err(), "swapped owner_meta must fail closed");
    assert_eq!(engine.session_role(), None);
    assert!(!engine.has_owner_dek_page());
}
