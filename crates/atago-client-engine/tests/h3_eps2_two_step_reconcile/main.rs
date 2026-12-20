//! H3-epsilon2 engine integration tests: two-step Quick SKU merge protocol,
//! idempotent `owner_review_resolutions` reconciliation across crashes, and
//! strict Owner vault isolation from Cashier sessions.
#![forbid(unsafe_code)]

#[path = "../h3_eps1_owner_vault_lifecycle/harness.rs"]
mod harness;

use std::path::Path;

use atago_client_engine::{
    ClientEngineError, IndustryPresetId, Intent, MergeQuickSkuRequest, QuickSkuRequest,
    ResolveReviewRequest, ResolveReviewTarget, ReviewResolutionKind, SerialAnomalyKind,
    SerialReviewItem, SerialReviewKey, SerialReviewSource,
};
use atago_core::constants::VAULT_DEK_LEN;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::ItemId;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_vault_sql::inspect_query_text;
use atago_vault_sql::owner_vault::{
    OwnerGuardedDb, OwnerVaultSessionPort, OWNER_VAULT_DB_FILENAME,
};
use atago_vault_sql::review_resolutions::{ReviewQueueKind, StoredReviewResolution};

use harness::{
    assert_no_sidecars, enroll_cashier_v2, enroll_owner_v2, make_engine,
    read_owner_deks_from_keyring, unlock_cashier_v2, unlock_owner_v2, TempDir, TestEngine,
    BASE_UNIX_US, DEVICE_ID_BYTES, OWNER_ACTOR, TENANT_ID,
};

struct RawOwnerSession([u8; VAULT_DEK_LEN]);

impl OwnerVaultSessionPort for RawOwnerSession {
    fn with_owner_dek<R>(
        &mut self,
        _now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        Ok(f(&self.0))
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

struct OneSerialSource {
    item: SerialReviewItem,
}

impl SerialReviewSource for OneSerialSource {
    fn pending_serial_reviews(
        &self,
        _tenant_id: &[u8; 16],
    ) -> Result<Vec<SerialReviewItem>, ClientEngineError> {
        Ok(vec![self.item.clone()])
    }

    fn resolve_serial_review(
        &mut self,
        _tenant_id: &[u8; 16],
        _key: &SerialReviewKey,
        _resolution: ReviewResolutionKind,
    ) -> Result<(), ClientEngineError> {
        Ok(())
    }
}

fn read_owner_resolutions(
    owner_path: &Path,
    dek_owner: [u8; 32],
    queue: ReviewQueueKind,
) -> Vec<StoredReviewResolution> {
    let mut sess = RawOwnerSession(dek_owner);
    let guard = OwnerGuardedDb::open(
        owner_path,
        &mut sess,
        TENANT_ID,
        DEVICE_ID_BYTES,
        MonotonicMicros(1),
    )
    .expect("open owner_vault.db");
    guard
        .list_review_resolutions(&TENANT_ID, queue)
        .expect("list_review_resolutions")
}

fn setup_warung_owner(dir: &TempDir) -> (TestEngine, [u8; 32], [u8; 32]) {
    let (mut engine, _, _) = make_engine(dir);
    enroll_owner_v2(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    );
    unlock_owner_v2(&mut engine);
    enroll_cashier_v2(&mut engine);
    engine
        .owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)
        .expect("apply preset");
    let (dek_main, dek_owner) = read_owner_deks_from_keyring(&dir.0, 2_000);
    (engine, dek_main, dek_owner)
}

fn create_canonical_and_quick(engine: &mut TestEngine, canon_id: ItemId, tag: &str) -> ItemId {
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: canon_id,
            sku: Some(format!("CANON-{tag}")),
            item_name: Some(format!("Beras Canon {tag}")),
            selling_price_minor: Some(70_000),
            is_active: Some(true),
        })
        .expect("canonical upsert");
    engine
        .create_quick_sku(QuickSkuRequest {
            sku: Some(format!("QK-{tag}")),
            item_name: format!("Gula Cepat {tag}"),
            selling_price_minor: 15_000,
            duplicate_check_acknowledged: true,
        })
        .expect("quick sku")
        .item_id
}

fn sample_serial_item() -> SerialReviewItem {
    SerialReviewItem {
        key: SerialReviewKey {
            item_id: ItemId::from_bytes([0x88; 16]),
            serial_number: "SN-H3-001".to_owned(),
        },
        kind: SerialAnomalyKind::DuplicateInbound,
        detected_at_micros: BASE_UNIX_US,
    }
}

#[test]
fn quick_sku_merge_and_review_resolutions_persist_exclusively_in_owner_vault() {
    let dir = TempDir::new("h3_eps2_exclusive_owner");
    let (mut engine, dek_main, dek_owner) = setup_warung_owner(&dir);
    let canon = ItemId::from_bytes([0x41; 16]);
    let quick = create_canonical_and_quick(&mut engine, canon, "A");

    let vault_path = dir.0.join("vault.db");
    let owner_path = dir.0.join(OWNER_VAULT_DB_FILENAME);
    let trigger_cnt = inspect_query_text(
        &vault_path,
        &dek_main,
        "SELECT CAST(COUNT(*) AS TEXT) FROM review_inbox_triggers WHERE queue = 'QUICK_SKU';",
    )
    .expect("trigger query");
    assert_eq!(trigger_cnt.as_deref(), Some("1"));

    engine
        .owner_merge_quick_sku(MergeQuickSkuRequest {
            provisional_item_id: quick,
            canonical_item_id: canon,
            alias_text: None,
            alias_weight_bps: None,
        })
        .expect("merge");

    let mut serial = OneSerialSource {
        item: sample_serial_item(),
    };
    engine
        .owner_resolve_review_item_with(
            ResolveReviewRequest {
                target: ResolveReviewTarget::SerialAnomaly {
                    key: serial.item.key.clone(),
                },
                resolution: ReviewResolutionKind::Reviewed,
            },
            &mut serial,
        )
        .expect("resolve serial");
    let _ = engine.dispatch_local(Intent::LockShiftChange);

    let q_res = read_owner_resolutions(&owner_path, dek_owner, ReviewQueueKind::QuickSku);
    let s_res = read_owner_resolutions(&owner_path, dek_owner, ReviewQueueKind::SerialAnomaly);
    assert_eq!(q_res.len(), 1);
    assert_eq!(s_res.len(), 1);

    let cnt = inspect_query_text(
        &vault_path,
        &dek_main,
        "SELECT CAST(COUNT(*) AS TEXT) FROM sqlite_master WHERE type = 'table' \
         AND name IN ('owner_snapshot_blob','owner_review_resolutions','owner_margin_policies','owner_audit_queue');",
    )
    .expect("sqlite_master");
    assert_eq!(cnt.as_deref(), Some("0"));
}

#[test]
fn crash_between_step1_and_step2_reconciles_idempotently_for_merged_and_dismissed() {
    let dir = TempDir::new("h3_eps2_reconcile");
    let (mut engine, _dek_main, dek_owner) = setup_warung_owner(&dir);
    let canon = ItemId::from_bytes([0x51; 16]);
    let quick_merged = create_canonical_and_quick(&mut engine, canon, "M1");
    let quick_dismissed = create_canonical_and_quick(&mut engine, canon, "D1");

    engine
        .owner_merge_quick_sku(MergeQuickSkuRequest {
            provisional_item_id: quick_merged,
            canonical_item_id: canon,
            alias_text: None,
            alias_weight_bps: None,
        })
        .expect("merge M1");
    engine
        .owner_resolve_review_item(ResolveReviewRequest {
            target: ResolveReviewTarget::QuickSkuDismiss {
                item_id: quick_dismissed,
            },
            resolution: ReviewResolutionKind::Dismissed,
        })
        .expect("dismiss D1");

    let _ = engine.dispatch_local(Intent::LockShiftChange);
    // Simulate crash between Step 1 (vault.db committed) and Step 2 (owner_vault.db missing rows).
    let owner_path = dir.0.join(OWNER_VAULT_DB_FILENAME);
    let _ = std::fs::remove_file(&owner_path);

    unlock_owner_v2(&mut engine);
    let inbox = engine.owner_review_inbox().expect("reconcile via inbox");
    assert!(inbox.quick_skus.is_empty());
    let _ = engine
        .owner_review_inbox()
        .expect("second inbox idempotent");
    let replay = engine
        .owner_merge_quick_sku(MergeQuickSkuRequest {
            provisional_item_id: quick_merged,
            canonical_item_id: canon,
            alias_text: None,
            alias_weight_bps: None,
        })
        .expect("replay merge");
    assert!(replay.already_merged);
    let _ = engine.dispatch_local(Intent::LockShiftChange);

    let rows = read_owner_resolutions(&owner_path, dek_owner, ReviewQueueKind::QuickSku);
    assert_eq!(rows.len(), 2);
    for r in rows {
        assert_eq!(r.resolved_by, OWNER_ACTOR.0);
    }
}

#[test]
fn cashier_cannot_access_owner_review_inbox_after_downgrade() {
    let dir = TempDir::new("h3_eps2_downgrade");
    let (mut engine, _, _) = setup_warung_owner(&dir);
    let canon = ItemId::from_bytes([0x61; 16]);
    let quick = create_canonical_and_quick(&mut engine, canon, "DG");
    let owner_path = dir.0.join(OWNER_VAULT_DB_FILENAME);

    engine
        .dispatch_local(Intent::DowngradeToCashier)
        .expect("downgrade");
    assert_no_sidecars(&owner_path);
    assert_eq!(
        engine.owner_review_inbox().unwrap_err(),
        ClientEngineError::OwnerRoleRequired
    );
    assert_eq!(
        engine
            .owner_merge_quick_sku(MergeQuickSkuRequest {
                provisional_item_id: quick,
                canonical_item_id: canon,
                alias_text: None,
                alias_weight_bps: None,
            })
            .unwrap_err(),
        ClientEngineError::OwnerRoleRequired
    );
    assert_eq!(
        engine
            .owner_resolve_review_item(ResolveReviewRequest {
                target: ResolveReviewTarget::QuickSkuDismiss { item_id: quick },
                resolution: ReviewResolutionKind::Dismissed,
            })
            .unwrap_err(),
        ClientEngineError::OwnerRoleRequired
    );
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    unlock_cashier_v2(&mut engine);
    assert_eq!(
        engine.owner_review_inbox().unwrap_err(),
        ClientEngineError::OwnerRoleRequired
    );
}
