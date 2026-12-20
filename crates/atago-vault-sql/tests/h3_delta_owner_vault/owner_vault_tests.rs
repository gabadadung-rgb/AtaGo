//! Tests for `OwnerVaultDb`, `OwnerGuardedDb`, PRAGMAs, `owner_meta`, zero-sidecar, and session lock.

use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_vault_sql::inspect_execute_sql;
use atago_vault_sql::owner_audit_queue::{
    StoredAuditPriorityTier, StoredAuditStatus, StoredAuditUomMode, StoredOwnerAuditQueueItem,
};
use atago_vault_sql::owner_margin_policy::{StoredOwnerMarginPolicy, MARGIN_ROUNDING_STEP_DEFAULT};
use atago_vault_sql::owner_vault::{OwnerGuardedDb, OwnerVaultDb, OWNER_VAULT_DB_FILENAME};
use atago_vault_sql::review_resolutions::{
    NewReviewResolution, ReviewQueueKind, ReviewResolutionKind,
};
use atago_vault_sql::snapshot::{OwnerCostRecord, OwnerSnapshot};

use crate::support::{
    test_actor_id, MockVaultSession, TempDirGuard, DEK_MAIN, DEK_OWNER, DEVICE_A, DEVICE_B,
    OCCURRED_AT_US, SENTINEL_COST, TENANT_A, TENANT_B,
};

#[test]
fn owner_vault_pragmas_schema_isolation_and_zero_sidecar() {
    let dir = TempDirGuard::new("pragmas");
    let db_path = dir.join(OWNER_VAULT_DB_FILENAME);
    assert_eq!(OWNER_VAULT_DB_FILENAME, "owner_vault.db");

    {
        let mut session = MockVaultSession::new_unlocked(DEK_OWNER);
        let mut owner = OwnerGuardedDb::open(
            &db_path,
            &mut session,
            TENANT_A,
            DEVICE_A,
            MonotonicMicros(100),
        )
        .expect("open owner vault");
        let snap = OwnerSnapshot {
            items: vec![OwnerCostRecord {
                item_id: [0x11; 16],
                cost_price_minor: Some(SENTINEL_COST),
                selling_price_minor: Some(SENTINEL_COST + 1_000),
                margin_minor: Some(1_000),
                payout_minor: SENTINEL_COST,
                cost_hlc_us: OCCURRED_AT_US,
            }],
        };
        owner
            .write_owner_snapshot(&mut session, MonotonicMicros(200), &snap)
            .expect("write owner snapshot");
    }

    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = dir.join(&format!("{OWNER_VAULT_DB_FILENAME}{suffix}"));
        assert!(
            !sidecar.exists(),
            "sidecar file must not exist after drop: {sidecar:?}"
        );
    }

    let db =
        OwnerVaultDb::open(&db_path, &DEK_OWNER, &TENANT_A, &DEVICE_A).expect("reopen owner vault");
    assert_eq!(
        db.inspect_pragma_text("PRAGMA temp_store")
            .expect("temp_store"),
        Some("2".to_owned())
    );
    assert_eq!(
        db.inspect_pragma_text("PRAGMA secure_delete")
            .expect("secure_delete"),
        Some("1".to_owned())
    );
    let journal = db
        .inspect_pragma_text("PRAGMA journal_mode")
        .expect("journal_mode");
    assert_eq!(
        journal.as_deref().map(str::to_ascii_lowercase),
        Some("delete".to_owned())
    );
    assert_eq!(
        db.inspect_pragma_text("PRAGMA auto_vacuum")
            .expect("auto_vacuum"),
        Some("2".to_owned())
    );
    assert_eq!(
        db.inspect_pragma_text("PRAGMA foreign_keys")
            .expect("foreign_keys"),
        Some("1".to_owned())
    );

    let tables_csv = db
        .inspect_pragma_text(
            "SELECT group_concat(name, ',') FROM (SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name)",
        )
        .expect("query tables")
        .expect("tables present");
    let mut tables: Vec<&str> = tables_csv.split(',').collect();
    tables.sort_unstable();
    assert_eq!(
        tables,
        vec![
            "owner_audit_queue",
            "owner_margin_policies",
            "owner_meta",
            "owner_review_resolutions",
            "owner_snapshot_blob",
        ]
    );
}

#[test]
fn owner_meta_anti_swap_and_wrong_key() {
    let dir = TempDirGuard::new("anti_swap");
    let db_path = dir.join(OWNER_VAULT_DB_FILENAME);

    let db = OwnerVaultDb::open(&db_path, &DEK_OWNER, &TENANT_A, &DEVICE_A).expect("initial open");
    drop(db);

    assert_eq!(
        OwnerVaultDb::open(&db_path, &DEK_OWNER, &TENANT_B, &DEVICE_A).err(),
        Some(DomainError::LocalDeviceIdMismatch)
    );
    assert_eq!(
        OwnerVaultDb::open(&db_path, &DEK_OWNER, &TENANT_A, &DEVICE_B).err(),
        Some(DomainError::LocalDeviceIdMismatch)
    );
    assert!(matches!(
        OwnerVaultDb::open(&db_path, &DEK_MAIN, &TENANT_A, &DEVICE_A).err(),
        Some(DomainError::DatabaseUnavailable | DomainError::DatabaseCorrupt)
    ));

    let conn = rusqlite::Connection::open(&db_path).expect("open owner_vault.db raw");
    let mut hex = String::with_capacity(64);
    for b in DEK_OWNER {
        hex.push_str(&format!("{b:02x}"));
    }
    conn.execute_batch(&format!(
        "PRAGMA key = \"x'{hex}'\"; \
         UPDATE owner_meta SET value = 'not-valid-hex' WHERE key = 'tenant_id';"
    ))
    .expect("corrupt owner_meta");
    drop(conn);
    assert_eq!(
        OwnerVaultDb::open(&db_path, &DEK_OWNER, &TENANT_A, &DEVICE_A).err(),
        Some(DomainError::DatabaseCorrupt)
    );
}

#[test]
fn owner_guarded_db_crud_and_session_lock_lifecycle() {
    let dir = TempDirGuard::new("crud");
    let db_path = dir.join(OWNER_VAULT_DB_FILENAME);
    let mut session = MockVaultSession::new_unlocked_with_deadline(DEK_OWNER, 5_000);
    let mut owner = OwnerGuardedDb::open(
        &db_path,
        &mut session,
        TENANT_A,
        DEVICE_A,
        MonotonicMicros(100),
    )
    .expect("open owner guard");
    assert!(owner.is_open());

    let snap = OwnerSnapshot {
        items: vec![OwnerCostRecord {
            item_id: [0x21; 16],
            cost_price_minor: Some(SENTINEL_COST),
            selling_price_minor: Some(9_000_000),
            margin_minor: Some(9_000_000 - SENTINEL_COST),
            payout_minor: SENTINEL_COST,
            cost_hlc_us: OCCURRED_AT_US,
        }],
    };
    owner
        .write_owner_snapshot(&mut session, MonotonicMicros(200), &snap)
        .expect("write snapshot");
    let read_snap = owner
        .read_owner_snapshot()
        .expect("read snapshot")
        .expect("snapshot exists");
    let view = read_snap.view().expect("view snapshot");
    assert_eq!(
        view.items[0]
            .cost_price_minor
            .as_ref()
            .map(|v| v.to_native()),
        Some(SENTINEL_COST)
    );

    let actor = test_actor_id();
    owner
        .append_review_resolution(
            &mut session,
            MonotonicMicros(300),
            &NewReviewResolution {
                tenant_id: &TENANT_A,
                queue: ReviewQueueKind::QuickSku,
                item_key: b"item-key-1",
                resolution: ReviewResolutionKind::Reviewed,
                resolved_by: &actor,
                resolved_at_micros: OCCURRED_AT_US,
            },
        )
        .expect("append resolution");
    assert!(owner
        .has_review_resolution(&TENANT_A, ReviewQueueKind::QuickSku, b"item-key-1")
        .expect("has resolution"));
    assert_eq!(
        owner
            .list_review_resolutions(&TENANT_A, ReviewQueueKind::QuickSku)
            .expect("list resolutions")
            .len(),
        1
    );

    let policy = StoredOwnerMarginPolicy {
        item_id: [0x31; 16],
        min_margin_bps: 1_500,
        rounding_step_minor: MARGIN_ROUNDING_STEP_DEFAULT,
        volatile_commodity: true,
        allow_loss_leader: false,
        updated_at_micros: OCCURRED_AT_US,
    };
    owner
        .save_owner_margin_policy(&mut session, MonotonicMicros(400), &TENANT_A, &policy)
        .expect("save policy");
    assert_eq!(
        owner
            .list_owner_margin_policies(&TENANT_A)
            .expect("list policies")
            .len(),
        1
    );

    let audit_item = StoredOwnerAuditQueueItem {
        utc_day_bucket: 20_000,
        item_id: [0x41; 16],
        rank_order: 0,
        priority_tier: StoredAuditPriorityTier::Oversell,
        uom_mode: StoredAuditUomMode::AutoUnpack,
        stock_qty_scaled: 10_000,
        stock_value_minor: SENTINEL_COST,
        last_audited_at_micros: None,
        status: StoredAuditStatus::Pending,
        created_at_micros: OCCURRED_AT_US,
        updated_at_micros: OCCURRED_AT_US,
    };
    owner
        .replace_owner_audit_queue(
            &mut session,
            MonotonicMicros(500),
            &TENANT_A,
            20_000,
            &[audit_item],
        )
        .expect("replace audit queue");
    assert_eq!(
        owner
            .list_owner_audit_queue(&TENANT_A, 20_000)
            .expect("list audit queue")
            .len(),
        1
    );

    // Idle lock expires at 5_000
    assert!(owner.sync_lock(&mut session, MonotonicMicros(5_001)));
    assert!(!owner.is_open());
    assert_eq!(
        owner.read_owner_snapshot().err(),
        Some(DomainError::VaultLocked)
    );

    // Reopen and lock_on_shift_change
    let mut fresh = MockVaultSession::new_unlocked(DEK_OWNER);
    owner
        .reopen(&mut fresh, MonotonicMicros(6_000))
        .expect("reopen");
    assert!(owner.is_open());
    owner.lock_on_shift_change(&mut fresh);
    assert!(!owner.is_open());
    assert_eq!(
        owner.list_owner_margin_policies(&TENANT_A).err(),
        Some(DomainError::VaultLocked)
    );

    // Append-only trigger rejects UPDATE/DELETE on owner_review_resolutions
    assert!(inspect_execute_sql(
        &db_path,
        &DEK_OWNER,
        "UPDATE owner_review_resolutions SET resolution = 'DISMISSED';"
    )
    .is_err());
    assert!(inspect_execute_sql(
        &db_path,
        &DEK_OWNER,
        "DELETE FROM owner_review_resolutions;"
    )
    .is_err());
}
