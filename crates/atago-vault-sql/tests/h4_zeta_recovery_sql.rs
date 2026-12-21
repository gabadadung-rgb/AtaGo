//! SQLCipher integration tests for `H4-zeta` (`crates/atago-vault-sql/src/vault_recovery_sql.rs`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::catalog_lww::{register_catalog_lww_types, EVENT_TYPE_CATALOG_PRICE_UPDATE};
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    DEFAULT_OFFLINE_NORMAL_AGE_MICROS, KEY_PAYLOAD, KEY_TYPE, MAX_OFFLINE_NORMAL_AGE_MICROS,
    MIN_OFFLINE_NORMAL_AGE_MICROS, UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::quick_sku_create::{register_quick_sku_create_type, EVENT_TYPE_QUICK_SKU_CREATE};
use atago_core::type_registry::TypeRegistry;
use atago_vault_sql::owner_vault::OwnerVaultDb;
use atago_vault_sql::tender_sagas::{
    TenderSagaStatus, SAGA_STATUS_ABORTED_COMPENSATED, SAGA_STATUS_COLLECTING_TENDERS,
    SAGA_STATUS_COMPENSATING_REQUIRED, SAGA_STATUS_DRAFT_CART, SAGA_STATUS_READY_TO_SEAL,
    SAGA_STATUS_SEALED,
};
use atago_vault_sql::vault_recovery_sql::{
    compute_age_us, compute_effective_now_us, meets_overdue_threshold_pct,
    verify_paired_recovery_identity, RecoveryVaultDb,
};
use atago_vault_sql::{inspect_execute_sql, inspect_query_blob, inspect_query_text};

const DEK_MAIN: [u8; VAULT_DEK_LEN] = [0x31; VAULT_DEK_LEN];
const DEK_OWNER: [u8; VAULT_DEK_LEN] = [0x42; VAULT_DEK_LEN];
const TENANT_A: [u8; UUID_LEN] = [0xAA; UUID_LEN];
const TENANT_B: [u8; UUID_LEN] = [0xBB; UUID_LEN];
const DEVICE_A: [u8; UUID_LEN] = [0x11; UUID_LEN];
const DEVICE_B: [u8; UUID_LEN] = [0x22; UUID_LEN];
const ACTOR_A: [u8; UUID_LEN] = [0x77; UUID_LEN];

struct Cleanup(Vec<PathBuf>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn temp_path(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("atago-h4-zeta-{}-{n}-{tag}.db", std::process::id()))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn init_device_meta(vault_path: &Path, device: &[u8; UUID_LEN]) {
    let sql = format!(
        "INSERT OR REPLACE INTO local_meta (key, value) VALUES ('device_id', '{}');",
        to_hex(device)
    );
    inspect_execute_sql(vault_path, &DEK_MAIN, &sql).expect("insert device_id");
}

fn seed_all_four_tenant_tables(vault_path: &Path, tenant: &[u8; UUID_LEN]) {
    let t_hex = to_hex(tenant);
    let a_hex = to_hex(&ACTOR_A);
    let d_hex = to_hex(&[0x55; 32]);
    let sql = format!(
        "INSERT INTO tenant_preset_state (
            tenant_id, preset_id, uom_packaging, fractional_scale_qty, wholesale_price_tiers,
            split_and_credit_payments, returnable_containers, ppob_enabled, fulfillment_picking_slip,
            quick_sku_enabled, ppob_profile_configured, cash_rounding_step_minor, updated_at
        ) VALUES (X'{t_hex}', 'warung', 0, 0, 0, 0, 0, 0, 0, 1, 0, 100, 1000);
        INSERT INTO store_roster_cache (
            tenant_id, roster_seq, issued_at_micros, received_at_micros, store_tier, roster_cbor
        ) VALUES (X'{t_hex}', 1, 1000, 1000, 'STANDARD', X'a0');
        INSERT INTO parked_carts (
            tenant_id, actor_id, cart_id, slot_kind, label, payload_cbor, updated_at
        ) VALUES (X'{t_hex}', X'{a_hex}', X'0102030405060708090a0b0c0d0e0f10', 'MANUAL', 'Meja 1', X'a0', 1000);
        INSERT INTO tender_sagas (
            tenant_id, saga_id, owner_actor_id, status, bill_snapshot_digest,
            net_payable_minor, captured_external_legs, pending_external_legs, payload_cbor, updated_at
        ) VALUES (
            X'{t_hex}', X'1112131415161718191a1b1c1d1e1f20', X'{a_hex}', 'DRAFT_CART',
            X'{d_hex}', 15000, 0, 0, X'a0', 1000
        );"
    );
    inspect_execute_sql(vault_path, &DEK_MAIN, &sql).expect("seed tenant tables");
}

fn make_envelope_cbor(event_type: &str) -> Vec<u8> {
    let payload = encode(&CborValue::Map(vec![(
        KEY_TYPE,
        CborValue::Text(event_type),
    )]))
    .expect("encode payload");
    encode(&CborValue::Map(vec![(
        KEY_PAYLOAD,
        CborValue::Bytes(&payload),
    )]))
    .expect("encode envelope")
}

fn test_registry() -> TypeRegistry {
    let mut registry = TypeRegistry::new();
    register_catalog_lww_types(&mut registry).expect("catalog lww");
    register_quick_sku_create_type(&mut registry).expect("quick sku");
    registry
}

#[test]
fn identity_cross_check_succeeds_when_empty_or_matching() {
    let vault_path = temp_path("id-ok-vault");
    let owner_path = temp_path("id-ok-owner");
    let _cleanup = Cleanup(vec![vault_path.clone(), owner_path.clone()]);
    let dev = DeviceId::from_bytes(DEVICE_A);

    drop(OwnerVaultDb::open(&owner_path, &DEK_OWNER, &TENANT_A, &DEVICE_A).expect("owner open"));
    init_device_meta(&vault_path, &DEVICE_A);

    // Succeeds when all four tenant_id tables are empty.
    let db = verify_paired_recovery_identity(
        &vault_path,
        &DEK_MAIN,
        &owner_path,
        &DEK_OWNER,
        &TENANT_A,
        &dev,
    )
    .expect("empty tables should succeed");
    drop(db);

    // Succeeds when all four tenant_id tables are populated with matching tenant_id.
    seed_all_four_tenant_tables(&vault_path, &TENANT_A);
    let db = verify_paired_recovery_identity(
        &vault_path,
        &DEK_MAIN,
        &owner_path,
        &DEK_OWNER,
        &TENANT_A,
        &dev,
    )
    .expect("matching tables should succeed");
    drop(db);
}

#[test]
fn identity_cross_check_fails_closed_on_missing_or_mismatched_ids() {
    let dev_a = DeviceId::from_bytes(DEVICE_A);
    let dev_b = DeviceId::from_bytes(DEVICE_B);

    // Missing vault_path must fail closed without creating an empty file.
    let v_absent = temp_path("id-absent-vault");
    let o_absent_pair = temp_path("id-absent-owner");
    let _c0 = Cleanup(vec![v_absent.clone(), o_absent_pair.clone()]);
    drop(OwnerVaultDb::open(&o_absent_pair, &DEK_OWNER, &TENANT_A, &DEVICE_A).expect("owner"));
    assert_eq!(
        verify_paired_recovery_identity(
            &v_absent,
            &DEK_MAIN,
            &o_absent_pair,
            &DEK_OWNER,
            &TENANT_A,
            &dev_a
        )
        .err(),
        Some(DomainError::DatabaseUnavailable)
    );
    assert!(!v_absent.exists());

    // Missing device_id in local_meta.
    let v_missing = temp_path("id-missing");
    let o_ok = temp_path("id-missing-owner");
    let _c1 = Cleanup(vec![v_missing.clone(), o_ok.clone()]);
    drop(OwnerVaultDb::open(&o_ok, &DEK_OWNER, &TENANT_A, &DEVICE_A).expect("owner"));
    inspect_execute_sql(&v_missing, &DEK_MAIN, "SELECT 1;").expect("touch vault");
    assert_eq!(
        verify_paired_recovery_identity(
            &v_missing, &DEK_MAIN, &o_ok, &DEK_OWNER, &TENANT_A, &dev_a
        )
        .err(),
        Some(DomainError::LocalDeviceIdMismatch)
    );

    // Mismatched device_id in local_meta.
    init_device_meta(&v_missing, &DEVICE_B);
    assert_eq!(
        verify_paired_recovery_identity(
            &v_missing, &DEK_MAIN, &o_ok, &DEK_OWNER, &TENANT_A, &dev_a
        )
        .err(),
        Some(DomainError::LocalDeviceIdMismatch)
    );

    // Mismatched owner_meta.
    assert_eq!(
        verify_paired_recovery_identity(
            &v_missing, &DEK_MAIN, &o_ok, &DEK_OWNER, &TENANT_A, &dev_b
        )
        .err(),
        Some(DomainError::LocalDeviceIdMismatch)
    );

    // Each of the 4 tenant_id tables with wrong tenant_id must fail closed.
    let t_b = to_hex(&TENANT_B);
    let a_hex = to_hex(&ACTOR_A);
    let d_hex = to_hex(&[0x55; 32]);
    let cases = [
        (
            "preset",
            format!(
                "INSERT INTO tenant_preset_state (
                    tenant_id, preset_id, uom_packaging, fractional_scale_qty, wholesale_price_tiers,
                    split_and_credit_payments, returnable_containers, ppob_enabled, fulfillment_picking_slip,
                    quick_sku_enabled, ppob_profile_configured, cash_rounding_step_minor, updated_at
                ) VALUES (X'{t_b}', 'warung', 0, 0, 0, 0, 0, 0, 0, 1, 0, 100, 1000);"
            ),
        ),
        (
            "roster",
            format!(
                "INSERT INTO store_roster_cache (
                    tenant_id, roster_seq, issued_at_micros, received_at_micros, store_tier, roster_cbor
                ) VALUES (X'{t_b}', 1, 1000, 1000, 'STANDARD', X'a0');"
            ),
        ),
        (
            "parked",
            format!(
                "INSERT INTO parked_carts (
                    tenant_id, actor_id, cart_id, slot_kind, label, payload_cbor, updated_at
                ) VALUES (X'{t_b}', X'{a_hex}', X'0102030405060708090a0b0c0d0e0f10', 'MANUAL', 'M', X'a0', 1000);"
            ),
        ),
        (
            "saga",
            format!(
                "INSERT INTO tender_sagas (
                    tenant_id, saga_id, owner_actor_id, status, bill_snapshot_digest,
                    net_payable_minor, captured_external_legs, pending_external_legs, payload_cbor, updated_at
                ) VALUES (
                    X'{t_b}', X'1112131415161718191a1b1c1d1e1f20', X'{a_hex}', 'DRAFT_CART',
                    X'{d_hex}', 1000, 0, 0, X'a0', 1000
                );"
            ),
        ),
    ];
    for (tag, sql) in cases {
        let vp = temp_path(&format!("id-bad-{tag}"));
        let op = temp_path(&format!("id-bad-{tag}-owner"));
        let _cl = Cleanup(vec![vp.clone(), op.clone()]);
        drop(OwnerVaultDb::open(&op, &DEK_OWNER, &TENANT_A, &DEVICE_A).expect("owner"));
        init_device_meta(&vp, &DEVICE_A);
        inspect_execute_sql(&vp, &DEK_MAIN, &sql).expect("insert mismatched row");
        assert_eq!(
            verify_paired_recovery_identity(&vp, &DEK_MAIN, &op, &DEK_OWNER, &TENANT_A, &dev_a)
                .err(),
            Some(DomainError::LocalDeviceIdMismatch),
            "table {tag} must reject mismatched tenant_id"
        );
    }
}

fn seed_purge_fixture(vault_path: &Path) {
    let t = to_hex(&TENANT_A);
    let a = to_hex(&ACTOR_A);
    let d = to_hex(&[0x55; 32]);
    let dev = to_hex(&DEVICE_A);
    let head_val = to_hex(&[0x66; 16]);
    let sql = format!(
        "INSERT INTO local_meta (key, value) VALUES
            ('device_id', '{dev}'),
            ('device_head', '{head_val}'),
            ('last_local_occurred_at', '500000'),
            ('mldsa65_seed_blob', 'deadbeef');
        INSERT INTO parked_carts (tenant_id, actor_id, cart_id, slot_kind, label, payload_cbor, updated_at) VALUES
            (X'{t}', X'{a}', X'01000000000000000000000000000001', 'MANUAL', 'A', X'a1', 10),
            (X'{t}', X'{a}', X'02000000000000000000000000000002', 'AUTO_IDLE', 'B', X'a2', 20);
        INSERT INTO tender_sagas (
            tenant_id, saga_id, owner_actor_id, status, bill_snapshot_digest,
            net_payable_minor, captured_external_legs, pending_external_legs, payload_cbor, updated_at
        ) VALUES
            (X'{t}', X'01000000000000000000000000000001', X'{a}', '{SAGA_STATUS_SEALED}', X'{d}', 10000, 1, 0, X'a0', 1),
            (X'{t}', X'02000000000000000000000000000002', X'{a}', '{SAGA_STATUS_ABORTED_COMPENSATED}', X'{d}', 20000, 1, 1, X'a0', 2),
            (X'{t}', X'03000000000000000000000000000003', X'{a}', '{SAGA_STATUS_COLLECTING_TENDERS}', X'{d}', 30000, 2, 0, X'a0', 3),
            (X'{t}', X'04000000000000000000000000000004', X'{a}', '{SAGA_STATUS_READY_TO_SEAL}', X'{d}', 40000, 0, 1, X'a0', 4),
            (X'{t}', X'05000000000000000000000000000005', X'{a}', '{SAGA_STATUS_COMPENSATING_REQUIRED}', X'{d}', 50000, 0, 0, X'a0', 5),
            (X'{t}', X'06000000000000000000000000000006', X'{a}', '{SAGA_STATUS_DRAFT_CART}', X'{d}', 60000, 0, 0, X'a0', 6);
        INSERT INTO local_events (event_id, cbor, created_at) VALUES
            (X'aa01', X'010203', 100),
            (X'aa02', X'040506', 200);
        INSERT INTO sync_outbox (event_id, status, retry_count) VALUES
            (X'aa01', 0, 0),
            (X'aa02', 1, 1),
            (X'aa03', 5, 2);"
    );
    inspect_execute_sql(vault_path, &DEK_MAIN, &sql).expect("seed purge fixture");
}

#[test]
fn recovery_purge_is_atomic_idempotent_and_preserves_events_and_outbox() {
    let vault_path = temp_path("purge-ok");
    let _cleanup = Cleanup(vec![vault_path.clone()]);
    seed_purge_fixture(&vault_path);

    let mut db = RecoveryVaultDb::open(&vault_path, &DEK_MAIN).expect("open vault");
    assert!(db.has_mldsa65_seed_blob().expect("seed check before"));

    let warnings = db.purge_for_recovery_drain().expect("purge");
    assert_eq!(warnings.len(), 3);
    assert_eq!(warnings[0].status, TenderSagaStatus::CollectingTenders);
    assert_eq!(warnings[0].captured_external_leg_count, 2);
    assert_eq!(warnings[0].net_payable_minor, 30000);
    assert_eq!(warnings[1].status, TenderSagaStatus::ReadyToSeal);
    assert_eq!(warnings[1].pending_external_leg_count, 1);
    assert_eq!(warnings[2].status, TenderSagaStatus::CompensatingRequired);
    assert_eq!(warnings[2].captured_external_leg_count, 0);
    assert_eq!(warnings[2].pending_external_leg_count, 0);

    // Seed removed, parked_carts & tender_sagas emptied.
    assert!(!db.has_mldsa65_seed_blob().expect("seed check after"));
    assert_eq!(
        inspect_query_text(
            &vault_path,
            &DEK_MAIN,
            "SELECT CAST(count(*) AS TEXT) FROM parked_carts;"
        )
        .expect("count parked")
        .as_deref(),
        Some("0")
    );
    assert_eq!(
        inspect_query_text(
            &vault_path,
            &DEK_MAIN,
            "SELECT CAST(count(*) AS TEXT) FROM tender_sagas;"
        )
        .expect("count sagas")
        .as_deref(),
        Some("0")
    );

    // local_events, sync_outbox, and other local_meta keys remain intact byte-for-byte.
    assert_eq!(
        inspect_query_blob(
            &vault_path,
            &DEK_MAIN,
            "SELECT cbor FROM local_events WHERE event_id = X'aa01';"
        )
        .expect("event 1")
        .as_deref(),
        Some(&[0x01, 0x02, 0x03][..])
    );
    assert_eq!(
        inspect_query_blob(
            &vault_path,
            &DEK_MAIN,
            "SELECT cbor FROM local_events WHERE event_id = X'aa02';"
        )
        .expect("event 2")
        .as_deref(),
        Some(&[0x04, 0x05, 0x06][..])
    );
    assert_eq!(
        inspect_query_text(
            &vault_path,
            &DEK_MAIN,
            "SELECT CAST(count(*) AS TEXT) FROM sync_outbox;"
        )
        .expect("outbox count")
        .as_deref(),
        Some("3")
    );
    assert_eq!(
        inspect_query_text(
            &vault_path,
            &DEK_MAIN,
            "SELECT value FROM local_meta WHERE key = 'device_id';"
        )
        .expect("device_id")
        .as_deref(),
        Some(to_hex(&DEVICE_A).as_str())
    );
    assert_eq!(
        inspect_query_text(
            &vault_path,
            &DEK_MAIN,
            "SELECT value FROM local_meta WHERE key = 'last_local_occurred_at';"
        )
        .expect("hwm")
        .as_deref(),
        Some("500000")
    );

    // Idempotent second call.
    assert!(db
        .purge_for_recovery_drain()
        .expect("second purge")
        .is_empty());
}

#[test]
fn recovery_purge_rolls_back_completely_on_mid_transaction_failure() {
    let vault_path = temp_path("purge-rollback");
    let _cleanup = Cleanup(vec![vault_path.clone()]);
    seed_purge_fixture(&vault_path);

    inspect_execute_sql(
        &vault_path,
        &DEK_MAIN,
        "CREATE TRIGGER fail_saga_delete BEFORE DELETE ON tender_sagas
         BEGIN SELECT RAISE(ABORT, 'injected fault'); END;",
    )
    .expect("install fault trigger");

    let mut db = RecoveryVaultDb::open(&vault_path, &DEK_MAIN).expect("open vault");
    assert!(db.purge_for_recovery_drain().is_err());

    // Nothing was deleted because the single BEGIN IMMEDIATE transaction rolled back.
    assert!(db.has_mldsa65_seed_blob().expect("seed preserved"));
    assert_eq!(
        inspect_query_text(
            &vault_path,
            &DEK_MAIN,
            "SELECT CAST(count(*) AS TEXT) FROM parked_carts;"
        )
        .expect("parked count")
        .as_deref(),
        Some("2")
    );
    assert_eq!(
        inspect_query_text(
            &vault_path,
            &DEK_MAIN,
            "SELECT CAST(count(*) AS TEXT) FROM tender_sagas;"
        )
        .expect("sagas count")
        .as_deref(),
        Some("6")
    );
}

#[test]
fn outbox_drain_status_reports_needs_recovery_honestly() {
    let vault_path = temp_path("drain");
    let _cleanup = Cleanup(vec![vault_path.clone()]);
    let sql = "INSERT INTO sync_outbox (event_id, status, retry_count) VALUES
        (X'01', 0, 0), (X'02', 1, 0), (X'03', 5, 1), (X'04', 5, 2), (X'05', 2, 0);";
    inspect_execute_sql(&vault_path, &DEK_MAIN, sql).expect("seed outbox");

    let db = RecoveryVaultDb::open(&vault_path, &DEK_MAIN).expect("open");
    let st = db.outbox_drain_status().expect("status 1");
    assert!(!st.is_outbox_drained());
    assert_eq!(st.pending_count, 1);
    assert_eq!(st.sent_count, 1);
    assert_eq!(st.unrecoverable_needs_recovery_count, 2);

    inspect_execute_sql(
        &vault_path,
        &DEK_MAIN,
        "UPDATE sync_outbox SET status = 2 WHERE event_id = X'01';",
    )
    .expect("ack pending");
    let st = db.outbox_drain_status().expect("status 2");
    assert!(!st.is_outbox_drained());
    assert_eq!(st.pending_count, 0);
    assert_eq!(st.sent_count, 1);
    assert_eq!(st.unrecoverable_needs_recovery_count, 2);

    inspect_execute_sql(
        &vault_path,
        &DEK_MAIN,
        "UPDATE sync_outbox SET status = 2 WHERE event_id = X'02';",
    )
    .expect("ack sent");
    let st = db.outbox_drain_status().expect("status 3");
    assert!(st.is_outbox_drained());
    assert_eq!(st.pending_count, 0);
    assert_eq!(st.sent_count, 0);
    assert_eq!(st.unrecoverable_needs_recovery_count, 2);
}

#[test]
fn sync_overdue_early_exit_policy_mapping_and_clock_clamping() {
    let vault_path = temp_path("overdue-early");
    let _cleanup = Cleanup(vec![vault_path.clone()]);
    let registry = test_registry();
    let strict_cbor = to_hex(&make_envelope_cbor(EVENT_TYPE_CATALOG_PRICE_UPDATE));
    let offline_cbor = to_hex(&make_envelope_cbor(EVENT_TYPE_QUICK_SKU_CREATE));

    let mut sql = String::from(
        "INSERT INTO local_meta (key, value) VALUES ('last_local_occurred_at', '10000000000');",
    );
    // Oldest StrictLww at t=9_000_000_000 (age = 1_000_000_000).
    sql.push_str(&format!(
        "INSERT INTO local_events (event_id, cbor, created_at) VALUES (X'0001', X'{strict_cbor}', 9000000000);
         INSERT INTO sync_outbox (event_id, status, retry_count) VALUES (X'0001', 0, 0);"
    ));
    // Oldest OfflinePos (quick_sku_create) at t=9_500_000_000 (age = 500_000_000).
    sql.push_str(&format!(
        "INSERT INTO local_events (event_id, cbor, created_at) VALUES (X'0002', X'{offline_cbor}', 9500000000);
         INSERT INTO sync_outbox (event_id, status, retry_count) VALUES (X'0002', 1, 0);"
    ));
    // 50 newer PENDING rows that must never be scanned thanks to early-exit.
    for i in 3u16..53 {
        let ts = 9_600_000_000i64 + i64::from(i);
        sql.push_str(&format!(
            "INSERT INTO local_events (event_id, cbor, created_at) VALUES (X'{i:04x}', X'{offline_cbor}', {ts});
             INSERT INTO sync_outbox (event_id, status, retry_count) VALUES (X'{i:04x}', 0, 0);"
        ));
    }
    inspect_execute_sql(&vault_path, &DEK_MAIN, &sql).expect("seed overdue rows");

    let db = RecoveryVaultDb::open(&vault_path, &DEK_MAIN).expect("open");
    // Wall clock rolled back below last_local_occurred_at -> now_us clamps to 10_000_000_000.
    let scan = db.scan_sync_overdue(1_000, &registry).expect("scan");
    assert_eq!(scan.now_us, 10_000_000_000);
    assert_eq!(scan.oldest_strict_lww_age_us, Some(1_000_000_000));
    assert_eq!(scan.oldest_offline_pos_age_us, Some(500_000_000));
    assert_eq!(scan.scanned_rows, 2);
    assert_eq!(
        scan.highest_threshold_pct(OfflinePolicy::default()),
        Some(100)
    );

    // Future event timestamp clamps age to 0 without underflow.
    assert_eq!(compute_effective_now_us(10, Some(20)), 20);
    assert_eq!(compute_age_us(100, 150), 0);

    // Verify EXPLAIN QUERY PLAN uses idx_local_events_created_at.
    let plan_lines = db.explain_sync_overdue_plan().expect("explain plan");
    assert!(
        plan_lines
            .iter()
            .any(|line| line.contains("idx_local_events_created_at")),
        "expected idx_local_events_created_at in query plan, got: {plan_lines:?}"
    );
}

#[test]
fn sync_overdue_single_category_and_integer_threshold_boundaries() {
    let vault_path = temp_path("overdue-single");
    let _cleanup = Cleanup(vec![vault_path.clone()]);
    let registry = test_registry();
    let offline_cbor = to_hex(&make_envelope_cbor(EVENT_TYPE_QUICK_SKU_CREATE));
    let sql = format!(
        "INSERT INTO local_events (event_id, cbor, created_at) VALUES (X'01', X'{offline_cbor}', 1000);
         INSERT INTO sync_outbox (event_id, status, retry_count) VALUES (X'01', 0, 0);"
    );
    inspect_execute_sql(&vault_path, &DEK_MAIN, &sql).expect("seed single");

    let db = RecoveryVaultDb::open(&vault_path, &DEK_MAIN).expect("open");
    let scan = db.scan_sync_overdue(2000, &registry).expect("scan");
    assert_eq!(scan.oldest_strict_lww_age_us, None);
    assert_eq!(scan.oldest_offline_pos_age_us, Some(1000));
    assert_eq!(scan.scanned_rows, 1);
    let default_policy = OfflinePolicy::default();
    assert_eq!(scan.highest_threshold_pct(default_policy), None);
    let scan_50 = db
        .scan_sync_overdue(1000 + DEFAULT_OFFLINE_NORMAL_AGE_MICROS / 2, &registry)
        .expect("scan 50");
    assert_eq!(scan_50.highest_threshold_pct(default_policy), Some(50));
    let scan_80 = db
        .scan_sync_overdue(1000 + DEFAULT_OFFLINE_NORMAL_AGE_MICROS * 4 / 5, &registry)
        .expect("scan 80");
    assert_eq!(scan_80.highest_threshold_pct(default_policy), Some(80));
    let scan_100 = db
        .scan_sync_overdue(1000 + DEFAULT_OFFLINE_NORMAL_AGE_MICROS, &registry)
        .expect("scan 100");
    assert_eq!(scan_100.highest_threshold_pct(default_policy), Some(100));

    // Exact integer boundaries: 49.99%, 50%, 79.99%, 80%, 99.99%, 100%.
    for window_i64 in [
        MIN_OFFLINE_NORMAL_AGE_MICROS,
        DEFAULT_OFFLINE_NORMAL_AGE_MICROS,
        MAX_OFFLINE_NORMAL_AGE_MICROS,
    ] {
        let w = u64::try_from(window_i64).expect("positive window");
        assert!(!meets_overdue_threshold_pct(w * 4999 / 10000, w, 50));
        assert!(meets_overdue_threshold_pct(w * 50 / 100, w, 50));
        assert!(!meets_overdue_threshold_pct(w * 7999 / 10000, w, 80));
        assert!(meets_overdue_threshold_pct(w * 80 / 100, w, 80));
        assert!(!meets_overdue_threshold_pct(w * 9999 / 10000, w, 100));
        assert!(meets_overdue_threshold_pct(w, w, 100));
    }

    // OfflinePolicy validation bounds.
    assert!(OfflinePolicy::new(MIN_OFFLINE_NORMAL_AGE_MICROS - 1, 0).is_err());
    assert!(OfflinePolicy::new(MAX_OFFLINE_NORMAL_AGE_MICROS + 1, 0).is_err());
    assert!(OfflinePolicy::new(MIN_OFFLINE_NORMAL_AGE_MICROS, -1).is_err());
    assert!(OfflinePolicy::new(
        MIN_OFFLINE_NORMAL_AGE_MICROS,
        MIN_OFFLINE_NORMAL_AGE_MICROS + 1
    )
    .is_err());
    assert!(OfflinePolicy::new(MIN_OFFLINE_NORMAL_AGE_MICROS, 0).is_ok());
    assert!(
        OfflinePolicy::new(MAX_OFFLINE_NORMAL_AGE_MICROS, MIN_OFFLINE_NORMAL_AGE_MICROS).is_ok()
    );
}
