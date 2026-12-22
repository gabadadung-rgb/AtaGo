//! `P6` 90-Second Phone Rescue tests: happy path, honest local-only report,
//! fail-closed validation (forged sig, 1-bit flip, rollback, tenant mismatch, corrupt rkyv,
//! locked session), and Zero-HPP guarantee.

use atago_client_engine::{ClientEngineError, PhoneRescueRequest};
use atago_vault_sql::inspect_query_text;
use atago_vault_sql::snapshot::{encode_catalog_snapshot_raw_bytes, CatalogItem, CatalogSnapshot};

use crate::harness::{
    enroll_and_unlock_owner, make_engine, read_dek_main, server_roster_pub, signed_roster_snapshot,
    TempDir, BASE_UNIX_US, OTHER_TENANT_ID, TENANT_ID,
};

fn sample_catalog_rkyv() -> Vec<u8> {
    let snap = CatalogSnapshot {
        items: vec![
            CatalogItem {
                item_id: [0x01; 16],
                sku: Some("BRS-5KG".to_owned()),
                item_name: Some("Beras 5kg".to_owned()),
                selling_price_minor: Some(72_000),
                stock_qty_scaled: 20_000,
                oversell_flag: false,
                is_active: true,
            },
            CatalogItem {
                item_id: [0x02; 16],
                sku: Some("GUL-1KG".to_owned()),
                item_name: Some("Gula 1kg".to_owned()),
                selling_price_minor: Some(18_000),
                stock_qty_scaled: 50_000,
                oversell_flag: false,
                is_active: true,
            },
        ],
    };
    encode_catalog_snapshot_raw_bytes(&snap).unwrap()
}

#[test]
fn p6_happy_path_restores_zero_hpp_catalog_and_reports_honestly() {
    let dir = TempDir::new("atago_g4_p6_ok");
    let (mut engine, _mono, _unix) = make_engine(&dir);
    enroll_and_unlock_owner(&mut engine);

    let catalog_raw = sample_catalog_rkyv();
    let roster = signed_roster_snapshot(TENANT_ID, 5, BASE_UNIX_US);
    let srv_pub = server_roster_pub();

    let report = engine
        .execute_phone_rescue(PhoneRescueRequest {
            catalog_snapshot_rkyv: &catalog_raw,
            roster_snapshot: &roster,
            trusted_server_roster_pub: &srv_pub,
            expected_tenant_id: TENANT_ID,
            has_unsynced_local_parked_carts_hint: true,
        })
        .unwrap();

    assert_eq!(report.restored_catalog_items, 2);
    assert_eq!(report.active_roster_seq, 5);
    assert!(report.offline_sales_ready_0ms);
    assert!(report.owner_vault_untouched);
    assert!(report.vault_recovery_bin_separate);
    assert!(!report.parked_carts_recovered);
    assert!(report.has_unsynced_local_parked_carts_hint);
    assert!(report.honest_notice.contains("parked_carts"));

    let restored = engine.read_catalog_snapshot().unwrap().unwrap();
    assert_eq!(restored.view().unwrap().items.len(), 2);

    // Zero-HPP: vault.db must still hold 0 Owner tables.
    let dek_main = read_dek_main(&dir.0);
    let count = inspect_query_text(
        &dir.0.join("vault.db"),
        &dek_main,
        "SELECT CAST(COUNT(*) AS TEXT) FROM sqlite_master WHERE type = 'table' AND name LIKE 'owner_%';",
    )
    .unwrap();
    assert_eq!(count.as_deref(), Some("0"));
}

#[test]
fn p6_fail_closed_on_locked_tenant_sig_rollback_and_corrupt_rkyv() {
    let dir = TempDir::new("atago_g4_p6_neg");
    let (mut engine, _mono, _unix) = make_engine(&dir);

    let catalog_raw = sample_catalog_rkyv();
    let roster_v2 = signed_roster_snapshot(TENANT_ID, 2, BASE_UNIX_US);
    let srv_pub = server_roster_pub();

    // 1. Locked vault rejected.
    assert_eq!(
        engine.execute_phone_rescue(PhoneRescueRequest {
            catalog_snapshot_rkyv: &catalog_raw,
            roster_snapshot: &roster_v2,
            trusted_server_roster_pub: &srv_pub,
            expected_tenant_id: TENANT_ID,
            has_unsynced_local_parked_carts_hint: false,
        }),
        Err(ClientEngineError::VaultLocked)
    );

    enroll_and_unlock_owner(&mut engine);

    // 2. Tenant mismatch rejected.
    let wrong_tenant_roster = signed_roster_snapshot(OTHER_TENANT_ID, 2, BASE_UNIX_US);
    assert_eq!(
        engine.execute_phone_rescue(PhoneRescueRequest {
            catalog_snapshot_rkyv: &catalog_raw,
            roster_snapshot: &wrong_tenant_roster,
            trusted_server_roster_pub: &srv_pub,
            expected_tenant_id: TENANT_ID,
            has_unsynced_local_parked_carts_hint: false,
        }),
        Err(ClientEngineError::PhoneRescueTenantMismatch)
    );

    // 3. 1-bit flipped roster signature rejected.
    let mut bad_sig_roster = roster_v2.clone();
    if let Some(sig) = bad_sig_roster.server_roster_sig.as_mut() {
        sig[0] ^= 0x01;
    }
    assert_eq!(
        engine.execute_phone_rescue(PhoneRescueRequest {
            catalog_snapshot_rkyv: &catalog_raw,
            roster_snapshot: &bad_sig_roster,
            trusted_server_roster_pub: &srv_pub,
            expected_tenant_id: TENANT_ID,
            has_unsynced_local_parked_carts_hint: false,
        }),
        Err(ClientEngineError::PhoneRescueRosterRejected)
    );

    // 4. Corrupt rkyv snapshot rejected without persisting broken snapshot.
    assert_eq!(
        engine.execute_phone_rescue(PhoneRescueRequest {
            catalog_snapshot_rkyv: b"corrupt-rkyv-bytes",
            roster_snapshot: &roster_v2,
            trusted_server_roster_pub: &srv_pub,
            expected_tenant_id: TENANT_ID,
            has_unsynced_local_parked_carts_hint: false,
        }),
        Err(ClientEngineError::PhoneRescueSnapshotCorrupt)
    );
    assert!(engine.read_catalog_snapshot().unwrap().is_none_or(|b| b
        .view()
        .unwrap()
        .items
        .is_empty()));

    // 5. Rollback roster_seq (1 < 2) rejected fail-closed.
    let roster_v1 = signed_roster_snapshot(TENANT_ID, 1, BASE_UNIX_US);
    assert_eq!(
        engine.execute_phone_rescue(PhoneRescueRequest {
            catalog_snapshot_rkyv: &catalog_raw,
            roster_snapshot: &roster_v1,
            trusted_server_roster_pub: &srv_pub,
            expected_tenant_id: TENANT_ID,
            has_unsynced_local_parked_carts_hint: false,
        }),
        Err(ClientEngineError::PhoneRescueRosterRejected)
    );
}
