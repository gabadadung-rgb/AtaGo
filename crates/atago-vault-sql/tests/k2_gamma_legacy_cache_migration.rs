//! K2-gamma: cashier reads come from `catalog_snapshot_blob`; the legacy SQLCipher table
//! `catalog_projection_cache` is never created and is dropped from older vaults (ADR-0164 §15).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;

use atago_core::error::DomainError;
use atago_core::ids::ItemId;
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::projection::CatalogCacheSnapshotItem;
use atago_vault_sql::{inspect_execute_sql, inspect_query_text};
use common::{actor_signer, device_signer, fixture, mldsa_signer, t, TempDb, DEK};

/// DDL of the table as it existed up to K2-beta (copied verbatim as a fixture).
const LEGACY_DDL: &str = "
    CREATE TABLE IF NOT EXISTS catalog_projection_cache (
        item_id             BLOB PRIMARY KEY,
        sku                 TEXT,
        item_name           TEXT,
        selling_price_minor INTEGER,
        stock_qty_scaled    INTEGER NOT NULL DEFAULT 0,
        oversell_flag       INTEGER NOT NULL DEFAULT 0,
        is_active           INTEGER NOT NULL DEFAULT 1
    );
";

/// Rows inserted out of `item_id` order on purpose.
const LEGACY_ROWS: &str = "
    INSERT INTO catalog_projection_cache VALUES
        (x'22222222222222222222222222222222', 'SKU-B', 'Barang B', 12000, -5000, 1, 1),
        (x'11111111111111111111111111111111', 'SKU-A', 'Barang A', 65000, 100000, 0, 1),
        (x'33333333333333333333333333333333', NULL, 'Tanpa SKU', 9000, 0, 0, 1),
        (x'44444444444444444444444444444444', 'SKU-D', 'Nonaktif', 7000, 10000, 0, 0);
";

const LEGACY_TABLE_COUNT_SQL: &str = "SELECT CAST(count(*) AS TEXT) FROM sqlite_master \
     WHERE type = 'table' AND name = 'catalog_projection_cache'";
const BLOB_HEX_SQL: &str = "SELECT hex(payload) FROM catalog_snapshot_blob WHERE snapshot_id = 1";
const BLOB_VERSION_SQL: &str =
    "SELECT CAST(format_version AS TEXT) FROM catalog_snapshot_blob WHERE snapshot_id = 1";

macro_rules! open_db {
    ($tmp:expr, $session:expr) => {
        open_db!($tmp, $session, t(0))
    };
    ($tmp:expr, $session:expr, $now:expr) => {
        GuardedDb::open(
            &$tmp.0,
            &mut $session,
            device_signer().device_id(),
            actor_signer(),
            mldsa_signer(),
            $now,
        )
        .unwrap()
    };
}

fn query(tmp: &TempDb, sql: &str) -> Option<String> {
    inspect_query_text(&tmp.0, &DEK, sql).unwrap()
}

fn legacy_table_count(tmp: &TempDb) -> String {
    query(tmp, LEGACY_TABLE_COUNT_SQL).unwrap()
}

fn id(byte: u8) -> ItemId {
    ItemId::from_bytes([byte; 16])
}

fn snapshot_item(byte: u8, stock: i64) -> CatalogCacheSnapshotItem {
    CatalogCacheSnapshotItem {
        item_id: id(byte),
        sku: Some(format!("SKU-{byte}")),
        item_name: Some(format!("Barang {byte}")),
        selling_price_minor: Some(50_000),
        stock_qty_scaled: stock,
        is_active: true,
    }
}

/// Simulates a vault written by a pre-K2-gamma build: legacy table present with rows.
fn install_legacy_table(tmp: &TempDb, rows: &str) {
    inspect_execute_sql(&tmp.0, &DEK, &format!("{LEGACY_DDL}{rows}")).unwrap();
}

#[test]
fn fresh_vault_has_no_legacy_catalog_table() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2g_fresh");
    let gdb = open_db!(tmp, session);
    drop(gdb);
    assert_eq!(legacy_table_count(&tmp), "0");
}

#[test]
fn reads_come_from_blob_with_cashier_filter_and_item_id_order() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2g_reads");
    let mut gdb = open_db!(tmp, session);
    assert!(gdb.catalog_cache_item(&id(0x11)).unwrap().is_none());
    assert!(gdb.active_cashier_catalog_cache().unwrap().is_empty());

    let mut incomplete = snapshot_item(0x33, 0);
    incomplete.sku = None;
    let mut inactive = snapshot_item(0x44, 0);
    inactive.is_active = false;
    let base = [
        snapshot_item(0x22, -5_000),
        incomplete,
        inactive,
        snapshot_item(0x11, 7),
    ];
    gdb.rebuild_projection_cache(&mut session, t(1), &base, &BTreeSet::new())
        .unwrap();

    let row = gdb.catalog_cache_item(&id(0x22)).unwrap().unwrap();
    assert_eq!(row.stock_qty_scaled, -5_000);
    assert!(row.oversell_flag);
    assert!(gdb.catalog_cache_item(&id(0x44)).unwrap().is_some());
    assert!(gdb.catalog_cache_item(&id(0x55)).unwrap().is_none());

    let active: Vec<ItemId> = gdb
        .active_cashier_catalog_cache()
        .unwrap()
        .into_iter()
        .map(|r| r.item_id)
        .collect();
    assert_eq!(active, vec![id(0x11), id(0x22)]);
}

#[test]
fn corrupt_blob_is_reported_not_hidden() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2g_corrupt_read");
    let mut gdb = open_db!(tmp, session);
    gdb.rebuild_projection_cache(
        &mut session,
        t(1),
        &[snapshot_item(0x11, 1)],
        &BTreeSet::new(),
    )
    .unwrap();
    inspect_execute_sql(
        &tmp.0,
        &DEK,
        "UPDATE catalog_snapshot_blob SET format_version = 99",
    )
    .unwrap();
    assert_eq!(
        gdb.catalog_cache_item(&id(0x11)).err(),
        Some(DomainError::DatabaseCorrupt)
    );
    assert_eq!(
        gdb.active_cashier_catalog_cache().err(),
        Some(DomainError::DatabaseCorrupt)
    );
}

#[test]
fn legacy_rows_are_converted_when_blob_is_missing_then_table_dropped() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2g_convert");
    drop(open_db!(tmp, session));
    install_legacy_table(&tmp, LEGACY_ROWS);

    let gdb = open_db!(tmp, session);
    assert_eq!(legacy_table_count(&tmp), "0");
    assert_eq!(query(&tmp, BLOB_VERSION_SQL).as_deref(), Some("2"));

    let a = gdb.catalog_cache_item(&id(0x11)).unwrap().unwrap();
    assert_eq!(a.sku.as_deref(), Some("SKU-A"));
    assert_eq!(a.item_name.as_deref(), Some("Barang A"));
    assert_eq!(a.selling_price_minor, Some(65_000));
    assert_eq!(a.stock_qty_scaled, 100_000);
    assert!(!a.oversell_flag);
    assert!(a.is_active);
    let b = gdb.catalog_cache_item(&id(0x22)).unwrap().unwrap();
    assert!(b.oversell_flag);
    assert_eq!(b.stock_qty_scaled, -5_000);
    assert!(
        !gdb.catalog_cache_item(&id(0x44))
            .unwrap()
            .unwrap()
            .is_active
    );

    let blob = gdb.read_catalog_snapshot().unwrap().unwrap();
    let order: Vec<[u8; 16]> = blob
        .view()
        .unwrap()
        .items
        .iter()
        .map(|i| i.item_id)
        .collect();
    assert_eq!(order, vec![[0x11; 16], [0x22; 16], [0x33; 16], [0x44; 16]]);
    let active: Vec<ItemId> = gdb
        .active_cashier_catalog_cache()
        .unwrap()
        .into_iter()
        .map(|r| r.item_id)
        .collect();
    assert_eq!(active, vec![id(0x11), id(0x22)]);
}

#[test]
fn valid_blob_is_kept_byte_identical_and_legacy_rows_ignored() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2g_keep");
    let mut gdb = open_db!(tmp, session);
    gdb.rebuild_projection_cache(
        &mut session,
        t(1),
        &[snapshot_item(0x11, 3)],
        &BTreeSet::new(),
    )
    .unwrap();
    drop(gdb);
    let before = query(&tmp, BLOB_HEX_SQL).unwrap();
    install_legacy_table(&tmp, LEGACY_ROWS);

    let gdb = open_db!(tmp, session, t(2));
    assert_eq!(legacy_table_count(&tmp), "0");
    assert_eq!(query(&tmp, BLOB_HEX_SQL).unwrap(), before);
    assert_eq!(
        gdb.catalog_cache_item(&id(0x11))
            .unwrap()
            .unwrap()
            .stock_qty_scaled,
        3
    );
    assert!(gdb.catalog_cache_item(&id(0x22)).unwrap().is_none());
}

#[test]
fn corrupt_blob_is_rebuilt_from_legacy_rows() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2g_heal");
    let mut gdb = open_db!(tmp, session);
    gdb.rebuild_projection_cache(
        &mut session,
        t(1),
        &[snapshot_item(0x11, 3)],
        &BTreeSet::new(),
    )
    .unwrap();
    drop(gdb);
    install_legacy_table(
        &tmp,
        &format!("{LEGACY_ROWS} UPDATE catalog_snapshot_blob SET format_version = 99;"),
    );

    let gdb = open_db!(tmp, session, t(2));
    assert_eq!(legacy_table_count(&tmp), "0");
    assert_eq!(query(&tmp, BLOB_VERSION_SQL).as_deref(), Some("2"));
    assert_eq!(
        gdb.catalog_cache_item(&id(0x11))
            .unwrap()
            .unwrap()
            .stock_qty_scaled,
        100_000
    );
}

#[test]
fn empty_legacy_table_without_blob_yields_empty_blob() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2g_empty");
    drop(open_db!(tmp, session));
    install_legacy_table(&tmp, "");

    let gdb = open_db!(tmp, session);
    assert_eq!(legacy_table_count(&tmp), "0");
    let blob = gdb.read_catalog_snapshot().unwrap().unwrap();
    assert_eq!(blob.view().unwrap().items.len(), 0);
}

#[test]
fn malformed_legacy_row_skips_conversion_but_vault_still_opens() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2g_malformed");
    drop(open_db!(tmp, session));
    install_legacy_table(
        &tmp,
        &format!("{LEGACY_ROWS} INSERT INTO catalog_projection_cache VALUES (x'99', 'X', 'X', 1, 0, 0, 1);"),
    );

    let gdb = open_db!(tmp, session);
    assert_eq!(legacy_table_count(&tmp), "0");
    assert!(gdb.read_catalog_snapshot().unwrap().is_none());
    assert!(gdb.catalog_cache_item(&id(0x11)).unwrap().is_none());
}

#[test]
fn migration_is_idempotent_across_reopens() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2g_idem");
    drop(open_db!(tmp, session));
    install_legacy_table(&tmp, LEGACY_ROWS);
    drop(open_db!(tmp, session));
    let first = query(&tmp, BLOB_HEX_SQL).unwrap();
    drop(open_db!(tmp, session));
    assert_eq!(query(&tmp, BLOB_HEX_SQL).unwrap(), first);
    assert_eq!(legacy_table_count(&tmp), "0");
}
