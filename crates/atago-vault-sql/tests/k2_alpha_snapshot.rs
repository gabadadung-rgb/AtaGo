//! K2-alpha step 2: `rkyv` snapshot blobs for catalog and owner cost caches (ADR-0164).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;

use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::ItemId;
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::inspect_execute_sql;
use atago_vault_sql::projection::CatalogCacheSnapshotItem;
use atago_vault_sql::snapshot::{OwnerCostRecord, OwnerSnapshot};
use common::{actor_signer, device_signer, fixture, mldsa_signer, t, TempDb, DEK};

/// Enough 80-ish byte records to exceed the 16 MiB blob limit.
const OVERSIZE_RECORDS: usize = 300_000;

macro_rules! open_db {
    ($tmp:expr, $session:expr) => {
        GuardedDb::open(
            &$tmp.0,
            &mut $session,
            device_signer().device_id(),
            actor_signer(),
            mldsa_signer(),
            t(0),
        )
        .unwrap()
    };
}

fn catalog_item(id: u8, stock: i64, active: bool) -> CatalogCacheSnapshotItem {
    CatalogCacheSnapshotItem {
        item_id: ItemId::from_bytes([id; 16]),
        sku: active.then(|| format!("SKU-{id}")),
        item_name: Some(format!("Barang {id}")),
        selling_price_minor: active.then_some(65_000),
        stock_qty_scaled: stock,
        is_active: active,
    }
}

fn owner_record(id: u8) -> OwnerCostRecord {
    OwnerCostRecord {
        item_id: [id; 16],
        cost_price_minor: Some(50_000),
        selling_price_minor: Some(65_000),
        margin_minor: Some(15_000),
        payout_minor: 0,
        cost_hlc_us: 1_000,
    }
}

#[test]
fn catalog_blob_is_written_by_rebuild_sorted_by_item_id() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2a_catalog");
    let mut gdb = open_db!(tmp, session);
    assert!(gdb.read_catalog_snapshot().unwrap().is_none());

    let base = [
        catalog_item(0x22, -5_000, false),
        catalog_item(0x11, 100_000, true),
    ];
    gdb.rebuild_projection_cache(&mut session, t(1), &base, &BTreeSet::new())
        .unwrap();

    let blob = gdb.read_catalog_snapshot().unwrap().unwrap();
    let items = &blob.view().unwrap().items;
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].item_id, [0x11; 16]);
    assert_eq!(items[0].sku.as_ref().map(|s| s.as_str()), Some("SKU-17"));
    assert_eq!(
        items[0].selling_price_minor.as_ref().map(|v| v.to_native()),
        Some(65_000)
    );
    assert_eq!(items[0].stock_qty_scaled.to_native(), 100_000);
    assert!(!items[0].oversell_flag);
    assert_eq!(items[1].stock_qty_scaled.to_native(), -5_000);
    assert!(items[1].oversell_flag);
    assert!(!items[1].is_active);
    assert!(items[1].selling_price_minor.is_none());
}

#[test]
fn damaged_catalog_blob_is_rejected_and_healed_by_next_rebuild() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2a_damaged");
    let mut gdb = open_db!(tmp, session);
    let base = [catalog_item(0x11, 100_000, true)];

    for damage in [
        "UPDATE catalog_snapshot_blob SET payload = x'00'",
        "UPDATE catalog_snapshot_blob SET format_version = 99",
    ] {
        gdb.rebuild_projection_cache(&mut session, t(1), &base, &BTreeSet::new())
            .unwrap();
        assert!(gdb.read_catalog_snapshot().unwrap().is_some());
        inspect_execute_sql(&tmp.0, &DEK, damage).unwrap();
        assert_eq!(
            gdb.read_catalog_snapshot().err(),
            Some(DomainError::DatabaseCorrupt)
        );
    }
}

#[test]
fn owner_blob_roundtrips_and_is_untouched_by_catalog_rebuild() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2a_owner");
    let mut gdb = open_db!(tmp, session);
    assert!(gdb
        .read_owner_snapshot(&mut session, t(1))
        .unwrap()
        .is_none());

    let snapshot = OwnerSnapshot {
        items: vec![owner_record(0x11)],
    };
    gdb.write_owner_snapshot(&mut session, t(2), &snapshot)
        .unwrap();
    gdb.rebuild_projection_cache(&mut session, t(3), &[], &BTreeSet::new())
        .unwrap();

    let blob = gdb
        .read_owner_snapshot(&mut session, t(4))
        .unwrap()
        .unwrap();
    let row = &blob.view().unwrap().items[0];
    assert_eq!(
        row.cost_price_minor.as_ref().map(|v| v.to_native()),
        Some(50_000)
    );
    assert_eq!(row.cost_hlc_us.to_native(), 1_000);
    let empty = gdb.read_catalog_snapshot().unwrap().unwrap();
    assert_eq!(empty.view().unwrap().items.len(), 0);
}

#[test]
fn oversize_owner_blob_is_refused_and_previous_blob_kept() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2a_oversize");
    let mut gdb = open_db!(tmp, session);
    let small = OwnerSnapshot {
        items: vec![owner_record(0x11)],
    };
    gdb.write_owner_snapshot(&mut session, t(1), &small)
        .unwrap();

    let huge = OwnerSnapshot {
        items: vec![owner_record(0x22); OVERSIZE_RECORDS],
    };
    assert!(matches!(
        gdb.write_owner_snapshot(&mut session, t(2), &huge),
        Err(DomainError::InvalidLength { .. })
    ));
    let blob = gdb
        .read_owner_snapshot(&mut session, t(3))
        .unwrap()
        .unwrap();
    assert_eq!(blob.view().unwrap().items.len(), 1);
}

#[test]
fn locked_vault_refuses_owner_blob_access() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2a_locked");
    let mut gdb = open_db!(tmp, session);
    let idle_expired = MonotonicMicros(u64::MAX);

    assert_eq!(
        gdb.read_owner_snapshot(&mut session, idle_expired).err(),
        Some(DomainError::VaultLocked)
    );
    let snapshot = OwnerSnapshot { items: Vec::new() };
    assert_eq!(
        gdb.write_owner_snapshot(&mut session, t(1), &snapshot)
            .err(),
        Some(DomainError::VaultLocked)
    );
}

#[test]
fn failed_blob_write_preserves_previous_catalog_snapshot() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("k2a_atomic");
    let mut gdb = open_db!(tmp, session);
    let item = ItemId::from_bytes([0x11; 16]);

    let before = [catalog_item(0x11, 100_000, true)];
    gdb.rebuild_projection_cache(&mut session, t(1), &before, &BTreeSet::new())
        .unwrap();
    assert_eq!(
        gdb.catalog_cache_item(&item)
            .unwrap()
            .unwrap()
            .stock_qty_scaled,
        100_000
    );

    inspect_execute_sql(
        &tmp.0,
        &DEK,
        "CREATE TRIGGER fail_catalog_blob_write BEFORE INSERT ON catalog_snapshot_blob \
         BEGIN SELECT RAISE(ABORT, 'injected_blob_failure'); END;",
    )
    .unwrap();
    let after = [catalog_item(0x11, 7_000, true)];
    assert!(gdb
        .rebuild_projection_cache(&mut session, t(2), &after, &BTreeSet::new())
        .is_err());
    assert_eq!(
        gdb.catalog_cache_item(&item)
            .unwrap()
            .unwrap()
            .stock_qty_scaled,
        100_000
    );
}
