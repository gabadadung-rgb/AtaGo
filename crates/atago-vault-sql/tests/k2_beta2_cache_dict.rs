#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use atago_core::error::DomainError;
use atago_vault_sql::snapshot::{
    CatalogItem, CatalogSnapshot, OwnerCostRecord, OwnerSnapshot, MAX_SNAPSHOT_BLOB_BYTES,
    SNAPSHOT_FORMAT_VERSION,
};
use atago_zstd_frame::{decompress_zstd_dict_or_plain_bounded, DICT_ID_V1};
use rusqlite::{params, Connection};

fn sample_catalog() -> CatalogSnapshot {
    let items = (0..40u32)
        .map(|i| CatalogItem {
            item_id: [i as u8; 16],
            sku: Some(format!("SKU-{i:04}")),
            item_name: Some(format!("Beras Warung Paket {i}")),
            selling_price_minor: Some(15_000 + i64::from(i) * 250),
            stock_qty_scaled: 100_000,
            oversell_flag: false,
            is_active: true,
        })
        .collect();
    CatalogSnapshot { items }
}

fn sample_owner() -> OwnerSnapshot {
    let items = (0..10u32)
        .map(|i| OwnerCostRecord {
            item_id: [i as u8; 16],
            cost_price_minor: Some(12_000),
            selling_price_minor: Some(15_000),
            margin_minor: Some(3_000),
            payout_minor: 0,
            cost_hlc_us: 1_700_000_000_000_000,
        })
        .collect();
    OwnerSnapshot { items }
}

fn open_mem_db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "
        CREATE TABLE catalog_snapshot_blob (
            snapshot_id INTEGER PRIMARY KEY CHECK (snapshot_id = 1),
            format_version INTEGER NOT NULL,
            payload BLOB NOT NULL CHECK (length(payload) > 0)
        );
        CREATE TABLE owner_snapshot_blob (
            snapshot_id INTEGER PRIMARY KEY CHECK (snapshot_id = 1),
            format_version INTEGER NOT NULL,
            payload BLOB NOT NULL CHECK (length(payload) > 0)
        );
        ",
    )
    .unwrap();
    conn
}

#[test]
fn cache_v2_uses_dict_frame_and_reads_legacy_v1_plain() {
    assert_eq!(SNAPSHOT_FORMAT_VERSION, 2);
    let conn = open_mem_db();
    let snap = sample_catalog();

    let t0 = std::time::Instant::now();
    atago_vault_sql::snapshot::write_catalog_snapshot_for_test(&conn, &snap).unwrap();
    let write_us = t0.elapsed().as_micros();

    let (ver, raw_blob): (i64, Vec<u8>) = conn
        .query_row(
            "SELECT format_version, payload FROM catalog_snapshot_blob WHERE snapshot_id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(ver, 2);
    assert_eq!(&raw_blob[..4], b"AGZ\x01");
    assert_eq!(&raw_blob[4..8], &DICT_ID_V1.to_le_bytes());

    let t1 = std::time::Instant::now();
    let loaded = atago_vault_sql::snapshot::read_catalog_snapshot_for_test(&conn)
        .unwrap()
        .unwrap();
    let read_us = t1.elapsed().as_micros();
    assert_eq!(loaded.view().unwrap().items.len(), 40);
    eprintln!(
        "k2b2 catalog 40 items: write={write_us}us read={read_us}us blob={}B",
        raw_blob.len()
    );

    let legacy_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&snap).unwrap();
    conn.execute(
        "UPDATE catalog_snapshot_blob SET format_version = 1, payload = ?1 WHERE snapshot_id = 1",
        params![legacy_bytes.as_slice()],
    )
    .unwrap();
    let legacy_loaded = atago_vault_sql::snapshot::read_catalog_snapshot_for_test(&conn)
        .unwrap()
        .unwrap();
    assert_eq!(legacy_loaded.view().unwrap().items.len(), 40);

    conn.execute(
        "UPDATE catalog_snapshot_blob SET format_version = 99 WHERE snapshot_id = 1",
        [],
    )
    .unwrap();
    assert!(matches!(
        atago_vault_sql::snapshot::read_catalog_snapshot_for_test(&conn),
        Err(DomainError::DatabaseCorrupt)
    ));

    let _ = decompress_zstd_dict_or_plain_bounded(&raw_blob, MAX_SNAPSHOT_BLOB_BYTES).unwrap();
}

#[test]
fn owner_blob_v2_roundtrip_and_rejects_oversized_payload() {
    let conn = open_mem_db();
    let snap = sample_owner();
    atago_vault_sql::snapshot::write_owner_snapshot_for_test(&conn, &snap).unwrap();
    let loaded = atago_vault_sql::snapshot::read_owner_snapshot_for_test(&conn)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.view().unwrap().items.len(), 10);

    let huge = vec![0u8; MAX_SNAPSHOT_BLOB_BYTES + 1];
    conn.execute(
        "UPDATE owner_snapshot_blob SET format_version = 2, payload = ?1 WHERE snapshot_id = 1",
        params![huge],
    )
    .unwrap();
    assert!(matches!(
        atago_vault_sql::snapshot::read_owner_snapshot_for_test(&conn),
        Err(DomainError::DatabaseCorrupt)
    ));
}
