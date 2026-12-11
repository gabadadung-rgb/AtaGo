//! Cashier-facing catalog reads backed by `catalog_snapshot_blob` (`rkyv` + Zstd Dict, ADR-0164 §15).
//!
//! Each load validates the archived bytes with `rkyv::access` exactly once.

use atago_core::error::DomainError;
use atago_core::ids::ItemId;
use rusqlite::Connection;

use crate::projection::LocalCatalogCacheRow;
use crate::snapshot::{load_catalog_snapshot_bytes, ArchivedCatalogItem};

fn archived_item_to_row(item: &ArchivedCatalogItem) -> LocalCatalogCacheRow {
    LocalCatalogCacheRow {
        item_id: ItemId::from_bytes(item.item_id),
        sku: item.sku.as_ref().map(|s| s.as_str().to_owned()),
        item_name: item.item_name.as_ref().map(|s| s.as_str().to_owned()),
        selling_price_minor: item.selling_price_minor.as_ref().map(|v| v.to_native()),
        stock_qty_scaled: item.stock_qty_scaled.to_native(),
        oversell_flag: item.oversell_flag,
        is_active: item.is_active,
    }
}

fn is_active_complete(item: &ArchivedCatalogItem) -> bool {
    item.is_active
        && item.sku.is_some()
        && item.item_name.is_some()
        && item.selling_price_minor.is_some()
}

pub(crate) fn find_catalog_row(
    conn: &Connection,
    item_id: &ItemId,
) -> Result<Option<LocalCatalogCacheRow>, DomainError> {
    let Some(bytes) = load_catalog_snapshot_bytes(conn)? else {
        return Ok(None);
    };
    let snapshot = bytes.view()?;
    let target = item_id.as_bytes();
    Ok(snapshot
        .items
        .iter()
        .find(|item| item.item_id == *target)
        .map(archived_item_to_row))
}

pub(crate) fn list_active_complete_rows(
    conn: &Connection,
) -> Result<Vec<LocalCatalogCacheRow>, DomainError> {
    let Some(bytes) = load_catalog_snapshot_bytes(conn)? else {
        return Ok(Vec::new());
    };
    let snapshot = bytes.view()?;
    let mut rows: Vec<LocalCatalogCacheRow> = snapshot
        .items
        .iter()
        .filter(|item| is_active_complete(item))
        .map(archived_item_to_row)
        .collect();
    rows.sort_by_key(|row| row.item_id);
    Ok(rows)
}
