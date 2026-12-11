//! One-time migration dropping the legacy `catalog_projection_cache` table (ADR-0164 §15).
//!
//! If an older vault still carries `catalog_projection_cache` without a valid
//! `catalog_snapshot_blob`, its rows are converted into a v2 `rkyv` + Zstd Dict snapshot
//! inside the same transaction before the legacy table is dropped.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

use crate::map_statement_error;
use crate::schema::{DROP_LEGACY_CATALOG_CACHE, LEGACY_CATALOG_CACHE_TABLE};
use crate::snapshot::{
    read_catalog_snapshot, write_catalog_snapshot, CatalogItem, CatalogSnapshot,
};

const SQL_HAS_LEGACY_TABLE: &str = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1";
const SQL_SELECT_LEGACY_ROWS: &str = "SELECT item_id, sku, item_name, selling_price_minor, \
     stock_qty_scaled, oversell_flag, is_active \
     FROM catalog_projection_cache ORDER BY item_id ASC";

enum LegacyReadOutcome {
    Valid(CatalogSnapshot),
    MalformedRow,
}

fn legacy_table_exists(conn: &Connection) -> Result<bool, DomainError> {
    let found: Option<i64> = conn
        .query_row(SQL_HAS_LEGACY_TABLE, [LEGACY_CATALOG_CACHE_TABLE], |row| {
            row.get(0)
        })
        .optional()
        .map_err(map_statement_error)?;
    Ok(found.is_some())
}

fn read_legacy_snapshot(tx: &Transaction<'_>) -> Result<LegacyReadOutcome, DomainError> {
    let mut stmt = tx
        .prepare(SQL_SELECT_LEGACY_ROWS)
        .map_err(map_statement_error)?;
    let mut rows = stmt.query([]).map_err(map_statement_error)?;
    let mut items = Vec::new();
    while let Some(row) = rows.next().map_err(map_statement_error)? {
        let raw_id: Vec<u8> = row.get(0).map_err(map_statement_error)?;
        let Ok(item_id) = <[u8; UUID_LEN]>::try_from(raw_id.as_slice()) else {
            return Ok(LegacyReadOutcome::MalformedRow);
        };
        items.push(CatalogItem {
            item_id,
            sku: row.get(1).map_err(map_statement_error)?,
            item_name: row.get(2).map_err(map_statement_error)?,
            selling_price_minor: row.get(3).map_err(map_statement_error)?,
            stock_qty_scaled: row.get(4).map_err(map_statement_error)?,
            oversell_flag: row.get::<_, i64>(5).map_err(map_statement_error)? != 0,
            is_active: row.get::<_, i64>(6).map_err(map_statement_error)? != 0,
        });
    }
    Ok(LegacyReadOutcome::Valid(CatalogSnapshot { items }))
}

pub(crate) fn drop_legacy_catalog_cache(conn: &Connection) -> Result<(), DomainError> {
    if !legacy_table_exists(conn)? {
        return Ok(());
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    if !legacy_table_exists(&tx)? {
        return Ok(());
    }
    let has_valid_blob = matches!(read_catalog_snapshot(&tx), Ok(Some(_)));
    if !has_valid_blob {
        if let LegacyReadOutcome::Valid(snapshot) = read_legacy_snapshot(&tx)? {
            write_catalog_snapshot(&tx, &snapshot)?;
        }
    }
    tx.execute_batch(DROP_LEGACY_CATALOG_CACHE)
        .map_err(map_statement_error)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(())
}
