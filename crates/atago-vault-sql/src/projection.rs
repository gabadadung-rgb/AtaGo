//! Deterministic full-fold local catalog & stock projection cache rebuild (ADR-0121 Irisan E).

use std::collections::{BTreeMap, BTreeSet};

use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::constants::{KEY_PAYLOAD, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::ids::{DeviceId, EventId, ItemId};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{
    parse_sale_payload, parse_sale_reversal_payload, verify_reversal_matches_parent_sale,
    DecodedSale, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL,
};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

use crate::record::verify_tx_device_id;
use crate::recovery::OutboxStatus;
use crate::{map_statement_error, LocalDb};

/// Server snapshot item used as the base of `rebuild_projection_cache`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogCacheSnapshotItem {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub stock_qty_scaled: i64,
    pub is_active: bool,
}

/// Materialized local catalog & stock row persisted in SQLCipher `catalog_projection_cache`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCatalogCacheRow {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub stock_qty_scaled: i64,
    pub oversell_flag: bool,
    pub is_active: bool,
}

/// Summary returned by [`GuardedDb::rebuild_projection_cache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RebuildCacheReport {
    pub snapshot_items_loaded: usize,
    pub local_events_applied: usize,
    pub excluded_events_count: usize,
}

fn extract_payload_from_envelope(raw_cbor: &[u8]) -> Result<Vec<u8>, DomainError> {
    let root = decode_deterministic(raw_cbor).map_err(|_| DomainError::DatabaseCorrupt)?;
    let CborValue::Map(entries) = root else {
        return Err(DomainError::DatabaseCorrupt);
    };
    for (k, v) in entries {
        if k == KEY_PAYLOAD {
            if let CborValue::Bytes(raw) = v {
                return Ok(raw.to_vec());
            }
        }
    }
    Err(DomainError::DatabaseCorrupt)
}

fn should_fold_status(status: OutboxStatus) -> bool {
    matches!(
        status,
        OutboxStatus::Acked | OutboxStatus::Pending | OutboxStatus::Sent
    )
}

/// Deterministic full-fold rebuild of `catalog_projection_cache` from a server snapshot plus
/// local `local_events` whose outbox state is `{ACKED, PENDING, SENT}` and not quarantined.
pub(crate) fn rebuild_catalog_projection_cache(
    db: &LocalDb,
    device_id: &DeviceId,
    snapshot: &[CatalogCacheSnapshotItem],
    quarantined_unreleased_ids: &BTreeSet<EventId>,
) -> Result<RebuildCacheReport, DomainError> {
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    verify_tx_device_id(&tx, device_id)?;

    let mut items: BTreeMap<ItemId, LocalCatalogCacheRow> = BTreeMap::new();
    for snap in snapshot {
        items.insert(
            snap.item_id,
            LocalCatalogCacheRow {
                item_id: snap.item_id,
                sku: snap.sku.clone(),
                item_name: snap.item_name.clone(),
                selling_price_minor: snap.selling_price_minor,
                stock_qty_scaled: snap.stock_qty_scaled,
                oversell_flag: snap.stock_qty_scaled < 0,
                is_active: snap.is_active,
            },
        );
    }

    let mut stmt = tx
        .prepare(
            "SELECT le.event_id, le.cbor, so.status              FROM local_events le              LEFT JOIN sync_outbox so ON so.event_id = le.event_id              ORDER BY le.rowid ASC",
        )
        .map_err(map_statement_error)?;

    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })
        .map_err(map_statement_error)?;

    let mut report = RebuildCacheReport {
        snapshot_items_loaded: snapshot.len(),
        local_events_applied: 0,
        excluded_events_count: 0,
    };

    let mut local_sales: BTreeMap<EventId, DecodedSale> = BTreeMap::new();
    let mut reversed_sales: BTreeSet<EventId> = BTreeSet::new();

    for item_res in rows {
        let (id_bytes, cbor, status_opt) = item_res.map_err(map_statement_error)?;
        let raw_id = <[u8; UUID_LEN]>::try_from(id_bytes.as_slice())
            .map_err(|_| DomainError::DatabaseCorrupt)?;
        let event_id = EventId::from_bytes(raw_id);
        let raw_status = status_opt.ok_or(DomainError::DatabaseCorrupt)?;
        let status = OutboxStatus::from_i64(raw_status)?;

        if !should_fold_status(status) || quarantined_unreleased_ids.contains(&event_id) {
            report.excluded_events_count = report.excluded_events_count.saturating_add(1);
            continue;
        }

        let payload = extract_payload_from_envelope(&cbor)?;
        let (_, view) = decode_payload(&payload).map_err(|_| DomainError::DatabaseCorrupt)?;

        match view.event_type {
            EVENT_TYPE_SALE => {
                let sale = parse_sale_payload(&payload)?;
                for line in &sale.items {
                    let delta = i64::try_from(line.qty_scaled)
                        .map_err(|_| DomainError::InvalidPosPayload)?;
                    let entry = items
                        .entry(line.item_id)
                        .or_insert_with(|| LocalCatalogCacheRow {
                            item_id: line.item_id,
                            sku: None,
                            item_name: None,
                            selling_price_minor: None,
                            stock_qty_scaled: 0,
                            oversell_flag: false,
                            is_active: true,
                        });
                    entry.stock_qty_scaled = entry
                        .stock_qty_scaled
                        .checked_sub(delta)
                        .ok_or(DomainError::InvalidPosPayload)?;
                    entry.oversell_flag = entry.stock_qty_scaled < 0;
                }
                local_sales.insert(event_id, sale);
                report.local_events_applied = report.local_events_applied.saturating_add(1);
            }
            EVENT_TYPE_SALE_REVERSAL => {
                let reversal = parse_sale_reversal_payload(&payload)?;
                if reversed_sales.contains(&reversal.reversal_of) {
                    return Err(DomainError::InvalidPosPayload);
                }
                let parent_sale = local_sales
                    .get(&reversal.reversal_of)
                    .ok_or(DomainError::InvalidPosPayload)?
                    .clone();
                verify_reversal_matches_parent_sale(&parent_sale, &reversal)?;

                for line in &parent_sale.items {
                    let delta = i64::try_from(line.qty_scaled)
                        .map_err(|_| DomainError::InvalidPosPayload)?;
                    let entry = items
                        .entry(line.item_id)
                        .or_insert_with(|| LocalCatalogCacheRow {
                            item_id: line.item_id,
                            sku: None,
                            item_name: None,
                            selling_price_minor: None,
                            stock_qty_scaled: 0,
                            oversell_flag: false,
                            is_active: true,
                        });
                    entry.stock_qty_scaled = entry
                        .stock_qty_scaled
                        .checked_add(delta)
                        .ok_or(DomainError::InvalidPosPayload)?;
                    entry.oversell_flag = entry.stock_qty_scaled < 0;
                }
                reversed_sales.insert(reversal.reversal_of);
                report.local_events_applied = report.local_events_applied.saturating_add(1);
            }
            _ => {
                report.local_events_applied = report.local_events_applied.saturating_add(1);
            }
        }
    }
    drop(stmt);

    tx.execute("DELETE FROM catalog_projection_cache", [])
        .map_err(map_statement_error)?;

    for row in items.values() {
        tx.execute(
            "INSERT INTO catalog_projection_cache (                 item_id, sku, item_name, selling_price_minor, stock_qty_scaled, oversell_flag, is_active             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.item_id.as_bytes().as_slice(),
                row.sku.as_deref(),
                row.item_name.as_deref(),
                row.selling_price_minor,
                row.stock_qty_scaled,
                i64::from(row.oversell_flag),
                i64::from(row.is_active),
            ],
        )
        .map_err(map_statement_error)?;
    }

    tx.commit().map_err(map_statement_error)?;
    Ok(report)
}

pub(crate) fn read_catalog_cache_item(
    db: &LocalDb,
    item_id: &ItemId,
) -> Result<Option<LocalCatalogCacheRow>, DomainError> {
    type RawRow = (
        Vec<u8>,
        Option<String>,
        Option<String>,
        Option<i64>,
        i64,
        i64,
        i64,
    );
    let row: Option<RawRow> = db
        .conn
        .query_row(
            "SELECT item_id, sku, item_name, selling_price_minor, stock_qty_scaled, oversell_flag, is_active              FROM catalog_projection_cache WHERE item_id = ?1",
            params![item_id.as_bytes().as_slice()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()
        .map_err(map_statement_error)?;

    match row {
        None => Ok(None),
        Some((raw_id, sku, item_name, price, stock, oversell, active)) => {
            let id_arr = <[u8; UUID_LEN]>::try_from(raw_id.as_slice())
                .map_err(|_| DomainError::DatabaseCorrupt)?;
            Ok(Some(LocalCatalogCacheRow {
                item_id: ItemId::from_bytes(id_arr),
                sku,
                item_name,
                selling_price_minor: price,
                stock_qty_scaled: stock,
                oversell_flag: oversell != 0,
                is_active: active != 0,
            }))
        }
    }
}

pub(crate) fn list_active_complete_catalog_cache(
    db: &LocalDb,
) -> Result<Vec<LocalCatalogCacheRow>, DomainError> {
    let mut stmt = db
        .conn
        .prepare(
            "SELECT item_id, sku, item_name, selling_price_minor, stock_qty_scaled, oversell_flag, is_active              FROM catalog_projection_cache              WHERE sku IS NOT NULL                AND item_name IS NOT NULL                AND selling_price_minor IS NOT NULL                AND is_active = 1              ORDER BY item_id ASC",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })
        .map_err(map_statement_error)?;

    let mut out = Vec::new();
    for item in rows {
        let (raw_id, sku, item_name, price, stock, oversell, active) =
            item.map_err(map_statement_error)?;
        let id_arr = <[u8; UUID_LEN]>::try_from(raw_id.as_slice())
            .map_err(|_| DomainError::DatabaseCorrupt)?;
        out.push(LocalCatalogCacheRow {
            item_id: ItemId::from_bytes(id_arr),
            sku,
            item_name,
            selling_price_minor: price,
            stock_qty_scaled: stock,
            oversell_flag: oversell != 0,
            is_active: active != 0,
        });
    }
    Ok(out)
}
