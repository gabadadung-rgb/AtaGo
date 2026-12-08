//! Database snapshot loading and persistence for Fase 12B-1A V3 checkpoints.

use atago_core::checkpoint_12b1a::{
    EpochCheckpointMasterRow, EpochCheckpointStockBalance, EpochCheckpointStockCostBalance,
};
use atago_core::ids::ItemId;
use postgres::Transaction;

use crate::checkpoint::SealedEpochCheckpointV3;
use crate::error::{map_pg_error, ProjectorError};

type LoadedV3State = (
    Vec<EpochCheckpointMasterRow>,
    Vec<EpochCheckpointStockBalance>,
    Vec<EpochCheckpointStockCostBalance>,
);

const MASTER_TABLES: [&str; 8] = [
    "locations",
    "catalog_uoms",
    "catalog_uom_options",
    "catalog_uom_price_tiers",
    "price_books",
    "price_book_entries",
    "promos",
    "promo_targets",
];

fn load_master_rows(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    projector: &str,
    epoch: i64,
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT table_name, row_key, canonical_row \
             FROM atago.projection_epoch_checkpoint_master \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 AND epoch_seq = $3 \
             ORDER BY table_name COLLATE \"C\", row_key",
            &[&tenant, &projector, &epoch],
        )
        .map_err(|e| map_pg_error(&e))?;
    rows.iter()
        .map(|row| {
            Ok(EpochCheckpointMasterRow {
                table_name: row
                    .try_get(0)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                key: row
                    .try_get(1)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                canonical_row: row
                    .try_get(2)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            })
        })
        .collect()
}

fn load_stock_rows(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    projector: &str,
    epoch: i64,
) -> Result<Vec<EpochCheckpointStockBalance>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(location_id), uuid_send(item_id), batch_code, expiry_date::text, \
                    qty::text, needs_review \
             FROM atago.projection_epoch_checkpoint_stock \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 AND epoch_seq = $3 \
             ORDER BY location_id, item_id, batch_code, expiry_date",
            &[&tenant, &projector, &epoch],
        )
        .map_err(|e| map_pg_error(&e))?;
    rows.iter()
        .map(|row| {
            let loc: Vec<u8> = row
                .try_get(0)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
            let item: Vec<u8> = row
                .try_get(1)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
            Ok(EpochCheckpointStockBalance {
                location_id: <[u8; 16]>::try_from(loc)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                item_id: ItemId::from_bytes(
                    <[u8; 16]>::try_from(item).map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                ),
                batch_code: row
                    .try_get(2)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                expiry_date: row
                    .try_get(3)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                qty: row
                    .try_get(4)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                needs_review: row
                    .try_get(5)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            })
        })
        .collect()
}

fn load_cost_rows(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    projector: &str,
    epoch: i64,
) -> Result<Vec<EpochCheckpointStockCostBalance>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(location_id), uuid_send(item_id), owned_qty::text, \
                    total_cost_minor, avg_unit_cost_minor, needs_review \
             FROM atago.projection_epoch_checkpoint_stock_cost \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 AND epoch_seq = $3 \
             ORDER BY location_id, item_id",
            &[&tenant, &projector, &epoch],
        )
        .map_err(|e| map_pg_error(&e))?;
    rows.iter()
        .map(|row| {
            let loc: Vec<u8> = row
                .try_get(0)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
            let item: Vec<u8> = row
                .try_get(1)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
            Ok(EpochCheckpointStockCostBalance {
                location_id: <[u8; 16]>::try_from(loc)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                item_id: ItemId::from_bytes(
                    <[u8; 16]>::try_from(item).map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                ),
                owned_qty: row
                    .try_get(2)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                total_cost_minor: row
                    .try_get(3)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                avg_unit_cost_minor: row
                    .try_get(4)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                needs_review: row
                    .try_get(5)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            })
        })
        .collect()
}

pub(crate) fn load_v3_state(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    projector: &str,
    epoch: i64,
) -> Result<LoadedV3State, ProjectorError> {
    Ok((
        load_master_rows(tx, tenant, projector, epoch)?,
        load_stock_rows(tx, tenant, projector, epoch)?,
        load_cost_rows(tx, tenant, projector, epoch)?,
    ))
}

pub(crate) fn persist_v3_state(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    projector: &str,
    epoch: i64,
    cp: &SealedEpochCheckpointV3,
) -> Result<(), ProjectorError> {
    for row in &cp.master_rows {
        if !MASTER_TABLES.contains(&row.table_name.as_str()) {
            return Err(ProjectorError::InvalidDatabaseValue);
        }
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_master \
             (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) \
             VALUES (encode($1::bytea, 'hex')::uuid, $2, $3, $4, $5, $6)",
            &[
                &tenant,
                &projector,
                &epoch,
                &row.table_name,
                &row.key,
                &row.canonical_row,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    for row in &cp.stock_balances {
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_stock \
             (tenant_id, projector_name, epoch_seq, location_id, item_id, batch_code, expiry_date, qty, needs_review) \
             VALUES (encode($1::bytea, 'hex')::uuid, $2, $3, encode($4::bytea, 'hex')::uuid, \
                     encode($5::bytea, 'hex')::uuid, $6, $7::text::date, $8::text::numeric(18,4), $9)",
            &[&tenant, &projector, &epoch, &&row.location_id[..], &row.item_id.as_bytes().as_slice(),
              &row.batch_code, &row.expiry_date, &row.qty, &row.needs_review],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    for row in &cp.stock_cost_balances {
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_stock_cost \
             (tenant_id, projector_name, epoch_seq, location_id, item_id, owned_qty, total_cost_minor, avg_unit_cost_minor, needs_review) \
             VALUES (encode($1::bytea, 'hex')::uuid, $2, $3, encode($4::bytea, 'hex')::uuid, \
                     encode($5::bytea, 'hex')::uuid, $6::text::numeric(18,4), $7, $8, $9)",
            &[&tenant, &projector, &epoch, &&row.location_id[..], &row.item_id.as_bytes().as_slice(),
              &row.owned_qty, &row.total_cost_minor, &row.avg_unit_cost_minor, &row.needs_review],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    Ok(())
}
