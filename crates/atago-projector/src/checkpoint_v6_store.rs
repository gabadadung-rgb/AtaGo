//! Database persistence and loading for the V6 mutable snapshot rows (ADR-0168 D2).

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b3::CHECKPOINT_V6_SNAPSHOT_TABLES;
use postgres::Transaction;

use crate::error::{map_pg_error, ProjectorError};

const SQL_INSERT_ROW: &str = "INSERT INTO atago.projection_epoch_checkpoint_v6_rows \
     (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) \
     VALUES (encode($1::bytea, 'hex')::uuid, $2, $3, $4, $5, $6)";

const SQL_LOAD_ROWS: &str = "SELECT table_name, row_key, canonical_row \
     FROM atago.projection_epoch_checkpoint_v6_rows \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2 AND epoch_seq = $3 \
     ORDER BY table_name COLLATE \"C\", row_key";

/// Inserts the V6 mutable snapshot rows of one epoch; unknown table names are refused.
pub(crate) fn persist_v6_rows(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    projector: &str,
    epoch: i64,
    rows: &[EpochCheckpointMasterRow],
) -> Result<(), ProjectorError> {
    for row in rows {
        if !CHECKPOINT_V6_SNAPSHOT_TABLES.contains(&row.table_name.as_str()) {
            return Err(ProjectorError::InvalidDatabaseValue);
        }
        tx.execute(
            SQL_INSERT_ROW,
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
    Ok(())
}

/// Loads the V6 mutable snapshot rows of one epoch in canonical `(table_name, key)` byte order.
pub(crate) fn load_v6_rows(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    projector: &str,
    epoch: i64,
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(SQL_LOAD_ROWS, &[&tenant, &projector, &epoch])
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
