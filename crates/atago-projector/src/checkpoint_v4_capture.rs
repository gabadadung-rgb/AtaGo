//! Capture live Fase 12B-1B projection tables into V4 checkpoint rows (`SPEC-12B1B-008`).
//! The wall-clock `updated_at` of serial numbers is deliberately left out of the canonical row.

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b1b::{
    V4_TABLE_ITEM_BOMS, V4_TABLE_ITEM_BOM_COMPONENTS, V4_TABLE_SERIAL_NUMBERS,
};
use postgres::{Row, Transaction};

use crate::checkpoint_v3_capture::{
    append_key, append_length_prefixed_key, encode_fields, i64_as_u64, push_bytes_field,
    push_flag_field, push_text_field, push_u64_field, uuid16,
};
use crate::error::{map_pg_error, ProjectorError};

const SQL_BOMS: &str = "SELECT uuid_send(parent_item_id), win_actor_id, win_event_id, \
     win_occurred_at_us FROM atago.item_boms \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_BOM_COMPONENTS: &str = "SELECT uuid_send(parent_item_id), \
     uuid_send(component_item_id), component_base_qty_scaled \
     FROM atago.item_bom_components WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_SERIALS: &str = "SELECT uuid_send(item_id), serial_number, uuid_send(location_id), \
     batch_code, status, needs_review, uuid_send(last_event_id) \
     FROM atago.serial_numbers WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

fn capture_boms(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(SQL_BOMS, &[&tenant])
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let parent = uuid16(row, 0)?;
        let actor = uuid16(row, 1)?;
        let event = uuid16(row, 2)?;
        let won_at: i64 = row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let mut fields = Vec::new();
        push_bytes_field(&mut fields, "parent_item_id", &parent);
        push_bytes_field(&mut fields, "win_actor_id", &actor);
        push_bytes_field(&mut fields, "win_event_id", &event);
        push_u64_field(&mut fields, "win_occurred_at_us", i64_as_u64(won_at)?);
        out.push(EpochCheckpointMasterRow {
            table_name: V4_TABLE_ITEM_BOMS.to_owned(),
            key: parent.to_vec(),
            canonical_row: encode_fields(fields)?,
        });
    }
    Ok(out)
}

fn capture_bom_components(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(SQL_BOM_COMPONENTS, &[&tenant])
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let parent = uuid16(row, 0)?;
        let component = uuid16(row, 1)?;
        let qty: i64 = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let mut fields = Vec::new();
        push_u64_field(&mut fields, "component_base_qty_scaled", i64_as_u64(qty)?);
        push_bytes_field(&mut fields, "component_item_id", &component);
        push_bytes_field(&mut fields, "parent_item_id", &parent);
        let mut key = Vec::new();
        append_key(&mut key, &parent);
        append_key(&mut key, &component);
        out.push(EpochCheckpointMasterRow {
            table_name: V4_TABLE_ITEM_BOM_COMPONENTS.to_owned(),
            key,
            canonical_row: encode_fields(fields)?,
        });
    }
    Ok(out)
}

fn serial_master_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let item = uuid16(row, 0)?;
    let serial: String = row
        .try_get(1)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let location = uuid16(row, 2)?;
    let batch: String = row
        .try_get(3)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let status: String = row
        .try_get(4)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let needs_review: bool = row
        .try_get(5)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let last_event = uuid16(row, 6)?;
    let mut fields = Vec::new();
    push_text_field(&mut fields, "batch_code", &batch);
    push_bytes_field(&mut fields, "item_id", &item);
    push_bytes_field(&mut fields, "last_event_id", &last_event);
    push_bytes_field(&mut fields, "location_id", &location);
    push_flag_field(&mut fields, "needs_review", needs_review);
    push_text_field(&mut fields, "serial_number", &serial);
    push_text_field(&mut fields, "status", &status);
    let mut key = Vec::new();
    append_key(&mut key, &item);
    append_length_prefixed_key(&mut key, serial.as_bytes())?;
    Ok(EpochCheckpointMasterRow {
        table_name: V4_TABLE_SERIAL_NUMBERS.to_owned(),
        key,
        canonical_row: encode_fields(fields)?,
    })
}

fn capture_serials(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(SQL_SERIALS, &[&tenant])
        .map_err(|e| map_pg_error(&e))?;
    rows.iter().map(serial_master_row).collect()
}

/// Reads the live recipe and serial number rows of `tenant`, sorted by `(table_name, key)`.
pub(crate) fn capture_live_v4_rows(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let mut rows = capture_boms(tx, tenant)?;
    rows.extend(capture_bom_components(tx, tenant)?);
    rows.extend(capture_serials(tx, tenant)?);
    rows.sort_by(|a, b| {
        (a.table_name.as_str(), a.key.as_slice()).cmp(&(b.table_name.as_str(), b.key.as_slice()))
    });
    Ok(rows)
}
