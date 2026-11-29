//! Authoritative device horizon and event status queries via `SECURITY DEFINER` DB functions.

use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::decision::RejectCode;
use postgres::Row;

use crate::api_error::{ensure_batch_bounds, map_pg_error, ServerError};
use crate::protocol::{DeviceHorizon, EventStatusEntry, ServerEventStatus, SyncStatusReply};
use crate::session::VerifiedApiTx;

fn fixed_hash32(bytes: Vec<u8>) -> Result<[u8; HASH_LEN], ServerError> {
    <[u8; HASH_LEN]>::try_from(bytes).map_err(|_| ServerError::InvalidDatabaseValue)
}

fn fixed_uuid16(bytes: Vec<u8>) -> Result<[u8; UUID_LEN], ServerError> {
    <[u8; UUID_LEN]>::try_from(bytes).map_err(|_| ServerError::InvalidDatabaseValue)
}

fn encode_hex_lower(bytes: &[u8; UUID_LEN]) -> String {
    let mut out = String::with_capacity(UUID_LEN * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_status_row(row: &Row) -> Result<EventStatusEntry, ServerError> {
    let event_bytes: Vec<u8> = row
        .try_get(0)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let event_id = fixed_uuid16(event_bytes)?;
    let status_text: String = row
        .try_get(1)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let code_opt: Option<String> = row
        .try_get(2)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;

    let status = match status_text.as_str() {
        "ACKED" => {
            if code_opt.is_some() {
                return Err(ServerError::InvalidDatabaseValue);
            }
            ServerEventStatus::Acked
        }
        "REJECTED" => {
            let code_name = code_opt.ok_or(ServerError::InvalidDatabaseValue)?;
            let code = RejectCode::from_name(&code_name).ok_or(ServerError::UnknownRejectCode)?;
            ServerEventStatus::Rejected(code)
        }
        "PENDING" => {
            if code_opt.is_some() {
                return Err(ServerError::InvalidDatabaseValue);
            }
            ServerEventStatus::Pending
        }
        "MISSING" => {
            if code_opt.is_some() {
                return Err(ServerError::InvalidDatabaseValue);
            }
            ServerEventStatus::Missing
        }
        _ => return Err(ServerError::InvalidDatabaseValue),
    };
    Ok(EventStatusEntry { event_id, status })
}

/// Reads the authoritative server `device_head_hash` and `last_accepted_occurred_at`
/// for the verified API session's device.
pub fn query_device_horizon(tx: &mut VerifiedApiTx<'_>) -> Result<DeviceHorizon, ServerError> {
    let tenant_id = tx.tenant_id();
    let device_id = tx.device_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let device_bytes: &[u8] = &device_id;

    let row = tx
        .transaction()
        .query_one(
            "SELECT device_head_hash, last_accepted_occurred_at \
             FROM atago.read_device_horizon(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &device_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;

    let head_bytes: Vec<u8> = row
        .try_get(0)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let last_accepted_occurred_at: Option<i64> = row
        .try_get(1)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    if matches!(last_accepted_occurred_at, Some(t) if t < 0) {
        return Err(ServerError::InvalidDatabaseValue);
    }

    Ok(DeviceHorizon {
        device_head_hash: fixed_hash32(head_bytes)?,
        last_accepted_occurred_at,
    })
}

/// Reads per-event terminal/pending/missing statuses for up to 250 `event_id`s
/// belonging to the active API session's device.
pub fn query_device_event_statuses(
    tx: &mut VerifiedApiTx<'_>,
    event_ids: &[[u8; UUID_LEN]],
) -> Result<Vec<EventStatusEntry>, ServerError> {
    ensure_batch_bounds(event_ids.len(), true)?;
    let tenant_id = tx.tenant_id();
    let device_id = tx.device_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let device_bytes: &[u8] = &device_id;
    let hex_ids: Vec<String> = event_ids.iter().map(encode_hex_lower).collect();

    let rows = tx
        .transaction()
        .query(
            "SELECT uuid_send(event_id), status, reject_code \
             FROM atago.read_device_event_statuses(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 ARRAY(SELECT value::uuid FROM unnest($3::text[]) AS ids(value)))",
            &[&tenant_bytes, &device_bytes, &hex_ids],
        )
        .map_err(|e| map_pg_error(&e))?;

    let mut entries = Vec::with_capacity(rows.len());
    for row in &rows {
        entries.push(decode_status_row(row)?);
    }
    Ok(entries)
}

/// Queries both authoritative `DeviceHorizon` and per-event statuses in one consistent snapshot.
pub fn query_sync_recovery_reply(
    tx: &mut VerifiedApiTx<'_>,
    event_ids: &[[u8; UUID_LEN]],
) -> Result<SyncStatusReply, ServerError> {
    let horizon = query_device_horizon(tx)?;
    let statuses = query_device_event_statuses(tx, event_ids)?;
    let now_row = tx
        .transaction()
        .query_one(
            "SELECT CAST(FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000000) AS bigint)",
            &[],
        )
        .map_err(|e| map_pg_error(&e))?;
    let server_now_micros: i64 = now_row
        .try_get(0)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    if server_now_micros < 0 {
        return Err(ServerError::InvalidDatabaseValue);
    }
    Ok(SyncStatusReply {
        horizon,
        statuses,
        server_now_micros,
    })
}
