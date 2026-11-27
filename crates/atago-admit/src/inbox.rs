//! Tenant-scoped inbox claiming and processing markers.
//!
//! All operations require a VerifiedTx. Tenant scope comes only from that verified
//! transaction; callers cannot supply a tenant ID.

use atago_core::constants::MLDSA65_SIG_LEN;
use atago_core::decision::RejectCode;
use postgres::Row;

use crate::constants::CLAIM_BATCH_LIMIT;
use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;

/// A complete inbox envelope returned to the admission worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxRow {
    pub tenant_id: [u8; 16],
    pub event_id: [u8; 16],
    pub device_id: [u8; 16],
    pub prev_hash: [u8; 32],
    pub occurred_at_us: i64,
    pub payload: Vec<u8>,
    pub sig_ed25519: [u8; 64],
    pub sig_mldsa65: Vec<u8>,
    pub sig_actor_ed25519: [u8; 64],
    pub approver_actor_id: Option<[u8; 16]>,
    pub sig_approver_ed25519: Option<[u8; 64]>,
}

/// Result of attempting to mark an event as processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkOutcome {
    Marked,
    NotUpdated,
}

fn fixed_bytes<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], WorkerError> {
    bytes
        .try_into()
        .map_err(|_| WorkerError::InvalidDatabaseValue)
}

fn required_array<const N: usize>(row: &Row, column: usize) -> Result<[u8; N], WorkerError> {
    let bytes: Vec<u8> = row
        .try_get(column)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;

    fixed_bytes(bytes)
}

fn optional_array<const N: usize>(
    row: &Row,
    column: usize,
) -> Result<Option<[u8; N]>, WorkerError> {
    let bytes: Option<Vec<u8>> = row
        .try_get(column)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;

    bytes.map(fixed_bytes::<N>).transpose()
}

pub(crate) fn decode_inbox_row(row: &Row) -> Result<InboxRow, WorkerError> {
    let tenant_id = required_array::<16>(row, 0)?;
    let event_id = required_array::<16>(row, 1)?;
    let device_id = required_array::<16>(row, 2)?;
    let prev_hash = required_array::<32>(row, 3)?;

    let occurred_at_us: i64 = row
        .try_get(4)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;

    let payload: Vec<u8> = row
        .try_get(5)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;

    if payload.is_empty() {
        return Err(WorkerError::InvalidDatabaseValue);
    }

    let sig_ed25519 = required_array::<64>(row, 6)?;

    let sig_mldsa65: Vec<u8> = row
        .try_get(7)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;

    if sig_mldsa65.len() != MLDSA65_SIG_LEN {
        return Err(WorkerError::InvalidDatabaseValue);
    }

    let sig_actor_ed25519 = required_array::<64>(row, 8)?;
    let approver_actor_id = optional_array::<16>(row, 9)?;
    let sig_approver_ed25519 = optional_array::<64>(row, 10)?;

    Ok(InboxRow {
        tenant_id,
        event_id,
        device_id,
        prev_hash,
        occurred_at_us,
        payload,
        sig_ed25519,
        sig_mldsa65,
        sig_actor_ed25519,
        approver_actor_id,
        sig_approver_ed25519,
    })
}

fn event_ids_hex(rows: &[InboxRow]) -> Vec<String> {
    let mut output = Vec::with_capacity(rows.len());

    for row in rows {
        let mut encoded = String::with_capacity(32);

        for byte in row.event_id.iter() {
            encoded.push_str(&format!("{byte:02x}"));
        }

        output.push(encoded);
    }

    output
}

/// Claim up to CLAIM_BATCH_LIMIT unprocessed inbox rows in the verified tenant.
///
/// Selection and update run in the same transaction. Row locks are retained until the
/// caller commits or rolls back the VerifiedTx. A claim exactly at the stale cutoff is
/// not stale; only claims strictly older than the cutoff can be reclaimed.
pub fn claim_batch(
    tx: &mut VerifiedTx<'_>,
    worker_id: &str,
    claimed_at_micros: i64,
    stale_before_micros: i64,
) -> Result<Vec<InboxRow>, WorkerError> {
    if worker_id.trim().is_empty() {
        return Err(WorkerError::InvalidWorkerId);
    }

    let tenant_id = tx.tenant_id();
    let tenant_id_bytes: &[u8] = &tenant_id;

    let limit: i64 = CLAIM_BATCH_LIMIT
        .try_into()
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;

    let selected_rows = tx
        .transaction()
        .query(
            "SELECT uuid_send(tenant_id), \
                    uuid_send(event_id), \
                    uuid_send(device_id), \
                    device_prev_hash, \
                    occurred_at_us, \
                    payload, \
                    sig_ed25519, \
                    sig_mldsa65, \
                    sig_actor_ed25519, \
                    uuid_send(approver_actor_id), \
                    sig_approver_ed25519 \
             FROM atago.sync_inbox i \
             WHERE i.tenant_id = encode($1::bytea, 'hex')::uuid \
               AND i.processed_at IS NULL \
               AND (i.claimed_at IS NULL \
                    OR i.claimed_at < timestamptz 'epoch' \
                       + $2::bigint * interval '1 microsecond') \
               AND NOT EXISTS ( \
                   SELECT 1 FROM atago.sync_inbox p \
                   WHERE p.tenant_id = i.tenant_id \
                     AND p.device_id = i.device_id \
                     AND p.processed_at IS NULL \
                     AND p.claimed_at >= timestamptz 'epoch' \
                         + $2::bigint * interval '1 microsecond' \
                     AND (p.received_at, p.event_id) < (i.received_at, i.event_id)) \
             ORDER BY i.received_at, i.event_id \
             LIMIT $3 \
             FOR UPDATE OF i SKIP LOCKED",
            &[&tenant_id_bytes, &stale_before_micros, &limit],
        )
        .map_err(|error| map_pg_error(&error))?;

    let mut inbox_rows = Vec::with_capacity(selected_rows.len());

    for row in &selected_rows {
        let inbox_row = decode_inbox_row(row)?;

        if inbox_row.tenant_id != tenant_id {
            return Err(WorkerError::SessionTenantMismatch);
        }

        inbox_rows.push(inbox_row);
    }

    if inbox_rows.is_empty() {
        return Ok(inbox_rows);
    }

    let event_ids = event_ids_hex(&inbox_rows);

    let updated = tx
        .transaction()
        .execute(
            "UPDATE atago.sync_inbox \
             SET claimed_at = timestamptz 'epoch' \
                               + $1::bigint * interval '1 microsecond', \
                 claimed_by = $2 \
             WHERE tenant_id = encode($3::bytea, 'hex')::uuid \
               AND event_id IN ( \
                   SELECT value::uuid \
                   FROM unnest($4::text[]) AS ids(value) \
               ) \
               AND processed_at IS NULL \
               AND (claimed_at IS NULL \
                    OR claimed_at < timestamptz 'epoch' \
                       + $5::bigint * interval '1 microsecond')",
            &[
                &claimed_at_micros,
                &worker_id,
                &tenant_id_bytes,
                &event_ids,
                &stale_before_micros,
            ],
        )
        .map_err(|error| map_pg_error(&error))?;

    if updated != inbox_rows.len() as u64 {
        return Err(WorkerError::InvalidDatabaseValue);
    }

    Ok(inbox_rows)
}

/// Mark an event processed only while this worker still owns its unprocessed claim.
///
/// A missing row, another worker's claim, or an already-processed event returns
/// NotUpdated. This function does not delete inbox rows or modify ledger data.
pub fn mark_processed(
    tx: &mut VerifiedTx<'_>,
    event_id: &[u8; 16],
    worker_id: &str,
    processed_at_micros: i64,
) -> Result<MarkOutcome, WorkerError> {
    if worker_id.trim().is_empty() {
        return Err(WorkerError::InvalidWorkerId);
    }

    let tenant_id = tx.tenant_id();
    let tenant_id_bytes: &[u8] = &tenant_id;
    let event_id_bytes: &[u8] = event_id;

    let updated = tx
        .transaction()
        .execute(
            "UPDATE atago.sync_inbox \
             SET processed_at = timestamptz 'epoch' \
                                + $1::bigint * interval '1 microsecond' \
             WHERE tenant_id = encode($2::bytea, 'hex')::uuid \
               AND event_id = encode($3::bytea, 'hex')::uuid \
               AND processed_at IS NULL \
               AND claimed_by = $4",
            &[
                &processed_at_micros,
                &tenant_id_bytes,
                &event_id_bytes,
                &worker_id,
            ],
        )
        .map_err(|error| map_pg_error(&error))?;

    if updated == 1 {
        Ok(MarkOutcome::Marked)
    } else {
        Ok(MarkOutcome::NotUpdated)
    }
}

/// Atomically records a terminal `REJECT` in `atago.inbox_rejections` and sets
/// `sync_inbox.processed_at` while this worker still holds the unclaimed processed lock (ADR-0112).
pub fn mark_reject_processed(
    tx: &mut VerifiedTx<'_>,
    event_id: &[u8; 16],
    device_id: &[u8; 16],
    reject_code: RejectCode,
    worker_id: &str,
    processed_at_micros: i64,
) -> Result<MarkOutcome, WorkerError> {
    if worker_id.trim().is_empty() {
        return Err(WorkerError::InvalidWorkerId);
    }
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = event_id;
    let device_bytes: &[u8] = device_id;
    let code_name = reject_code.name();
    let row = tx
        .transaction()
        .query_one(
            "SELECT atago.record_inbox_reject(\
                encode($1::bytea, 'hex')::uuid, \
                encode($2::bytea, 'hex')::uuid, \
                encode($3::bytea, 'hex')::uuid, \
                $4, $5, $6)",
            &[
                &tenant_bytes,
                &event_bytes,
                &device_bytes,
                &code_name,
                &worker_id,
                &processed_at_micros,
            ],
        )
        .map_err(|error| map_pg_error(&error))?;
    let status: String = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    match status.as_str() {
        "MARKED" => Ok(MarkOutcome::Marked),
        "NOT_UPDATED" => Ok(MarkOutcome::NotUpdated),
        _ => Err(WorkerError::InvalidDatabaseValue),
    }
}

/// Reads the full inbox row of one event in the verified tenant. `None` means "not found".
/// Used by pending-causal reprocessing (ADR-0078) to recover the original signatures.
pub fn read_inbox_by_event_id(
    tx: &mut VerifiedTx<'_>,
    event_id: &[u8; 16],
) -> Result<Option<InboxRow>, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = event_id;

    let row = tx
        .transaction()
        .query_opt(
            "SELECT uuid_send(tenant_id), uuid_send(event_id), uuid_send(device_id), \
                    device_prev_hash, occurred_at_us, payload, \
                    sig_ed25519, sig_mldsa65, sig_actor_ed25519, \
                    uuid_send(approver_actor_id), sig_approver_ed25519 \
             FROM atago.sync_inbox \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &event_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    match row {
        Some(row) => decode_inbox_row(&row).map(Some),
        None => Ok(None),
    }
}
