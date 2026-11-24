//! Read-only checks that an event is already recorded (SAD 7.3 item 5, ADR-0090).
//!
//! A row that was recorded (`append_only_ledger`, `pending_causal_events`, or
//! `quarantined_deltas`) before the worker stopped prior to `mark_processed` is claimed again.
//! `admit()` would then see a device head that this very event already moved (#8,
//! `DEVICE_CHAIN_GAP`), so the worker checks existence first.

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;

/// Looks the event up in the ledger of the verified tenant. Read-only.
pub fn read_event_in_ledger(
    tx: &mut VerifiedTx<'_>,
    event_id: &[u8; 16],
) -> Result<bool, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = event_id;

    let row = tx
        .transaction()
        .query_one(
            "SELECT EXISTS ( \
                 SELECT 1 FROM atago.append_only_ledger \
                 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND event_id = encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &event_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    row.try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)
}

/// Looks the event up in the ledger, pending causal queue, or quarantine of the verified tenant.
/// Read-only (SAD 7.3 item 5).
pub fn read_event_already_recorded(
    tx: &mut VerifiedTx<'_>,
    event_id: &[u8; 16],
) -> Result<bool, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = event_id;

    let row = tx
        .transaction()
        .query_one(
            "SELECT EXISTS ( \
                 SELECT 1 FROM atago.append_only_ledger l \
                 WHERE l.tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND l.event_id = encode($2::bytea, 'hex')::uuid \
             ) OR EXISTS ( \
                 SELECT 1 FROM atago.pending_causal_events p \
                 WHERE p.tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND p.event_id = encode($2::bytea, 'hex')::uuid \
             ) OR EXISTS ( \
                 SELECT 1 FROM atago.quarantined_deltas q \
                 WHERE q.tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND q.event_id = encode($2::bytea, 'hex')::uuid \
             )",
            &[&tenant_bytes, &event_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    let exists: bool = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(exists)
}
