//! Read-only check that an event is already in the ledger (SAD 7.3 item 5, ADR-0090).
//!
//! A row that was applied but not yet marked processed (the worker stopped in between) is
//! claimed again. `admit()` would then see a device head that this very event already moved
//! (#8, `DEVICE_CHAIN_GAP`), so the worker asks this question first. Only the ledger counts:
//! an event that is merely pending or quarantined is `false` (TODO(spec), ADR-0089).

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
