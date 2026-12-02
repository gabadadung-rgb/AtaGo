//! 90-day absolute TTL expiration for quarantined deltas and stale pending causal events
//! (ADR-0134 Fase 9D-2, migration 0027).

use postgres::Client;

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::{begin_worker_tx, VerifiedTx, WorkerSession};

/// Records terminal `QUARANTINE_EXPIRED` status for releasable quarantined events whose
/// `occurred_at_us` is at least 90 days older than `now_micros`.
pub fn expire_quarantined_beyond_ttl_tx(
    tx: &mut VerifiedTx<'_>,
    now_micros: i64,
) -> Result<u64, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT atago.expire_quarantined_deltas_beyond_ttl(\
                encode($1::bytea, 'hex')::uuid, $2::bigint)",
            &[&tenant_bytes, &now_micros],
        )
        .map_err(|error| map_pg_error(&error))?;
    let count: i32 = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    u64::try_from(count).map_err(|_| WorkerError::InvalidDatabaseValue)
}

/// Runs `expire_quarantined_beyond_ttl_tx` inside a verified single-tenant transaction.
pub fn expire_quarantined_beyond_ttl(
    client: &mut Client,
    session: &WorkerSession,
    now_micros: i64,
) -> Result<u64, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let count = expire_quarantined_beyond_ttl_tx(&mut tx, now_micros)?;
    tx.commit()?;
    Ok(count)
}

/// Moves `pending_causal_events` whose `occurred_at_us` is at least 90 days older than
/// `now_micros` into `pending_causal_expirations` (`REJECTED_STALE_HORIZON`), preserving
/// device-chain evidence while advancing the safe epoch compaction frontier.
pub fn expire_pending_causal_beyond_ttl_tx(
    tx: &mut VerifiedTx<'_>,
    now_micros: i64,
) -> Result<u64, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT atago.expire_pending_causal_beyond_ttl(\
                encode($1::bytea, 'hex')::uuid, $2::bigint)",
            &[&tenant_bytes, &now_micros],
        )
        .map_err(|error| map_pg_error(&error))?;
    let count: i32 = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    u64::try_from(count).map_err(|_| WorkerError::InvalidDatabaseValue)
}

/// Runs `expire_pending_causal_beyond_ttl_tx` inside a verified single-tenant transaction.
pub fn expire_pending_causal_beyond_ttl(
    client: &mut Client,
    session: &WorkerSession,
    now_micros: i64,
) -> Result<u64, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let count = expire_pending_causal_beyond_ttl_tx(&mut tx, now_micros)?;
    tx.commit()?;
    Ok(count)
}
