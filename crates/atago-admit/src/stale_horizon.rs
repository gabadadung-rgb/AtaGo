//! Permanent revocation of `STALE` devices beyond the 90-day grace horizon
//! (ADR-0118 item 1.2, migration 0018).

use postgres::Client;

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::{begin_worker_tx, VerifiedTx, WorkerSession};

/// Promotes `STALE` devices of the verified tenant whose `lease_expires_at + 90 days <= now_micros`
/// permanently to `REVOKED` inside `tx`. Returns the count of devices promoted.
pub fn expire_stale_devices_tx(
    tx: &mut VerifiedTx<'_>,
    now_micros: i64,
) -> Result<u64, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT atago.expire_stale_devices_beyond_horizon(                encode($1::bytea, 'hex')::uuid, $2::bigint)",
            &[&tenant_bytes, &now_micros],
        )
        .map_err(|error| map_pg_error(&error))?;
    let updated: i32 = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    u64::try_from(updated).map_err(|_| WorkerError::InvalidDatabaseValue)
}

/// Runs `expire_stale_devices_tx` in a short verified transaction for `session`.
pub fn expire_stale_devices(
    client: &mut Client,
    session: &WorkerSession,
    now_micros: i64,
) -> Result<u64, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let count = expire_stale_devices_tx(&mut tx, now_micros)?;
    tx.commit()?;
    Ok(count)
}
