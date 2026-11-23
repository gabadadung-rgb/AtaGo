//! Reads the tenant chain head (SAD 7.3 item 3). Reading is not locking: two workers may read
//! the same head, and the unique index on `(tenant_id, prev_event_hash)` decides (SAD 7.3 item 4).

use atago_core::ids::Hash32;

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;

/// Head hash of the verified tenant. A tenant with no head row yet is at genesis: 32 zero bytes
/// (CLAUDE.md 5.4).
pub fn read_chain_head(tx: &mut VerifiedTx<'_>) -> Result<Hash32, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;

    let rows = tx
        .transaction()
        .query(
            "SELECT head_event_hash FROM atago.tenant_chain_heads \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    let Some(row) = rows.first() else {
        return Ok(Hash32::ZERO);
    };

    let bytes: Vec<u8> = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Hash32::try_from_slice(&bytes).map_err(|_| WorkerError::InvalidDatabaseValue)
}
