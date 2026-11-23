//! Read-only actor lookup for `admit()` (SAD 5.5 item 4, SAD 7.5 `actors`, ADR-0082).
//!
//! Also used for the approver of a step-up event (the caller passes `approver_actor_id` from the
//! envelope). `Ok(None)` means "looked up and not found"; any `Err` means the caller must not
//! call `admit()`.
// TODO(spec): `actors.status` (ACTIVE, SUSPENDED, REVOKED) is not read and not filtered. A
// suspended actor with a valid signature and certificate is admitted until the SAD defines the
// rule and the reject code (ADR-0029, ADR-0082). The owner accepted this risk on 2026-11-23.

use atago_core::actor_record::ActorRecord;
use atago_core::constants::ED25519_PUBKEY_LEN;
use atago_core::ids::ActorId;

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;

/// Builds an actor record from raw column values. Pure. The key length is checked.
pub fn actor_from_columns(
    actor_id: ActorId,
    ed25519_pub: &[u8],
) -> Result<ActorRecord, WorkerError> {
    let ed25519_pub = <[u8; ED25519_PUBKEY_LEN]>::try_from(ed25519_pub)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(ActorRecord {
        actor_id,
        ed25519_pub,
    })
}

/// Reads one actor of the verified tenant. Read-only.
pub fn read_actor(
    tx: &mut VerifiedTx<'_>,
    actor_id: &ActorId,
) -> Result<Option<ActorRecord>, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let actor_bytes: &[u8] = actor_id.as_bytes();

    let row = tx
        .transaction()
        .query_opt(
            "SELECT ed25519_pub FROM atago.actors \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND actor_id = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &actor_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    let Some(row) = row else {
        return Ok(None);
    };

    let ed25519_pub: Vec<u8> = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    actor_from_columns(*actor_id, &ed25519_pub).map(Some)
}
