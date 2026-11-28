//! Read-only actor lookup for `admit()` (SAD 5.5 item 4, SAD 7.5 `actors`, ADR-0082, ADR-0117).
//!
//! Also used for the approver of a step-up event (the caller passes `approver_actor_id` from the
//! envelope). `Ok(None)` means "looked up and not found"; any `Err` means the caller must not
//! call `admit()`. `actors.status` is returned without SQL filtering so `admit()` remains the
//! single authority that enforces actor standing at #11 and #12 (ADR-0117).

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::constants::ED25519_PUBKEY_LEN;
use atago_core::ids::ActorId;

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;

/// `actors.status` text for an active actor (migration 0002 CHECK).
pub const ACTOR_STATUS_ACTIVE: &str = "ACTIVE";
/// `actors.status` text for a suspended actor.
pub const ACTOR_STATUS_SUSPENDED: &str = "SUSPENDED";
/// `actors.status` text for a revoked actor.
pub const ACTOR_STATUS_REVOKED: &str = "REVOKED";

/// Maps the stored `actors.status` text. Any other text is a corrupt value.
pub fn parse_actor_status(text: &str) -> Result<ActorStatus, WorkerError> {
    match text {
        ACTOR_STATUS_ACTIVE => Ok(ActorStatus::Active),
        ACTOR_STATUS_SUSPENDED => Ok(ActorStatus::Suspended),
        ACTOR_STATUS_REVOKED => Ok(ActorStatus::Revoked),
        _ => Err(WorkerError::InvalidDatabaseValue),
    }
}

/// Builds an actor record from raw column values. Pure. The key length and status are checked.
pub fn actor_from_columns(
    actor_id: ActorId,
    ed25519_pub: &[u8],
    status: &str,
) -> Result<ActorRecord, WorkerError> {
    let status = parse_actor_status(status)?;
    let ed25519_pub = <[u8; ED25519_PUBKEY_LEN]>::try_from(ed25519_pub)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(ActorRecord {
        actor_id,
        ed25519_pub,
        status,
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
            "SELECT ed25519_pub, status FROM atago.actors              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND actor_id = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &actor_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    let Some(row) = row else {
        return Ok(None);
    };

    let ed25519_pub: Vec<u8> = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let status: String = row
        .try_get(1)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    actor_from_columns(*actor_id, &ed25519_pub, &status).map(Some)
}
