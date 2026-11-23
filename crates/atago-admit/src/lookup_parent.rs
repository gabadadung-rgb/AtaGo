//! Read-only reversal parent evidence for `admit()` (SAD 5.5 item 5, SAD 7.4, ADR-0031, ADR-0082).
//!
//! `Found` means the parent is APPLIED in `append_only_ledger`. A parent that is only in
//! `quarantined_deltas` or `pending_causal_events` is `NotFound`. The evidence carries the id it
//! was looked up for, so evidence about another event cannot be applied to this one.

use atago_core::admit_stages_decide::ParentEvidence;
use atago_core::ids::EventId;
use atago_core::reversal_check::ParentLookup;

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;

/// Turns the existence answer into the lookup value of `admit()`. Pure.
pub fn lookup_from_exists(exists: bool) -> ParentLookup {
    if exists {
        ParentLookup::Found
    } else {
        ParentLookup::NotFound
    }
}

/// Looks the parent up in the ledger of the verified tenant. Read-only.
pub fn read_parent_evidence(
    tx: &mut VerifiedTx<'_>,
    parent: &EventId,
) -> Result<ParentEvidence, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let parent_bytes: &[u8] = parent.as_bytes();

    let row = tx
        .transaction()
        .query_one(
            "SELECT EXISTS ( \
                 SELECT 1 FROM atago.append_only_ledger \
                 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND event_id = encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &parent_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    let exists: bool = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(ParentEvidence {
        parent: *parent,
        lookup: lookup_from_exists(exists),
    })
}
