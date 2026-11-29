//! One attempt to apply an admitted event through `atago.apply_admitted()` (SAD 7.3 items 3 and 5).
//!
//! The worker builds no rule here. `admit()` decided before this point; the hash comes from
//! `atago_core::chain_hash`, the seal bytes from `atago_core::seal`, and the journal rows from
//! `atago_core::journal_rows`. This module only joins them, asks the signer, and calls SQL.

use atago_core::chain_hash::compute_event_hash;
use atago_core::decision::Decision;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::journal_rows::JournalRow;
use atago_core::preimage::chain_preimage;
use atago_core::seal::seal_preimage;
use atago_core::type_registry::JournalPolicy;

use crate::chain_head::read_chain_head;
use crate::entries_json::entries_to_json;
use crate::error::WorkerError;
use crate::inbox::InboxRow;
use crate::journal_plan::journal_policy_label;
use crate::outcome::{parse_outcome, ApplyFailure, ApplyOutcome, InvalidEvent};
use crate::pg_error::{map_pg_error, pg_error_class, PgErrorClass};
use crate::session::VerifiedTx;
use crate::signer::SealSigner;

/// `quarantine_reason` text for a revoked or stale device (SAD 7.4, CHECK in migration 0005).
pub const QUARANTINE_REASON_DEVICE: &str = "REVOKED_OR_STALE_DEVICE";
/// `quarantine_reason` text for a second reversal of one parent (ADR-0041).
pub const QUARANTINE_REASON_DUPLICATE_REVERSAL: &str = "DUPLICATE_REVERSAL";
/// `quarantine_reason` text for a suspected client clock rollback (ADR-0111, migration 0014).
pub const QUARANTINE_REASON_CLOCK_ROLLBACK: &str = "CLOCK_ROLLBACK_SUSPECTED";
/// `quarantine_reason` text for an event exceeding the offline normal window (ADR-0111, migration 0014).
pub const QUARANTINE_REASON_OFFLINE_WINDOW: &str = "OFFLINE_WINDOW_EXCEEDED";
/// `quarantine_reason` text when an `entry_id` collides with an existing ledger entry (ADR-0114, migration 0016).
pub const QUARANTINE_REASON_ENTRY_ID_COLLISION: &str = "ENTRY_ID_COLLISION";
/// `quarantine_reason` text when an `ADMIT_LEDGER` event carries zero journal rows (ADR-0114, migration 0016).
pub const QUARANTINE_REASON_NO_JOURNAL_ROWS: &str = "NO_JOURNAL_ROWS";
/// `quarantine_reason` text when `PENDING_CAUSAL` reaches `max_pending_per_tenant` (ADR-0118, migration 0018).
pub const QUARANTINE_REASON_PENDING_CAPACITY: &str = "PENDING_CAPACITY_EXCEEDED";
/// `quarantine_reason` text when a `Forbidden` journal event carries journal rows (ADR-0120, migration 0019).
pub const QUARANTINE_REASON_UNEXPECTED_JOURNAL_ROWS: &str = "UNEXPECTED_JOURNAL_ROWS";

/// Why an event goes to quarantine. Unifies `atago-core` admission reasons and worker-level DB conflicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineReason {
    RevokedOrStaleDevice,
    DuplicateReversal,
    ClockRollbackSuspected,
    OfflineWindowExceeded,
    EntryIdCollision,
    NoJournalRows,
    PendingCapacityExceeded,
    UnexpectedJournalRows,
}

impl QuarantineReason {
    pub const fn label(self) -> &'static str {
        match self {
            QuarantineReason::RevokedOrStaleDevice => QUARANTINE_REASON_DEVICE,
            QuarantineReason::DuplicateReversal => QUARANTINE_REASON_DUPLICATE_REVERSAL,
            QuarantineReason::ClockRollbackSuspected => QUARANTINE_REASON_CLOCK_ROLLBACK,
            QuarantineReason::OfflineWindowExceeded => QUARANTINE_REASON_OFFLINE_WINDOW,
            QuarantineReason::EntryIdCollision => QUARANTINE_REASON_ENTRY_ID_COLLISION,
            QuarantineReason::NoJournalRows => QUARANTINE_REASON_NO_JOURNAL_ROWS,
            QuarantineReason::PendingCapacityExceeded => QUARANTINE_REASON_PENDING_CAPACITY,
            QuarantineReason::UnexpectedJournalRows => QUARANTINE_REASON_UNEXPECTED_JOURNAL_ROWS,
        }
    }
}

impl From<atago_core::decision::QuarantineReason> for QuarantineReason {
    fn from(reason: atago_core::decision::QuarantineReason) -> Self {
        match reason {
            atago_core::decision::QuarantineReason::RevokedOrStaleDevice => {
                Self::RevokedOrStaleDevice
            }
            atago_core::decision::QuarantineReason::ClockRollbackSuspected => {
                Self::ClockRollbackSuspected
            }
            atago_core::decision::QuarantineReason::OfflineWindowExceeded => {
                Self::OfflineWindowExceeded
            }
        }
    }
}

/// An event that `admit()` did not reject, with everything the worker needs to apply it.
/// The caller computes these values; nothing here reads the database except the chain head.
#[derive(Debug, Clone, Copy)]
pub struct AdmittedEvent<'a> {
    /// Never `Decision::Reject`.
    pub decision: Decision,
    pub inbox: &'a InboxRow,
    /// `next_device_head` of this event (ADR-0004), sent as `p_new_device_head`.
    /// `Some` on the normal path; `None` during pending-causal reprocess (ADR-0078),
    /// where the device head is already at its final position and must not be written.
    pub new_device_head: Option<Hash32>,
    pub reversal_of: Option<EventId>,
    /// `Some` exactly when `decision` is `Quarantine`.
    pub quarantine_reason: Option<QuarantineReason>,
    /// Journal rows, used only for `ADMIT_LEDGER`.
    pub rows: &'a [JournalRow],
    /// Sent as `p_journal_policy`. Taken from the type registry, never from the rows (ADR-0120).
    pub journal_policy: JournalPolicy,
}

/// Refuses an event the worker must not send. Pure.
pub fn validate_event(tx_tenant: &[u8; 16], event: &AdmittedEvent<'_>) -> Result<(), InvalidEvent> {
    if matches!(event.decision, Decision::Reject(_)) {
        return Err(InvalidEvent::RejectNotApplicable);
    }
    if event.inbox.tenant_id != *tx_tenant {
        return Err(InvalidEvent::TenantMismatch);
    }
    let needs_reason = matches!(event.decision, Decision::Quarantine);
    if needs_reason != event.quarantine_reason.is_some() {
        return Err(InvalidEvent::QuarantineReasonMismatch);
    }
    Ok(())
}

/// Chain hash of an event that joins the ledger (SAD 4.3). Pure.
pub fn ledger_event_hash(prev_event_hash: &Hash32, inbox: &InboxRow) -> Hash32 {
    compute_event_hash(&chain_preimage(
        prev_event_hash,
        &Hash32::from_bytes(inbox.prev_hash),
        &EventId::from_bytes(inbox.event_id),
        &inbox.payload,
        inbox.occurred_at_us,
    ))
}

/// `(prev_event_hash, event_hash)` for the seal and for SQL. Only `ADMIT_LEDGER` joins the chain.
/// `PENDING_CAUSAL` and `QUARANTINE` use two zero hashes (see `seal_preimage`).
fn chain_hashes(
    tx: &mut VerifiedTx<'_>,
    event: &AdmittedEvent<'_>,
) -> Result<(Hash32, Hash32), ApplyFailure> {
    if !matches!(event.decision, Decision::AdmitLedger) {
        return Ok((Hash32::ZERO, Hash32::ZERO));
    }
    let prev = read_chain_head(tx).map_err(ApplyFailure::Worker)?;
    let hash = ledger_event_hash(&prev, event.inbox);
    Ok((prev, hash))
}

fn failure_from_pg(error: &postgres::Error) -> ApplyFailure {
    match pg_error_class(error) {
        PgErrorClass::Unique(kind) => ApplyFailure::Unique(kind),
        _ => ApplyFailure::Worker(map_pg_error(error)),
    }
}

struct SealedCall<'a> {
    prev: Hash32,
    hash: Hash32,
    key_id: &'a str,
    signature: [u8; 64],
}

fn call_apply_admitted(
    tx: &mut VerifiedTx<'_>,
    event: &AdmittedEvent<'_>,
    sealed: &SealedCall<'_>,
) -> Result<String, ApplyFailure> {
    let inbox = event.inbox;
    let label = event
        .decision
        .seal_label()
        .ok_or(ApplyFailure::InvalidEvent(
            InvalidEvent::SealPreimageUnavailable,
        ))?;
    let tenant: &[u8] = &inbox.tenant_id;
    let device: &[u8] = &inbox.device_id;
    let event_id: &[u8] = &inbox.event_id;
    let prev: &[u8] = sealed.prev.as_bytes();
    let hash: &[u8] = sealed.hash.as_bytes();
    let head: Option<&[u8]> = event
        .new_device_head
        .as_ref()
        .map(|h| h.as_bytes().as_slice());
    let payload: &[u8] = &inbox.payload;
    let reversal: Option<&[u8]> = event
        .reversal_of
        .as_ref()
        .map(|id| id.as_bytes().as_slice());
    let reason: Option<&str> = event.quarantine_reason.map(QuarantineReason::label);
    let entries: Option<String> =
        matches!(event.decision, Decision::AdmitLedger).then(|| entries_to_json(event.rows));
    let signature: &[u8] = &sealed.signature;
    let policy: &str = journal_policy_label(event.journal_policy);

    let row = tx
        .transaction()
        .query_one(
            "SELECT atago.apply_admitted(\
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                encode($3::bytea, 'hex')::uuid, $4::text, $5::bytea, $6::bytea, $7::bytea, \
                $8::bigint, $9::bytea, encode($10::bytea, 'hex')::uuid, $11::text, \
                $12::text::jsonb, $13::text, $14::bytea, $15::text)",
            &[
                &tenant,
                &device,
                &event_id,
                &label,
                &prev,
                &hash,
                &head,
                &inbox.occurred_at_us,
                &payload,
                &reversal,
                &reason,
                &entries,
                &sealed.key_id,
                &signature,
                &policy,
            ],
        )
        .map_err(|error| failure_from_pg(&error))?;

    row.try_get(0)
        .map_err(|_| ApplyFailure::Worker(WorkerError::InvalidDatabaseValue))
}

/// One attempt inside `tx`: read the head, hash, ask the signer for the seal, call SQL.
///
/// The caller owns the transaction. After any `Err` the transaction is unusable and must be
/// rolled back; a retry starts a new one (see `process::apply_event_with_retry`).
pub fn apply_once(
    tx: &mut VerifiedTx<'_>,
    event: &AdmittedEvent<'_>,
    signer: &dyn SealSigner,
) -> Result<ApplyOutcome, ApplyFailure> {
    validate_event(&tx.tenant_id(), event).map_err(ApplyFailure::InvalidEvent)?;
    let (prev, hash) = chain_hashes(tx, event)?;
    let preimage = seal_preimage(
        event.decision,
        &event.inbox.tenant_id,
        &DeviceId::from_bytes(event.inbox.device_id),
        &EventId::from_bytes(event.inbox.event_id),
        &prev,
        &hash,
    )
    .ok_or(ApplyFailure::InvalidEvent(
        InvalidEvent::SealPreimageUnavailable,
    ))?;
    let signature = signer.sign_seal(&preimage).map_err(ApplyFailure::Worker)?;
    let sealed = SealedCall {
        prev,
        hash,
        key_id: signer.key_id(),
        signature,
    };
    let text = call_apply_admitted(tx, event, &sealed)?;
    parse_outcome(&text).ok_or(ApplyFailure::Worker(WorkerError::InvalidDatabaseValue))
}
