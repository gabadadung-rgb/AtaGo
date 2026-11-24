//! Maps the `Decision` of `admit()` to what the worker may do next (SAD 7.3 item 2, 7.4,
//! ADR-0084). Pure: no SQL, no clock, no signer.
//!
//! A REJECT becomes `Disposition::Reject` and never an `AdmittedEvent`: nothing is sealed and
//! the ledger is not written. Any other decision becomes an `ApplyPlan` that owns the values
//! `AdmittedEvent` borrows. Rules stay in `atago-core`; this module only reads their results.

use atago_core::cbor::CborValue;
use atago_core::decision::{Decision, RejectCode};
use atago_core::device_head::next_device_head;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::journal_rows::{extract_journal_rows, JournalRow};
use atago_core::payload_shape::decode_payload;
use atago_core::preimage::device_preimage;
use atago_core::reversal_check::extract_reversal_parent;

use crate::apply::{AdmittedEvent, QuarantineReason};
use crate::error::WorkerError;
use crate::inbox::InboxRow;

/// Owned values for one event that `admit()` did not reject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyPlan {
    /// Never `Decision::Reject`.
    pub decision: Decision,
    /// `Some` on the normal path. `None` during pending-causal reprocess (ADR-0078),
    /// where the device head is already correct and must not be written again.
    pub new_device_head: Option<Hash32>,
    pub reversal_of: Option<EventId>,
    /// `Some` exactly when `decision` is `Quarantine`.
    pub quarantine_reason: Option<QuarantineReason>,
    /// Filled only for `AdmitLedger`.
    pub rows: Vec<JournalRow>,
}

impl ApplyPlan {
    /// Borrowed view for `apply_once`.
    pub fn as_admitted<'a>(&'a self, inbox: &'a InboxRow) -> AdmittedEvent<'a> {
        AdmittedEvent {
            decision: self.decision,
            inbox,
            new_device_head: self.new_device_head,
            reversal_of: self.reversal_of,
            quarantine_reason: self.quarantine_reason,
            rows: &self.rows,
        }
    }
}

/// What to do with one decided event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    /// Permanent result: no seal, no ledger write (SAD 7.3 item 2).
    Reject(RejectCode),
    Apply(ApplyPlan),
}

/// A state that `admit()` should make impossible. The event must not be marked done.
fn inconsistent() -> WorkerError {
    WorkerError::AdmissionInconsistent
}

fn device_head_of(inbox: &InboxRow) -> Result<Hash32, WorkerError> {
    let preimage = device_preimage(
        &DeviceId::from_bytes(inbox.device_id),
        &EventId::from_bytes(inbox.event_id),
        &Hash32::from_bytes(inbox.prev_hash),
        inbox.occurred_at_us,
        &inbox.payload,
    );
    next_device_head(&preimage).map_err(|_| inconsistent())
}

/// `reversal_of` column. Check #13 ran for `AdmitLedger` and `PendingCausal`, so an unreadable
/// id there is inconsistent, and `PendingCausal` always has a parent. A quarantined event
/// stopped at #14, before #13 (ADR-0027), so its `reversal_of` may be unreadable: it is `None`.
fn reversal_for(decision: Decision, root: &CborValue<'_>) -> Result<Option<EventId>, WorkerError> {
    let parent = match extract_reversal_parent(root) {
        Ok(parent) => parent,
        Err(_) if decision == Decision::Quarantine => None,
        Err(_) => return Err(inconsistent()),
    };
    if decision == Decision::PendingCausal && parent.is_none() {
        return Err(inconsistent());
    }
    Ok(parent)
}

/// Journal rows, only for `AdmitLedger` (SAD 5.3).
fn rows_for(decision: Decision, root: &CborValue<'_>) -> Result<Vec<JournalRow>, WorkerError> {
    if decision != Decision::AdmitLedger {
        return Ok(Vec::new());
    }
    extract_journal_rows(root).map_err(|_| inconsistent())
}

fn plan_apply(
    decision: Decision,
    inbox: &InboxRow,
    compute_head: bool,
) -> Result<ApplyPlan, WorkerError> {
    let (root, _view) = decode_payload(&inbox.payload).map_err(|_| inconsistent())?;
    Ok(ApplyPlan {
        decision,
        new_device_head: if compute_head {
            Some(device_head_of(inbox)?)
        } else {
            None
        },
        reversal_of: reversal_for(decision, &root)?,
        quarantine_reason: (decision == Decision::Quarantine)
            .then_some(QuarantineReason::RevokedOrStaleDevice),
        rows: rows_for(decision, &root)?,
    })
}

/// Turns the decision of `admit()` into a disposition for `inbox`.
// TODO(spec): `DUPLICATE_REVERSAL` is not detected here (ADR-0084 D2); an `ADMIT_LEDGER` with no
// `body.entries` yields no rows and the database refuses it (ADR-0084 D5, handled in 6D-3).
pub fn plan_disposition(decision: Decision, inbox: &InboxRow) -> Result<Disposition, WorkerError> {
    plan_disposition_with_head(decision, inbox, true)
}

/// Pending-causal reprocess path (ADR-0078). `new_device_head` is always `None`: the device
/// head is already correct, and writing it could regress it.
pub fn plan_disposition_for_reprocess(
    decision: Decision,
    inbox: &InboxRow,
) -> Result<Disposition, WorkerError> {
    plan_disposition_with_head(decision, inbox, false)
}

fn plan_disposition_with_head(
    decision: Decision,
    inbox: &InboxRow,
    compute_head: bool,
) -> Result<Disposition, WorkerError> {
    match decision {
        Decision::Reject(code) => Ok(Disposition::Reject(code)),
        applicable => plan_apply(applicable, inbox, compute_head).map(Disposition::Apply),
    }
}

/// Build a QUARANTINE plan for an event whose `ADMIT_LEDGER` attempt failed with
/// `DuplicateReversal` (ADR-0041). Preserves `new_device_head` and `reversal_of`.
/// Journal rows are dropped; quarantine never carries journal.
pub fn plan_as_quarantine(
    plan: &ApplyPlan,
    reason: QuarantineReason,
) -> Result<ApplyPlan, WorkerError> {
    if plan.decision != Decision::AdmitLedger {
        return Err(inconsistent());
    }
    Ok(ApplyPlan {
        decision: Decision::Quarantine,
        new_device_head: plan.new_device_head,
        reversal_of: plan.reversal_of,
        quarantine_reason: Some(reason),
        rows: Vec::new(),
    })
}
