//! Maps the `AdmitOutcome` of `admit_with_outcome()` to what the worker may do next
//! (SAD 7.3 item 2, 7.4, ADR-0084, ADR-0111). Pure: no SQL, no clock, no signer.

use atago_core::cbor::CborValue;
use atago_core::decision::{AdmitOutcome, Decision, RejectCode};
use atago_core::device_head::next_device_head;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::journal_rows::{extract_journal_rows, JournalRow};
use atago_core::payload_shape::decode_payload;
use atago_core::preimage::device_preimage;
use atago_core::reversal_check::extract_reversal_parent;
use atago_core::type_registry::{JournalPolicy, TypeRegistry};

use crate::apply::{AdmittedEvent, QuarantineReason};
use crate::error::WorkerError;
use crate::inbox::InboxRow;

/// Owned values for one event that `admit_with_outcome()` did not reject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyPlan {
    /// Never `Decision::Reject`.
    pub decision: Decision,
    /// `Some` on the normal path. `None` during pending-causal reprocess (ADR-0078).
    pub new_device_head: Option<Hash32>,
    pub reversal_of: Option<EventId>,
    /// `Some` exactly when `decision` is `Quarantine`.
    pub quarantine_reason: Option<QuarantineReason>,
    /// Filled only for `AdmitLedger`.
    pub rows: Vec<JournalRow>,
    /// From the type registry (ADR-0120). Never derived from `rows`.
    pub journal_policy: JournalPolicy,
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
            journal_policy: self.journal_policy,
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

fn rows_for(decision: Decision, root: &CborValue<'_>) -> Result<Vec<JournalRow>, WorkerError> {
    if decision != Decision::AdmitLedger {
        return Ok(Vec::new());
    }
    extract_journal_rows(root).map_err(|_| inconsistent())
}

fn resolve_quarantine_reason(
    outcome: AdmitOutcome,
) -> Result<Option<QuarantineReason>, WorkerError> {
    match (outcome.decision, outcome.quarantine_reason) {
        (Decision::Quarantine, Some(reason)) => Ok(Some(QuarantineReason::from(reason))),
        (Decision::Quarantine, None) => Err(inconsistent()),
        (_, Some(_)) => Err(inconsistent()),
        (_, None) => Ok(None),
    }
}

fn plan_apply(
    outcome: AdmitOutcome,
    inbox: &InboxRow,
    registry: &TypeRegistry,
    compute_head: bool,
) -> Result<ApplyPlan, WorkerError> {
    let quarantine_reason = resolve_quarantine_reason(outcome)?;
    let (root, view) = decode_payload(&inbox.payload).map_err(|_| inconsistent())?;
    Ok(ApplyPlan {
        decision: outcome.decision,
        new_device_head: if compute_head {
            Some(device_head_of(inbox)?)
        } else {
            None
        },
        reversal_of: reversal_for(outcome.decision, &root)?,
        quarantine_reason,
        rows: rows_for(outcome.decision, &root)?,
        journal_policy: registry.journal_policy(view.event_type),
    })
}

/// Turns the outcome of `admit_with_outcome()` into a disposition for `inbox`.
pub fn plan_disposition(
    outcome: AdmitOutcome,
    inbox: &InboxRow,
    registry: &TypeRegistry,
) -> Result<Disposition, WorkerError> {
    plan_disposition_with_head(outcome, inbox, registry, true)
}

/// Pending-causal reprocess path (ADR-0078). `new_device_head` is always `None`.
pub fn plan_disposition_for_reprocess(
    outcome: AdmitOutcome,
    inbox: &InboxRow,
    registry: &TypeRegistry,
) -> Result<Disposition, WorkerError> {
    plan_disposition_with_head(outcome, inbox, registry, false)
}

fn plan_disposition_with_head(
    outcome: AdmitOutcome,
    inbox: &InboxRow,
    registry: &TypeRegistry,
    compute_head: bool,
) -> Result<Disposition, WorkerError> {
    match outcome.decision {
        Decision::Reject(code) => {
            if outcome.quarantine_reason.is_some() {
                return Err(inconsistent());
            }
            Ok(Disposition::Reject(code))
        }
        _ => plan_apply(outcome, inbox, registry, compute_head).map(Disposition::Apply),
    }
}

/// Build a QUARANTINE plan from an `ADMIT_LEDGER` plan (ADR-0041, ADR-0114).
/// Preserves `new_device_head` (`Some` on normal path, `None` on reprocess) and `reversal_of`.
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
        journal_policy: plan.journal_policy,
    })
}

/// Converts a `PENDING_CAUSAL` plan into a `QUARANTINE` plan (for example with reason
/// `PENDING_CAPACITY_EXCEEDED` when `pending_causal_events` reaches `max_pending_per_tenant`,
/// ADR-0118) before requesting a process seal or touching PostgreSQL.
pub fn plan_pending_as_quarantine(
    plan: &ApplyPlan,
    reason: QuarantineReason,
) -> Result<ApplyPlan, WorkerError> {
    if plan.decision != Decision::PendingCausal {
        return Err(inconsistent());
    }
    Ok(ApplyPlan {
        decision: Decision::Quarantine,
        new_device_head: plan.new_device_head,
        reversal_of: plan.reversal_of,
        quarantine_reason: Some(reason),
        rows: Vec::new(),
        journal_policy: plan.journal_policy,
    })
}
