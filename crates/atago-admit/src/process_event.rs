//! Pure mapping from `admit()` + `apply` results to the outcome of one row (Step 6D-3,
//! ADR-0085). No SQL, no clock.

use atago_core::decision::Decision;
use atago_core::decision::RejectCode;

use crate::apply_plan::Disposition;
use crate::error::WorkerError;
use crate::inbox::MarkOutcome;
use crate::outcome::{ApplyFailure, ApplyOutcome, InvalidEvent};
use crate::unique::UniqueViolationKind;

/// What the row achieved in this pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completion {
    Rejected(RejectCode),
    Applied,
    AlreadyApplied,
    PendingRecorded,
    Quarantined,
}

/// Why the row was not finished and must not be marked processed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StuckReason {
    /// A reader or port failed before `admit()` was called (SAD 5.5 item 4).
    Lookup(WorkerError),
    /// `admit()` or the payload readers produced a state they should make impossible.
    AdmissionInconsistent,
    /// `AdmitLedger` with no journal rows; the schema refuses it (ADR-0084 D5, keputusan 6).
    NoJournalRows,
    /// `entry_id` collides across events (ADR-0040 item 3, keputusan 7).
    EntryIdCollision,
    /// A second reversal of one parent (ADR-0041, out of this slice; classified for 6E).
    DuplicateReversal,
    /// Every chain retry ended in a fork (SAD 7.3 item 4).
    RetriesExhausted,
    /// The worker refused the event before the database (`validate_event`).
    ApplyRefused(InvalidEvent),
    /// A port or the database failed during apply.
    Apply(WorkerError),
    /// An unknown unique violation (`UniqueViolationKind::Other`).
    ApplyOther,
    /// The reject log failed, so the row was not marked processed.
    LogFailed(WorkerError),
}

/// Result of one inbox row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventResult {
    /// The row finished; `mark` records what the mark call said.
    Done {
        completion: Completion,
        mark: MarkOutcome,
    },
    /// The row is stuck and was not marked. Its device is halted for the rest of the pass.
    Stuck(StuckReason),
    /// The device was halted earlier in this pass; the row was not processed.
    SkippedDeviceHalted,
}

/// Maps an `ApplyOutcome` to a `Completion`, given the plan that produced it. Every
/// (plan, outcome) mismatch is `AdmissionInconsistent`.
pub fn completion_from_apply(
    disposition: &Disposition,
    result: Result<ApplyOutcome, ApplyFailure>,
) -> Result<Completion, StuckReason> {
    let plan = match disposition {
        Disposition::Apply(plan) => plan,
        Disposition::Reject(_) => return Err(StuckReason::AdmissionInconsistent),
    };
    match result {
        Ok(ApplyOutcome::AlreadyApplied) => Ok(Completion::AlreadyApplied),
        Ok(ApplyOutcome::Applied) => {
            if matches!(plan.decision, Decision::AdmitLedger) {
                Ok(Completion::Applied)
            } else {
                Err(StuckReason::AdmissionInconsistent)
            }
        }
        Ok(ApplyOutcome::PendingRecorded) => {
            if matches!(plan.decision, Decision::PendingCausal) {
                Ok(Completion::PendingRecorded)
            } else {
                Err(StuckReason::AdmissionInconsistent)
            }
        }
        Ok(ApplyOutcome::Quarantined) => {
            if matches!(plan.decision, Decision::Quarantine) {
                Ok(Completion::Quarantined)
            } else {
                Err(StuckReason::AdmissionInconsistent)
            }
        }
        Err(ApplyFailure::Unique(UniqueViolationKind::EventAlreadyStored)) => {
            Ok(Completion::AlreadyApplied)
        }
        Err(ApplyFailure::Unique(UniqueViolationKind::EntryIdCollision)) => {
            Err(StuckReason::EntryIdCollision)
        }
        Err(ApplyFailure::Unique(UniqueViolationKind::DuplicateReversal)) => {
            Err(StuckReason::DuplicateReversal)
        }
        Err(ApplyFailure::Unique(UniqueViolationKind::ChainFork)) => {
            Err(StuckReason::AdmissionInconsistent)
        }
        Err(ApplyFailure::Unique(UniqueViolationKind::Other)) => Err(StuckReason::ApplyOther),
        Err(ApplyFailure::RetriesExhausted) => Err(StuckReason::RetriesExhausted),
        Err(ApplyFailure::InvalidEvent(kind)) => Err(StuckReason::ApplyRefused(kind)),
        Err(ApplyFailure::Worker(err)) => Err(StuckReason::Apply(err)),
    }
}

/// Journal rows required for `AdmitLedger`. Empty rows become `NoJournalRows` (keputusan 6,
/// ADR-0084 D5). Non-`AdmitLedger` decisions always pass.
pub fn check_journal_rows(disposition: &Disposition) -> Result<(), StuckReason> {
    if let Disposition::Apply(plan) = disposition {
        if matches!(plan.decision, Decision::AdmitLedger) && plan.rows.is_empty() {
            return Err(StuckReason::NoJournalRows);
        }
    }
    Ok(())
}

/// Batch-fatal errors halt the whole batch. Non-fatal errors halt one device (keputusan 2 = A2).
pub fn is_batch_fatal(error: &WorkerError) -> bool {
    matches!(
        error,
        WorkerError::SessionNotActive
            | WorkerError::SessionTenantMismatch
            | WorkerError::InvalidWorkerId
            | WorkerError::DatabaseUnavailable
            | WorkerError::DatabasePermissionDenied
    )
}
