//! Result types of applying one admitted event (SAD 7.3). Pure: no SQL, no clock.

use crate::error::WorkerError;
use crate::unique::UniqueViolationKind;

/// What `atago.apply_admitted()` reported (SAD 7.3 and 7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// The event joined the ledger and the tenant chain head moved.
    Applied,
    /// The `event_id` was already stored. The chain head did not move (SAD 7.3 item 5).
    AlreadyApplied,
    /// The event waits for its reversal parent (SAD 7.4).
    PendingRecorded,
    /// The event was stored in quarantine (SAD 7.5).
    Quarantined,
}

/// The worker gave `apply_once` an event it must not apply. Nothing was sent to the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidEvent {
    /// `Decision::Reject` is never sealed and never applied (SAD 4.4, 7.3 item 2).
    RejectNotApplicable,
    /// The inbox row belongs to another tenant than the verified transaction.
    TenantMismatch,
    /// `QUARANTINE` needs a reason, and every other decision must have none.
    QuarantineReasonMismatch,
    /// `seal_preimage` returned `None` for a decision that should have a seal.
    SealPreimageUnavailable,
}

/// Why one apply attempt, or the whole retry loop, did not end in an `ApplyOutcome`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyFailure {
    /// A `unique_violation` that the loop must not retry (ADR-0040 item 3, ADR-0041).
    /// TODO(spec): the final result for `EntryIdCollision` is not decided (SAD 14).
    Unique(UniqueViolationKind),
    /// Every chain retry ended in a chain fork (SAD 7.3 item 4).
    RetriesExhausted,
    /// The event itself was refused before any database call.
    InvalidEvent(InvalidEvent),
    /// A port or the database failed.
    Worker(WorkerError),
}

/// Text returned by `apply_admitted()`. An unknown text is `None`: it fails closed.
pub fn parse_outcome(text: &str) -> Option<ApplyOutcome> {
    match text {
        "APPLIED" => Some(ApplyOutcome::Applied),
        "ALREADY_APPLIED" => Some(ApplyOutcome::AlreadyApplied),
        "PENDING_RECORDED" => Some(ApplyOutcome::PendingRecorded),
        "QUARANTINED" => Some(ApplyOutcome::Quarantined),
        _ => None,
    }
}
