//! Pure tests for `completion_from_apply`, `check_journal_rows`, and `is_batch_fatal`
//! (Step 6D-3, ADR-0085). No database.

use atago_admit::apply::QuarantineReason;
use atago_admit::apply_plan::{ApplyPlan, Disposition};
use atago_admit::error::WorkerError;
use atago_admit::inbox::MarkOutcome;
use atago_admit::outcome::{ApplyFailure, ApplyOutcome, InvalidEvent};
use atago_admit::process_event::{
    check_journal_rows, completion_from_apply, is_batch_fatal, Completion, EventResult, StuckReason,
};
use atago_admit::unique::UniqueViolationKind;
use atago_core::decision::{Decision, RejectCode};
use atago_core::ids::{EventId, Hash32};
use atago_core::journal_rows::{JournalRow, JournalSide};

const ENTRY_A: [u8; 16] = [0xE1; 16];
const ENTRY_B: [u8; 16] = [0xE2; 16];
const PARENT: [u8; 16] = [0x07; 16];

fn one_row() -> JournalRow {
    JournalRow {
        entry_id: ENTRY_A,
        account_code: "CASH".to_owned(),
        side: JournalSide::Debit,
        amount_minor: 100,
    }
}

fn two_rows() -> Vec<JournalRow> {
    vec![
        JournalRow {
            entry_id: ENTRY_A,
            account_code: "CASH".to_owned(),
            side: JournalSide::Debit,
            amount_minor: 100,
        },
        JournalRow {
            entry_id: ENTRY_B,
            account_code: "SALES".to_owned(),
            side: JournalSide::Credit,
            amount_minor: 100,
        },
    ]
}

fn plan(decision: Decision, rows: Vec<JournalRow>) -> ApplyPlan {
    ApplyPlan {
        decision,
        new_device_head: Some(Hash32::from_bytes([0x55; 32])),
        reversal_of: if matches!(decision, Decision::PendingCausal) {
            Some(EventId::from_bytes(PARENT))
        } else {
            None
        },
        quarantine_reason: if matches!(decision, Decision::Quarantine) {
            Some(QuarantineReason::RevokedOrStaleDevice)
        } else {
            None
        },
        rows,
    }
}

fn apply_disposition(decision: Decision) -> Disposition {
    let rows = match decision {
        Decision::AdmitLedger => two_rows(),
        _ => Vec::new(),
    };
    Disposition::Apply(plan(decision, rows))
}

fn one_row_disposition() -> Disposition {
    Disposition::Apply(plan(Decision::AdmitLedger, vec![one_row()]))
}

fn empty_ledger_disposition() -> Disposition {
    Disposition::Apply(plan(Decision::AdmitLedger, Vec::new()))
}

// ---------- completion_from_apply: a Reject disposition never reaches apply ----------

#[test]
fn a_reject_disposition_can_never_reach_apply() {
    for outcome in [
        Ok(ApplyOutcome::Applied),
        Ok(ApplyOutcome::AlreadyApplied),
        Ok(ApplyOutcome::PendingRecorded),
        Ok(ApplyOutcome::Quarantined),
    ] {
        assert_eq!(
            completion_from_apply(&Disposition::Reject(RejectCode::Malformed), outcome),
            Err(StuckReason::AdmissionInconsistent)
        );
    }
}

// ---------- completion_from_apply: matching outcomes ----------

#[test]
fn applied_ledger_gives_applied() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::AdmitLedger),
            Ok(ApplyOutcome::Applied)
        ),
        Ok(Completion::Applied)
    );
}

#[test]
fn pending_causal_gives_pending_recorded() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::PendingCausal),
            Ok(ApplyOutcome::PendingRecorded)
        ),
        Ok(Completion::PendingRecorded)
    );
}

#[test]
fn quarantine_gives_quarantined() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::Quarantine),
            Ok(ApplyOutcome::Quarantined)
        ),
        Ok(Completion::Quarantined)
    );
}

// ---------- AlreadyApplied short-circuit (SAD 7.3 item 5) ----------

#[test]
fn already_applied_short_circuits_for_every_decision() {
    for decision in [
        Decision::AdmitLedger,
        Decision::PendingCausal,
        Decision::Quarantine,
    ] {
        assert_eq!(
            completion_from_apply(
                &apply_disposition(decision),
                Ok(ApplyOutcome::AlreadyApplied)
            ),
            Ok(Completion::AlreadyApplied),
            "{decision:?}"
        );
    }
}

#[test]
fn event_already_stored_becomes_already_applied() {
    for decision in [
        Decision::AdmitLedger,
        Decision::PendingCausal,
        Decision::Quarantine,
    ] {
        assert_eq!(
            completion_from_apply(
                &apply_disposition(decision),
                Err(ApplyFailure::Unique(
                    UniqueViolationKind::EventAlreadyStored
                ))
            ),
            Ok(Completion::AlreadyApplied),
            "{decision:?}"
        );
    }
}

// ---------- outcome/disposition mismatch ----------

#[test]
fn applied_on_a_pending_plan_is_inconsistent() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::PendingCausal),
            Ok(ApplyOutcome::Applied)
        ),
        Err(StuckReason::AdmissionInconsistent)
    );
}

#[test]
fn pending_on_a_ledger_plan_is_inconsistent() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::AdmitLedger),
            Ok(ApplyOutcome::PendingRecorded)
        ),
        Err(StuckReason::AdmissionInconsistent)
    );
}

#[test]
fn quarantined_on_a_ledger_plan_is_inconsistent() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::AdmitLedger),
            Ok(ApplyOutcome::Quarantined)
        ),
        Err(StuckReason::AdmissionInconsistent)
    );
}

// ---------- failures ----------

#[test]
fn entry_id_collision_becomes_stuck() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::AdmitLedger),
            Err(ApplyFailure::Unique(UniqueViolationKind::EntryIdCollision))
        ),
        Err(StuckReason::EntryIdCollision)
    );
}

#[test]
fn duplicate_reversal_reaching_completion_is_inconsistent() {
    // ADR-0078: finish_apply and reprocess_one retry DuplicateReversal as
    // QUARANTINE with reason DUPLICATE_REVERSAL before completion_from_apply
    // is ever reached. If the retry itself failed, we fall here, and the
    // result is AdmissionInconsistent, not a dedicated StuckReason.
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::AdmitLedger),
            Err(ApplyFailure::Unique(UniqueViolationKind::DuplicateReversal))
        ),
        Err(StuckReason::AdmissionInconsistent)
    );
}

#[test]
fn chain_fork_after_retries_is_inconsistent() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::AdmitLedger),
            Err(ApplyFailure::Unique(UniqueViolationKind::ChainFork))
        ),
        Err(StuckReason::AdmissionInconsistent)
    );
}

#[test]
fn other_unique_violation_becomes_apply_other() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::AdmitLedger),
            Err(ApplyFailure::Unique(UniqueViolationKind::Other))
        ),
        Err(StuckReason::ApplyOther)
    );
}

#[test]
fn retries_exhausted_becomes_stuck() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::AdmitLedger),
            Err(ApplyFailure::RetriesExhausted)
        ),
        Err(StuckReason::RetriesExhausted)
    );
}

#[test]
fn invalid_event_keeps_its_kind() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::AdmitLedger),
            Err(ApplyFailure::InvalidEvent(InvalidEvent::TenantMismatch))
        ),
        Err(StuckReason::ApplyRefused(InvalidEvent::TenantMismatch))
    );
}

#[test]
fn worker_error_becomes_apply() {
    assert_eq!(
        completion_from_apply(
            &apply_disposition(Decision::AdmitLedger),
            Err(ApplyFailure::Worker(WorkerError::SealSignerUnavailable))
        ),
        Err(StuckReason::Apply(WorkerError::SealSignerUnavailable))
    );
}

// ---------- check_journal_rows ----------

#[test]
fn admit_ledger_without_rows_is_no_journal_rows() {
    assert_eq!(
        check_journal_rows(&empty_ledger_disposition()),
        Err(StuckReason::NoJournalRows)
    );
}

#[test]
fn admit_ledger_with_one_row_passes_this_function() {
    // SAD 5.3 requires two balanced rows; a 1-row result is inconsistent,
    // but check_journal_rows only checks emptiness. The database refuses < 2.
    assert_eq!(check_journal_rows(&one_row_disposition()), Ok(()));
}

#[test]
fn admit_ledger_with_two_rows_passes() {
    assert_eq!(
        check_journal_rows(&apply_disposition(Decision::AdmitLedger)),
        Ok(())
    );
}

#[test]
fn pending_causal_passes_without_rows() {
    assert_eq!(
        check_journal_rows(&apply_disposition(Decision::PendingCausal)),
        Ok(())
    );
}

#[test]
fn quarantine_passes_without_rows() {
    assert_eq!(
        check_journal_rows(&apply_disposition(Decision::Quarantine)),
        Ok(())
    );
}

#[test]
fn a_reject_disposition_passes_check_journal_rows() {
    assert_eq!(
        check_journal_rows(&Disposition::Reject(RejectCode::Malformed)),
        Ok(())
    );
}

// ---------- is_batch_fatal ----------

#[test]
fn session_and_connection_errors_are_batch_fatal() {
    let fatal = [
        WorkerError::SessionNotActive,
        WorkerError::SessionTenantMismatch,
        WorkerError::InvalidWorkerId,
        WorkerError::DatabaseUnavailable,
        WorkerError::DatabasePermissionDenied,
    ];
    for error in &fatal {
        assert!(is_batch_fatal(error), "{error:?}");
    }
}

#[test]
fn per_event_errors_are_not_batch_fatal() {
    let per_event = [
        WorkerError::OwnerKeyUnavailable,
        WorkerError::SealSignerUnavailable,
        WorkerError::InvalidDatabaseValue,
        WorkerError::AdmissionInconsistent,
        WorkerError::DatabaseOther {
            sqlstate: "23505".to_owned(),
        },
    ];
    for error in &per_event {
        assert!(!is_batch_fatal(error), "{error:?}");
    }
}

// ---------- EventResult variants are distinct ----------

#[test]
fn event_result_variants_are_distinct() {
    let done = EventResult::Done {
        completion: Completion::Applied,
        mark: MarkOutcome::Marked,
        replayed_pending: Vec::new(),
        reprocess_error: None,
    };
    let stuck = EventResult::Stuck(StuckReason::NoJournalRows);
    let skipped = EventResult::SkippedDeviceHalted;
    assert_ne!(done, stuck);
    assert_ne!(done, skipped);
    assert_ne!(stuck, skipped);
}
