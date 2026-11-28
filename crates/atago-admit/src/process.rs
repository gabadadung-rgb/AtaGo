//! Apply one admitted event with the chain retry of SAD 7.3 item 4.
//!
//! Every attempt is a new transaction, so a retry reads the new head, hashes and seals again.
//! Marking the inbox row processed is not done here (it belongs to the event loop, Step 6D).

use postgres::Client;

use crate::apply::{apply_once, AdmittedEvent, QuarantineReason};
use crate::apply_plan::{plan_as_quarantine, ApplyPlan, Disposition};
use crate::inbox::InboxRow;
use crate::outcome::{ApplyFailure, ApplyOutcome};
use crate::process_event::StuckReason;
use crate::retry::apply_with_retry;
use crate::session::{begin_worker_tx, WorkerSession};
use crate::signer::SealSigner;
use crate::unique::UniqueViolationKind;

fn attempt_in_new_tx(
    client: &mut Client,
    session: &WorkerSession,
    event: &AdmittedEvent<'_>,
    signer: &dyn SealSigner,
) -> Result<ApplyOutcome, ApplyFailure> {
    let mut tx = begin_worker_tx(client, session).map_err(ApplyFailure::Worker)?;
    match apply_once(&mut tx, event, signer) {
        Ok(outcome) => {
            tx.commit().map_err(ApplyFailure::Worker)?;
            Ok(outcome)
        }
        Err(failure) => {
            // A failed rollback means the connection is not trustworthy: report it instead of
            // the original failure, so the caller does not retry on a broken session.
            tx.rollback().map_err(ApplyFailure::Worker)?;
            Err(failure)
        }
    }
}

/// Applies `event`, retrying only on a chain fork, at most `MAX_CHAIN_RETRIES` times.
pub fn apply_event_with_retry(
    client: &mut Client,
    session: &WorkerSession,
    event: &AdmittedEvent<'_>,
    signer: &dyn SealSigner,
) -> Result<ApplyOutcome, ApplyFailure> {
    apply_with_retry(|_retries_done| attempt_in_new_tx(client, session, event, signer))
}

/// The plan that was finally applied, and what applying it returned.
pub type FallbackOutcome = (Disposition, Result<ApplyOutcome, ApplyFailure>);

fn fallback_quarantine_reason(
    first: &Result<ApplyOutcome, ApplyFailure>,
) -> Option<QuarantineReason> {
    match first {
        Err(ApplyFailure::Unique(UniqueViolationKind::DuplicateReversal)) => {
            Some(QuarantineReason::DuplicateReversal)
        }
        Err(ApplyFailure::Unique(UniqueViolationKind::EntryIdCollision)) => {
            Some(QuarantineReason::EntryIdCollision)
        }
        _ => None,
    }
}

/// Applies `plan`; a second reversal of one parent (`DUPLICATE_REVERSAL`, ADR-0041) or an
/// `entry_id` collision across events (`ENTRY_ID_COLLISION`, ADR-0114) is retried once as
/// QUARANTINE. Neither enters the chain-fork retry loop. Shared by the normal path and
/// pending-causal reprocessing so the rule lives in one place.
pub fn apply_with_duplicate_reversal_fallback(
    client: &mut Client,
    session: &WorkerSession,
    inbox: &InboxRow,
    plan: &ApplyPlan,
    signer: &dyn SealSigner,
) -> Result<FallbackOutcome, StuckReason> {
    let first = apply_event_with_retry(client, session, &plan.as_admitted(inbox), signer);
    let Some(reason) = fallback_quarantine_reason(&first) else {
        return Ok((Disposition::Apply(plan.clone()), first));
    };
    let quarantine =
        plan_as_quarantine(plan, reason).map_err(|_| StuckReason::AdmissionInconsistent)?;
    let retried = apply_event_with_retry(client, session, &quarantine.as_admitted(inbox), signer);
    Ok((Disposition::Apply(quarantine), retried))
}
