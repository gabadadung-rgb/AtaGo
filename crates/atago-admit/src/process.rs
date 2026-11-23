//! Apply one admitted event with the chain retry of SAD 7.3 item 4.
//!
//! Every attempt is a new transaction, so a retry reads the new head, hashes and seals again.
//! Marking the inbox row processed is not done here (it belongs to the event loop, Step 6D).

use postgres::Client;

use crate::apply::{apply_once, AdmittedEvent};
use crate::outcome::{ApplyFailure, ApplyOutcome};
use crate::retry::apply_with_retry;
use crate::session::{begin_worker_tx, WorkerSession};
use crate::signer::SealSigner;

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
