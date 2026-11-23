//! Chain retry loop (SAD 7.3 item 4, CLAUDE.md 5.4). Pure: the caller supplies one attempt.

use crate::outcome::{ApplyFailure, ApplyOutcome};
use crate::unique::{retry_allowed, UniqueViolationKind};

/// Runs `attempt` until it succeeds or fails for a reason that is not a retryable chain fork.
///
/// `attempt` gets the number of retries already made (0 on the first call). Only a
/// `unique_violation` on the chain position is retried, at most `MAX_CHAIN_RETRIES` times after
/// the first attempt. Any other failure, including every other unique violation, returns at once.
/// Each retry is the caller's duty to make from a fresh transaction: read the new head, hash and
/// seal again.
pub fn apply_with_retry<F>(mut attempt: F) -> Result<ApplyOutcome, ApplyFailure>
where
    F: FnMut(u8) -> Result<ApplyOutcome, ApplyFailure>,
{
    let mut retries_done: u8 = 0;
    loop {
        match attempt(retries_done) {
            Ok(outcome) => return Ok(outcome),
            Err(ApplyFailure::Unique(kind)) => {
                if retry_allowed(kind, retries_done) {
                    retries_done = retries_done.saturating_add(1);
                } else if kind == UniqueViolationKind::ChainFork {
                    return Err(ApplyFailure::RetriesExhausted);
                } else {
                    return Err(ApplyFailure::Unique(kind));
                }
            }
            Err(other) => return Err(other),
        }
    }
}
