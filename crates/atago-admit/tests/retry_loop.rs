//! Chain retry loop (Step 6C-1; SAD 7.3 item 4; ADR-0040 item 3). Scenario 10 at logic level.

use atago_admit::constants::MAX_CHAIN_RETRIES;
use atago_admit::error::WorkerError;
use atago_admit::outcome::{ApplyFailure, ApplyOutcome};
use atago_admit::retry::apply_with_retry;
use atago_admit::unique::UniqueViolationKind;

fn run(
    script: &[Result<ApplyOutcome, ApplyFailure>],
) -> (Result<ApplyOutcome, ApplyFailure>, Vec<u8>) {
    let mut seen = Vec::new();
    let mut next = script.iter();
    let result = apply_with_retry(|retries_done| {
        seen.push(retries_done);
        next.next()
            .cloned()
            .unwrap_or(Err(ApplyFailure::RetriesExhausted))
    });
    (result, seen)
}

fn fork() -> Result<ApplyOutcome, ApplyFailure> {
    Err(ApplyFailure::Unique(UniqueViolationKind::ChainFork))
}

#[test]
fn first_success_makes_one_attempt() {
    let (result, seen) = run(&[Ok(ApplyOutcome::Applied)]);
    assert_eq!(result, Ok(ApplyOutcome::Applied));
    assert_eq!(seen, vec![0]);
}

#[test]
fn chain_fork_is_retried_and_counts_retries() {
    let (result, seen) = run(&[fork(), fork(), Ok(ApplyOutcome::Applied)]);
    assert_eq!(result, Ok(ApplyOutcome::Applied));
    assert_eq!(seen, vec![0, 1, 2]);
}

#[test]
fn eight_retries_are_allowed_and_the_ninth_failure_stops() {
    let script: Vec<_> = (0..=MAX_CHAIN_RETRIES).map(|_| fork()).collect();
    let (result, seen) = run(&script);
    assert_eq!(result, Err(ApplyFailure::RetriesExhausted));
    assert_eq!(seen.len(), usize::from(MAX_CHAIN_RETRIES) + 1);
}

#[test]
fn success_on_the_last_allowed_retry_is_accepted() {
    let mut script: Vec<_> = (0..MAX_CHAIN_RETRIES).map(|_| fork()).collect();
    script.push(Ok(ApplyOutcome::Applied));
    let (result, seen) = run(&script);
    assert_eq!(result, Ok(ApplyOutcome::Applied));
    assert_eq!(seen.len(), usize::from(MAX_CHAIN_RETRIES) + 1);
}

#[test]
fn other_unique_violations_never_retry() {
    for kind in [
        UniqueViolationKind::EntryIdCollision,
        UniqueViolationKind::DuplicateReversal,
        UniqueViolationKind::EventAlreadyStored,
        UniqueViolationKind::Other,
    ] {
        let (result, seen) = run(&[Err(ApplyFailure::Unique(kind)), Ok(ApplyOutcome::Applied)]);
        assert_eq!(result, Err(ApplyFailure::Unique(kind)));
        assert_eq!(seen, vec![0], "{kind:?} must not start a chain retry");
    }
}

#[test]
fn worker_failure_never_retries() {
    let failure = ApplyFailure::Worker(WorkerError::SealSignerUnavailable);
    let (result, seen) = run(&[Err(failure.clone()), Ok(ApplyOutcome::Applied)]);
    assert_eq!(result, Err(failure));
    assert_eq!(seen, vec![0]);
}

#[test]
fn already_applied_is_a_success_without_retry() {
    let (result, seen) = run(&[Ok(ApplyOutcome::AlreadyApplied)]);
    assert_eq!(result, Ok(ApplyOutcome::AlreadyApplied));
    assert_eq!(seen, vec![0]);
}
