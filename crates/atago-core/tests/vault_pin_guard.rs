//! PIN attempt counter (ADR-0054 item 8, SAD section 6). Pure: no I/O, no storage.
//! TODO(spec): the counter must survive an app restart; persistence belongs to the real vault.

use atago_core::constants::MAX_PIN_ATTEMPTS;
use atago_core::error::DomainError;
use atago_core::pin_guard::{PinGuard, PinOutcome};

fn fail_n_times(guard: &mut PinGuard, n: u8) {
    for _ in 0..n {
        guard.record_failure();
    }
}

#[test]
fn the_limit_is_five_consecutive_failures() {
    assert_eq!(MAX_PIN_ATTEMPTS, 5);
}

#[test]
fn failures_one_to_four_are_rejected_with_the_remaining_attempts() {
    let mut guard = PinGuard::new();
    assert_eq!(
        guard.record_failure(),
        PinOutcome::Rejected { remaining: 4 }
    );
    assert_eq!(
        guard.record_failure(),
        PinOutcome::Rejected { remaining: 3 }
    );
    assert_eq!(
        guard.record_failure(),
        PinOutcome::Rejected { remaining: 2 }
    );
    assert_eq!(
        guard.record_failure(),
        PinOutcome::Rejected { remaining: 1 }
    );
}

#[test]
fn the_fifth_consecutive_failure_requires_a_wipe() {
    let mut guard = PinGuard::new();
    fail_n_times(&mut guard, MAX_PIN_ATTEMPTS - 1);
    assert_eq!(guard.record_failure(), PinOutcome::WipeRequired);
}

#[test]
fn a_correct_pin_is_accepted_on_a_fresh_guard() {
    let mut guard = PinGuard::new();
    assert_eq!(guard.record_success(), Ok(()));
}

#[test]
fn a_correct_pin_resets_the_consecutive_count() {
    let mut guard = PinGuard::new();
    fail_n_times(&mut guard, MAX_PIN_ATTEMPTS - 1);
    assert_eq!(guard.record_success(), Ok(()));
    assert_eq!(
        guard.record_failure(),
        PinOutcome::Rejected { remaining: 4 }
    );
    fail_n_times(&mut guard, MAX_PIN_ATTEMPTS - 2);
    assert_eq!(guard.record_failure(), PinOutcome::WipeRequired);
}

#[test]
fn failures_separated_by_a_success_never_reach_the_limit() {
    let mut guard = PinGuard::new();
    for _ in 0..20 {
        fail_n_times(&mut guard, MAX_PIN_ATTEMPTS - 1);
        assert_eq!(guard.record_success(), Ok(()));
    }
}

#[test]
fn after_the_wipe_a_correct_pin_is_refused() {
    let mut guard = PinGuard::new();
    fail_n_times(&mut guard, MAX_PIN_ATTEMPTS);
    assert_eq!(guard.record_success(), Err(DomainError::PinWipeRequired));
}

#[test]
fn after_the_wipe_every_further_failure_still_requires_a_wipe() {
    let mut guard = PinGuard::new();
    fail_n_times(&mut guard, MAX_PIN_ATTEMPTS);
    for _ in 0..1000 {
        assert_eq!(guard.record_failure(), PinOutcome::WipeRequired);
    }
    assert_eq!(guard.record_success(), Err(DomainError::PinWipeRequired));
}

#[test]
fn a_refused_success_does_not_reset_the_wipe_state() {
    let mut guard = PinGuard::new();
    fail_n_times(&mut guard, MAX_PIN_ATTEMPTS);
    let _ = guard.record_success();
    assert_eq!(guard.record_failure(), PinOutcome::WipeRequired);
}

#[test]
fn the_wipe_state_is_reported_by_the_guard() {
    let mut guard = PinGuard::new();
    assert!(!guard.is_wipe_required());
    fail_n_times(&mut guard, MAX_PIN_ATTEMPTS - 1);
    assert!(!guard.is_wipe_required());
    guard.record_failure();
    assert!(guard.is_wipe_required());
}
