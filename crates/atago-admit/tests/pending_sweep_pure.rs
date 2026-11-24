//! Pure tests for the orphan-pending sweep schedule (ADR-0087): retry cooldown and constants.
//! No database.

use atago_admit::constants::{CLAIM_BATCH_LIMIT, SWEEP_LIMIT, SWEEP_RETRY_AFTER_MICROS};
use atago_admit::pending_sweep::sweep_due;

const NOW: i64 = 1_700_000_000_000_000;

#[test]
fn retry_cooldown_is_two_minutes_in_microseconds() {
    assert_eq!(SWEEP_RETRY_AFTER_MICROS, 2 * 60 * 1_000_000);
}

#[test]
fn sweep_limit_equals_the_claim_batch_limit() {
    assert_eq!(SWEEP_LIMIT as i128, CLAIM_BATCH_LIMIT as i128);
}

#[test]
fn a_pending_never_attempted_is_due() {
    assert!(sweep_due(None, NOW));
}

#[test]
fn a_pending_attempted_exactly_one_cooldown_ago_is_due() {
    assert!(sweep_due(Some(NOW - SWEEP_RETRY_AFTER_MICROS), NOW));
}

#[test]
fn a_pending_attempted_one_microsecond_short_of_the_cooldown_is_not_due() {
    assert!(!sweep_due(Some(NOW - SWEEP_RETRY_AFTER_MICROS + 1), NOW));
}

#[test]
fn a_pending_attempted_just_now_is_not_due() {
    assert!(!sweep_due(Some(NOW), NOW));
}

#[test]
fn a_pending_attempted_long_ago_is_due() {
    assert!(sweep_due(Some(0), NOW));
}

#[test]
fn a_clock_that_went_backwards_is_not_due() {
    assert!(!sweep_due(Some(NOW + 1), NOW));
}

#[test]
fn an_overflowing_difference_is_not_due() {
    assert!(!sweep_due(Some(i64::MIN), i64::MAX));
}
