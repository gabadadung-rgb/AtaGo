//! Worker constants (SAD 7.2 and 7.3). The literals are on purpose: they pin the SAD numbers.

use atago_admit::constants::{
    CLAIM_BATCH_LIMIT, CLAIM_STALE_SECS, MAX_CHAIN_RETRIES, POLL_INTERVAL_MS,
};

#[test]
fn claim_batch_is_32_rows() {
    assert_eq!(CLAIM_BATCH_LIMIT, 32);
}

#[test]
fn a_claim_goes_stale_after_two_minutes() {
    assert_eq!(CLAIM_STALE_SECS, 120);
}

#[test]
fn the_chain_retry_budget_is_8() {
    assert_eq!(MAX_CHAIN_RETRIES, 8);
}

// Checked at compile time: breaking either bound stops the build.
const _: () = {
    assert!(POLL_INTERVAL_MS > 0);
    assert!((POLL_INTERVAL_MS as i64) < CLAIM_STALE_SECS * 1000);
};
