//! Pure tests for the sweep cutoff (ADR-0087): the SQL filter `last_attempt_at_us <= cutoff`
//! must agree with `sweep_due` on every value the database can actually hold (>= 0, because
//! `note_pending_attempt` refuses negative times). No database.

use atago_admit::constants::SWEEP_RETRY_AFTER_MICROS;
use atago_admit::pending_sweep::{sweep_cutoff, sweep_due};

const NOW: i64 = 1_700_000_000_000_000;

#[test]
fn the_cutoff_is_now_minus_one_cooldown() {
    assert_eq!(sweep_cutoff(NOW), Some(NOW - SWEEP_RETRY_AFTER_MICROS));
}

#[test]
fn a_cutoff_that_would_overflow_is_none() {
    assert_eq!(sweep_cutoff(i64::MIN), None);
}

#[test]
fn the_cutoff_filter_agrees_with_sweep_due_for_storable_marks() {
    let cool = SWEEP_RETRY_AFTER_MICROS;
    let marks = [
        0,
        1,
        NOW - cool - 1,
        NOW - cool,
        NOW - cool + 1,
        NOW,
        NOW + 1,
        i64::MAX,
    ];
    let clocks = [NOW, 0, cool - 1, cool, i64::MAX];
    for &now in &clocks {
        for &last in &marks {
            let by_cutoff = matches!(sweep_cutoff(now), Some(c) if last <= c);
            assert_eq!(
                sweep_due(Some(last), now),
                by_cutoff,
                "mark {last} at clock {now}"
            );
        }
    }
}
