//! admit() check #9, clock drift (SAD section 5 row 9, section 9, ADR-0008, ADR-0018).
//! Drift is measured both ways and the limit is inclusive: exactly 15 minutes passes,
//! 15 minutes + 1 microsecond is CLOCK_DRIFT. A negative occurred_at is CLOCK_DRIFT whatever
//! clock_now is (ADR-0018). Every rejection is paired with an accepted control, so an
//! always-reject or always-accept stub fails. Expected values are literals or come from an
//! independent i128 reference, never from the constant under test.

use atago_core::clock_drift_check::check_clock_drift;
use atago_core::constants::MAX_CLOCK_DRIFT_MICROS;
use atago_core::decision::RejectCode;

/// A realistic clock: 2026-11-01T00:00:00Z in Unix microseconds (Vektor Emas 001).
const NOW: i64 = 1_793_491_200_000_000;
/// 15 minutes in microseconds, written independently of the production constant.
const LIMIT: i64 = 900_000_000;
/// 16 minutes in microseconds (SAD section 9: clock moved forward 16 minutes).
const SIXTEEN_MINUTES: i64 = 960_000_000;
/// Fixed seed so the sweep is deterministic (same rule as atago-sim).
const SWEEP_SEED: u64 = 0x00A7_A601_D009;
const SWEEP_ITERATIONS: u64 = 30_000;

const OK: Result<(), RejectCode> = Ok(());
const DRIFT: Result<(), RejectCode> = Err(RejectCode::ClockDrift);

/// (name, occurred_at, clock_now, expected)
const CASES: &[(&str, i64, i64, Result<(), RejectCode>)] = &[
    ("equal clocks", NOW, NOW, OK),
    ("one microsecond ahead", NOW + 1, NOW, OK),
    ("one microsecond behind", NOW - 1, NOW, OK),
    ("exactly 15 minutes ahead", NOW + LIMIT, NOW, OK),
    ("exactly 15 minutes behind", NOW - LIMIT, NOW, OK),
    ("15 minutes + 1us ahead", NOW + LIMIT + 1, NOW, DRIFT),
    ("15 minutes + 1us behind", NOW - LIMIT - 1, NOW, DRIFT),
    ("16 minutes ahead", NOW + SIXTEEN_MINUTES, NOW, DRIFT),
    ("16 minutes behind", NOW - SIXTEEN_MINUTES, NOW, DRIFT),
    ("negative occurred_at", -1, NOW, DRIFT),
    ("zero occurred_at", 0, NOW, DRIFT),
    ("zero occurred_at, clock at zero", 0, 0, OK),
    ("negative occurred_at, clock at zero", -1, 0, DRIFT),
    ("negative occurred_at, clock also negative", -1, -2, DRIFT),
    ("i64::MIN occurred_at", i64::MIN, NOW, DRIFT),
    ("i64::MAX occurred_at", i64::MAX, NOW, DRIFT),
    ("opposite extremes, device ahead", i64::MAX, i64::MIN, DRIFT),
    (
        "opposite extremes, device behind",
        i64::MIN,
        i64::MAX,
        DRIFT,
    ),
    ("both i64::MAX", i64::MAX, i64::MAX, OK),
    ("both i64::MIN, negative rule", i64::MIN, i64::MIN, DRIFT),
];

/// Independent reference: i128 arithmetic, no abs_diff, no shared constant.
fn reference(occurred_at: i64, clock_now: i64) -> Result<(), RejectCode> {
    let drift = (i128::from(occurred_at) - i128::from(clock_now)).abs();
    if occurred_at < 0 || drift > i128::from(LIMIT) {
        DRIFT
    } else {
        OK
    }
}

/// SplitMix64, deterministic.
fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn every_boundary_and_extreme_case_gives_the_sad_result() {
    for (name, occurred_at, clock_now, expected) in CASES {
        assert_eq!(
            check_clock_drift(*occurred_at, *clock_now),
            *expected,
            "case: {name}"
        );
    }
}

#[test]
fn table_expectations_agree_with_the_independent_reference() {
    for (name, occurred_at, clock_now, expected) in CASES {
        assert_eq!(
            reference(*occurred_at, *clock_now),
            *expected,
            "reference disagrees with table: {name}"
        );
    }
}

#[test]
fn the_check_is_symmetric_when_both_times_are_non_negative() {
    for (name, a, b, _) in CASES {
        if *a >= 0 && *b >= 0 {
            assert_eq!(
                check_clock_drift(*a, *b),
                check_clock_drift(*b, *a),
                "case: {name}"
            );
        }
    }
}

#[test]
fn the_negative_rule_looks_only_at_occurred_at() {
    assert_eq!(check_clock_drift(-1, 0), DRIFT);
    assert_eq!(check_clock_drift(0, -1), OK);
}

#[test]
fn microsecond_sweep_around_the_limit_in_both_directions() {
    for offset in -5_i64..=5 {
        let expected = if offset > 0 { DRIFT } else { OK };
        assert_eq!(
            check_clock_drift(NOW + LIMIT + offset, NOW),
            expected,
            "ahead, offset {offset}"
        );
        assert_eq!(
            check_clock_drift(NOW - LIMIT - offset, NOW),
            expected,
            "behind, offset {offset}"
        );
    }
}

#[test]
fn deterministic_sweep_matches_the_independent_reference() {
    let mut state = SWEEP_SEED;
    for i in 0..SWEEP_ITERATIONS {
        let (occurred_at, clock_now) = match i % 3 {
            0 => (next_u64(&mut state) as i64, next_u64(&mut state) as i64),
            1 => {
                let now = NOW + (next_u64(&mut state) % 4_000_000_000) as i64;
                let delta = (next_u64(&mut state) % (4 * LIMIT as u64 + 1)) as i64 - 2 * LIMIT;
                (now + delta, now)
            }
            _ => {
                let now = (next_u64(&mut state) % (4 * LIMIT as u64 + 1)) as i64 - 2 * LIMIT;
                let delta = (next_u64(&mut state) % (4 * LIMIT as u64 + 1)) as i64 - 2 * LIMIT;
                (now + delta, now)
            }
        };
        assert_eq!(
            check_clock_drift(occurred_at, clock_now),
            reference(occurred_at, clock_now),
            "iteration {i}: occurred_at {occurred_at}, clock_now {clock_now}"
        );
    }
}

#[test]
fn the_table_contains_both_accepted_and_rejected_cases() {
    let accepted = CASES.iter().filter(|case| case.3 == OK).count();
    let rejected = CASES.iter().filter(|case| case.3 == DRIFT).count();
    assert!(accepted > 0);
    assert!(rejected > 0);
}

#[test]
fn the_limit_constant_is_fifteen_minutes_in_microseconds() {
    assert_eq!(MAX_CLOCK_DRIFT_MICROS, 900_000_000_u64);
}
