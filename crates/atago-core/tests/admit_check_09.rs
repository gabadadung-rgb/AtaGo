//! admit() check #9, asymmetric clock drift (SAD section 5 row 9, section 9; ADR-0018, ADR-0111).
//! Negative `occurred_at` or `occurred_at > clock_now + 15m` is `RejectCode::ClockDrift`.
//! Non-negative past events never return `ClockDrift` here; they are evaluated by `check_time_policy`.

use atago_core::clock_drift_check::check_clock_drift;
use atago_core::constants::MAX_CLOCK_DRIFT_MICROS;
use atago_core::decision::RejectCode;

const NOW: i64 = 1_793_491_200_000_000;
const LIMIT: i64 = 900_000_000;
const SIXTEEN_MINUTES: i64 = 960_000_000;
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
    (
        "15 minutes + 1us behind (past allowed in #9)",
        NOW - LIMIT - 1,
        NOW,
        OK,
    ),
    ("16 minutes ahead", NOW + SIXTEEN_MINUTES, NOW, DRIFT),
    (
        "16 minutes behind (past allowed in #9)",
        NOW - SIXTEEN_MINUTES,
        NOW,
        OK,
    ),
    ("negative occurred_at", -1, NOW, DRIFT),
    ("zero occurred_at (past allowed in #9)", 0, NOW, OK),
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

fn reference(occurred_at: i64, clock_now: i64) -> Result<(), RejectCode> {
    let future_excess = occurred_at > clock_now
        && (i128::from(occurred_at) - i128::from(clock_now)) > i128::from(LIMIT);
    if occurred_at < 0 || future_excess {
        DRIFT
    } else {
        OK
    }
}

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn every_boundary_and_extreme_case_gives_the_asymmetric_result() {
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
fn the_negative_rule_looks_only_at_occurred_at() {
    assert_eq!(check_clock_drift(-1, 0), DRIFT);
    assert_eq!(check_clock_drift(0, -1), OK);
}

#[test]
fn microsecond_sweep_around_the_limit_is_asymmetric() {
    for offset in -5_i64..=5 {
        let ahead_expected = if offset > 0 { DRIFT } else { OK };
        assert_eq!(
            check_clock_drift(NOW + LIMIT + offset, NOW),
            ahead_expected,
            "ahead, offset {offset}"
        );
        assert_eq!(
            check_clock_drift(NOW - LIMIT - offset, NOW),
            OK,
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
