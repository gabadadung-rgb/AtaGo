//! Deterministic end-to-end simulation suite for `H4` (`RFC vault-recovery-v1` §10).
//!
//! Named `scenario_h4_vault_recovery` following `scenario_h1_pin_v2`.

#![forbid(unsafe_code)]

mod harness;
mod recovery_flows;
mod sync_overdue_flows;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn h4_s1_reset_pin_and_continue_preserves_cashier_and_events() -> TestResult {
    recovery_flows::scenario_1_reset_pin_and_continue()
}

#[test]
fn h4_s2_wipe_after_ten_drain_staged_to_re_enroll_required() -> TestResult {
    recovery_flows::scenario_2_wipe_after_ten_staged_drain()
}

#[test]
fn h4_s3_os_keystore_reset_enters_drain_without_device_secret() -> TestResult {
    recovery_flows::scenario_3_os_keystore_reset()
}

#[test]
fn h4_s4_sync_overdue_thresholds_clock_rollback_and_non_blocking_sale() -> TestResult {
    sync_overdue_flows::scenario_4_sync_overdue_and_non_blocking_sale()
}

#[test]
fn h4_s5_high_value_rejects_recovery_and_uses_pin_wipe_at_five() -> TestResult {
    recovery_flows::scenario_5_high_value_no_recovery_wipe_five()
}

#[test]
fn h4_simulation_is_bit_identical_across_two_runs() -> TestResult {
    let run_a = recovery_flows::run_deterministic_h4_digest(0x4834_2026)?;
    let run_b = recovery_flows::run_deterministic_h4_digest(0x4834_2026)?;
    assert_eq!(run_a, run_b);
    Ok(())
}
