//! Deterministic end-to-end simulation suite for `H5` (`RFC party-pii-sidechannel-v1`).
//!
//! Named `scenario_h5_pii_sidechannel` following `scenario_h4_vault_recovery`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

mod drain_and_ledger_flows;
mod harness;
mod lan_and_erase_flows;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn h5_s1_offline_lan_lww_convergence_and_compression_rejection() -> TestResult {
    lan_and_erase_flows::scenario_1_offline_lan_lww_convergence()
}

#[test]
fn h5_s2_erase_key_rotation_historical_tombstone_and_anti_resurrection() -> TestResult {
    lan_and_erase_flows::scenario_2_erase_key_rotation_anti_resurrection()
}

#[test]
fn h5_s3_recovery_drain_upload_only_and_failure_isolation() -> TestResult {
    drain_and_ledger_flows::scenario_3_recovery_drain_upload_only()
}

#[test]
fn h5_s4_ledger_zero_pii_and_redacted_debug() -> TestResult {
    drain_and_ledger_flows::scenario_4_ledger_zero_pii_and_redacted_debug()
}

#[test]
fn h5_simulation_is_bit_identical_across_two_runs() -> TestResult {
    let run_a = drain_and_ledger_flows::run_deterministic_h5_digest(0x4835_2026)?;
    let run_b = drain_and_ledger_flows::run_deterministic_h5_digest(0x4835_2026)?;
    assert_eq!(run_a, run_b);
    Ok(())
}
