//! Integration tests locking all 17 SAD §9 scenarios, ADR-0111/0112/0114 extensions,
//! and bit-identical determinism across identical seeds.

use atago_sim::error::SimError;
use atago_sim::scenarios::{
    run_seeded_workload, scenario_01_valid_admit, scenario_02_tampered_payload,
    scenario_03_forbidden_capability_owner_claim, scenario_04_step_up_void_requires_approver,
    scenario_05_clock_drift_boundary, scenario_06_unbalanced_and_zero_amount,
    scenario_07_reversal_before_parent_pending_then_admitted,
    scenario_08_revoked_valid_crypto_quarantines, scenario_09_revoked_broken_crypto_rejects,
    scenario_10_chain_contention_no_fork, scenario_11_replay_already_applied,
    scenario_12_raw_ledger_insert_denied, scenario_13_bad_seal_rejected_zero_rows,
    scenario_14_cashier_cost_isolation, scenario_15_idle_five_minutes_locks_and_purges,
    scenario_16_two_workers_single_chain, scenario_17_clock_jump_16m_head_unchanged,
    scenario_18_adr0111_offline_rollback_and_release,
    scenario_19_adr0114_entry_collision_and_no_journal_rows,
    scenario_20_offline_multi_device_stale_and_recovery,
    scenario_21_adr0117_actor_status_and_cert_revocation,
    scenario_22_adr0135_catalog_lww_and_cost_isolation,
    scenario_23_adr0135_general_reversal_and_quarantine_dismiss,
    scenario_24_adr0135_revoked_device_quarantine_release_and_ttl,
};
use atago_sim::scenarios_12b2::scenario_25_fase12b2_shift_treasury_and_daily_close;
use atago_sim::scenarios_3f::{
    run_3f_scenario_digest, scenario_26_fase12b3f_customer_credit_and_ar_ap,
};
use atago_sim::scenarios_3h::{
    run_3h_scenario_digest, scenario_27_fase12b3h_returnable_containers,
};
use atago_sim::scenarios_3i::{
    run_3i_scenario_digest, scenario_29_fase12b3i_end_to_end_multi_flow,
};
use atago_sim::scenarios_v6::{
    run_v6_scenario_digest, scenario_28_fase12b3_v6_mmr_and_daily_rollups,
};

#[test]
fn sad_section9_all_scenarios_pass() -> Result<(), SimError> {
    scenario_01_valid_admit()?;
    scenario_02_tampered_payload()?;
    scenario_03_forbidden_capability_owner_claim()?;
    scenario_04_step_up_void_requires_approver()?;
    scenario_05_clock_drift_boundary()?;
    scenario_06_unbalanced_and_zero_amount()?;
    scenario_07_reversal_before_parent_pending_then_admitted()?;
    scenario_08_revoked_valid_crypto_quarantines()?;
    scenario_09_revoked_broken_crypto_rejects()?;
    scenario_10_chain_contention_no_fork()?;
    scenario_11_replay_already_applied()?;
    scenario_12_raw_ledger_insert_denied()?;
    scenario_13_bad_seal_rejected_zero_rows()?;
    scenario_14_cashier_cost_isolation()?;
    scenario_15_idle_five_minutes_locks_and_purges()?;
    scenario_16_two_workers_single_chain()?;
    scenario_17_clock_jump_16m_head_unchanged()?;
    scenario_18_adr0111_offline_rollback_and_release()?;
    scenario_19_adr0114_entry_collision_and_no_journal_rows()?;
    scenario_20_offline_multi_device_stale_and_recovery()?;
    scenario_21_adr0117_actor_status_and_cert_revocation()?;
    scenario_22_adr0135_catalog_lww_and_cost_isolation()?;
    scenario_23_adr0135_general_reversal_and_quarantine_dismiss()?;
    scenario_24_adr0135_revoked_device_quarantine_release_and_ttl()?;
    scenario_25_fase12b2_shift_treasury_and_daily_close()?;
    scenario_26_fase12b3f_customer_credit_and_ar_ap()?;
    scenario_27_fase12b3h_returnable_containers()?;
    scenario_28_fase12b3_v6_mmr_and_daily_rollups()?;
    scenario_29_fase12b3i_end_to_end_multi_flow()?;
    Ok(())
}

#[test]
fn simulator_is_bit_identical_for_same_seed_and_varies_across_seeds() -> Result<(), SimError> {
    let a = run_seeded_workload(42)?;
    let b = run_seeded_workload(42)?;
    assert_eq!(a, b);
    assert!(a.ledger_events > 0);

    let c = run_seeded_workload(43)?;
    assert_ne!(a.digest, c.digest);
    Ok(())
}

#[test]
fn fase12b3f_simulator_is_bit_identical_for_same_seed_and_varies_across_seeds(
) -> Result<(), SimError> {
    let d1 = run_3f_scenario_digest(12_026)?;
    let d2 = run_3f_scenario_digest(12_026)?;
    let d3 = run_3f_scenario_digest(12_027)?;
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
    Ok(())
}

#[test]
fn fase12b3h_simulator_is_bit_identical_for_same_seed_and_varies_across_seeds(
) -> Result<(), SimError> {
    let d1 = run_3h_scenario_digest(12_027)?;
    let d2 = run_3h_scenario_digest(12_027)?;
    let d3 = run_3h_scenario_digest(12_028)?;
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
    Ok(())
}

#[test]
fn fase12b3_v6_simulator_is_bit_identical_for_same_seed_and_varies_across_seeds(
) -> Result<(), SimError> {
    let d1 = run_v6_scenario_digest(12_028)?;
    let d2 = run_v6_scenario_digest(12_028)?;
    let d3 = run_v6_scenario_digest(12_029)?;
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
    Ok(())
}

#[test]
fn fase12b3i_simulator_is_bit_identical_for_same_seed_and_varies_across_seeds(
) -> Result<(), SimError> {
    let d1 = run_3i_scenario_digest(12_029)?;
    let d2 = run_3i_scenario_digest(12_029)?;
    let d3 = run_3i_scenario_digest(12_030)?;
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
    Ok(())
}
