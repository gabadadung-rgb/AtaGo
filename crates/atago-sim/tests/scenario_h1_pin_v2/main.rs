//! Deterministic end-to-end simulation suite for `H1` (`ADR-0176` Rev. 3 — D3a + D3b).
//!
//! Named `scenario_h1_pin_v2` (reserving `scenario_33` for `12B-5δ`).

mod harness;
mod pin_v2_flows;

#[test]
fn h1_high_value_global_wipe_after_five_failures() {
    pin_v2_flows::high_value_global_wipe_after_five_failures();
}

#[test]
fn h1_backoff_survives_wall_jump_sleep_and_reboot_with_tls_shortcut() {
    pin_v2_flows::backoff_survives_wall_jump_sleep_and_reboot_with_tls_shortcut();
}

#[test]
fn h1_per_actor_isolation_and_global_spray_fifteen_plus() {
    pin_v2_flows::per_actor_isolation_and_global_spray_fifteen_plus();
}

#[test]
fn h1_missing_or_corrupt_pin_state_fails_closed() {
    pin_v2_flows::missing_or_corrupt_pin_state_fails_closed();
}

#[test]
fn h1_change_owner_pin_throttle_and_opaque_collision() {
    pin_v2_flows::change_owner_pin_throttle_and_opaque_collision();
}

#[test]
fn h1_simulation_is_bit_identical_for_same_seed() {
    let a = pin_v2_flows::run_deterministic_trace(0x4831_2026);
    let b = pin_v2_flows::run_deterministic_trace(0x4831_2026);
    assert_eq!(a, b);
}
