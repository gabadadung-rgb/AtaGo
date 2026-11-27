//! SAD section 9, scenarios 1 to 9 and the "rejected" half of 17, under the `Production` profile
//! (ADR-0037). Same scenario names as `admit_section9.rs`. A guard test keeps the two files in
//! step. Every event carries a valid ML-DSA-65 signature recorded for its exact preimage.
//! The expected results are written in this file, not taken from `support`.
#![cfg(feature = "foundation-ed25519")]

mod common;
#[allow(dead_code)]
mod mldsa_5c2_data;
#[allow(dead_code)]
mod mldsa_5c_data;
mod support;
mod support_production;
mod vector_004;
mod vector_tahap_c;
mod vector_tahap_d;

use std::collections::BTreeSet;

use atago_core::admit_stages_decide::ParentEvidence;
use atago_core::decision::{Decision, RejectCode};
use atago_core::ids::EventId;
use atago_core::reversal_check::ParentLookup;
use support::{
    flip_payload_bit, owner_role_scenario, run, run_with_parent, sale_scenario_named,
    scenario_with, with_clock_offset, Defect, Scenario,
};
use support_production::{production_required, production_zero_signature};

type Boxed = Box<dyn std::error::Error>;

const MICROS_PER_MINUTE: i64 = 60 * 1_000_000;
/// SAD section 5, check #9: 15 minutes, inclusive.
const DRIFT_LIMIT_MICROS: i64 = 15 * MICROS_PER_MINUTE;
/// Last byte of the first `entry_id` inside the payload of the balanced sale fixture.
const FIRST_ENTRY_ID_LAST_BYTE: usize = 42;
/// Scenarios 1 to 9 and 17 of SAD section 9 that `admit()` owns.
const OWNED_SCENARIOS: usize = 10;

fn reject(code: RejectCode) -> Decision {
    Decision::Reject(code)
}

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Boxed> {
    Ok(<[u8; N]>::try_from(hex::decode(text)?.as_slice())?)
}

fn prod(defects: &[Defect]) -> Result<Scenario, Boxed> {
    production_required(scenario_with(defects)?)
}

#[test]
fn s01_a_valid_event_with_a_balanced_journal_is_admitted() -> Result<(), Boxed> {
    assert_eq!(run(&prod(&[])?), Decision::AdmitLedger);
    Ok(())
}

#[test]
fn s02_one_flipped_payload_bit_is_a_bad_device_signature() -> Result<(), Boxed> {
    assert_eq!(run(&prod(&[])?), Decision::AdmitLedger);
    let mut scenario = prod(&[])?;
    flip_payload_bit(&mut scenario, FIRST_ENTRY_ID_LAST_BYTE);
    assert_eq!(run(&scenario), reject(RejectCode::BadDeviceSig));
    Ok(())
}

#[test]
fn s03_a_fake_owner_role_in_the_body_does_not_widen_the_certificate() -> Result<(), Boxed> {
    let scenario = production_required(owner_role_scenario()?)?;
    assert_eq!(run(&scenario), reject(RejectCode::ForbiddenCapability));
    Ok(())
}

#[test]
fn s04_a_risky_event_without_an_approver_needs_step_up() -> Result<(), Boxed> {
    let scenario = prod(&[Defect::StepUpMissing])?;
    assert_eq!(run(&scenario), reject(RejectCode::StepUpRequired));
    Ok(())
}

#[test]
fn s05_the_drift_limit_is_exactly_fifteen_minutes_in_both_directions() -> Result<(), Boxed> {
    // ADR-0111: within +-15m is admitted; >15m ahead (offset < -15m) is REJECT(CLOCK_DRIFT);
    // past beyond 24h default offline window is QUARANTINE.
    for offset in [
        DRIFT_LIMIT_MICROS,
        -DRIFT_LIMIT_MICROS,
        DRIFT_LIMIT_MICROS + 1,
    ] {
        let mut scenario = prod(&[])?;
        with_clock_offset(&mut scenario, offset);
        assert_eq!(run(&scenario), Decision::AdmitLedger, "offset: {offset}");
    }
    let mut future_drift = prod(&[])?;
    with_clock_offset(&mut future_drift, -DRIFT_LIMIT_MICROS - 1);
    assert_eq!(run(&future_drift), reject(RejectCode::ClockDrift));

    let mut past_over_24h = prod(&[])?;
    with_clock_offset(&mut past_over_24h, 24 * 60 * MICROS_PER_MINUTE + 1);
    assert_eq!(run(&past_over_24h), Decision::Quarantine);
    Ok(())
}

#[test]
fn s06_an_unbalanced_journal_or_a_zero_amount_is_unbalanced() -> Result<(), Boxed> {
    for name in [
        "debit_not_equal_credit",
        "amount_zero_both_rows",
        "single_row",
        "two_debits_no_credit",
    ] {
        let scenario = production_required(sale_scenario_named(name)?)?;
        assert_eq!(
            run(&scenario),
            reject(RejectCode::Unbalanced),
            "fixture: {name}"
        );
    }
    Ok(())
}

#[test]
fn s07_a_reversal_is_pending_until_its_parent_is_applied() -> Result<(), Boxed> {
    let scenario = prod(&[Defect::ReversalNoParent])?;
    assert_eq!(run(&scenario), Decision::PendingCausal);
    let parent: [u8; 16] = hex_array(vector_tahap_d::PARENT_ID_HEX)?;
    let evidence = |lookup| ParentEvidence {
        parent: EventId::from_bytes(parent),
        lookup,
    };
    let missing = evidence(ParentLookup::NotFound);
    assert_eq!(
        run_with_parent(&scenario, Some(&missing)),
        Decision::PendingCausal
    );
    let found = evidence(ParentLookup::Found);
    assert_eq!(
        run_with_parent(&scenario, Some(&found)),
        Decision::AdmitLedger
    );
    Ok(())
}

#[test]
fn s08_a_revoked_device_with_valid_crypto_is_quarantined() -> Result<(), Boxed> {
    let scenario = prod(&[Defect::DeviceRevoked])?;
    assert_eq!(run(&scenario), Decision::Quarantine);
    Ok(())
}

#[test]
fn s09_a_revoked_device_with_broken_crypto_is_rejected_not_quarantined() -> Result<(), Boxed> {
    for (broken, code) in [
        (Defect::BadDeviceSig, RejectCode::BadDeviceSig),
        (Defect::BadActorSig, RejectCode::BadActorSig),
    ] {
        let scenario = prod(&[Defect::DeviceRevoked, broken])?;
        assert_eq!(run(&scenario), reject(code), "broken: {broken:?}");
    }
    // Production only: a broken ML-DSA-65 signature from a revoked device is a reject too.
    let zero = production_zero_signature(scenario_with(&[Defect::DeviceRevoked])?)?;
    assert_eq!(run(&zero), reject(RejectCode::BadDeviceSig));
    Ok(())
}

#[test]
fn s17_a_clock_moved_forward_sixteen_minutes_is_rejected() -> Result<(), Boxed> {
    // Only the "rejected" half. "The head does not move" needs the worker (Step 6).
    let mut scenario = prod(&[])?;
    with_clock_offset(&mut scenario, -16 * MICROS_PER_MINUTE);
    assert_eq!(run(&scenario), reject(RejectCode::ClockDrift));
    Ok(())
}

/// Names of the scenario tests (`s01_...`, `s17_...`) found in the text of a test file.
fn scenario_test_names(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.trim_start().strip_prefix("fn s"))
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        .filter_map(|rest| rest.split('(').next())
        .map(|name| format!("s{name}"))
        .collect()
}

#[test]
fn production_covers_every_foundation_scenario() {
    let foundation = scenario_test_names(include_str!("admit_section9.rs"));
    let production = scenario_test_names(include_str!("admit_section9_production.rs"));
    assert_eq!(foundation.len(), OWNED_SCENARIOS);
    let missing: Vec<&String> = foundation.difference(&production).collect();
    assert!(missing.is_empty(), "missing in production: {missing:?}");
}
