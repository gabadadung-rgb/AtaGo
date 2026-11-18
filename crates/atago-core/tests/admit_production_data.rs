//! Signed Production fixtures for 5c-2, slice 1 (ADR-0037).
//!
//! Nine scenarios reach check #5 (the four payload variants of `scenario_with`, three named
//! journal fixtures, the fake-owner event and the void event). For each one:
//! - with its recorded ML-DSA-65 signature the decision is the one written here;
//! - with a zero signature the decision is `BAD_DEVICE_SIG`, which proves it reaches #5;
//! - the recorded data holds exactly these nine preimages.
//!
//! The expected decisions are written in this file, not taken from `support`.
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

use atago_core::constants::MLDSA65_SIG_LEN;
use atago_core::decision::{Decision, RejectCode};
use support::{
    device_preimage_hex, owner_role_scenario, run, sale_scenario_named, scenario_with,
    void_scenario_approver_only_in_body, Defect, Scenario,
};
use support_production::{production_required, production_zero_signature};

type Boxed = Box<dyn std::error::Error>;

const CASE_NAMES: [&str; 9] = [
    "base",
    "unbalanced",
    "reversal_valid",
    "reversal_unbalanced",
    "amount_zero_both_rows",
    "single_row",
    "two_debits_no_credit",
    "owner_role",
    "void_approver_in_body",
];

fn build(name: &str) -> Result<Scenario, Boxed> {
    match name {
        "base" => scenario_with(&[]),
        "unbalanced" => scenario_with(&[Defect::Unbalanced]),
        "reversal_valid" => scenario_with(&[Defect::ReversalNoParent]),
        "reversal_unbalanced" => scenario_with(&[Defect::Unbalanced, Defect::ReversalNoParent]),
        "amount_zero_both_rows" | "single_row" | "two_debits_no_credit" => {
            sale_scenario_named(name)
        }
        "owner_role" => owner_role_scenario(),
        "void_approver_in_body" => void_scenario_approver_only_in_body(),
        _ => Err("unknown case".into()),
    }
}

/// SAD section 5 and section 9: #10 comes before #13, so a reversal with an unbalanced journal
/// is UNBALANCED, not pending.
fn expected(name: &str) -> Result<Decision, Boxed> {
    Ok(match name {
        "base" => Decision::AdmitLedger,
        "reversal_valid" => Decision::PendingCausal,
        "unbalanced"
        | "reversal_unbalanced"
        | "amount_zero_both_rows"
        | "single_row"
        | "two_debits_no_credit" => Decision::Reject(RejectCode::Unbalanced),
        "owner_role" => Decision::Reject(RejectCode::ForbiddenCapability),
        "void_approver_in_body" => Decision::Reject(RejectCode::StepUpRequired),
        _ => return Err("unknown case".into()),
    })
}

#[test]
fn every_case_has_a_signature_and_the_expected_decision() -> Result<(), Boxed> {
    for name in CASE_NAMES {
        let scenario = production_required(build(name)?)?;
        assert_eq!(run(&scenario), expected(name)?, "case: {name}");
    }
    Ok(())
}

#[test]
fn every_case_reaches_check_5() -> Result<(), Boxed> {
    for name in CASE_NAMES {
        let scenario = production_zero_signature(build(name)?)?;
        assert_eq!(
            run(&scenario),
            Decision::Reject(RejectCode::BadDeviceSig),
            "case: {name}"
        );
    }
    Ok(())
}

#[test]
fn the_signed_data_matches_the_cases_exactly() -> Result<(), Boxed> {
    let mut wanted = BTreeSet::new();
    for name in CASE_NAMES {
        wanted.insert(device_preimage_hex(&build(name)?)?);
    }
    assert_eq!(
        wanted.len(),
        CASE_NAMES.len(),
        "cases must have distinct preimages"
    );
    let mut found = BTreeSet::new();
    for (preimage, signature) in mldsa_5c2_data::SIGNED {
        assert_eq!(signature.len(), 2 * MLDSA65_SIG_LEN, "signature length");
        assert!(found.insert(preimage.to_string()), "duplicate preimage");
    }
    assert_eq!(found, wanted);
    Ok(())
}

#[test]
#[ignore = "prints the preimages to sign for hitung_vektor_mldsa_5c2.py"]
fn print_production_preimages() -> Result<(), Boxed> {
    for name in CASE_NAMES {
        println!("PREIMAGE {name} {}", device_preimage_hex(&build(name)?)?);
    }
    Ok(())
}
