//! Public admit() under the `Production` profile: check #5 runs inside admit() (ADR-0036).
//! The valid ML-DSA-65 signature and key come from `hitung_vektor_mldsa_5c.py` (dilithium-py,
//! independent) over the device preimage of the base valid event. Every rejection has an
//! accepted control, so an always-reject stub fails. Only defects that do not change the
//! payload are used, because the signature is bound to that payload.
#![cfg(feature = "foundation-ed25519")]

mod common;
#[allow(dead_code)]
mod mldsa_5c_data;
mod support;
mod vector_004;
mod vector_tahap_c;
mod vector_tahap_d;

use atago_core::admit_profile::AdmitProfile;
use atago_core::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_RHO_LEN, MLDSA65_SIG_LEN};
use atago_core::decision::{Decision, RejectCode};
use mldsa_5c_data::{PREIMAGE_HEX, PUBLIC_KEY_HEX, SIG_HEX, SIG_OTHER_CTX_HEX};
use support::{
    device_preimage_hex, run, scenario_with, set_mldsa, set_mldsa_pub, set_profile, Defect,
    Scenario,
};

type Boxed = Box<dyn std::error::Error>;

const BAD_DEVICE: Decision = Decision::Reject(RejectCode::BadDeviceSig);

fn key() -> Result<[u8; MLDSA65_PUBKEY_LEN], Boxed> {
    Ok(<[u8; MLDSA65_PUBKEY_LEN]>::try_from(
        hex::decode(PUBLIC_KEY_HEX)?.as_slice(),
    )?)
}

/// Valid event with the given defects, Production profile, valid ML-DSA key and signature.
fn production(defects: &[Defect]) -> Result<Scenario, Boxed> {
    let mut scenario = scenario_with(defects)?;
    set_profile(&mut scenario, AdmitProfile::Production);
    set_mldsa_pub(&mut scenario, key()?);
    set_mldsa(&mut scenario, hex::decode(SIG_HEX)?);
    Ok(scenario)
}

fn with_zero_signature(mut scenario: Scenario) -> Scenario {
    set_mldsa(&mut scenario, vec![0u8; MLDSA65_SIG_LEN]);
    scenario
}

#[test]
fn the_signed_fixture_belongs_to_the_scenario() -> Result<(), Boxed> {
    assert_eq!(device_preimage_hex(&scenario_with(&[])?)?, PREIMAGE_HEX);
    Ok(())
}

#[test]
fn production_admits_an_event_with_a_valid_signature() -> Result<(), Boxed> {
    assert_eq!(run(&production(&[])?), Decision::AdmitLedger);
    Ok(())
}

#[test]
fn production_rejects_a_zero_signature_and_foundation_skips_check_5() -> Result<(), Boxed> {
    let mut scenario = with_zero_signature(production(&[])?);
    assert_eq!(run(&scenario), BAD_DEVICE);
    set_profile(&mut scenario, AdmitProfile::Foundation);
    assert_eq!(run(&scenario), Decision::AdmitLedger);
    Ok(())
}

#[test]
fn one_flipped_bit_in_the_signature_is_bad_device_sig() -> Result<(), Boxed> {
    assert_eq!(run(&production(&[])?), Decision::AdmitLedger);
    for index in [0, MLDSA65_SIG_LEN / 2, MLDSA65_SIG_LEN - 1] {
        let mut sig = hex::decode(SIG_HEX)?;
        sig[index] ^= 1;
        let mut scenario = production(&[])?;
        set_mldsa(&mut scenario, sig);
        assert_eq!(run(&scenario), BAD_DEVICE, "sig {index}");
    }
    Ok(())
}

#[test]
fn a_signature_under_a_non_empty_context_is_bad_device_sig() -> Result<(), Boxed> {
    assert_eq!(run(&production(&[])?), Decision::AdmitLedger);
    let mut scenario = production(&[])?;
    set_mldsa(&mut scenario, hex::decode(SIG_OTHER_CTX_HEX)?);
    assert_eq!(run(&scenario), BAD_DEVICE);
    Ok(())
}

#[test]
fn degenerate_and_altered_device_keys_are_bad_device_sig() -> Result<(), Boxed> {
    assert_eq!(run(&production(&[])?), Decision::AdmitLedger);
    let valid = key()?;
    let mut zero_t1 = [0u8; MLDSA65_PUBKEY_LEN];
    zero_t1[..MLDSA65_RHO_LEN].copy_from_slice(&valid[..MLDSA65_RHO_LEN]);
    let mut cases = vec![[0u8; MLDSA65_PUBKEY_LEN], zero_t1];
    for index in [MLDSA65_RHO_LEN, MLDSA65_PUBKEY_LEN - 1] {
        let mut altered = valid;
        altered[index] ^= 1;
        cases.push(altered);
    }
    for (position, bad_key) in cases.into_iter().enumerate() {
        let mut scenario = production(&[])?;
        set_mldsa_pub(&mut scenario, bad_key);
        assert_eq!(run(&scenario), BAD_DEVICE, "key case {position}");
    }
    Ok(())
}

#[test]
fn ed25519_is_still_required_when_the_ml_dsa_signature_is_valid() -> Result<(), Boxed> {
    let scenario = production(&[Defect::BadDeviceSig])?;
    assert_eq!(run(&scenario), BAD_DEVICE);
    Ok(())
}

#[test]
fn check_5_runs_before_check_6() -> Result<(), Boxed> {
    let actor_only = production(&[Defect::BadActorSig])?;
    assert_eq!(run(&actor_only), Decision::Reject(RejectCode::BadActorSig));
    assert_eq!(run(&with_zero_signature(actor_only)), BAD_DEVICE);
    Ok(())
}

#[test]
fn check_5_runs_before_check_8() -> Result<(), Boxed> {
    let gap_only = production(&[Defect::ChainGap])?;
    assert_eq!(run(&gap_only), Decision::Reject(RejectCode::DeviceChainGap));
    assert_eq!(run(&with_zero_signature(gap_only)), BAD_DEVICE);
    Ok(())
}

#[test]
fn check_5_runs_before_check_9() -> Result<(), Boxed> {
    let drift_only = production(&[Defect::ClockDrift])?;
    assert_eq!(run(&drift_only), Decision::Reject(RejectCode::ClockDrift));
    assert_eq!(run(&with_zero_signature(drift_only)), BAD_DEVICE);
    Ok(())
}

#[test]
fn check_7_runs_before_check_5() -> Result<(), Boxed> {
    let unknown = production(&[Defect::NoDevice])?;
    assert_eq!(run(&unknown), Decision::Reject(RejectCode::UnknownDevice));
    assert_eq!(
        run(&with_zero_signature(unknown)),
        Decision::Reject(RejectCode::UnknownDevice)
    );
    Ok(())
}

#[test]
fn a_revoked_device_is_quarantined_only_when_its_crypto_is_valid() -> Result<(), Boxed> {
    let revoked = production(&[Defect::DeviceRevoked])?;
    assert_eq!(run(&revoked), Decision::Quarantine);
    assert_eq!(run(&with_zero_signature(revoked)), BAD_DEVICE);
    Ok(())
}
