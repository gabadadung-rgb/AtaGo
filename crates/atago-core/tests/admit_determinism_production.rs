//! Corpus and fingerprint of the `Production` profile (ADR-0037; ADR-0033 item 6).
//!
//! The defect corpus is the valid event, every single defect and every ordered pair of defects,
//! each with the ML-DSA-65 signature recorded for its signed bytes. The ML-DSA corpus changes
//! one signature or one key of the valid event, whose Ed25519 part is valid, so every case
//! reaches check #5. All expected decisions are written in this file.
//!
//! Limit: sameness is proven in one process on one machine. The fingerprint of the ML-DSA part
//! is weak (every case is the same byte), so the per-case assertions are the real check.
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

use atago_core::admit_profile::AdmitProfile;
use atago_core::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_RHO_LEN, MLDSA65_SIG_LEN};
use atago_core::decision::{Decision, RejectCode};
use support::{
    device_preimage_hex, payload_of, run, scenario_with, set_mldsa, set_mldsa_pub, set_payload,
    set_profile, Defect, Scenario, SplitMix64,
};
use support_production::{device_key, signature_for};

type Boxed = Box<dyn std::error::Error>;

const MLDSA_SEED: u64 = 0x0A7A_60C0_DE00_005C;
const CROSS_SEED: u64 = 0x0A7A_60C0_DE00_5C02;
/// ML-DSA-65 signature layout: c~ (48 bytes), z (3200 bytes), hint (61 bytes).
const MLDSA_C_TILDE_LEN: usize = 48;
const MLDSA_Z_LEN: usize = 3200;
const FIXED_SIG_POSITIONS: [usize; 6] = [
    0,
    MLDSA_C_TILDE_LEN - 1,
    MLDSA_C_TILDE_LEN,
    MLDSA_C_TILDE_LEN + MLDSA_Z_LEN - 1,
    MLDSA_C_TILDE_LEN + MLDSA_Z_LEN,
    MLDSA65_SIG_LEN - 1,
];
const FIXED_KEY_POSITIONS: [usize; 4] = [
    0,
    MLDSA65_RHO_LEN - 1,
    MLDSA65_RHO_LEN,
    MLDSA65_PUBKEY_LEN - 1,
];
const RANDOM_SIG_FLIPS: usize = 200;
const RANDOM_SIGNATURES: usize = 50;
const RANDOM_KEY_FLIPS: usize = 100;
/// An all-zero key and a key with `rho` of the valid key and `t1` all zero (ADR-0035 item 7).
const DEGENERATE_KEYS: usize = 2;
const CROSS_ROUNDS: usize = 200;
const CORPUS_MAX_LEN: u64 = 512;
const BITS_PER_BYTE: u32 = 8;
const DEFECT_DECISIONS: usize = 170;

const BAD_DEVICE: Decision = Decision::Reject(RejectCode::BadDeviceSig);

const ALL_DEFECTS: [Defect; 13] = [
    Defect::BadLength,
    Defect::TrailingByte,
    Defect::UnknownType,
    Defect::NoDevice,
    Defect::BadDeviceSig,
    Defect::BadActorSig,
    Defect::ChainGap,
    Defect::ClockDrift,
    Defect::Unbalanced,
    Defect::NoCertificate,
    Defect::StepUpMissing,
    Defect::DeviceRevoked,
    Defect::ReversalNoParent,
];

/// Production scenario for `defects`. The ML-DSA-65 signature is the one recorded for the signed
/// bytes of the same defects without the two that change those bytes (a short `event_id` and a
/// trailing payload byte). A missing recording is an error.
fn production_for(defects: &[Defect]) -> Result<Scenario, Boxed> {
    let donor: Vec<Defect> = defects
        .iter()
        .copied()
        .filter(|d| !matches!(d, Defect::BadLength | Defect::TrailingByte))
        .collect();
    let preimage = device_preimage_hex(&scenario_with(&donor)?)?;
    let signature = signature_for(&preimage).ok_or("no ML-DSA-65 signature recorded")?;
    let mut scenario = scenario_with(defects)?;
    set_profile(&mut scenario, AdmitProfile::Production);
    set_mldsa_pub(&mut scenario, device_key()?);
    set_mldsa(&mut scenario, hex::decode(signature)?);
    Ok(scenario)
}

/// The valid event, every single defect and every ordered pair of defects.
fn defect_sets() -> Vec<Vec<Defect>> {
    let mut out = vec![Vec::new()];
    for first in ALL_DEFECTS {
        out.push(vec![first]);
        for second in ALL_DEFECTS {
            if first != second {
                out.push(vec![first, second]);
            }
        }
    }
    out
}

fn production_defect_decisions() -> Result<Vec<Decision>, Boxed> {
    let mut out = Vec::new();
    for set in defect_sets() {
        out.push(run(&production_for(&set)?));
    }
    Ok(out)
}

fn foundation_defect_decisions() -> Result<Vec<Decision>, Boxed> {
    let mut out = Vec::new();
    for set in defect_sets() {
        out.push(run(&scenario_with(&set)?));
    }
    Ok(out)
}

fn pick(rng: &mut SplitMix64, len: usize) -> usize {
    let bound = u64::try_from(len).unwrap_or(u64::MAX);
    usize::try_from(rng.below(bound)).unwrap_or(0)
}

fn random_bit(rng: &mut SplitMix64) -> Result<u32, Boxed> {
    Ok(u32::try_from(rng.below(u64::from(BITS_PER_BYTE)))?)
}

fn flip_bit(bytes: &[u8], index: usize, bit: u32) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    if let Some(byte) = copy.get_mut(index) {
        *byte ^= 1u8 << bit;
    }
    copy
}

fn base_signature() -> Result<Vec<u8>, Boxed> {
    let preimage = device_preimage_hex(&scenario_with(&[])?)?;
    let hex_sig = signature_for(&preimage).ok_or("no signature for the base event")?;
    Ok(hex::decode(hex_sig)?)
}

fn signature_cases(rng: &mut SplitMix64) -> Result<Vec<Vec<u8>>, Boxed> {
    let base = base_signature()?;
    let mut positions = FIXED_SIG_POSITIONS.to_vec();
    for _ in 0..RANDOM_SIG_FLIPS {
        positions.push(pick(rng, base.len()));
    }
    let mut out = Vec::new();
    for index in positions {
        out.push(flip_bit(&base, index, random_bit(rng)?));
    }
    for _ in 0..RANDOM_SIGNATURES {
        out.push(rng.bytes(MLDSA65_SIG_LEN));
    }
    Ok(out)
}

fn key_cases(rng: &mut SplitMix64) -> Result<Vec<Vec<u8>>, Boxed> {
    let base = device_key()?;
    let mut positions = FIXED_KEY_POSITIONS.to_vec();
    for _ in 0..RANDOM_KEY_FLIPS {
        positions.push(pick(rng, base.len()));
    }
    let mut out = Vec::new();
    for index in positions {
        out.push(flip_bit(&base, index, random_bit(rng)?));
    }
    let mut zero_t1 = vec![0u8; MLDSA65_PUBKEY_LEN];
    zero_t1[..MLDSA65_RHO_LEN].copy_from_slice(&base[..MLDSA65_RHO_LEN]);
    out.push(zero_t1);
    out.push(vec![0u8; MLDSA65_PUBKEY_LEN]);
    Ok(out)
}

/// Decisions of the ML-DSA corpus. Every case changes only the signature or the key.
fn mldsa_decisions() -> Result<Vec<Decision>, Boxed> {
    let mut rng = SplitMix64::new(MLDSA_SEED);
    let mut out = Vec::new();
    for signature in signature_cases(&mut rng)? {
        let mut scenario = production_for(&[])?;
        set_mldsa(&mut scenario, signature);
        out.push(run(&scenario));
    }
    for key in key_cases(&mut rng)? {
        let mut scenario = production_for(&[])?;
        set_mldsa_pub(
            &mut scenario,
            <[u8; MLDSA65_PUBKEY_LEN]>::try_from(key.as_slice())?,
        );
        out.push(run(&scenario));
    }
    Ok(out)
}

fn mldsa_case_count() -> usize {
    FIXED_SIG_POSITIONS.len()
        + RANDOM_SIG_FLIPS
        + RANDOM_SIGNATURES
        + FIXED_KEY_POSITIONS.len()
        + RANDOM_KEY_FLIPS
        + DEGENERATE_KEYS
}

/// Expected decision of each single defect on a valid event, written from SAD section 5.
fn single_defect_expectations() -> [(Defect, Decision); 13] {
    let reject = Decision::Reject;
    [
        (Defect::BadLength, reject(RejectCode::Malformed)),
        (Defect::TrailingByte, reject(RejectCode::Malformed)),
        (Defect::UnknownType, reject(RejectCode::UnknownType)),
        (Defect::NoDevice, reject(RejectCode::UnknownDevice)),
        (Defect::BadDeviceSig, reject(RejectCode::BadDeviceSig)),
        (Defect::BadActorSig, reject(RejectCode::BadActorSig)),
        (Defect::ChainGap, reject(RejectCode::DeviceChainGap)),
        (Defect::ClockDrift, reject(RejectCode::ClockDrift)),
        (Defect::Unbalanced, reject(RejectCode::Unbalanced)),
        (
            Defect::NoCertificate,
            reject(RejectCode::ForbiddenCapability),
        ),
        (Defect::StepUpMissing, reject(RejectCode::StepUpRequired)),
        (Defect::DeviceRevoked, Decision::Quarantine),
        (Defect::ReversalNoParent, Decision::PendingCausal),
    ]
}

#[test]
fn the_valid_event_is_admitted_and_each_single_defect_has_its_written_decision() -> Result<(), Boxed>
{
    assert_eq!(run(&production_for(&[])?), Decision::AdmitLedger);
    for (defect, expected) in single_defect_expectations() {
        assert_eq!(run(&production_for(&[defect])?), expected, "{defect:?}");
    }
    Ok(())
}

#[test]
fn production_and_foundation_agree_on_the_defect_corpus() -> Result<(), Boxed> {
    let production = production_defect_decisions()?;
    assert_eq!(production.len(), DEFECT_DECISIONS);
    assert_eq!(production, foundation_defect_decisions()?);
    Ok(())
}

#[test]
fn every_altered_signature_or_key_is_bad_device_sig() -> Result<(), Boxed> {
    // Control first: the unaltered event is admitted, so an always-reject stub fails here.
    assert_eq!(run(&production_for(&[])?), Decision::AdmitLedger);
    let decisions = mldsa_decisions()?;
    assert_eq!(decisions.len(), mldsa_case_count());
    for (index, decision) in decisions.iter().enumerate() {
        assert_eq!(*decision, BAD_DEVICE, "ML-DSA corpus case {index}");
    }
    Ok(())
}

#[test]
fn before_check_5_production_and_foundation_agree_on_random_input() -> Result<(), Boxed> {
    let mut rng = SplitMix64::new(CROSS_SEED);
    for round in 0..CROSS_ROUNDS {
        let mut foundation = scenario_with(&[])?;
        let mut production = production_for(&[])?;
        let payload = if round % 2 == 0 {
            let len = usize::try_from(rng.below(CORPUS_MAX_LEN + 1))?;
            rng.bytes(len)
        } else {
            let original = payload_of(&foundation);
            let at = pick(&mut rng, original.len());
            flip_bit(&original, at, random_bit(&mut rng)?)
        };
        set_payload(&mut foundation, payload.clone());
        set_payload(&mut production, payload);
        let (f, p) = (run(&foundation), run(&production));
        assert_eq!(f, p, "round {round}");
        assert!(matches!(p, Decision::Reject(_)), "round {round}: {p:?}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Fingerprint of the Production corpus.
// ---------------------------------------------------------------------------------------------

/// Same byte coding as the Foundation fingerprint (ADR-0033): 0, 1, 2 for the three non-reject
/// decisions; `REJECT_BASE` plus the position in `RejectCode::ALL` for a reject.
const REJECT_BASE: u8 = 16;
const FINGERPRINT_PREFIX: &[u8] = b"ATAGO_ADMIT_CORPUS_FINGERPRINT_V1_PRODUCTION:";

fn decision_byte(decision: Decision) -> Result<u8, Boxed> {
    Ok(match decision {
        Decision::AdmitLedger => 0,
        Decision::PendingCausal => 1,
        Decision::Quarantine => 2,
        Decision::Reject(code) => {
            let position = RejectCode::ALL
                .iter()
                .position(|candidate| *candidate == code)
                .ok_or("unknown reject code")?;
            REJECT_BASE + u8::try_from(position)?
        }
    })
}

fn production_fingerprint() -> Result<String, Boxed> {
    let mut decisions = production_defect_decisions()?;
    decisions.extend(mldsa_decisions()?);
    let mut hasher = blake3::Hasher::new();
    hasher.update(FINGERPRINT_PREFIX);
    hasher.update(&u64::try_from(decisions.len())?.to_be_bytes());
    for decision in decisions {
        hasher.update(&[decision_byte(decision)?]);
    }
    Ok(hex::encode(hasher.finalize().as_bytes()))
}

#[test]
#[ignore = "prints the fingerprint so it can be pinned"]
fn print_production_fingerprint() -> Result<(), Boxed> {
    println!(
        "PRODUCTION_CORPUS_FINGERPRINT={}",
        production_fingerprint()?
    );
    Ok(())
}

/// Pinned from `print_production_fingerprint`. Frozen. A change of behaviour needs an ADR first
/// (ADR-0033 item 6, ADR-0037). The Foundation fingerprint of ADR-0033 is separate and untouched.
const EXPECTED_PRODUCTION_FINGERPRINT: &str =
    "e33ea560c1503e1a8609c6ed8f29c740e4062082145304f677590c3d97870f99";

#[test]
fn the_production_corpus_matches_the_pinned_fingerprint() -> Result<(), Boxed> {
    assert_eq!(production_fingerprint()?, EXPECTED_PRODUCTION_FINGERPRINT);
    Ok(())
}
