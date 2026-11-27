//! Determinism of the public admit() (Step 2, slice D2; SAD section 5: pure function, no hidden
//! clock). The same input must give the same decision, however many times it runs and however
//! the input was built. All random input comes from a fixed seed.
//!
//! Limit of this file: it proves sameness inside one process on one machine. Sameness across
//! builds and machines needs a pinned fingerprint of the corpus (next step) and CI (Step 7).
#![cfg(feature = "foundation-ed25519")]

mod common;
mod support;
mod vector_004;
mod vector_tahap_c;
mod vector_tahap_d;

use atago_core::decision::{Decision, RejectCode};
use support::{
    payload_of, run, scenario_with, set_payload, void_scenario_approver_only_in_body,
    with_clock_offset, Defect, Scenario, SplitMix64,
};

type Boxed = Box<dyn std::error::Error>;

const DETERMINISM_SEED: u64 = 0x0A7A_60C0_DE00_0002;
/// Each round adds two events to the corpus: a random payload and a one-bit change.
const CORPUS_ROUNDS: usize = 750;
const CORPUS_MAX_LEN: u64 = 512;
const BITS_PER_BYTE: u32 = 8;
const REPEATS: usize = 20;
const MICROS_PER_MINUTE: i64 = 60 * 1_000_000;
/// SAD section 5, check #9: 15 minutes, inclusive, both directions (ADR-0018).
const DRIFT_LIMIT_MICROS: i64 = 15 * MICROS_PER_MINUTE;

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

/// A random index in `0..len`. Returns 0 when `len` is 0.
fn pick(rng: &mut SplitMix64, len: usize) -> usize {
    let bound = u64::try_from(len).unwrap_or(u64::MAX);
    usize::try_from(rng.below(bound)).unwrap_or(0)
}

fn flip_bit(bytes: &[u8], index: usize, bit: u32) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    if let Some(byte) = copy.get_mut(index) {
        *byte ^= 1u8 << bit;
    }
    copy
}

/// Three valid events with different payload shapes, each built from scratch.
fn bases() -> Result<Vec<Scenario>, Boxed> {
    Ok(vec![
        scenario_with(&[])?,
        scenario_with(&[Defect::ReversalNoParent])?,
        void_scenario_approver_only_in_body()?,
    ])
}

/// Decisions for a fixed-seed corpus. Every event is built from scratch.
fn corpus_decisions() -> Result<Vec<Decision>, Boxed> {
    let mut rng = SplitMix64::new(DETERMINISM_SEED);
    let mut out = Vec::with_capacity(2 * CORPUS_ROUNDS);
    for round in 0..CORPUS_ROUNDS {
        let mut random_event = scenario_with(&[])?;
        let len = usize::try_from(rng.below(CORPUS_MAX_LEN + 1))?;
        set_payload(&mut random_event, rng.bytes(len));
        out.push(run(&random_event));

        let mut all = bases()?;
        let index = round % all.len();
        let scenario = all.get_mut(index).ok_or("base")?;
        let original = payload_of(scenario);
        let at = pick(&mut rng, original.len());
        let bit = u32::try_from(rng.below(u64::from(BITS_PER_BYTE)))?;
        set_payload(scenario, flip_bit(&original, at, bit));
        out.push(run(scenario));
    }
    Ok(out)
}

#[test]
fn the_same_input_gives_the_same_decision_every_time() -> Result<(), Boxed> {
    let valid = scenario_with(&[])?;
    let first = run(&valid);
    assert_eq!(first, Decision::AdmitLedger);
    for _ in 0..REPEATS {
        assert_eq!(run(&valid), first);
    }
    for defect in ALL_DEFECTS {
        let scenario = scenario_with(&[defect])?;
        let first = run(&scenario);
        for _ in 0..REPEATS {
            assert_eq!(run(&scenario), first, "{defect:?}");
        }
    }
    Ok(())
}

#[test]
fn rebuilding_the_input_from_scratch_gives_the_same_decision() -> Result<(), Boxed> {
    for defect in ALL_DEFECTS {
        let first = run(&scenario_with(&[defect])?);
        for _ in 0..REPEATS {
            assert_eq!(run(&scenario_with(&[defect])?), first, "{defect:?}");
        }
    }
    Ok(())
}

#[test]
fn every_pair_of_defects_gives_the_same_decision_twice() -> Result<(), Boxed> {
    for first_defect in ALL_DEFECTS {
        for second_defect in ALL_DEFECTS {
            if first_defect == second_defect {
                continue;
            }
            let pair = [first_defect, second_defect];
            let once = run(&scenario_with(&pair)?);
            let twice = run(&scenario_with(&pair)?);
            assert_eq!(once, twice, "{pair:?}");
        }
    }
    Ok(())
}

#[test]
fn a_fixed_seed_corpus_gives_the_same_decisions_in_two_passes() -> Result<(), Boxed> {
    let first_pass = corpus_decisions()?;
    let second_pass = corpus_decisions()?;
    assert_eq!(first_pass.len(), 2 * CORPUS_ROUNDS);
    assert_eq!(first_pass, second_pass);
    Ok(())
}

/// Clock offsets around the drift limit and the decision SAD section 5 gives for each.
fn boundary_cases() -> Vec<(i64, Decision)> {
    let drift = Decision::Reject(RejectCode::ClockDrift);
    let day = 24 * 60 * MICROS_PER_MINUTE;
    vec![
        (0, Decision::AdmitLedger),
        (MICROS_PER_MINUTE, Decision::AdmitLedger),
        (DRIFT_LIMIT_MICROS, Decision::AdmitLedger),
        (-DRIFT_LIMIT_MICROS, Decision::AdmitLedger),
        (DRIFT_LIMIT_MICROS + 1, Decision::AdmitLedger),
        (-DRIFT_LIMIT_MICROS - 1, drift),
        (day + 1, Decision::Quarantine),
    ]
}

#[test]
fn the_clock_only_enters_through_the_argument() -> Result<(), Boxed> {
    // `admit()` has no clock of its own: the same offset always gives the same answer, and the
    // 15 minute limit is inclusive in both directions.
    for (offset, expected) in boundary_cases() {
        for _ in 0..REPEATS {
            let mut scenario = scenario_with(&[])?;
            with_clock_offset(&mut scenario, offset);
            assert_eq!(run(&scenario), expected, "offset {offset} microseconds");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Fingerprint of the decisions of a fixed corpus (pinned in the next step).
// ---------------------------------------------------------------------------------------------

/// Decision bytes: 0, 1, 2 for the three non-reject decisions; `REJECT_BASE` plus the position
/// in `RejectCode::ALL` (SAD table order) for a reject. Written here, not taken from library names.
const REJECT_BASE: u8 = 16;
const FINGERPRINT_PREFIX: &[u8] = b"ATAGO_ADMIT_CORPUS_FINGERPRINT_V1:";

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

/// Decisions of the valid event, every single defect and every ordered pair of defects.
fn defect_decisions() -> Result<Vec<Decision>, Boxed> {
    let mut out = vec![run(&scenario_with(&[])?)];
    for first in ALL_DEFECTS {
        out.push(run(&scenario_with(&[first])?));
        for second in ALL_DEFECTS {
            if first != second {
                out.push(run(&scenario_with(&[first, second])?));
            }
        }
    }
    Ok(out)
}

fn corpus_fingerprint() -> Result<String, Boxed> {
    let mut decisions = defect_decisions()?;
    decisions.extend(corpus_decisions()?);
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
fn print_corpus_fingerprint() -> Result<(), Boxed> {
    println!("CORPUS_FINGERPRINT={}", corpus_fingerprint()?);
    Ok(())
}

/// Pinned on 2026-11-18 from `print_corpus_fingerprint`, with SAD v0.4.1 and ADR-0001 to 0032.
/// Frozen. If it must change, the change of behaviour needs an ADR first, and Golden Vectors
/// 001 to 004 must still pass untouched.
const EXPECTED_CORPUS_FINGERPRINT: &str =
    "06e89a203b7741fbf48b5ff626710ecf207b4d0d88f53e1247be93b2d2672b92";

#[test]
fn the_decisions_of_the_fixed_corpus_match_the_pinned_fingerprint() -> Result<(), Boxed> {
    assert_eq!(corpus_fingerprint()?, EXPECTED_CORPUS_FINGERPRINT);
    Ok(())
}
