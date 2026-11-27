//! Robustness of the public admit() (Step 2, slice D2; SAD section 5: pure, total function).
//!
//! Hostile or random input must never make `admit()` panic, run out of memory or return
//! anything but a decision. Every input here comes from fixed bytes or from a fixed-seed
//! generator, so a failure can be repeated exactly.
//!
//! TODO(spec): the SAD sets no limit on payload size or on the number of journal rows. These
//! tests only prove "no panic and no runaway memory", they do not define a limit.
#![cfg(feature = "foundation-ed25519")]

mod common;
mod support;
mod vector_004;
mod vector_tahap_c;
mod vector_tahap_d;

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_core::decision::{Decision, RejectCode};
use support::{
    payload_of, run, scenario_with, set_event_id_len, set_mldsa_len, set_payload, set_public_keys,
    set_signatures, set_times, void_scenario_approver_only_in_body, Defect, Scenario, SplitMix64,
};

type Boxed = Box<dyn std::error::Error>;

/// Fixed seed: the same inputs on every run and on every machine.
const RANDOM_SEED: u64 = 0x0A7A_60C0_DE00_0001;
const RANDOM_PAYLOAD_COUNT: usize = 2_000;
const RANDOM_PAYLOAD_MAX_LEN: u64 = 512;
const MUTATION_ROUNDS: usize = 2_000;
/// Each mutated payload gets 1 up to this many edits.
const MAX_EDITS: u64 = 4;
/// Replace one byte, insert one byte, or delete one byte.
const EDIT_KINDS: u64 = 3;
const BITS_PER_BYTE: u32 = 8;
/// Far deeper than the decoder limit, to prove depth is bounded without stack growth.
const DEEP_NESTING_LEVELS: usize = 100_000;
const LARGE_PAYLOAD_LEN: usize = 4_096;
const RANDOM_SIGNATURE_ROUNDS: usize = 100;
const RANDOM_KEY_ROUNDS: usize = 100;
const RANDOM_FIELD_LEN_ROUNDS: usize = 100;
const RANDOM_FIELD_LEN_BOUND: usize = 5_000;
/// Wrong lengths for the ML-DSA-65 field (the right one is `MLDSA65_SIG_LEN`).
const WRONG_MLDSA_LENS: [usize; 6] = [
    0,
    1,
    MLDSA65_SIG_LEN - 1,
    MLDSA65_SIG_LEN + 1,
    2 * MLDSA65_SIG_LEN,
    65_536,
];
/// Wrong lengths for `event_id` (the right one is `UUID_LEN`).
const WRONG_ID_LENS: [usize; 6] = [0, 1, UUID_LEN - 1, UUID_LEN + 1, 2 * UUID_LEN, 4_096];
const EXTREME_TIMES: [i64; 4] = [i64::MIN, -1, 0, i64::MAX];

fn reject(code: RejectCode) -> Decision {
    Decision::Reject(code)
}

fn is_reject(decision: Decision) -> bool {
    matches!(decision, Decision::Reject(_))
}

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Boxed> {
    Ok(<[u8; N]>::try_from(hex::decode(text)?.as_slice())?)
}

fn random_array<const N: usize>(rng: &mut SplitMix64) -> Result<[u8; N], Boxed> {
    Ok(<[u8; N]>::try_from(rng.bytes(N).as_slice())?)
}

/// A random index in `0..len`. Returns 0 when `len` is 0.
fn pick(rng: &mut SplitMix64, len: usize) -> usize {
    let bound = u64::try_from(len).unwrap_or(u64::MAX);
    usize::try_from(rng.below(bound)).unwrap_or(0)
}

fn random_byte(rng: &mut SplitMix64) -> u8 {
    rng.next_u64().to_le_bytes()[0]
}

/// Three valid events with different payload shapes: journal sale, reversal, step-up void.
fn bases() -> Result<Vec<(&'static str, Scenario)>, Boxed> {
    Ok(vec![
        ("journal sale", scenario_with(&[])?),
        ("reversal", scenario_with(&[Defect::ReversalNoParent])?),
        ("void", void_scenario_approver_only_in_body()?),
    ])
}

fn flip_bit(bytes: &[u8], index: usize, bit: u32) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    if let Some(byte) = copy.get_mut(index) {
        *byte ^= 1u8 << bit;
    }
    copy
}

/// Replaces, inserts or deletes a few random bytes.
fn mutate(rng: &mut SplitMix64, base: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    let edits = 1 + rng.below(MAX_EDITS);
    for _ in 0..edits {
        match rng.below(EDIT_KINDS) {
            0 => {
                let index = pick(rng, out.len());
                let value = random_byte(rng);
                if let Some(slot) = out.get_mut(index) {
                    *slot = value;
                }
            }
            1 => {
                let index = pick(rng, out.len() + 1);
                let value = random_byte(rng);
                out.insert(index, value);
            }
            _ => {
                if !out.is_empty() {
                    let index = pick(rng, out.len());
                    out.remove(index);
                }
            }
        }
    }
    out
}

#[test]
fn every_strict_prefix_of_a_payload_is_malformed() -> Result<(), Boxed> {
    for (name, mut scenario) in bases()? {
        let full = payload_of(&scenario);
        for len in 0..full.len() {
            set_payload(&mut scenario, full.get(..len).ok_or("prefix")?.to_vec());
            assert_eq!(
                run(&scenario),
                reject(RejectCode::Malformed),
                "{name}: prefix of length {len}"
            );
        }
    }
    Ok(())
}

#[test]
fn every_single_bit_change_of_a_payload_is_rejected() -> Result<(), Boxed> {
    for (name, mut scenario) in bases()? {
        let full = payload_of(&scenario);
        for index in 0..full.len() {
            for bit in 0..BITS_PER_BYTE {
                set_payload(&mut scenario, flip_bit(&full, index, bit));
                let decision = run(&scenario);
                assert!(
                    is_reject(decision),
                    "{name}: byte {index} bit {bit} gave {decision:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn every_one_and_two_byte_payload_is_malformed() -> Result<(), Boxed> {
    let mut scenario = scenario_with(&[])?;
    for first in 0..=u8::MAX {
        set_payload(&mut scenario, vec![first]);
        assert_eq!(
            run(&scenario),
            reject(RejectCode::Malformed),
            "payload [{first:#04x}]"
        );
        for second in 0..=u8::MAX {
            set_payload(&mut scenario, vec![first, second]);
            assert_eq!(
                run(&scenario),
                reject(RejectCode::Malformed),
                "payload [{first:#04x}, {second:#04x}]"
            );
        }
    }
    Ok(())
}

#[test]
fn random_payloads_never_panic_and_are_rejected() -> Result<(), Boxed> {
    let mut rng = SplitMix64::new(RANDOM_SEED);
    let mut scenario = scenario_with(&[])?;
    for round in 0..RANDOM_PAYLOAD_COUNT {
        let len = usize::try_from(rng.below(RANDOM_PAYLOAD_MAX_LEN + 1))?;
        set_payload(&mut scenario, rng.bytes(len));
        let decision = run(&scenario);
        assert!(
            is_reject(decision),
            "round {round}, length {len}: {decision:?}"
        );
    }
    Ok(())
}

#[test]
fn randomly_edited_valid_payloads_are_never_admitted() -> Result<(), Boxed> {
    let mut rng = SplitMix64::new(RANDOM_SEED);
    let mut all = bases()?;
    let originals: Vec<Vec<u8>> = all.iter().map(|(_, s)| payload_of(s)).collect();
    for round in 0..MUTATION_ROUNDS {
        let index = round % all.len();
        let original = originals.get(index).ok_or("original")?;
        let edited = mutate(&mut rng, original);
        if edited == *original {
            continue;
        }
        let (name, scenario) = all.get_mut(index).ok_or("base")?;
        set_payload(scenario, edited);
        let decision = run(scenario);
        assert!(is_reject(decision), "{name}, round {round}: {decision:?}");
    }
    Ok(())
}

/// A head byte followed by `width` bytes of 0xFF: a length that claims the maximum.
fn head_with_max(first: u8, width: usize) -> Vec<u8> {
    let mut bytes = vec![first];
    bytes.extend(vec![0xff; width]);
    bytes
}

fn nested_maps() -> Vec<u8> {
    let mut bytes = Vec::new();
    for _ in 0..DEEP_NESTING_LEVELS {
        bytes.extend_from_slice(&[0xa1, 0x61, 0x61]);
    }
    bytes.push(0x00);
    bytes
}

fn adversarial_payloads() -> Vec<(&'static str, Vec<u8>)> {
    let mut nested_arrays = vec![0x81; DEEP_NESTING_LEVELS];
    nested_arrays.push(0x00);
    let mut nested_in_body = vec![0xa3, 0x64, 0x62, 0x6f, 0x64, 0x79];
    nested_in_body.extend(nested_maps());
    vec![
        ("deeply nested arrays", nested_arrays),
        ("deeply nested maps", nested_maps()),
        ("deeply nested maps under body", nested_in_body),
        ("bytes of maximum 64-bit length", head_with_max(0x5b, 8)),
        ("text of maximum 64-bit length", head_with_max(0x7b, 8)),
        ("array of maximum 64-bit count", head_with_max(0x9b, 8)),
        ("map of maximum 64-bit count", head_with_max(0xbb, 8)),
        ("bytes of maximum 32-bit length", head_with_max(0x5a, 4)),
        ("text of maximum 32-bit length", head_with_max(0x7a, 4)),
        ("array of maximum 32-bit count", head_with_max(0x9a, 4)),
        ("map of maximum 32-bit count", head_with_max(0xba, 4)),
        ("map of maximum 16-bit count", head_with_max(0xb9, 2)),
        ("indefinite map", vec![0xbf, 0xff]),
        ("indefinite array", vec![0x9f, 0xff]),
        ("indefinite bytes", vec![0x5f, 0xff]),
        ("indefinite text", vec![0x7f, 0xff]),
        ("half float", vec![0xf9, 0x00, 0x00]),
        ("double float", head_with_max(0xfb, 8)),
        ("tag", vec![0xc0, 0x00]),
        ("negative integer", vec![0x20]),
        (
            "duplicate map key",
            vec![0xa2, 0x61, 0x61, 0x00, 0x61, 0x61, 0x00],
        ),
        ("all 0xff", vec![0xff; LARGE_PAYLOAD_LEN]),
        ("all zero", vec![0x00; LARGE_PAYLOAD_LEN]),
    ]
}

#[test]
fn hostile_cbor_is_malformed_without_panic() -> Result<(), Boxed> {
    let mut scenario = scenario_with(&[])?;
    for (name, bytes) in adversarial_payloads() {
        set_payload(&mut scenario, bytes);
        assert_eq!(run(&scenario), reject(RejectCode::Malformed), "{name}");
    }
    Ok(())
}

#[test]
fn wrong_field_lengths_are_malformed() -> Result<(), Boxed> {
    let mut rng = SplitMix64::new(RANDOM_SEED);
    let mut mldsa_lens = WRONG_MLDSA_LENS.to_vec();
    for _ in 0..RANDOM_FIELD_LEN_ROUNDS {
        mldsa_lens.push(pick(&mut rng, RANDOM_FIELD_LEN_BOUND));
    }
    for len in mldsa_lens.into_iter().filter(|len| *len != MLDSA65_SIG_LEN) {
        let mut scenario = scenario_with(&[])?;
        set_mldsa_len(&mut scenario, len);
        assert_eq!(
            run(&scenario),
            reject(RejectCode::Malformed),
            "ml-dsa {len}"
        );
    }
    for len in WRONG_ID_LENS {
        let mut scenario = scenario_with(&[])?;
        set_event_id_len(&mut scenario, len);
        assert_eq!(
            run(&scenario),
            reject(RejectCode::Malformed),
            "event_id {len}"
        );
    }
    Ok(())
}

#[test]
fn random_signatures_are_a_bad_device_signature() -> Result<(), Boxed> {
    let mut rng = SplitMix64::new(RANDOM_SEED);
    let mut scenario = scenario_with(&[])?;
    for round in 0..RANDOM_SIGNATURE_ROUNDS {
        let device = random_array::<ED25519_SIG_LEN>(&mut rng)?;
        let actor = random_array::<ED25519_SIG_LEN>(&mut rng)?;
        set_signatures(&mut scenario, device, actor);
        assert_eq!(
            run(&scenario),
            reject(RejectCode::BadDeviceSig),
            "round {round}"
        );
    }
    Ok(())
}

type Keys = (
    [u8; ED25519_PUBKEY_LEN],
    [u8; ED25519_PUBKEY_LEN],
    [u8; ED25519_PUBKEY_LEN],
);

/// The real device, actor and owner keys of the base event.
fn real_keys() -> Result<Keys, Boxed> {
    Ok((
        hex_array(crate::vector_004::DEVICE_PUB_HEX)?,
        hex_array(crate::vector_004::ACTOR_PUB_HEX)?,
        hex_array(crate::common::OWNER_PUB_HEX)?,
    ))
}

#[test]
fn random_public_keys_are_rejected_by_the_check_that_uses_them() -> Result<(), Boxed> {
    let mut rng = SplitMix64::new(RANDOM_SEED);
    let (device, actor, owner) = real_keys()?;
    for round in 0..RANDOM_KEY_ROUNDS {
        let fake = random_array::<ED25519_PUBKEY_LEN>(&mut rng)?;
        let mut scenario = scenario_with(&[])?;
        set_public_keys(&mut scenario, fake, actor, owner);
        assert_eq!(
            run(&scenario),
            reject(RejectCode::BadDeviceSig),
            "device {round}"
        );
        set_public_keys(&mut scenario, device, fake, owner);
        assert_eq!(
            run(&scenario),
            reject(RejectCode::BadActorSig),
            "actor {round}"
        );
        set_public_keys(&mut scenario, device, actor, fake);
        assert_eq!(
            run(&scenario),
            reject(RejectCode::ForbiddenCapability),
            "owner {round}"
        );
    }
    Ok(())
}

#[test]
fn extreme_clock_values_are_clock_drift_and_never_overflow() -> Result<(), Boxed> {
    let occurred_at = crate::vector_tahap_d::OCCURRED_AT_US;
    let day_us: u64 = 24 * 60 * 60 * 1_000_000;
    let drift_us: u64 = 15 * 60 * 1_000_000;
    for clock in EXTREME_TIMES {
        let mut scenario = scenario_with(&[])?;
        set_times(&mut scenario, occurred_at, clock);
        let expected = if clock > occurred_at && clock.abs_diff(occurred_at) > day_us {
            Decision::Quarantine
        } else if occurred_at > clock && occurred_at.abs_diff(clock) > drift_us {
            reject(RejectCode::ClockDrift)
        } else {
            Decision::AdmitLedger
        };
        assert_eq!(run(&scenario), expected, "clock {clock}");
    }
    Ok(())
}

#[test]
fn extreme_occurred_at_breaks_the_signature_before_the_clock_is_read() -> Result<(), Boxed> {
    // Check #4 runs before #9 (ADR-0027), and the signed preimage contains occurred_at.
    for occurred_at in EXTREME_TIMES {
        for clock in EXTREME_TIMES {
            let mut scenario = scenario_with(&[])?;
            set_times(&mut scenario, occurred_at, clock);
            assert_eq!(
                run(&scenario),
                reject(RejectCode::BadDeviceSig),
                "occurred_at {occurred_at}, clock {clock}"
            );
        }
    }
    Ok(())
}
