//! ADR-0034 compile spike: `ml-dsa` must accept what an independent implementation signed.
//!
//! Data: `hitung_vektor_mldsa_spike.py` (dilithium-py 1.5.1, pure Python). Not part of the
//! frozen byte contract. Compiled only with the `mldsa65` feature. Run with:
//! `cargo test -p atago-core --features foundation-ed25519,mldsa65 --test mldsa_spike`

#![cfg(feature = "mldsa65")]

mod mldsa_spike_data;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};
use mldsa_spike_data::{
    MESSAGE_HEX, OTHER_CTX, PUBLIC_KEY_HEX, SIG_EMPTY_CTX_HEX, SIG_OTHER_CTX_HEX,
};
use std::time::Instant;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EMPTY_CTX: &[u8] = b"";
const SIG_LEN: usize = 3309;
const PUBKEY_LEN: usize = 1952;
/// Every n-th signature byte is flipped in the bit-flip test (about 55 verifications).
const SIG_FLIP_STRIDE: usize = 61;
/// Every n-th message byte is flipped in the message-flip test.
const MSG_FLIP_STRIDE: usize = 7;
/// Number of random signatures that must be rejected without a panic.
const RANDOM_SIG_COUNT: usize = 100;
/// Fixed seed so the random inputs are the same on every machine.
const RANDOM_SEED: u64 = 0x5EED_0000_0000_0034;
/// Repetitions for the (informational) timing line.
const TIMING_RUNS: u32 = 10;

fn key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey<MlDsa65>, Box<dyn std::error::Error>> {
    let encoded =
        EncodedVerifyingKey::<MlDsa65>::try_from(bytes).map_err(|_| "public key length")?;
    Ok(VerifyingKey::<MlDsa65>::decode(&encoded))
}

/// `None` when the bytes have the wrong length or do not decode (FIPS 204 sigDecode).
fn signature_from_bytes(bytes: &[u8]) -> Option<Signature<MlDsa65>> {
    let encoded = EncodedSignature::<MlDsa65>::try_from(bytes).ok()?;
    Signature::<MlDsa65>::decode(&encoded)
}

/// True only when the signature decodes and verifies. Anything else counts as a rejection.
fn accepts(key: &VerifyingKey<MlDsa65>, message: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    signature_from_bytes(sig).is_some_and(|parsed| key.verify_with_context(message, ctx, &parsed))
}

struct Fixture {
    key: VerifyingKey<MlDsa65>,
    message: Vec<u8>,
    sig_empty_ctx: Vec<u8>,
    sig_other_ctx: Vec<u8>,
}

fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    Ok(Fixture {
        key: key_from_bytes(&hex::decode(PUBLIC_KEY_HEX)?)?,
        message: hex::decode(MESSAGE_HEX)?,
        sig_empty_ctx: hex::decode(SIG_EMPTY_CTX_HEX)?,
        sig_other_ctx: hex::decode(SIG_OTHER_CTX_HEX)?,
    })
}

/// Small deterministic generator (same SplitMix64 idea as ADR-0033). No new dependency.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        let mut word = 0u64;
        for (index, byte) in buf.iter_mut().enumerate() {
            if index % 8 == 0 {
                word = self.next_u64();
            }
            *byte = word.to_le_bytes()[0];
            word >>= 8;
        }
    }
}

#[test]
fn independent_signature_is_accepted() -> TestResult {
    let f = fixture()?;
    assert_eq!(f.sig_empty_ctx.len(), SIG_LEN);
    assert!(accepts(&f.key, &f.message, EMPTY_CTX, &f.sig_empty_ctx));
    Ok(())
}

#[test]
fn verifier_trait_uses_the_empty_context() -> TestResult {
    let f = fixture()?;
    let sig = signature_from_bytes(&f.sig_empty_ctx).ok_or("signature must decode")?;
    assert!(f.key.verify(&f.message, &sig).is_ok());
    let other = signature_from_bytes(&f.sig_other_ctx).ok_or("signature must decode")?;
    assert!(f.key.verify(&f.message, &other).is_err());
    Ok(())
}

#[test]
fn context_string_is_enforced_in_both_directions() -> TestResult {
    let f = fixture()?;
    assert!(accepts(&f.key, &f.message, OTHER_CTX, &f.sig_other_ctx));
    assert!(!accepts(&f.key, &f.message, EMPTY_CTX, &f.sig_other_ctx));
    assert!(!accepts(&f.key, &f.message, OTHER_CTX, &f.sig_empty_ctx));
    Ok(())
}

#[test]
fn flipped_signature_bits_are_rejected() -> TestResult {
    let f = fixture()?;
    let mut indexes: Vec<usize> = (0..SIG_LEN).step_by(SIG_FLIP_STRIDE).collect();
    indexes.push(SIG_LEN - 1);
    let accepted: Vec<usize> = indexes
        .into_iter()
        .filter(|&index| {
            let mut sig = f.sig_empty_ctx.clone();
            sig[index] ^= 1 << (index % 8);
            accepts(&f.key, &f.message, EMPTY_CTX, &sig)
        })
        .collect();
    assert!(accepted.is_empty(), "accepted at byte indexes {accepted:?}");
    Ok(())
}

#[test]
fn flipped_message_bits_are_rejected() -> TestResult {
    let f = fixture()?;
    for index in (0..f.message.len()).step_by(MSG_FLIP_STRIDE) {
        let mut message = f.message.clone();
        message[index] ^= 1;
        assert!(!accepts(&f.key, &message, EMPTY_CTX, &f.sig_empty_ctx));
    }
    Ok(())
}

#[test]
fn all_zero_signature_is_rejected() -> TestResult {
    let f = fixture()?;
    let zero = [0u8; SIG_LEN];
    assert!(!accepts(&f.key, &f.message, EMPTY_CTX, &zero));
    Ok(())
}

#[test]
fn all_zero_public_key_rejects_a_valid_signature() -> TestResult {
    let f = fixture()?;
    let zero_key = key_from_bytes(&[0u8; PUBKEY_LEN])?;
    assert!(!accepts(&zero_key, &f.message, EMPTY_CTX, &f.sig_empty_ctx));
    Ok(())
}

#[test]
fn wrong_lengths_are_rejected() -> TestResult {
    let f = fixture()?;
    for len in [0, 1, SIG_LEN - 1, SIG_LEN + 1, 2 * SIG_LEN] {
        let mut sig = f.sig_empty_ctx.clone();
        sig.resize(len, 0);
        assert!(signature_from_bytes(&sig).is_none(), "length {len}");
    }
    for len in [0, 1, PUBKEY_LEN - 1, PUBKEY_LEN + 1] {
        assert!(key_from_bytes(&vec![0u8; len]).is_err(), "length {len}");
    }
    Ok(())
}

#[test]
fn random_signatures_are_rejected_without_panic() -> TestResult {
    let f = fixture()?;
    let mut rng = SplitMix64(RANDOM_SEED);
    for _ in 0..RANDOM_SIG_COUNT {
        let mut sig = [0u8; SIG_LEN];
        rng.fill(&mut sig);
        assert!(!accepts(&f.key, &f.message, EMPTY_CTX, &sig));
    }
    Ok(())
}

#[test]
fn verify_cost_is_recorded() -> TestResult {
    let f = fixture()?;
    let key_start = Instant::now();
    let _key = key_from_bytes(&hex::decode(PUBLIC_KEY_HEX)?)?;
    let key_time = key_start.elapsed();
    let start = Instant::now();
    for _ in 0..TIMING_RUNS {
        assert!(accepts(&f.key, &f.message, EMPTY_CTX, &f.sig_empty_ctx));
    }
    let per_verify = start.elapsed() / TIMING_RUNS;
    eprintln!(
        "ADR-0034 timing (this build profile): key decode {key_time:?}, verify {per_verify:?}"
    );
    Ok(())
}
