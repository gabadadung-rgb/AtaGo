//! admit() check #5, device ML-DSA-65 signature (ADR-0035). The valid signature comes from the
//! 5a spike (dilithium-py, independent) over the Vektor Emas 001 device preimage. Every
//! rejection is paired with the accepted control, so an always-reject stub fails.

#[allow(dead_code)]
mod mldsa_spike_data;

use atago_core::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_RHO_LEN, MLDSA65_SIG_LEN};
use atago_core::decision::RejectCode;
use atago_core::device_mldsa_sig_check::check_device_mldsa_signature;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::preimage::device_preimage;
use mldsa_spike_data::{MESSAGE_HEX, PUBLIC_KEY_HEX, SIG_EMPTY_CTX_HEX, SIG_OTHER_CTX_HEX};

type Boxed = Box<dyn std::error::Error>;
type Outcome = Result<Result<(), RejectCode>, Boxed>;

const DEVICE_ID_HEX: &str = "019a11010000700080000000000000d1";
const EVENT_ID_HEX: &str = "019a11010000700080000000000000e1";
const PAYLOAD_HEX: &str = "a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";
/// Vektor Emas 001: 2026-11-01T00:00:00Z in microseconds.
const OCCURRED_AT_MICROS: i64 = 1_793_491_200_000_000;
/// Vektor Emas 001 `sig_ed25519` (64 bytes), used as a wrong-algorithm signature.
const ED25519_SIG_HEX: &str = "7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801";
const RANDOM_SIG_COUNT: usize = 30;
const RANDOM_SEED: u64 = 0x5EED_0000_0000_0035;

struct Raw {
    device_id: Vec<u8>,
    event_id: Vec<u8>,
    prev: Vec<u8>,
    occurred: i64,
    payload: Vec<u8>,
}

fn golden() -> Result<Raw, Boxed> {
    Ok(Raw {
        device_id: hex::decode(DEVICE_ID_HEX)?,
        event_id: hex::decode(EVENT_ID_HEX)?,
        prev: vec![0u8; 32],
        occurred: OCCURRED_AT_MICROS,
        payload: hex::decode(PAYLOAD_HEX)?,
    })
}

fn key() -> Result<[u8; MLDSA65_PUBKEY_LEN], Boxed> {
    Ok(<[u8; MLDSA65_PUBKEY_LEN]>::try_from(
        hex::decode(PUBLIC_KEY_HEX)?.as_slice(),
    )?)
}

fn sig(hex_text: &str) -> Result<[u8; MLDSA65_SIG_LEN], Boxed> {
    Ok(<[u8; MLDSA65_SIG_LEN]>::try_from(
        hex::decode(hex_text)?.as_slice(),
    )?)
}

fn run(raw: &Raw, key: &[u8; MLDSA65_PUBKEY_LEN], sig: &[u8; MLDSA65_SIG_LEN]) -> Outcome {
    let device_id = DeviceId::try_from_slice(&raw.device_id)?;
    let event_id = EventId::try_from_slice(&raw.event_id)?;
    let prev = Hash32::try_from_slice(&raw.prev)?;
    Ok(check_device_mldsa_signature(
        key,
        &device_id,
        &event_id,
        &prev,
        raw.occurred,
        &raw.payload,
        sig,
    ))
}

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
        for chunk in buf.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(word) {
                *dst = src;
            }
        }
    }
}

#[test]
fn preimage_from_envelope_fields_equals_the_signed_message() -> Result<(), Boxed> {
    let raw = golden()?;
    let built = device_preimage(
        &DeviceId::try_from_slice(&raw.device_id)?,
        &EventId::try_from_slice(&raw.event_id)?,
        &Hash32::try_from_slice(&raw.prev)?,
        raw.occurred,
        &raw.payload,
    );
    assert_eq!(built.as_slice(), hex::decode(MESSAGE_HEX)?.as_slice());
    Ok(())
}

#[test]
fn golden_event_is_accepted() -> Result<(), Boxed> {
    assert_eq!(run(&golden()?, &key()?, &sig(SIG_EMPTY_CTX_HEX)?)?, Ok(()));
    Ok(())
}

#[test]
fn one_changed_bit_in_each_preimage_field_is_bad_device_sig() -> Result<(), Boxed> {
    let (k, s) = (key()?, sig(SIG_EMPTY_CTX_HEX)?);
    assert_eq!(run(&golden()?, &k, &s)?, Ok(()));
    let mut cases: Vec<(&str, Raw)> = Vec::new();
    for name in [
        "device_id",
        "event_id",
        "device_prev_hash",
        "occurred_at",
        "payload",
    ] {
        let mut raw = golden()?;
        match name {
            "device_id" => raw.device_id[0] ^= 1,
            "event_id" => raw.event_id[15] ^= 1,
            "device_prev_hash" => raw.prev[31] ^= 1,
            "occurred_at" => raw.occurred ^= 1,
            _ => raw.payload[0] ^= 1,
        }
        cases.push((name, raw));
    }
    for (name, raw) in &cases {
        assert_eq!(run(raw, &k, &s)?, Err(RejectCode::BadDeviceSig), "{name}");
    }
    Ok(())
}

#[test]
fn zero_signature_zero_key_and_zero_t1_key_are_bad_device_sig() -> Result<(), Boxed> {
    let (raw, k, s) = (golden()?, key()?, sig(SIG_EMPTY_CTX_HEX)?);
    assert_eq!(run(&raw, &k, &s)?, Ok(()));
    let zero_sig = [0u8; MLDSA65_SIG_LEN];
    assert_eq!(run(&raw, &k, &zero_sig)?, Err(RejectCode::BadDeviceSig));
    let zero_key = [0u8; MLDSA65_PUBKEY_LEN];
    assert_eq!(run(&raw, &zero_key, &s)?, Err(RejectCode::BadDeviceSig));
    let mut zero_t1 = [0u8; MLDSA65_PUBKEY_LEN];
    zero_t1[..MLDSA65_RHO_LEN].copy_from_slice(&k[..MLDSA65_RHO_LEN]);
    assert_eq!(run(&raw, &zero_t1, &s)?, Err(RejectCode::BadDeviceSig));
    Ok(())
}

#[test]
fn ed25519_signature_in_the_mldsa_slot_is_bad_device_sig() -> Result<(), Boxed> {
    let (raw, k) = (golden()?, key()?);
    assert_eq!(run(&raw, &k, &sig(SIG_EMPTY_CTX_HEX)?)?, Ok(()));
    let mut wrong = [0u8; MLDSA65_SIG_LEN];
    let ed = hex::decode(ED25519_SIG_HEX)?;
    wrong[..ed.len()].copy_from_slice(&ed);
    assert_eq!(run(&raw, &k, &wrong)?, Err(RejectCode::BadDeviceSig));
    Ok(())
}

#[test]
fn signature_with_a_non_empty_context_is_bad_device_sig() -> Result<(), Boxed> {
    let (raw, k) = (golden()?, key()?);
    assert_eq!(run(&raw, &k, &sig(SIG_EMPTY_CTX_HEX)?)?, Ok(()));
    assert_eq!(
        run(&raw, &k, &sig(SIG_OTHER_CTX_HEX)?)?,
        Err(RejectCode::BadDeviceSig)
    );
    Ok(())
}

#[test]
fn signature_valid_for_another_event_is_bad_device_sig() -> Result<(), Boxed> {
    let (k, s) = (key()?, sig(SIG_EMPTY_CTX_HEX)?);
    assert_eq!(run(&golden()?, &k, &s)?, Ok(()));
    let mut other = golden()?;
    other.event_id = hex::decode("019a11010000700080000000000000e2")?;
    assert_eq!(run(&other, &k, &s)?, Err(RejectCode::BadDeviceSig));
    Ok(())
}

#[test]
fn random_signatures_are_bad_device_sig_without_panic() -> Result<(), Boxed> {
    let (raw, k) = (golden()?, key()?);
    assert_eq!(run(&raw, &k, &sig(SIG_EMPTY_CTX_HEX)?)?, Ok(()));
    let mut rng = SplitMix64(RANDOM_SEED);
    for _ in 0..RANDOM_SIG_COUNT {
        let mut random = [0u8; MLDSA65_SIG_LEN];
        rng.fill(&mut random);
        assert_eq!(run(&raw, &k, &random)?, Err(RejectCode::BadDeviceSig));
    }
    Ok(())
}
