//! Golden vector 004, step-up event (docs/vektor-emas-004.md + hitung_vektor_004.py).
//! IMMUTABLE: if a test here fails, fix the implementation, never the vector.

mod vector_004;

use atago_core::chain_hash::compute_event_hash;
use atago_core::constants::{APPROVE_SIGNATURE_PREFIX, CAP_CERT_SIGNATURE_PREFIX};
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_payload;
use atago_core::preimage::{chain_preimage, device_preimage};
use atago_core::signature::verify_ed25519;
use ed25519_dalek::{Signer, SigningKey};
use std::error::Error;
use vector_004::{
    ACTOR_CERT_HEX, ACTOR_CERT_SIG_HEX, ACTOR_ID_HEX, ACTOR_PUB_HEX, APPROVER_CERT_HEX,
    APPROVER_CERT_SIG_HEX, APPROVER_PUB_HEX, CHAIN_PREIMAGE_HEX, CHAIN_PREIMAGE_LEN, DEVICE_ID_HEX,
    DEVICE_PREIMAGE_HEX, DEVICE_PREIMAGE_LEN, DEVICE_PREV_HASH_HEX, DEVICE_PUB_HEX, EVENT_HASH_HEX,
    EVENT_ID_HEX, OCCURRED_AT_US, OWNER_PUB_HEX, PAYLOAD_HEX, PAYLOAD_LEN, PREV_EVENT_HASH_HEX,
    SIG_ACTOR_HEX, SIG_APPROVER_HEX, SIG_DEVICE_HEX, WRONG_APPROVER_SIGNATURES,
};

type TestResult = Result<(), Box<dyn Error>>;

const SCHEMA_VERSION: u64 = 1;
const EVENT_TYPE: &str = "void";
const OCCURRED_AT_HEX: &str = "00065f2bb600c480";
const APPROVE_PREFIX_LEN: usize = 17;
const CAP_CERT_PREFIX_LEN: usize = 18;

// Vektor Emas 002 (event sebelumnya), disalin dari golden_vector_002_event.rs.
const DEVICE_PREIMAGE_002_HEX: &str = "019a11010000700080000000000000d1019a11010000700080000000000000e22608bf2bc37e22a69c164d0a769a2cc10ac02fdf94f2d85361cd739b232f485300065f2bb5f18240a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";
const EVENT_HASH_002_HEX: &str = "cfefc2764ddc5883595d2310834a52622950de163d3ddcef28d2a34c32699826";

// Public test seeds (not secrets). Test use only.
const DEVICE_SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const ACTOR_SEED_HEX: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
const APPROVER_SEED: [u8; 32] = *b"ATAGO-TEST-APPROVER-NOT-SECRET-1";

fn bytes32(hex_str: &str) -> Result<[u8; 32], Box<dyn Error>> {
    Ok(<[u8; 32]>::try_from(hex::decode(hex_str)?.as_slice())?)
}

fn bytes64(hex_str: &str) -> Result<[u8; 64], Box<dyn Error>> {
    Ok(<[u8; 64]>::try_from(hex::decode(hex_str)?.as_slice())?)
}

struct Fixture {
    device_id: DeviceId,
    event_id: EventId,
    payload: Vec<u8>,
    head: Hash32,
}

fn fixture() -> Result<Fixture, Box<dyn Error>> {
    let actor_id = ActorId::try_from_slice(&hex::decode(ACTOR_ID_HEX)?)?;
    Ok(Fixture {
        device_id: DeviceId::try_from_slice(&hex::decode(DEVICE_ID_HEX)?)?,
        event_id: EventId::try_from_slice(&hex::decode(EVENT_ID_HEX)?)?,
        payload: encode_payload(SCHEMA_VERSION, EVENT_TYPE, &actor_id)?,
        head: Hash32::from_bytes(bytes32(DEVICE_PREV_HASH_HEX)?),
    })
}

fn preimage(f: &Fixture) -> Vec<u8> {
    device_preimage(
        &f.device_id,
        &f.event_id,
        &f.head,
        OCCURRED_AT_US,
        &f.payload,
    )
}

fn approver_message(f: &Fixture) -> Vec<u8> {
    [APPROVE_SIGNATURE_PREFIX, preimage(f).as_slice()].concat()
}

#[test]
fn occurred_at_is_int64_big_endian_micros() {
    assert_eq!(hex::encode(OCCURRED_AT_US.to_be_bytes()), OCCURRED_AT_HEX);
}

#[test]
fn payload_matches_golden() -> TestResult {
    let f = fixture()?;
    assert_eq!(f.payload.len(), PAYLOAD_LEN);
    assert_eq!(hex::encode(&f.payload), PAYLOAD_HEX);
    Ok(())
}

#[test]
fn device_preimage_matches_golden() -> TestResult {
    let bytes = preimage(&fixture()?);
    assert_eq!(bytes.len(), DEVICE_PREIMAGE_LEN);
    assert_eq!(hex::encode(&bytes), DEVICE_PREIMAGE_HEX);
    Ok(())
}

#[test]
fn chain_preimage_and_event_hash_match_golden() -> TestResult {
    let f = fixture()?;
    let prev_event = Hash32::from_bytes(bytes32(PREV_EVENT_HASH_HEX)?);
    let bytes = chain_preimage(
        &prev_event,
        &f.head,
        &f.event_id,
        &f.payload,
        OCCURRED_AT_US,
    );
    assert_eq!(bytes.len(), CHAIN_PREIMAGE_LEN);
    assert_eq!(hex::encode(&bytes), CHAIN_PREIMAGE_HEX);
    let hash = compute_event_hash(&bytes);
    assert_eq!(hex::encode(hash.as_bytes()), EVENT_HASH_HEX);
    Ok(())
}

#[test]
fn event_004_links_to_event_002_on_both_chains() -> TestResult {
    let head = next_device_head(&hex::decode(DEVICE_PREIMAGE_002_HEX)?)?;
    assert_eq!(hex::encode(head.as_bytes()), DEVICE_PREV_HASH_HEX);
    assert_eq!(PREV_EVENT_HASH_HEX, EVENT_HASH_002_HEX);
    Ok(())
}

#[test]
fn prefix_lengths_are_exact() {
    assert_eq!(APPROVE_SIGNATURE_PREFIX.len(), APPROVE_PREFIX_LEN);
    assert_eq!(APPROVE_SIGNATURE_PREFIX, b"ATAGO_APPROVE_V1:");
    assert_eq!(CAP_CERT_SIGNATURE_PREFIX.len(), CAP_CERT_PREFIX_LEN);
}

#[test]
fn device_and_actor_sign_the_plain_preimage() -> TestResult {
    let message = preimage(&fixture()?);
    for (seed, public, golden) in [
        (DEVICE_SEED_HEX, DEVICE_PUB_HEX, SIG_DEVICE_HEX),
        (ACTOR_SEED_HEX, ACTOR_PUB_HEX, SIG_ACTOR_HEX),
    ] {
        let produced = SigningKey::from_bytes(&bytes32(seed)?).sign(&message);
        assert_eq!(hex::encode(produced.to_bytes()), golden);
        verify_ed25519(&bytes32(public)?, &message, &bytes64(golden)?)?;
    }
    Ok(())
}

#[test]
fn approver_signs_prefix_then_preimage() -> TestResult {
    let f = fixture()?;
    let message = approver_message(&f);
    assert_eq!(message.len(), APPROVE_PREFIX_LEN + DEVICE_PREIMAGE_LEN);
    let produced = SigningKey::from_bytes(&APPROVER_SEED).sign(&message);
    assert_eq!(hex::encode(produced.to_bytes()), SIG_APPROVER_HEX);
    let public = bytes32(APPROVER_PUB_HEX)?;
    verify_ed25519(&public, &message, &bytes64(SIG_APPROVER_HEX)?)?;
    let plain = verify_ed25519(&public, &preimage(&f), &bytes64(SIG_APPROVER_HEX)?);
    assert_eq!(plain, Err(DomainError::BadSignature));
    Ok(())
}

#[test]
fn every_wrong_approver_signature_fails_verification() -> TestResult {
    let message = approver_message(&fixture()?);
    let public = bytes32(APPROVER_PUB_HEX)?;
    assert_eq!(WRONG_APPROVER_SIGNATURES.len(), 10);
    for (cause, sig_hex) in WRONG_APPROVER_SIGNATURES {
        let result = verify_ed25519(&public, &message, &bytes64(sig_hex)?);
        assert_eq!(result, Err(DomainError::BadSignature), "{cause}");
    }
    Ok(())
}

#[test]
fn owner_signs_both_certificates_with_the_certificate_prefix() -> TestResult {
    let owner = bytes32(OWNER_PUB_HEX)?;
    for (cert_hex, sig_hex) in [
        (ACTOR_CERT_HEX, ACTOR_CERT_SIG_HEX),
        (APPROVER_CERT_HEX, APPROVER_CERT_SIG_HEX),
    ] {
        let cert = hex::decode(cert_hex)?;
        let message = [CAP_CERT_SIGNATURE_PREFIX, cert.as_slice()].concat();
        verify_ed25519(&owner, &message, &bytes64(sig_hex)?)?;
        let plain = verify_ed25519(&owner, &cert, &bytes64(sig_hex)?);
        assert_eq!(plain, Err(DomainError::BadSignature));
    }
    Ok(())
}
