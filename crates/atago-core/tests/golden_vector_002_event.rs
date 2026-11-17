//! Golden vector 002, full event (docs/adr/0004 + hitung_vektor_002.py).
//! IMMUTABLE: if a test here fails, fix the implementation, never the vector.

use atago_core::chain_hash::compute_event_hash;
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_payload;
use atago_core::preimage::{chain_preimage, device_preimage};
use atago_core::signature::verify_ed25519;
use ed25519_dalek::{Signer, SigningKey};
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

const DEVICE_ID_HEX: &str = "019a11010000700080000000000000d1";
const EVENT_ID_001_HEX: &str = "019a11010000700080000000000000e1";
const EVENT_ID_002_HEX: &str = "019a11010000700080000000000000e2";
const ACTOR_ID_HEX: &str = "019a11010000700080000000000000a1";
const SCHEMA_VERSION: u64 = 1;
const EVENT_TYPE: &str = "sale";

const OCCURRED_AT_001_MICROS: i64 = 1_793_491_200_000_000;
const OCCURRED_AT_002_MICROS: i64 = 1_793_491_201_000_000;
const OCCURRED_AT_002_HEX: &str = "00065f2bb5f18240";

const DEVICE_PREV_HASH_002_HEX: &str =
    "2608bf2bc37e22a69c164d0a769a2cc10ac02fdf94f2d85361cd739b232f4853";
const PREV_EVENT_HASH_002_HEX: &str =
    "107c1dbc5808c1bcb521ef8ecc1cf9bc6f65d2a7a229e9555535154ddeed71aa";
const DEVICE_PREIMAGE_002_HEX: &str = "019a11010000700080000000000000d1019a11010000700080000000000000e22608bf2bc37e22a69c164d0a769a2cc10ac02fdf94f2d85361cd739b232f485300065f2bb5f18240a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";
const CHAIN_PREIMAGE_002_HEX: &str = "107c1dbc5808c1bcb521ef8ecc1cf9bc6f65d2a7a229e9555535154ddeed71aa2608bf2bc37e22a69c164d0a769a2cc10ac02fdf94f2d85361cd739b232f4853019a11010000700080000000000000e2a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d610100065f2bb5f18240";
const EVENT_HASH_002_HEX: &str = "cfefc2764ddc5883595d2310834a52622950de163d3ddcef28d2a34c32699826";
const SIG_DEVICE_002_HEX: &str = "ee09419e3e67022ddef3bc7a56decd3384e987da38a6ae52b3d5f9ffb9d0b86cc102e4c47d09e506b03221779372339b9db21b8ac7c9a8d8f6217d2eb3554f03";
const SIG_ACTOR_002_HEX: &str = "72bbeb77f132c7a4cc08e9e691a4e935ca6644ae323f26e952cd1adb790260e0ce0986f3d3005919a73b5fd5545df13e4d4e7f1f21c23732d25f3be787bbfc02";

// Public RFC 8032 test vectors (not secrets). Test use only.
const DEVICE_SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const DEVICE_PUB_HEX: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ACTOR_SEED_HEX: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
const ACTOR_PUB_HEX: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

const DEVICE_PREIMAGE_LEN: usize = 123;
const CHAIN_PREIMAGE_LEN: usize = 139;

fn bytes32(hex_str: &str) -> Result<[u8; 32], Box<dyn Error>> {
    Ok(<[u8; 32]>::try_from(hex::decode(hex_str)?.as_slice())?)
}

fn bytes64(hex_str: &str) -> Result<[u8; 64], Box<dyn Error>> {
    Ok(<[u8; 64]>::try_from(hex::decode(hex_str)?.as_slice())?)
}

struct Fixture {
    device_id: DeviceId,
    event_id_001: EventId,
    event_id_002: EventId,
    payload: Vec<u8>,
}

fn fixture() -> Result<Fixture, Box<dyn Error>> {
    let actor_id = ActorId::try_from_slice(&hex::decode(ACTOR_ID_HEX)?)?;
    Ok(Fixture {
        device_id: DeviceId::try_from_slice(&hex::decode(DEVICE_ID_HEX)?)?,
        event_id_001: EventId::try_from_slice(&hex::decode(EVENT_ID_001_HEX)?)?,
        event_id_002: EventId::try_from_slice(&hex::decode(EVENT_ID_002_HEX)?)?,
        payload: encode_payload(SCHEMA_VERSION, EVENT_TYPE, &actor_id)?,
    })
}

fn preimage_001(f: &Fixture) -> Vec<u8> {
    device_preimage(
        &f.device_id,
        &f.event_id_001,
        &Hash32::ZERO,
        OCCURRED_AT_001_MICROS,
        &f.payload,
    )
}

fn preimage_002(f: &Fixture) -> Result<Vec<u8>, Box<dyn Error>> {
    let head = Hash32::from_bytes(bytes32(DEVICE_PREV_HASH_002_HEX)?);
    Ok(device_preimage(
        &f.device_id,
        &f.event_id_002,
        &head,
        OCCURRED_AT_002_MICROS,
        &f.payload,
    ))
}

fn chain_002(f: &Fixture) -> Result<Vec<u8>, Box<dyn Error>> {
    let prev_event = Hash32::from_bytes(bytes32(PREV_EVENT_HASH_002_HEX)?);
    let head = Hash32::from_bytes(bytes32(DEVICE_PREV_HASH_002_HEX)?);
    Ok(chain_preimage(
        &prev_event,
        &head,
        &f.event_id_002,
        &f.payload,
        OCCURRED_AT_002_MICROS,
    ))
}

#[test]
fn occurred_at_002_is_int64_big_endian_micros() {
    assert_eq!(
        hex::encode(OCCURRED_AT_002_MICROS.to_be_bytes()),
        OCCURRED_AT_002_HEX
    );
}

#[test]
fn device_preimage_002_matches_golden() -> TestResult {
    let preimage = preimage_002(&fixture()?)?;
    assert_eq!(preimage.len(), DEVICE_PREIMAGE_LEN);
    assert_eq!(hex::encode(&preimage), DEVICE_PREIMAGE_002_HEX);
    Ok(())
}

#[test]
fn chain_preimage_002_matches_golden() -> TestResult {
    let preimage = chain_002(&fixture()?)?;
    assert_eq!(preimage.len(), CHAIN_PREIMAGE_LEN);
    assert_eq!(hex::encode(&preimage), CHAIN_PREIMAGE_002_HEX);
    Ok(())
}

#[test]
fn event_hash_002_matches_golden() -> TestResult {
    let hash = compute_event_hash(&chain_002(&fixture()?)?);
    assert_eq!(hex::encode(hash.as_bytes()), EVENT_HASH_002_HEX);
    Ok(())
}

#[test]
fn event_002_links_to_event_001_on_both_chains() -> TestResult {
    let f = fixture()?;
    let head = next_device_head(&preimage_001(&f))?;
    assert_eq!(hex::encode(head.as_bytes()), DEVICE_PREV_HASH_002_HEX);
    let hash_001 = compute_event_hash(&chain_preimage(
        &Hash32::ZERO,
        &Hash32::ZERO,
        &f.event_id_001,
        &f.payload,
        OCCURRED_AT_001_MICROS,
    ));
    assert_eq!(hex::encode(hash_001.as_bytes()), PREV_EVENT_HASH_002_HEX);
    Ok(())
}

#[test]
fn device_and_actor_sign_the_same_preimage_002() -> TestResult {
    let preimage = preimage_002(&fixture()?)?;
    for (seed, public, golden) in [
        (DEVICE_SEED_HEX, DEVICE_PUB_HEX, SIG_DEVICE_002_HEX),
        (ACTOR_SEED_HEX, ACTOR_PUB_HEX, SIG_ACTOR_002_HEX),
    ] {
        let signing_key = SigningKey::from_bytes(&bytes32(seed)?);
        let produced = signing_key.sign(&preimage).to_bytes();
        assert_eq!(hex::encode(produced), golden);
        verify_ed25519(&bytes32(public)?, &preimage, &bytes64(golden)?)?;
    }
    Ok(())
}

#[test]
fn signatures_of_event_002_do_not_verify_event_001() -> TestResult {
    let preimage = preimage_001(&fixture()?);
    for (public, golden) in [
        (DEVICE_PUB_HEX, SIG_DEVICE_002_HEX),
        (ACTOR_PUB_HEX, SIG_ACTOR_002_HEX),
    ] {
        let result = verify_ed25519(&bytes32(public)?, &preimage, &bytes64(golden)?);
        assert_eq!(result, Err(DomainError::BadSignature));
    }
    Ok(())
}
