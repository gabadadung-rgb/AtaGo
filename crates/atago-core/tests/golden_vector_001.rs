//! Golden vector 001 (docs/vektor-emas-001.md). IMMUTABLE: if a test here fails,
//! fix the implementation, never the vector (CLAUDE.md section 4).

use atago_core::chain_hash::compute_event_hash;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_payload;
use atago_core::preimage::{chain_preimage, device_preimage};
use atago_core::signature::verify_ed25519;
use ed25519_dalek::{Signer, SigningKey};
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

const DEVICE_ID_HEX: &str = "019a11010000700080000000000000d1";
const EVENT_ID_HEX: &str = "019a11010000700080000000000000e1";
const ACTOR_ID_HEX: &str = "019a11010000700080000000000000a1";
const OCCURRED_AT_MICROS: i64 = 1_793_491_200_000_000;
const OCCURRED_AT_HEX: &str = "00065f2bb5e24000";
const SCHEMA_VERSION: u64 = 1;
const EVENT_TYPE: &str = "sale";

const PAYLOAD_HEX: &str = "a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";
const DEVICE_PREIMAGE_HEX: &str = "019a11010000700080000000000000d1019a11010000700080000000000000e1000000000000000000000000000000000000000000000000000000000000000000065f2bb5e24000a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";
const CHAIN_PREIMAGE_HEX: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000019a11010000700080000000000000e1a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d610100065f2bb5e24000";
const EVENT_HASH_HEX: &str = "107c1dbc5808c1bcb521ef8ecc1cf9bc6f65d2a7a229e9555535154ddeed71aa";
const SIG_DEVICE_HEX: &str = "7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801";
const SIG_ACTOR_HEX: &str = "a1133cd36f909130478ed195b7a43211534d46c93db06cfd01d04ec03cc694eac151fb8629d8f1ddeff6ff2360e6b12eb9f2476232b5199cb6f28ea9d8e7d206";

// Public RFC 8032 test vectors (not secrets). Test use only.
const DEVICE_SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const DEVICE_PUB_HEX: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ACTOR_SEED_HEX: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
const ACTOR_PUB_HEX: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

const DEVICE_PREIMAGE_LEN: usize = 123;
const CHAIN_PREIMAGE_LEN: usize = 139;
const PAYLOAD_LEN: usize = 51;

fn bytes32(hex_str: &str) -> Result<[u8; 32], Box<dyn Error>> {
    Ok(<[u8; 32]>::try_from(hex::decode(hex_str)?.as_slice())?)
}

fn bytes64(hex_str: &str) -> Result<[u8; 64], Box<dyn Error>> {
    Ok(<[u8; 64]>::try_from(hex::decode(hex_str)?.as_slice())?)
}

struct Fixture {
    device_id: DeviceId,
    event_id: EventId,
    actor_id: ActorId,
    payload: Vec<u8>,
}

fn fixture() -> Result<Fixture, Box<dyn Error>> {
    let device_id = DeviceId::try_from_slice(&hex::decode(DEVICE_ID_HEX)?)?;
    let event_id = EventId::try_from_slice(&hex::decode(EVENT_ID_HEX)?)?;
    let actor_id = ActorId::try_from_slice(&hex::decode(ACTOR_ID_HEX)?)?;
    let payload = encode_payload(SCHEMA_VERSION, EVENT_TYPE, &actor_id)?;
    Ok(Fixture {
        device_id,
        event_id,
        actor_id,
        payload,
    })
}

fn device_bytes(f: &Fixture) -> Vec<u8> {
    device_preimage(
        &f.device_id,
        &f.event_id,
        &Hash32::ZERO,
        OCCURRED_AT_MICROS,
        &f.payload,
    )
}

fn chain_bytes(f: &Fixture) -> Vec<u8> {
    chain_preimage(
        &Hash32::ZERO,
        &Hash32::ZERO,
        &f.event_id,
        &f.payload,
        OCCURRED_AT_MICROS,
    )
}

#[test]
fn blake3_sanity_vectors() {
    let empty = compute_event_hash(b"");
    assert_eq!(
        hex::encode(empty.as_bytes()),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
    let abc = compute_event_hash(b"abc");
    assert_eq!(
        hex::encode(abc.as_bytes()),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );
}

#[test]
fn occurred_at_is_int64_big_endian_micros() {
    assert_eq!(
        hex::encode(OCCURRED_AT_MICROS.to_be_bytes()),
        OCCURRED_AT_HEX
    );
}

#[test]
fn payload_matches_golden() -> TestResult {
    let f = fixture()?;
    assert_eq!(hex::encode(&f.payload), PAYLOAD_HEX);
    assert_eq!(f.payload.len(), PAYLOAD_LEN);
    Ok(())
}

#[test]
fn device_preimage_matches_golden() -> TestResult {
    let f = fixture()?;
    let preimage = device_bytes(&f);
    assert_eq!(preimage.len(), DEVICE_PREIMAGE_LEN);
    assert_eq!(hex::encode(&preimage), DEVICE_PREIMAGE_HEX);
    Ok(())
}

#[test]
fn chain_preimage_matches_golden() -> TestResult {
    let f = fixture()?;
    let preimage = chain_bytes(&f);
    assert_eq!(preimage.len(), CHAIN_PREIMAGE_LEN);
    assert_eq!(hex::encode(&preimage), CHAIN_PREIMAGE_HEX);
    Ok(())
}

#[test]
fn the_two_preimages_are_not_interchangeable() -> TestResult {
    let f = fixture()?;
    assert_ne!(device_bytes(&f), chain_bytes(&f));
    Ok(())
}

#[test]
fn event_hash_matches_golden() -> TestResult {
    let f = fixture()?;
    let hash = compute_event_hash(&chain_bytes(&f));
    assert_eq!(hex::encode(hash.as_bytes()), EVENT_HASH_HEX);
    Ok(())
}

#[test]
fn device_and_actor_sign_the_same_device_preimage() -> TestResult {
    let f = fixture()?;
    let preimage = device_bytes(&f);
    for (seed, public, golden) in [
        (DEVICE_SEED_HEX, DEVICE_PUB_HEX, SIG_DEVICE_HEX),
        (ACTOR_SEED_HEX, ACTOR_PUB_HEX, SIG_ACTOR_HEX),
    ] {
        let signing_key = SigningKey::from_bytes(&bytes32(seed)?);
        assert_eq!(hex::encode(signing_key.verifying_key().to_bytes()), public);
        let produced = signing_key.sign(&preimage).to_bytes();
        assert_eq!(hex::encode(produced), golden);
        verify_ed25519(&bytes32(public)?, &preimage, &bytes64(golden)?)?;
    }
    Ok(())
}

#[test]
fn one_flipped_bit_breaks_both_signatures() -> TestResult {
    let f = fixture()?;
    let mut tampered = device_bytes(&f);
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    for (public, golden) in [
        (DEVICE_PUB_HEX, SIG_DEVICE_HEX),
        (ACTOR_PUB_HEX, SIG_ACTOR_HEX),
    ] {
        let result = verify_ed25519(&bytes32(public)?, &tampered, &bytes64(golden)?);
        assert_eq!(result, Err(DomainError::BadSignature));
    }
    Ok(())
}

#[test]
fn signature_over_event_hash_instead_of_preimage_is_not_the_golden_one() -> TestResult {
    let f = fixture()?;
    let hash = compute_event_hash(&chain_bytes(&f));
    let result = verify_ed25519(
        &bytes32(DEVICE_PUB_HEX)?,
        hash.as_bytes(),
        &bytes64(SIG_DEVICE_HEX)?,
    );
    assert_eq!(result, Err(DomainError::BadSignature));
    Ok(())
}

#[test]
fn schema_zero_is_rejected() -> TestResult {
    let f = fixture()?;
    let result = encode_payload(0, EVENT_TYPE, &f.actor_id);
    assert_eq!(result, Err(DomainError::InvalidSchemaVersion));
    Ok(())
}

#[test]
fn wrong_length_id_is_rejected() {
    let result = EventId::try_from_slice(&[0u8; 15]);
    assert!(matches!(result, Err(DomainError::InvalidLength { .. })));
}
