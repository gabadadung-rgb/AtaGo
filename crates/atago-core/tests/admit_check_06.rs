//! admit() check #6, actor Ed25519 signature (SAD 4.5, section 5; ADR-0015).
//! The actor signs the same device preimage as the device (SAD 4.5). Every rejection is
//! paired with the accepted golden control, so an always-reject or always-accept stub fails.

use atago_core::actor_sig_check::check_actor_signature;
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, UUID_LEN};
use atago_core::decision::RejectCode;
use atago_core::ids::{DeviceId, EventId, Hash32};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DEVICE_ID: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd1,
];
const EVENT_ID: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe1,
];
const OCCURRED_AT_MICROS: i64 = 1_793_491_200_000_000;

/// Payload of Vektor Emas 001, 51 bytes.
const GOLDEN_PAYLOAD: [u8; 51] = [
    0xa3, 0x64, 0x62, 0x6f, 0x64, 0x79, 0xa1, 0x68, 0x61, 0x63, 0x74, 0x6f, 0x72, 0x5f, 0x69, 0x64,
    0x50, 0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xa1, 0x64, 0x74, 0x79, 0x70, 0x65, 0x64, 0x73, 0x61, 0x6c, 0x65, 0x66, 0x73, 0x63, 0x68, 0x65,
    0x6d, 0x61, 0x01,
];

const DEVICE_PUBLIC_HEX: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ACTOR_PUBLIC_HEX: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
const DEVICE_SIG_HEX: &str = "7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801";
const ACTOR_SIG_HEX: &str = "a1133cd36f909130478ed195b7a43211534d46c93db06cfd01d04ec03cc694eac151fb8629d8f1ddeff6ff2360e6b12eb9f2476232b5199cb6f28ea9d8e7d206";

fn hex<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    if text.len() != N * 2 {
        return Err("hex length mismatch".into());
    }
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(out)
}

#[derive(Clone)]
struct Case {
    public_key: [u8; ED25519_PUBKEY_LEN],
    device_id: [u8; UUID_LEN],
    event_id: [u8; UUID_LEN],
    device_prev_hash: [u8; HASH_LEN],
    occurred_at: i64,
    payload: Vec<u8>,
    signature: [u8; ED25519_SIG_LEN],
}

fn golden() -> Result<Case, Box<dyn std::error::Error>> {
    Ok(Case {
        public_key: hex(ACTOR_PUBLIC_HEX)?,
        device_id: DEVICE_ID,
        event_id: EVENT_ID,
        device_prev_hash: Hash32::ZERO.as_bytes().to_owned(),
        occurred_at: OCCURRED_AT_MICROS,
        payload: GOLDEN_PAYLOAD.to_vec(),
        signature: hex(ACTOR_SIG_HEX)?,
    })
}

fn run(case: &Case) -> Result<(), RejectCode> {
    check_actor_signature(
        &case.public_key,
        &DeviceId::from_bytes(case.device_id),
        &EventId::from_bytes(case.event_id),
        &Hash32::from_bytes(case.device_prev_hash),
        case.occurred_at,
        &case.payload,
        &case.signature,
    )
}

fn assert_bad(case: &Case, label: &str) {
    assert_eq!(run(case), Err(RejectCode::BadActorSig), "{label}");
}

#[test]
fn golden_vector_001_is_accepted() -> TestResult {
    assert_eq!(run(&golden()?), Ok(()));
    Ok(())
}

#[test]
fn flipped_bit_in_each_signed_field_is_rejected() -> TestResult {
    let base = golden()?;

    let mut case = base.clone();
    case.device_id[0] ^= 1;
    assert_bad(&case, "device_id");

    let mut case = base.clone();
    case.event_id[0] ^= 1;
    assert_bad(&case, "event_id");

    let mut case = base.clone();
    case.device_prev_hash[0] ^= 1;
    assert_bad(&case, "device_prev_hash");

    let mut case = base.clone();
    case.occurred_at ^= 1;
    assert_bad(&case, "occurred_at");

    let mut case = base.clone();
    if let Some(last) = case.payload.last_mut() {
        *last ^= 1;
    }
    assert_bad(&case, "payload last byte");

    let mut case = base;
    case.signature[0] ^= 1;
    assert_bad(&case, "signature");
    Ok(())
}

#[test]
fn payload_length_change_is_rejected() -> TestResult {
    let mut longer = golden()?;
    longer.payload.push(0x00);
    assert_bad(&longer, "payload with extra byte");

    let mut shorter = golden()?;
    shorter.payload.pop();
    assert_bad(&shorter, "payload with last byte removed");
    Ok(())
}

#[test]
fn device_signature_is_not_an_actor_signature() -> TestResult {
    let mut case = golden()?;
    case.signature = hex(DEVICE_SIG_HEX)?;
    assert_bad(&case, "valid device signature under the actor key");
    Ok(())
}

#[test]
fn actor_signature_does_not_verify_under_the_device_key() -> TestResult {
    let mut case = golden()?;
    case.public_key = hex(DEVICE_PUBLIC_HEX)?;
    assert_bad(&case, "actor signature under the device key");
    Ok(())
}

#[test]
fn all_zero_signature_is_rejected() -> TestResult {
    let mut case = golden()?;
    case.signature = [0u8; ED25519_SIG_LEN];
    assert_bad(&case, "zero signature");
    Ok(())
}

#[test]
fn weak_public_keys_are_rejected() -> TestResult {
    let mut identity = [0u8; ED25519_PUBKEY_LEN];
    if let Some(first) = identity.first_mut() {
        *first = 1;
    }
    for (label, key) in [
        ("identity point", identity),
        ("all zero", [0u8; ED25519_PUBKEY_LEN]),
    ] {
        let mut case = golden()?;
        case.public_key = key;
        assert_bad(&case, label);
    }
    Ok(())
}
