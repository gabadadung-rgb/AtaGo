//! admit() assembly, device stage: checks #7, #4, #6, #8 in ADR-0027 order (ADR-0026, ADR-0028).
//! The base is the Vektor Emas 001 event with its real device and actor signatures, an ACTIVE
//! record and a zero device head. Each case changes exactly one thing from the base, except
//! the two-defect cases that test priority. Every rejection class has an accepted control, so
//! an always-reject or always-accept stub fails.
#![cfg(feature = "foundation-ed25519")]

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit_stages::{check_device_stage, check_shape, DeviceStageInput, ShapeInput};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::type_registry::TypeRegistry;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DEVICE_ID: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd1,
];
const EVENT_ID_001: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe1,
];
const EVENT_ID_002: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe2,
];
const ACTOR_ID: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1,
];
const OCCURRED_AT_001: i64 = 1_793_491_200_000_000;
const OCCURRED_AT_002: i64 = 1_793_491_201_000_000;

/// Vektor Emas 001 payload, 51 bytes: schema 1, type "sale". Same payload in event 002.
const PAYLOAD_HEX: &str = "a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";

const DEVICE_PUB_HEX: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ACTOR_PUB_HEX: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

const SIG_DEVICE_001_HEX: &str = "7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801";
const SIG_ACTOR_001_HEX: &str = "a1133cd36f909130478ed195b7a43211534d46c93db06cfd01d04ec03cc694eac151fb8629d8f1ddeff6ff2360e6b12eb9f2476232b5199cb6f28ea9d8e7d206";

/// Vektor Emas 002: head after event 001 (ADR-0004) and the signatures of event 002.
const DEVICE_HEAD_002_HEX: &str =
    "2608bf2bc37e22a69c164d0a769a2cc10ac02fdf94f2d85361cd739b232f4853";
const SIG_DEVICE_002_HEX: &str = "ee09419e3e67022ddef3bc7a56decd3384e987da38a6ae52b3d5f9ffb9d0b86cc102e4c47d09e506b03221779372339b9db21b8ac7c9a8d8f6217d2eb3554f03";
const SIG_ACTOR_002_HEX: &str = "72bbeb77f132c7a4cc08e9e691a4e935ca6644ae323f26e952cd1adb790260e0ce0986f3d3005919a73b5fd5545df13e4d4e7f1f21c23732d25f3be787bbfc02";

const ALL_STATUSES: [DeviceStatus; 3] = [
    DeviceStatus::Active,
    DeviceStatus::Stale,
    DeviceStatus::Revoked,
];

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    Ok(<[u8; N]>::try_from(hex::decode(text)?.as_slice())?)
}

fn flip_bit<const N: usize>(mut bytes: [u8; N], index: usize) -> [u8; N] {
    if let Some(byte) = bytes.get_mut(index) {
        *byte ^= 1;
    }
    bytes
}

/// Everything the two stages read, owned, so a test can break exactly one field.
#[derive(Clone)]
struct Scenario {
    event_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    device_prev_hash: [u8; HASH_LEN],
    sig_device: [u8; ED25519_SIG_LEN],
    sig_actor: [u8; ED25519_SIG_LEN],
    occurred_at: i64,
    payload: Vec<u8>,
    record: Option<DeviceRecord>,
    actor_record: Option<ActorRecord>,
    device_head: [u8; HASH_LEN],
}

fn record(
    device_id: [u8; UUID_LEN],
    status: DeviceStatus,
) -> Result<DeviceRecord, Box<dyn std::error::Error>> {
    Ok(DeviceRecord {
        mldsa65_pub: [0u8; atago_core::constants::MLDSA65_PUBKEY_LEN],
        device_id: DeviceId::from_bytes(device_id),
        status,
        ed25519_pub: hex_array(DEVICE_PUB_HEX)?,
    })
}

fn actor_record(
    actor_id: [u8; UUID_LEN],
    public_hex: &str,
) -> Result<ActorRecord, Box<dyn std::error::Error>> {
    Ok(ActorRecord {
        actor_id: ActorId::from_bytes(actor_id),
        ed25519_pub: hex_array(public_hex)?,
        status: ActorStatus::Active,
    })
}

fn base() -> Result<Scenario, Box<dyn std::error::Error>> {
    Ok(Scenario {
        event_id: EVENT_ID_001,
        device_id: DEVICE_ID,
        device_prev_hash: [0u8; HASH_LEN],
        sig_device: hex_array(SIG_DEVICE_001_HEX)?,
        sig_actor: hex_array(SIG_ACTOR_001_HEX)?,
        occurred_at: OCCURRED_AT_001,
        payload: hex::decode(PAYLOAD_HEX)?,
        record: Some(record(DEVICE_ID, DeviceStatus::Active)?),
        actor_record: Some(actor_record(ACTOR_ID, ACTOR_PUB_HEX)?),
        device_head: [0u8; HASH_LEN],
    })
}

/// Event 002 of Vektor Emas 002: its own signatures, and the head left by event 001.
fn second_event() -> Result<Scenario, Box<dyn std::error::Error>> {
    let head: [u8; HASH_LEN] = hex_array(DEVICE_HEAD_002_HEX)?;
    let mut scenario = base()?;
    scenario.event_id = EVENT_ID_002;
    scenario.device_prev_hash = head;
    scenario.sig_device = hex_array(SIG_DEVICE_002_HEX)?;
    scenario.sig_actor = hex_array(SIG_ACTOR_002_HEX)?;
    scenario.occurred_at = OCCURRED_AT_002;
    scenario.device_head = head;
    Ok(scenario)
}

fn registry() -> Result<TypeRegistry, Box<dyn std::error::Error>> {
    let mut registry = TypeRegistry::new();
    registry.register("sale", &[1])?;
    Ok(registry)
}

/// Runs the shape stage, then the device stage, and returns the first reject code.
fn run(scenario: &Scenario) -> Result<(), RejectCode> {
    let registry = registry().map_err(|_| RejectCode::Malformed)?;
    let mldsa = vec![0u8; MLDSA65_SIG_LEN];
    let envelope = RawEnvelope {
        event_id: &scenario.event_id,
        device_id: &scenario.device_id,
        device_prev_hash: &scenario.device_prev_hash,
        sig_ed25519: &scenario.sig_device,
        sig_mldsa65: &mldsa,
        sig_actor_ed25519: &scenario.sig_actor,
        sig_approver_ed25519: None,
        approver_actor_id: None,
    };
    let shape_input = ShapeInput {
        envelope,
        payload: &scenario.payload,
        occurred_at_micros: scenario.occurred_at,
        registry: &registry,
    };
    let shaped = check_shape(&shape_input)?;
    let head = Hash32::from_bytes(scenario.device_head);
    let input = DeviceStageInput {
        device_record: scenario.record.as_ref(),
        actor_record: scenario.actor_record.as_ref(),
        device_head: &head,
    };
    check_device_stage(
        &shaped,
        &input,
        atago_core::admit_profile::AdmitProfile::Foundation,
    )
    .map(|_| ())
}

fn assert_rejected(scenario: &Scenario, expected: RejectCode, label: &str) {
    assert_eq!(run(scenario), Err(expected), "case: {label}");
}

#[test]
fn the_base_event_passes_and_authenticated_carries_the_envelope_ids() -> TestResult {
    let scenario = base()?;
    assert_eq!(run(&scenario), Ok(()));

    let registry = registry()?;
    let mldsa = vec![0u8; MLDSA65_SIG_LEN];
    let shape_input = ShapeInput {
        envelope: RawEnvelope {
            event_id: &scenario.event_id,
            device_id: &scenario.device_id,
            device_prev_hash: &scenario.device_prev_hash,
            sig_ed25519: &scenario.sig_device,
            sig_mldsa65: &mldsa,
            sig_actor_ed25519: &scenario.sig_actor,
            sig_approver_ed25519: None,
            approver_actor_id: None,
        },
        payload: &scenario.payload,
        occurred_at_micros: scenario.occurred_at,
        registry: &registry,
    };
    let shaped = check_shape(&shape_input).map_err(|code| code.name())?;
    let head = Hash32::ZERO;
    let input = DeviceStageInput {
        device_record: scenario.record.as_ref(),
        actor_record: scenario.actor_record.as_ref(),
        device_head: &head,
    };
    let proof = check_device_stage(
        &shaped,
        &input,
        atago_core::admit_profile::AdmitProfile::Foundation,
    )
    .map_err(|code| code.name())?;
    let carried = proof.shaped();
    assert_eq!(carried.event_id(), &EventId::from_bytes(EVENT_ID_001));
    assert_eq!(carried.device_id(), &DeviceId::from_bytes(DEVICE_ID));
    assert_eq!(carried.device_prev_hash(), &Hash32::ZERO);
    assert_eq!(carried.payload(), scenario.payload.as_slice());
    assert_eq!(carried.occurred_at_micros(), OCCURRED_AT_001);
    assert_eq!(proof.device_record().status, DeviceStatus::Active);
    assert_eq!(proof.actor_record().actor_id, ActorId::from_bytes(ACTOR_ID));
    Ok(())
}

#[test]
fn a_missing_record_is_unknown_device() -> TestResult {
    let mut scenario = base()?;
    scenario.record = None;
    assert_rejected(&scenario, RejectCode::UnknownDevice, "no record");
    Ok(())
}

#[test]
fn the_record_of_another_device_is_unknown_device() -> TestResult {
    let mut scenario = base()?;
    scenario.record = Some(record(flip_bit(DEVICE_ID, 15), DeviceStatus::Active)?);
    assert_rejected(&scenario, RejectCode::UnknownDevice, "other device");
    Ok(())
}

#[test]
fn check_7_runs_before_the_signatures() -> TestResult {
    // Control: with a record, the same broken device signature is BAD_DEVICE_SIG.
    let mut broken = base()?;
    broken.sig_device = flip_bit(broken.sig_device, 0);
    assert_rejected(&broken, RejectCode::BadDeviceSig, "control, record present");
    // Two defects: no record and a broken device signature. #7 wins (ADR-0027).
    broken.record = None;
    assert_rejected(
        &broken,
        RejectCode::UnknownDevice,
        "no record + bad device sig",
    );
    // Same with a broken actor signature.
    let mut broken_actor = base()?;
    broken_actor.sig_actor = flip_bit(broken_actor.sig_actor, 0);
    broken_actor.record = None;
    assert_rejected(
        &broken_actor,
        RejectCode::UnknownDevice,
        "no record + bad actor sig",
    );
    Ok(())
}

#[test]
fn every_flipped_bit_of_the_device_signature_is_bad_device_sig() -> TestResult {
    for index in 0..ED25519_SIG_LEN {
        let mut scenario = base()?;
        scenario.sig_device = flip_bit(scenario.sig_device, index);
        assert_rejected(
            &scenario,
            RejectCode::BadDeviceSig,
            &format!("byte {index}"),
        );
    }
    Ok(())
}

#[test]
fn every_flipped_bit_of_the_actor_signature_is_bad_actor_sig() -> TestResult {
    for index in 0..ED25519_SIG_LEN {
        let mut scenario = base()?;
        scenario.sig_actor = flip_bit(scenario.sig_actor, index);
        assert_rejected(&scenario, RejectCode::BadActorSig, &format!("byte {index}"));
    }
    Ok(())
}

#[test]
fn revoked_and_stale_devices_pass_this_stage_with_valid_crypto() -> TestResult {
    for status in ALL_STATUSES {
        let mut scenario = base()?;
        scenario.record = Some(record(DEVICE_ID, status)?);
        assert_eq!(run(&scenario), Ok(()), "{status:?}");
    }
    Ok(())
}

#[test]
fn revoked_and_stale_devices_with_broken_crypto_are_rejected_not_passed() -> TestResult {
    for status in [DeviceStatus::Stale, DeviceStatus::Revoked] {
        let mut bad_device = base()?;
        bad_device.record = Some(record(DEVICE_ID, status)?);
        bad_device.sig_device = flip_bit(bad_device.sig_device, 3);
        assert_rejected(
            &bad_device,
            RejectCode::BadDeviceSig,
            &format!("{status:?} device"),
        );

        let mut bad_actor = base()?;
        bad_actor.record = Some(record(DEVICE_ID, status)?);
        bad_actor.sig_actor = flip_bit(bad_actor.sig_actor, 3);
        assert_rejected(
            &bad_actor,
            RejectCode::BadActorSig,
            &format!("{status:?} actor"),
        );
    }
    Ok(())
}

#[test]
fn check_4_runs_before_check_6() -> TestResult {
    let mut scenario = base()?;
    scenario.sig_device = flip_bit(scenario.sig_device, 0);
    scenario.sig_actor = flip_bit(scenario.sig_actor, 0);
    assert_rejected(
        &scenario,
        RejectCode::BadDeviceSig,
        "both signatures broken",
    );
    Ok(())
}

#[test]
fn check_6_runs_before_check_8() -> TestResult {
    // Control: a chain gap alone, with valid signatures, is DEVICE_CHAIN_GAP.
    let mut scenario = base()?;
    scenario.device_head = flip_bit(scenario.device_head, 0);
    assert_rejected(&scenario, RejectCode::DeviceChainGap, "control, gap only");
    // Two defects: broken actor signature and chain gap. #6 wins.
    scenario.sig_actor = flip_bit(scenario.sig_actor, 0);
    assert_rejected(&scenario, RejectCode::BadActorSig, "bad actor sig + gap");
    Ok(())
}

#[test]
fn a_device_head_that_differs_by_one_bit_is_a_chain_gap() -> TestResult {
    for index in 0..HASH_LEN {
        let mut scenario = base()?;
        scenario.device_head = flip_bit(scenario.device_head, index);
        assert_rejected(
            &scenario,
            RejectCode::DeviceChainGap,
            &format!("byte {index}"),
        );
    }
    Ok(())
}

#[test]
fn genesis_and_second_event_pass() -> TestResult {
    assert_eq!(run(&base()?), Ok(()), "genesis");
    assert_eq!(
        run(&second_event()?),
        Ok(()),
        "second event, head of event 001"
    );
    Ok(())
}

#[test]
fn the_second_event_against_a_genesis_head_is_a_chain_gap() -> TestResult {
    let mut scenario = second_event()?;
    scenario.device_head = [0u8; HASH_LEN];
    assert_rejected(&scenario, RejectCode::DeviceChainGap, "head not advanced");
    Ok(())
}

#[test]
fn the_first_event_against_the_advanced_head_is_a_chain_gap() -> TestResult {
    let mut scenario = base()?;
    scenario.device_head = hex_array(DEVICE_HEAD_002_HEX)?;
    assert_rejected(
        &scenario,
        RejectCode::DeviceChainGap,
        "head already advanced",
    );
    Ok(())
}

#[test]
fn the_two_signatures_are_not_interchangeable() -> TestResult {
    let mut scenario = base()?;
    std::mem::swap(&mut scenario.sig_device, &mut scenario.sig_actor);
    assert_rejected(&scenario, RejectCode::BadDeviceSig, "signatures swapped");
    Ok(())
}

#[test]
fn the_device_key_is_not_accepted_as_the_actor_key() -> TestResult {
    let mut scenario = base()?;
    scenario.actor_record = Some(actor_record(ACTOR_ID, DEVICE_PUB_HEX)?);
    assert_rejected(
        &scenario,
        RejectCode::BadActorSig,
        "device key used as actor key",
    );
    Ok(())
}

#[test]
fn a_weak_device_key_with_a_forged_signature_is_rejected() -> TestResult {
    // Guard case only: weak keys are covered by verify_ed25519 (ADR-0008, ADR-0014).
    let mut scenario = base()?;
    let mut weak = [0u8; ED25519_PUBKEY_LEN];
    if let Some(first) = weak.first_mut() {
        *first = 1;
    }
    let mut forged = [0u8; ED25519_SIG_LEN];
    if let Some(first) = forged.first_mut() {
        *first = 1;
    }
    scenario.record = Some(DeviceRecord {
        mldsa65_pub: [0u8; atago_core::constants::MLDSA65_PUBKEY_LEN],
        device_id: DeviceId::from_bytes(DEVICE_ID),
        status: DeviceStatus::Active,
        ed25519_pub: weak,
    });
    scenario.sig_device = forged;
    assert_rejected(&scenario, RejectCode::BadDeviceSig, "identity-point key");
    Ok(())
}

#[test]
fn a_changed_occurred_at_breaks_both_signatures_in_device_order() -> TestResult {
    let mut scenario = base()?;
    scenario.occurred_at += 1;
    assert_rejected(&scenario, RejectCode::BadDeviceSig, "occurred_at + 1 us");
    Ok(())
}

#[test]
fn a_missing_actor_record_is_bad_actor_sig() -> TestResult {
    let mut scenario = base()?;
    scenario.actor_record = None;
    assert_rejected(&scenario, RejectCode::BadActorSig, "no actor record");
    Ok(())
}

#[test]
fn the_record_of_another_actor_is_bad_actor_sig_even_with_the_right_key() -> TestResult {
    // The key is the one that really signed, but the record belongs to another actor id.
    for index in 0..UUID_LEN {
        let mut scenario = base()?;
        scenario.actor_record = Some(actor_record(flip_bit(ACTOR_ID, index), ACTOR_PUB_HEX)?);
        assert_rejected(
            &scenario,
            RejectCode::BadActorSig,
            &format!("actor id byte {index}"),
        );
    }
    Ok(())
}

#[test]
fn check_4_runs_before_the_actor_record_is_resolved() -> TestResult {
    let mut scenario = base()?;
    scenario.sig_device = flip_bit(scenario.sig_device, 0);
    scenario.actor_record = None;
    assert_rejected(
        &scenario,
        RejectCode::BadDeviceSig,
        "bad device sig + no actor",
    );
    Ok(())
}

#[test]
fn a_missing_actor_record_wins_over_a_chain_gap() -> TestResult {
    let mut scenario = base()?;
    scenario.actor_record = None;
    scenario.device_head = flip_bit(scenario.device_head, 0);
    assert_rejected(&scenario, RejectCode::BadActorSig, "no actor + gap");
    Ok(())
}

#[test]
fn the_fixtures_have_the_lengths_they_claim() -> TestResult {
    assert_eq!(hex::decode(PAYLOAD_HEX)?.len(), 51);
    assert_eq!(hex::decode(DEVICE_PUB_HEX)?.len(), ED25519_PUBKEY_LEN);
    assert_eq!(hex::decode(SIG_DEVICE_002_HEX)?.len(), ED25519_SIG_LEN);
    assert_eq!(EVENT_ID_001.len(), EVENT_ID_002.len());
    Ok(())
}
