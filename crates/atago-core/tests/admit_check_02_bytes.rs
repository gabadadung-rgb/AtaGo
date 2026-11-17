//! admit() check #2, bytes to shape (SAD 4.1, section 5; ADR-0011).
//! Every malformed input maps to MALFORMED. The golden payload is the accepted control,
//! so an always-reject or always-accept stub fails.

use atago_core::constants::UUID_LEN;
use atago_core::decision::RejectCode;
use atago_core::ids::ActorId;
use atago_core::payload_shape::{check_payload_bytes, PayloadView};

const ACTOR_RAW: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1,
];

/// Payload of Vektor Emas 001, 51 bytes.
const GOLDEN_PAYLOAD: [u8; 51] = [
    0xa3, 0x64, 0x62, 0x6f, 0x64, 0x79, 0xa1, 0x68, 0x61, 0x63, 0x74, 0x6f, 0x72, 0x5f, 0x69, 0x64,
    0x50, 0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xa1, 0x64, 0x74, 0x79, 0x70, 0x65, 0x64, 0x73, 0x61, 0x6c, 0x65, 0x66, 0x73, 0x63, 0x68, 0x65,
    0x6d, 0x61, 0x01,
];

const MAP3: &[u8] = &[0xa3];
const KEY_BODY: &[u8] = &[0x64, b'b', b'o', b'd', b'y'];
const KEY_TYPE: &[u8] = &[0x64, b't', b'y', b'p', b'e'];
const KEY_SCHEMA: &[u8] = &[0x66, b's', b'c', b'h', b'e', b'm', b'a'];
const TYPE_SALE: &[u8] = &[0x64, b's', b'a', b'l', b'e'];
const SCHEMA_ONE: &[u8] = &[0x01];
const SCHEMA_ONE_NON_SHORTEST: &[u8] = &[0x18, 0x01];
const EMPTY_MAP: &[u8] = &[0xa0];
const BODY_HEAD: &[u8] = &[
    0xa1, 0x68, b'a', b'c', b't', b'o', b'r', b'_', b'i', b'd', 0x50,
];

fn body_with_actor() -> Vec<u8> {
    [BODY_HEAD, &ACTOR_RAW[..]].concat()
}

fn expected_view() -> PayloadView<'static> {
    PayloadView {
        schema: 1,
        event_type: "sale",
        actor_id: ActorId::from_bytes(ACTOR_RAW),
    }
}

fn assert_malformed(bytes: &[u8], label: &str) {
    assert_eq!(
        check_payload_bytes(bytes),
        Err(RejectCode::Malformed),
        "{label}"
    );
}

/// Guards the helpers: the pieces above must rebuild the golden bytes exactly.
#[test]
fn helper_pieces_rebuild_golden_payload() {
    let body = body_with_actor();
    let rebuilt = [
        MAP3,
        KEY_BODY,
        &body[..],
        KEY_TYPE,
        TYPE_SALE,
        KEY_SCHEMA,
        SCHEMA_ONE,
    ]
    .concat();
    assert_eq!(rebuilt, GOLDEN_PAYLOAD.to_vec());
}

#[test]
fn golden_payload_bytes_are_accepted() {
    assert_eq!(check_payload_bytes(&GOLDEN_PAYLOAD), Ok(expected_view()));
}

#[test]
fn empty_input_is_malformed() {
    assert_malformed(&[], "empty");
}

#[test]
fn trailing_byte_is_malformed() {
    let bytes = [GOLDEN_PAYLOAD.to_vec(), vec![0x00]].concat();
    assert_malformed(&bytes, "trailing byte");
}

#[test]
fn truncated_input_is_malformed() {
    let cut = GOLDEN_PAYLOAD.len() - 1;
    assert_malformed(&GOLDEN_PAYLOAD[..cut], "last byte removed");
}

#[test]
fn non_shortest_schema_is_malformed() {
    let body = body_with_actor();
    let bytes = [
        MAP3,
        KEY_BODY,
        &body[..],
        KEY_TYPE,
        TYPE_SALE,
        KEY_SCHEMA,
        SCHEMA_ONE_NON_SHORTEST,
    ]
    .concat();
    assert_malformed(&bytes, "schema 0x18 0x01");
}

#[test]
fn unsorted_root_keys_are_malformed() {
    let body = body_with_actor();
    let bytes = [
        MAP3,
        KEY_SCHEMA,
        SCHEMA_ONE,
        KEY_TYPE,
        TYPE_SALE,
        KEY_BODY,
        &body[..],
    ]
    .concat();
    assert_malformed(&bytes, "schema, type, body order");
}

#[test]
fn root_that_is_not_a_map_is_malformed() {
    assert_malformed(&[0x01], "uint root");
}

#[test]
fn valid_cbor_with_wrong_shape_is_malformed() {
    assert_malformed(EMPTY_MAP, "empty map root");
    let no_actor = [
        MAP3, KEY_BODY, EMPTY_MAP, KEY_TYPE, TYPE_SALE, KEY_SCHEMA, SCHEMA_ONE,
    ]
    .concat();
    assert_malformed(&no_actor, "body without actor_id");
}
