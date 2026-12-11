//! K2-β4 (ADR-0164 §13): the LAN hello body advertises the sender's zstd dictionary ids.

use atago_client_engine::constants::{LAN_PROTOCOL_VERSION, MAX_PEER_DICT_IDS};
use atago_client_engine::lan_hello::{decode_hello_body, encode_hello_body, LanHelloError};
use atago_core::cbor::{encode, CborValue};
use atago_zstd_frame::{negotiate_dict_id, supported_dict_ids, DICT_ID_V1};

const KEY_SUPPORTED_DICT_IDS: &str = "supported_dict_ids";
const LEGACY_EMPTY_MAP_BODY: [u8; 1] = [0xa0];
const FIRST_TEST_DICT_ID: u32 = 1;
const ENCODE_FAILED: &str = "test fixture encode failed";

fn body_with_raw_ids(raw: &[u8]) -> Result<Vec<u8>, String> {
    encode(&CborValue::Map(vec![(
        KEY_SUPPORTED_DICT_IDS,
        CborValue::Bytes(raw),
    )]))
    .map_err(|_| ENCODE_FAILED.to_string())
}

fn packed_ids(count: usize) -> Result<Vec<u8>, String> {
    let count = u32::try_from(count).map_err(|e| e.to_string())?;
    Ok((FIRST_TEST_DICT_ID..FIRST_TEST_DICT_ID + count)
        .flat_map(u32::to_le_bytes)
        .collect())
}

#[test]
fn legacy_empty_map_body_means_no_dictionaries() {
    assert_eq!(decode_hello_body(&LEGACY_EMPTY_MAP_BODY), Ok(Vec::new()));
}

#[test]
fn empty_local_list_encodes_as_the_legacy_empty_map() {
    assert_eq!(encode_hello_body(&[]), Ok(LEGACY_EMPTY_MAP_BODY.to_vec()));
}

#[test]
fn local_ids_round_trip_and_include_v1() -> Result<(), String> {
    let ids = supported_dict_ids();
    assert!(ids.contains(&DICT_ID_V1));
    let body = encode_hello_body(&ids).map_err(|e| e.to_string())?;
    assert_eq!(decode_hello_body(&body), Ok(ids));
    Ok(())
}

#[test]
fn v1_body_has_the_documented_wire_bytes() -> Result<(), String> {
    let mut expected = vec![0xa1, 0x72];
    expected.extend_from_slice(KEY_SUPPORTED_DICT_IDS.as_bytes());
    expected.extend_from_slice(&[0x44, 0x01, 0x00, 0x00, 0x00]);
    assert_eq!(
        encode_hello_body(&[DICT_ID_V1]).map_err(|e| e.to_string())?,
        expected
    );
    Ok(())
}

#[test]
fn decode_accepts_exactly_the_maximum_list_and_rejects_one_more() -> Result<(), String> {
    let at_limit = body_with_raw_ids(&packed_ids(MAX_PEER_DICT_IDS)?)?;
    assert_eq!(
        decode_hello_body(&at_limit).map(|ids| ids.len()),
        Ok(MAX_PEER_DICT_IDS)
    );
    let over_limit = body_with_raw_ids(&packed_ids(MAX_PEER_DICT_IDS + 1)?)?;
    assert_eq!(
        decode_hello_body(&over_limit),
        Err(LanHelloError::InvalidBody)
    );
    Ok(())
}

#[test]
fn decode_rejects_reserved_id_and_bad_lengths() -> Result<(), String> {
    for raw in [
        &[0u8, 0, 0, 0][..],
        &[1, 0, 0][..],
        &[1, 0, 0, 0, 2][..],
        &[][..],
    ] {
        assert_eq!(
            decode_hello_body(&body_with_raw_ids(raw)?),
            Err(LanHelloError::InvalidBody)
        );
    }
    Ok(())
}

#[test]
fn decode_rejects_wrong_shape() -> Result<(), String> {
    let wrong_type = encode(&CborValue::Map(vec![(
        KEY_SUPPORTED_DICT_IDS,
        CborValue::Uint(1),
    )]))
    .map_err(|_| ENCODE_FAILED.to_string())?;
    let wrong_key = encode(&CborValue::Map(vec![(
        "other_key",
        CborValue::Bytes(&[1, 0, 0, 0]),
    )]))
    .map_err(|_| ENCODE_FAILED.to_string())?;
    let extra_key = encode(&CborValue::Map(vec![
        ("extra", CborValue::Uint(1)),
        (KEY_SUPPORTED_DICT_IDS, CborValue::Bytes(&[1, 0, 0, 0])),
    ]))
    .map_err(|_| ENCODE_FAILED.to_string())?;
    let not_a_map = encode(&CborValue::Uint(1)).map_err(|_| ENCODE_FAILED.to_string())?;
    let trailing_byte = vec![0xa0, 0x00];
    let non_minimal_map = vec![0xb8, 0x00];
    for body in [
        wrong_type,
        wrong_key,
        extra_key,
        not_a_map,
        trailing_byte,
        non_minimal_map,
        Vec::new(),
    ] {
        assert_eq!(decode_hello_body(&body), Err(LanHelloError::InvalidBody));
    }
    Ok(())
}

#[test]
fn encode_rejects_reserved_id_and_oversized_list() -> Result<(), String> {
    assert_eq!(encode_hello_body(&[0]), Err(LanHelloError::InvalidBody));
    let too_many: Vec<u32> = (FIRST_TEST_DICT_ID..).take(MAX_PEER_DICT_IDS + 1).collect();
    assert_eq!(
        encode_hello_body(&too_many),
        Err(LanHelloError::InvalidBody)
    );
    Ok(())
}

#[test]
fn negotiation_over_decoded_lists_picks_shared_or_none() {
    assert_eq!(
        negotiate_dict_id(&supported_dict_ids(), &[DICT_ID_V1]),
        Some(DICT_ID_V1)
    );
    assert_eq!(negotiate_dict_id(&supported_dict_ids(), &[]), None);
    assert_eq!(negotiate_dict_id(&supported_dict_ids(), &[u32::MAX]), None);
}

#[test]
fn hello_does_not_bump_the_protocol_version() {
    assert_eq!(LAN_PROTOCOL_VERSION, 1);
}
