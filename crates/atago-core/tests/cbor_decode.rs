//! Strict decoder for deterministic CBOR (admit() check #2, SAD 4.1, RFC 8949 section 4.2.1).
//! Anything outside the encoder's subset, or not in deterministic form, is MalformedCbor.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::error::DomainError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn roundtrip(value: &CborValue<'_>) -> TestResult {
    let bytes = encode(value)?;
    let back = decode_deterministic(&bytes)?;
    assert_eq!(&back, value);
    Ok(())
}

fn assert_malformed(bytes: &[u8]) {
    assert_eq!(
        decode_deterministic(bytes),
        Err(DomainError::MalformedCbor),
        "bytes: {bytes:02x?}"
    );
}

fn huge_declared_length(head: u8) -> Vec<u8> {
    let mut out = vec![head];
    out.extend_from_slice(&[0xff; 8]);
    out
}

fn nested_map_bytes(depth: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..depth {
        out.extend_from_slice(&[0xa1, 0x61, 0x61]);
    }
    out.push(0x00);
    out
}

#[test]
fn uint_roundtrips_at_every_head_boundary() -> TestResult {
    for number in [
        0,
        1,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        4_294_967_295,
        4_294_967_296,
        u64::MAX,
    ] {
        roundtrip(&CborValue::Uint(number))?;
    }
    Ok(())
}

#[test]
fn text_bytes_and_text_list_roundtrip() -> TestResult {
    roundtrip(&CborValue::Text(""))?;
    roundtrip(&CborValue::Text("sale"))?;
    roundtrip(&CborValue::Text("\u{e9}"))?;
    roundtrip(&CborValue::Bytes(&[]))?;
    roundtrip(&CborValue::Bytes(&[0xaa; 16]))?;
    roundtrip(&CborValue::TextList(vec![]))?;
    roundtrip(&CborValue::TextList(vec!["b", "a", "a"]))?;
    Ok(())
}

#[test]
fn payload_shaped_map_roundtrips() -> TestResult {
    let actor = [7u8; 16];
    let body = CborValue::Map(vec![("actor_id", CborValue::Bytes(&actor))]);
    // Canonical key order (K3): body, type, schema. The decoder returns this order.
    let root = CborValue::Map(vec![
        ("body", body),
        ("type", CborValue::Text("sale")),
        ("schema", CborValue::Uint(1)),
    ]);
    roundtrip(&root)
}

#[test]
fn empty_input_is_malformed() {
    assert_malformed(&[]);
}

#[test]
fn trailing_bytes_are_malformed() {
    assert_malformed(&[0x01, 0x00]);
    assert_malformed(&[0x60, 0x00]);
}

#[test]
fn non_shortest_heads_are_malformed() {
    let cases: [&[u8]; 8] = [
        &[0x18, 0x01],
        &[0x18, 0x17],
        &[0x19, 0x00, 0x01],
        &[0x1a, 0x00, 0x00, 0x00, 0x01],
        &[0x1b, 0, 0, 0, 0, 0, 0, 0, 0x01],
        &[0x78, 0x01, 0x61],
        &[0x98, 0x01, 0x61, 0x61],
        &[0xb8, 0x00],
    ];
    for case in cases {
        assert_malformed(case);
    }
}

#[test]
fn indefinite_length_is_malformed() {
    let cases: [&[u8]; 4] = [&[0x5f, 0xff], &[0x7f, 0xff], &[0x9f, 0xff], &[0xbf, 0xff]];
    for case in cases {
        assert_malformed(case);
    }
}

#[test]
fn float_is_malformed() {
    let cases: [&[u8]; 3] = [
        &[0xf9, 0x00, 0x00],
        &[0xfa, 0x00, 0x00, 0x00, 0x00],
        &[0xfb, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    for case in cases {
        assert_malformed(case);
    }
}

#[test]
fn negative_integer_tag_and_simple_values_are_malformed() {
    let cases: [&[u8]; 5] = [&[0x20], &[0x38, 0x00], &[0xc1, 0x01], &[0xf4], &[0xf6]];
    for case in cases {
        assert_malformed(case);
    }
}

#[test]
fn truncated_input_is_malformed() {
    let cases: [&[u8]; 5] = [
        &[0x19, 0x01],
        &[0x62, 0x61],
        &[0x42, 0x01],
        &[0x82, 0x61, 0x61],
        &[0xa1, 0x61, 0x61],
    ];
    for case in cases {
        assert_malformed(case);
    }
}

#[test]
fn huge_declared_length_is_malformed_without_panic() {
    for head in [0x5b, 0x7b, 0x9b, 0xbb] {
        assert_malformed(&huge_declared_length(head));
    }
}

#[test]
fn invalid_utf8_text_is_malformed() {
    assert_malformed(&[0x61, 0xff]);
}

#[test]
fn map_key_that_is_not_text_is_malformed() {
    assert_malformed(&[0xa1, 0x01, 0x01]);
}

#[test]
fn unsorted_map_keys_are_malformed() {
    assert_malformed(&[0xa2, 0x61, 0x62, 0x00, 0x61, 0x61, 0x00]);
}

#[test]
fn duplicate_map_keys_are_malformed() {
    assert_malformed(&[0xa2, 0x61, 0x61, 0x00, 0x61, 0x61, 0x01]);
}

#[test]
fn array_with_non_text_element_is_malformed() {
    assert_malformed(&[0x81, 0x01]);
    assert_malformed(&[0x81, 0x41, 0x00]);
}

#[test]
fn nesting_depth_two_is_accepted_and_depth_one_hundred_is_not() -> TestResult {
    decode_deterministic(&nested_map_bytes(2))?;
    assert_malformed(&nested_map_bytes(100));
    Ok(())
}
