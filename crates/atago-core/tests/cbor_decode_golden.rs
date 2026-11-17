//! Adversarial checks for decode_deterministic against the Vektor Emas 001 payload (51 bytes).
//! The vector is read only. These tests never change it.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::error::DomainError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PAYLOAD_HEX: &str = "a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";
const ACTOR_HEX: &str = "019a11010000700080000000000000a1";
const PAYLOAD_LEN: usize = 51;
const BODY_PAIR: std::ops::Range<usize> = 1..33;
const TYPE_PAIR: std::ops::Range<usize> = 33..43;
const SCHEMA_PAIR: std::ops::Range<usize> = 43..51;

fn hex(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    for pair in text.as_bytes().chunks(2) {
        out.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
    }
    Ok(out)
}

fn part(bytes: &[u8], range: std::ops::Range<usize>) -> Result<&[u8], Box<dyn std::error::Error>> {
    Ok(bytes.get(range).ok_or("range outside payload")?)
}

#[test]
fn golden_payload_decodes_and_reencodes_to_same_bytes() -> TestResult {
    let bytes = hex(PAYLOAD_HEX)?;
    assert_eq!(bytes.len(), PAYLOAD_LEN);
    let value = decode_deterministic(&bytes)?;
    assert_eq!(encode(&value)?, bytes);
    Ok(())
}

#[test]
fn golden_payload_decodes_to_expected_structure() -> TestResult {
    let bytes = hex(PAYLOAD_HEX)?;
    let actor = hex(ACTOR_HEX)?;
    let body = CborValue::Map(vec![("actor_id", CborValue::Bytes(&actor))]);
    let expected = CborValue::Map(vec![
        ("body", body),
        ("type", CborValue::Text("sale")),
        ("schema", CborValue::Uint(1)),
    ]);
    assert_eq!(decode_deterministic(&bytes)?, expected);
    Ok(())
}

#[test]
fn golden_payload_with_unsorted_keys_is_malformed() -> TestResult {
    let bytes = hex(PAYLOAD_HEX)?;
    let mut mutated = vec![0xa3];
    mutated.extend_from_slice(part(&bytes, SCHEMA_PAIR)?);
    mutated.extend_from_slice(part(&bytes, TYPE_PAIR)?);
    mutated.extend_from_slice(part(&bytes, BODY_PAIR)?);
    assert_eq!(mutated.len(), PAYLOAD_LEN);
    assert_eq!(
        decode_deterministic(&mutated),
        Err(DomainError::MalformedCbor)
    );
    Ok(())
}

#[test]
fn golden_payload_with_non_shortest_schema_is_malformed() -> TestResult {
    let mut bytes = hex(PAYLOAD_HEX)?;
    bytes.pop();
    bytes.extend_from_slice(&[0x18, 0x01]);
    assert_eq!(
        decode_deterministic(&bytes),
        Err(DomainError::MalformedCbor)
    );
    Ok(())
}

#[test]
fn golden_payload_truncated_or_extended_is_malformed() -> TestResult {
    let bytes = hex(PAYLOAD_HEX)?;
    let mut shorter = bytes.clone();
    shorter.pop();
    let mut longer = bytes;
    longer.push(0x00);
    assert_eq!(
        decode_deterministic(&shorter),
        Err(DomainError::MalformedCbor)
    );
    assert_eq!(
        decode_deterministic(&longer),
        Err(DomainError::MalformedCbor)
    );
    Ok(())
}
