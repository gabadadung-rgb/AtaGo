//! `CborValue::MapList` (ADR-0020): array of maps for `body.entries` (ADR-0019).
//! Fixture bytes come from `hitung_vektor_jurnal_001.py` (independent encoder, cross-checked
//! with cbor2 canonical). They must not be edited to make a failing test pass.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::error::DomainError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Full payload of the journal fixture, 217 bytes.
const PAYLOAD_HEX: &str = "a364626f6479a267656e747269657382a468656e7472795f696450019a11010000700080000000000000f169646972656374696f6e6544454249546c6163636f756e745f636f6465654143435f416c616d6f756e745f6d696e6f721905dca468656e7472795f696450019a11010000700080000000000000f269646972656374696f6e664352454449546c6163636f756e745f636f6465654143435f426c616d6f756e745f6d696e6f721905dc686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";
/// The `entries` array alone, 158 bytes.
const ENTRIES_HEX: &str = "82a468656e7472795f696450019a11010000700080000000000000f169646972656374696f6e6544454249546c6163636f756e745f636f6465654143435f416c616d6f756e745f6d696e6f721905dca468656e7472795f696450019a11010000700080000000000000f269646972656374696f6e664352454449546c6163636f756e745f636f6465654143435f426c616d6f756e745f6d696e6f721905dc";
/// Same content as `PAYLOAD_HEX`, but the keys of row 1 are not in canonical order. 217 bytes.
const NON_CANONICAL_HEX: &str = "a364626f6479a267656e747269657382a469646972656374696f6e65444542495468656e7472795f696450019a11010000700080000000000000f16c6163636f756e745f636f6465654143435f416c616d6f756e745f6d696e6f721905dca468656e7472795f696450019a11010000700080000000000000f269646972656374696f6e664352454449546c6163636f756e745f636f6465654143435f426c616d6f756e745f6d696e6f721905dc686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";

const PAYLOAD_LEN: usize = 217;
const ENTRIES_LEN: usize = 158;
/// Nesting pairs (array + map) far beyond MAX_NESTING_DEPTH.
const DEEP_PAIRS: usize = 20;
/// Nesting pairs well inside MAX_NESTING_DEPTH.
const SHALLOW_PAIRS: usize = 3;

static ACTOR_ID: [u8; 16] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1,
];
static ENTRY_1: [u8; 16] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf1,
];
static ENTRY_2: [u8; 16] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf2,
];

fn hex(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    (0..text.len())
        .step_by(2)
        .map(|start| -> Result<u8, Box<dyn std::error::Error>> {
            let pair = text.get(start..start + 2).ok_or("odd hex length")?;
            Ok(u8::from_str_radix(pair, 16)?)
        })
        .collect()
}

/// Keys are given in a NON-canonical insertion order on purpose: the encoder must sort them.
fn journal_row(
    entry_id: &'static [u8],
    account_code: &'static str,
    direction: &'static str,
    amount_minor: u64,
) -> Vec<(&'static str, CborValue<'static>)> {
    vec![
        ("direction", CborValue::Text(direction)),
        ("amount_minor", CborValue::Uint(amount_minor)),
        ("entry_id", CborValue::Bytes(entry_id)),
        ("account_code", CborValue::Text(account_code)),
    ]
}

fn journal_rows() -> Vec<Vec<(&'static str, CborValue<'static>)>> {
    vec![
        journal_row(&ENTRY_1, "ACC_A", "DEBIT", 1500),
        journal_row(&ENTRY_2, "ACC_B", "CREDIT", 1500),
    ]
}

fn journal_payload() -> CborValue<'static> {
    let body = CborValue::Map(vec![
        ("entries", CborValue::MapList(journal_rows())),
        ("actor_id", CborValue::Bytes(&ACTOR_ID)),
    ]);
    CborValue::Map(vec![
        ("type", CborValue::Text("sale")),
        ("body", body),
        ("schema", CborValue::Uint(1)),
    ])
}

/// Rows as the decoder returns them: keys in wire order (shortest encoded key first, then
/// bytewise), which is the order of the Python fixture bytes.
fn canonical_row(
    entry_id: &'static [u8],
    account_code: &'static str,
    direction: &'static str,
    amount_minor: u64,
) -> Vec<(&'static str, CborValue<'static>)> {
    vec![
        ("entry_id", CborValue::Bytes(entry_id)),
        ("direction", CborValue::Text(direction)),
        ("account_code", CborValue::Text(account_code)),
        ("amount_minor", CborValue::Uint(amount_minor)),
    ]
}

fn canonical_journal_rows() -> Vec<Vec<(&'static str, CborValue<'static>)>> {
    vec![
        canonical_row(&ENTRY_1, "ACC_A", "DEBIT", 1500),
        canonical_row(&ENTRY_2, "ACC_B", "CREDIT", 1500),
    ]
}

fn canonical_journal_payload() -> CborValue<'static> {
    let body = CborValue::Map(vec![
        ("entries", CborValue::MapList(canonical_journal_rows())),
        ("actor_id", CborValue::Bytes(&ACTOR_ID)),
    ]);
    CborValue::Map(vec![
        ("body", body),
        ("type", CborValue::Text("sale")),
        ("schema", CborValue::Uint(1)),
    ])
}

/// `depth` nested levels of `[{"a": <next>}]`, ending in an empty map.
fn nested_pairs(depth: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..depth {
        out.extend_from_slice(&[0x81, 0xa1, 0x61, 0x61]);
    }
    out.push(0xa0);
    out
}

#[test]
fn fixture_lengths_match_the_python_script() -> TestResult {
    assert_eq!(hex(PAYLOAD_HEX)?.len(), PAYLOAD_LEN);
    assert_eq!(hex(ENTRIES_HEX)?.len(), ENTRIES_LEN);
    assert_eq!(hex(NON_CANONICAL_HEX)?.len(), PAYLOAD_LEN);
    Ok(())
}

#[test]
fn map_list_encodes_to_the_python_bytes_whatever_the_key_insertion_order() -> TestResult {
    let encoded = encode(&CborValue::MapList(journal_rows()))?;
    assert_eq!(encoded, hex(ENTRIES_HEX)?);
    Ok(())
}

#[test]
fn full_journal_payload_encodes_to_the_python_bytes() -> TestResult {
    assert_eq!(encode(&journal_payload())?, hex(PAYLOAD_HEX)?);
    Ok(())
}

#[test]
fn full_journal_payload_decodes_back_to_the_same_value() -> TestResult {
    let bytes = hex(PAYLOAD_HEX)?;
    assert_eq!(
        decode_deterministic(&bytes),
        Ok(canonical_journal_payload())
    );
    Ok(())
}

#[test]
fn entries_array_alone_decodes_to_a_map_list() -> TestResult {
    let bytes = hex(ENTRIES_HEX)?;
    assert_eq!(
        decode_deterministic(&bytes),
        Ok(CborValue::MapList(canonical_journal_rows()))
    );
    Ok(())
}

#[test]
fn row_with_keys_in_non_canonical_order_is_malformed() -> TestResult {
    let bytes = hex(NON_CANONICAL_HEX)?;
    assert_eq!(
        decode_deterministic(&bytes),
        Err(DomainError::MalformedCbor)
    );
    Ok(())
}

#[test]
fn mixed_text_and_map_array_is_malformed_in_both_orders() {
    assert_eq!(
        decode_deterministic(&[0x82, 0x61, 0x61, 0xa0]),
        Err(DomainError::MalformedCbor)
    );
    assert_eq!(
        decode_deterministic(&[0x82, 0xa0, 0x61, 0x61]),
        Err(DomainError::MalformedCbor)
    );
}

#[test]
fn array_of_integers_is_still_malformed() {
    assert_eq!(
        decode_deterministic(&[0x81, 0x01]),
        Err(DomainError::MalformedCbor)
    );
}

#[test]
fn empty_array_still_decodes_as_an_empty_text_list() {
    assert_eq!(
        decode_deterministic(&[0x80]),
        Ok(CborValue::TextList(Vec::new()))
    );
}

#[test]
fn empty_map_list_encodes_to_the_same_single_byte_as_an_empty_text_list() -> TestResult {
    assert_eq!(encode(&CborValue::MapList(Vec::new()))?, vec![0x80]);
    Ok(())
}

#[test]
fn array_holding_one_empty_map_decodes_to_a_map_list() {
    assert_eq!(
        decode_deterministic(&[0x81, 0xa0]),
        Ok(CborValue::MapList(vec![Vec::new()]))
    );
}

#[test]
fn duplicate_key_inside_a_row_is_rejected_by_the_encoder() {
    let rows = vec![vec![("a", CborValue::Uint(1)), ("a", CborValue::Uint(2))]];
    assert_eq!(
        encode(&CborValue::MapList(rows)),
        Err(DomainError::DuplicateMapKey)
    );
}

#[test]
fn duplicate_key_inside_a_row_is_malformed_for_the_decoder() {
    let bytes = [0x81, 0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02];
    assert_eq!(
        decode_deterministic(&bytes),
        Err(DomainError::MalformedCbor)
    );
}

#[test]
fn very_deep_alternating_nesting_is_malformed_without_panic() {
    assert_eq!(
        decode_deterministic(&nested_pairs(DEEP_PAIRS)),
        Err(DomainError::MalformedCbor)
    );
}

#[test]
fn shallow_alternating_nesting_is_accepted() {
    assert!(decode_deterministic(&nested_pairs(SHALLOW_PAIRS)).is_ok());
}

#[test]
fn row_elements_use_the_shortest_array_head_at_the_boundary() -> TestResult {
    let rows_23: Vec<Vec<(&str, CborValue)>> = (0..23).map(|_| Vec::new()).collect();
    let encoded_23 = encode(&CborValue::MapList(rows_23))?;
    assert_eq!(encoded_23.first(), Some(&0x97));
    let rows_24: Vec<Vec<(&str, CborValue)>> = (0..24).map(|_| Vec::new()).collect();
    let encoded_24 = encode(&CborValue::MapList(rows_24))?;
    assert_eq!(encoded_24.get(..2), Some(&[0x98, 0x18][..]));
    Ok(())
}
