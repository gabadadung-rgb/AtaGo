//! End-to-end admit() and boundary tests for ADR-0118 item 1.1 (ADR-0123).

mod common;
mod support;
mod vector_004;
mod vector_tahap_c;
mod vector_tahap_d;

use atago_core::admit_profile::AdmitProfile;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    ED25519_SIG_LEN, MAX_ACTION_NAME_BYTES, MAX_CAPABILITY_ACTIONS, MAX_CAPABILITY_CERT_BYTES,
    MAX_CBOR_COLLECTION_ELEMENTS, MAX_CBOR_NESTING_DEPTH, MAX_EVENT_PAYLOAD_BYTES,
    MAX_JOURNAL_ENTRIES,
};
use atago_core::decision::{Decision, RejectCode};
use atago_core::error::DomainError;
use atago_core::ids::ActorId;
use atago_core::journal_check::check_journal;
use atago_core::payload::encode_validated_payload;
use support::{run, scenario_with, set_cert, set_payload, set_profile, Defect};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn payload_with_text_items(count: usize) -> Result<Vec<u8>, DomainError> {
    let actor = [0x11u8; 16];
    let items = vec!["a"; count];
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        (
            "body",
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(&actor)),
                ("tags", CborValue::TextList(items)),
            ]),
        ),
    ]);
    encode(&root)
}

fn payload_with_nested_maps(levels: usize) -> Result<Vec<u8>, DomainError> {
    let actor = [0x11u8; 16];
    let mut inner = CborValue::Uint(1);
    for _ in 0..levels {
        inner = CborValue::Map(vec![("n", inner)]);
    }
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        (
            "body",
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(&actor)),
                ("deep", inner),
            ]),
        ),
    ]);
    encode(&root)
}

fn journal_row<'a>(
    id: &'a [u8; 16],
    direction: &'a str,
    amount: u64,
) -> Vec<(&'a str, CborValue<'a>)> {
    vec![
        ("entry_id", CborValue::Bytes(id)),
        ("account_code", CborValue::Text("CASH")),
        ("direction", CborValue::Text(direction)),
        ("amount_minor", CborValue::Uint(amount)),
    ]
}

fn check_balanced_rows(row_count: usize, make_odd_balanced: bool) -> Result<(), RejectCode> {
    let actor = [0x22u8; 16];
    let ids: Vec<[u8; 16]> = (1..=row_count).map(|i| (i as u128).to_be_bytes()).collect();
    let mut rows = Vec::with_capacity(row_count);
    for (idx, id) in ids.iter().enumerate() {
        let row = if make_odd_balanced && idx < 3 {
            match idx {
                0 => journal_row(id, "DEBIT", 200),
                _ => journal_row(id, "CREDIT", 100),
            }
        } else if (idx % 2) == (usize::from(make_odd_balanced)) {
            journal_row(id, "CREDIT", 100)
        } else {
            journal_row(id, "DEBIT", 100)
        };
        rows.push(row);
    }
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        (
            "body",
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(&actor)),
                ("entries", CborValue::MapList(rows)),
            ]),
        ),
    ]);
    check_journal(&root)
}

#[test]
fn constants_match_adr_0118_item_1_1_spec() {
    assert_eq!(MAX_EVENT_PAYLOAD_BYTES, 65_536);
    assert_eq!(MAX_CBOR_NESTING_DEPTH, 16);
    assert_eq!(MAX_CBOR_COLLECTION_ELEMENTS, 256);
    assert_eq!(MAX_JOURNAL_ENTRIES, 128);
    assert_eq!(MAX_CAPABILITY_CERT_BYTES, 4_096);
    assert_eq!(MAX_CAPABILITY_ACTIONS, 64);
    assert_eq!(MAX_ACTION_NAME_BYTES, 64);
}

#[test]
fn admit_rejects_oversized_payload_at_check_2_before_later_stages() -> TestResult {
    for profile in [AdmitProfile::Foundation, AdmitProfile::Production] {
        let mut s = scenario_with(&[
            Defect::UnknownType,
            Defect::BadDeviceSig,
            Defect::NoDevice,
            Defect::ClockDrift,
        ])?;
        set_profile(&mut s, profile);
        set_payload(&mut s, vec![0u8; MAX_EVENT_PAYLOAD_BYTES + 1]);
        assert_eq!(run(&s), Decision::Reject(RejectCode::Malformed));
    }
    Ok(())
}

#[test]
fn admit_rejects_oversized_cbor_collection_and_deep_nesting_at_check_2() -> TestResult {
    let mut s = scenario_with(&[Defect::UnknownType, Defect::BadDeviceSig])?;
    let over_items = payload_with_text_items(MAX_CBOR_COLLECTION_ELEMENTS + 1)?;
    set_payload(&mut s, over_items);
    assert_eq!(run(&s), Decision::Reject(RejectCode::Malformed));

    let over_depth = payload_with_nested_maps(MAX_CBOR_NESTING_DEPTH)?;
    set_payload(&mut s, over_depth);
    assert_eq!(run(&s), Decision::Reject(RejectCode::Malformed));
    Ok(())
}

#[test]
fn admit_rejects_oversized_actor_cert_at_check_11_before_owner_sig() -> TestResult {
    let mut s = scenario_with(&[])?;
    let oversized_cert = vec![0u8; MAX_CAPABILITY_CERT_BYTES + 1];
    set_cert(&mut s, oversized_cert, [0u8; ED25519_SIG_LEN]);
    assert_eq!(run(&s), Decision::Reject(RejectCode::ForbiddenCapability));
    Ok(())
}

#[test]
fn check_journal_enforces_max_128_rows_even_when_balanced() {
    assert_eq!(check_balanced_rows(MAX_JOURNAL_ENTRIES, false), Ok(()));
    assert_eq!(
        check_balanced_rows(MAX_JOURNAL_ENTRIES + 1, true),
        Err(RejectCode::Unbalanced)
    );
}

#[test]
fn encode_validated_payload_rejects_over_max_event_payload_bytes() -> TestResult {
    let actor_bytes = [0x33u8; 16];
    let actor_id = ActorId::from_bytes(actor_bytes);
    let body = CborValue::Map(vec![
        ("actor_id", CborValue::Bytes(&actor_bytes)),
        ("note", CborValue::Bytes(&[0x55u8; MAX_EVENT_PAYLOAD_BYTES])),
    ]);
    let body_cbor = encode(&body)?;
    let err = encode_validated_payload(1, "sale", &body_cbor, &actor_id);
    assert_eq!(err, Err(DomainError::CborLengthOverflow));
    Ok(())
}
