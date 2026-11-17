//! admit() check #2, required keys (SAD 4.1, section 5; ADR-0011).
//! Each rejection case is paired with accepted controls: an always-reject stub fails
//! the controls, an always-accept stub fails the rejection table.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE, UUID_LEN};
use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::ids::ActorId;
use atago_core::payload_shape::{check_required_keys, PayloadView};

/// Payload of Vektor Emas 001 (51 bytes).
const GOLDEN_PAYLOAD: &[u8] = &[
    0xa3, 0x64, 0x62, 0x6f, 0x64, 0x79, 0xa1, 0x68, 0x61, 0x63, 0x74, 0x6f, 0x72, 0x5f, 0x69, 0x64,
    0x50, 0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xa1, 0x64, 0x74, 0x79, 0x70, 0x65, 0x64, 0x73, 0x61, 0x6c, 0x65, 0x66, 0x73, 0x63, 0x68, 0x65,
    0x6d, 0x61, 0x01,
];
const ACTOR_RAW: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1,
];
const SHORT_ACTOR: [u8; UUID_LEN - 1] = [0xAA; UUID_LEN - 1];
const LONG_ACTOR: [u8; UUID_LEN + 1] = [0xAA; UUID_LEN + 1];
const ACTOR_AS_TEXT: &str = "019a1101-0000-7000-8000-0000000000a1";

fn actor_body(actor: CborValue<'static>) -> CborValue<'static> {
    CborValue::Map(vec![(KEY_ACTOR_ID, actor)])
}

fn root_with_body(body: CborValue<'static>) -> CborValue<'static> {
    CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text("sale")),
        (KEY_BODY, body),
    ])
}

fn root_with(
    schema: CborValue<'static>,
    kind: CborValue<'static>,
    actor: CborValue<'static>,
) -> CborValue<'static> {
    CborValue::Map(vec![
        (KEY_SCHEMA, schema),
        (KEY_TYPE, kind),
        (KEY_BODY, actor_body(actor)),
    ])
}

fn valid_root() -> CborValue<'static> {
    root_with_body(actor_body(CborValue::Bytes(&ACTOR_RAW)))
}

fn expected_view() -> PayloadView<'static> {
    PayloadView {
        schema: 1,
        event_type: "sale",
        actor_id: ActorId::from_bytes(ACTOR_RAW),
    }
}

#[test]
fn golden_tree_encodes_to_golden_bytes() -> Result<(), DomainError> {
    assert_eq!(encode(&valid_root())?, GOLDEN_PAYLOAD.to_vec());
    Ok(())
}

#[test]
fn golden_payload_passes_through_decoder_and_check() -> Result<(), DomainError> {
    let decoded = decode_deterministic(GOLDEN_PAYLOAD)?;
    assert_eq!(check_required_keys(&decoded), Ok(expected_view()));
    Ok(())
}

#[test]
fn valid_root_is_accepted() {
    assert_eq!(check_required_keys(&valid_root()), Ok(expected_view()));
}

#[test]
fn key_order_in_input_does_not_matter() {
    let reversed = CborValue::Map(vec![
        (KEY_BODY, actor_body(CborValue::Bytes(&ACTOR_RAW))),
        (KEY_TYPE, CborValue::Text("sale")),
        (KEY_SCHEMA, CborValue::Uint(1)),
    ]);
    assert_eq!(check_required_keys(&reversed), Ok(expected_view()));
}

#[test]
fn schema_u64_max_is_accepted() {
    let root = root_with(
        CborValue::Uint(u64::MAX),
        CborValue::Text("sale"),
        CborValue::Bytes(&ACTOR_RAW),
    );
    let view = check_required_keys(&root);
    assert_eq!(view.map(|v| v.schema), Ok(u64::MAX));
}

/// ADR-0011 item 4: empty `type` is left to check #3 (UNKNOWN_TYPE).
#[test]
fn empty_type_passes_check_2() {
    let root = root_with(
        CborValue::Uint(1),
        CborValue::Text(""),
        CborValue::Bytes(&ACTOR_RAW),
    );
    assert_eq!(check_required_keys(&root).map(|v| v.event_type), Ok(""));
}

/// ADR-0011 item 2: extra keys in `body` belong to modules.
#[test]
fn extra_body_keys_are_accepted() {
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&ACTOR_RAW)),
        ("note", CborValue::Text("module data")),
    ]);
    assert_eq!(
        check_required_keys(&root_with_body(body)),
        Ok(expected_view())
    );
}

/// ADR-0011 item 3 is enforced in step 3c. Until then this characterization test locks
/// the current behaviour. Step 3c must delete it deliberately.
#[test]
fn forbidden_body_keys_are_not_enforced_before_step_3c() {
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&ACTOR_RAW)),
        ("event_id", CborValue::Bytes(&ACTOR_RAW)),
        ("sig_ed25519", CborValue::Bytes(&ACTOR_RAW)),
    ]);
    assert_eq!(
        check_required_keys(&root_with_body(body)),
        Ok(expected_view())
    );
}

#[test]
fn malformed_shapes_are_rejected() {
    assert_eq!(
        check_required_keys(&valid_root()),
        Ok(expected_view()),
        "control"
    );
    let sale = || CborValue::Text("sale");
    let one = || CborValue::Uint(1);
    let actor = || actor_body(CborValue::Bytes(&ACTOR_RAW));
    let cases: Vec<(&str, CborValue<'static>)> = vec![
        ("root is uint", CborValue::Uint(1)),
        ("root is text", CborValue::Text("sale")),
        ("root is bytes", CborValue::Bytes(&ACTOR_RAW)),
        (
            "root is text list",
            CborValue::TextList(vec![KEY_SCHEMA, KEY_TYPE, KEY_BODY]),
        ),
        ("root is empty map", CborValue::Map(vec![])),
        (
            "missing schema",
            CborValue::Map(vec![(KEY_TYPE, sale()), (KEY_BODY, actor())]),
        ),
        (
            "missing type",
            CborValue::Map(vec![(KEY_SCHEMA, one()), (KEY_BODY, actor())]),
        ),
        (
            "missing body",
            CborValue::Map(vec![(KEY_SCHEMA, one()), (KEY_TYPE, sale())]),
        ),
        (
            "extra root key",
            CborValue::Map(vec![
                (KEY_SCHEMA, one()),
                (KEY_TYPE, sale()),
                (KEY_BODY, actor()),
                ("extra", one()),
            ]),
        ),
        (
            "root key replaced by extra",
            CborValue::Map(vec![
                (KEY_SCHEMA, one()),
                ("extra", sale()),
                (KEY_BODY, actor()),
            ]),
        ),
        (
            "schema zero",
            root_with(CborValue::Uint(0), sale(), CborValue::Bytes(&ACTOR_RAW)),
        ),
        (
            "schema text",
            root_with(CborValue::Text("1"), sale(), CborValue::Bytes(&ACTOR_RAW)),
        ),
        (
            "schema bytes",
            root_with(CborValue::Bytes(&[1]), sale(), CborValue::Bytes(&ACTOR_RAW)),
        ),
        (
            "schema text list",
            root_with(
                CborValue::TextList(vec![]),
                sale(),
                CborValue::Bytes(&ACTOR_RAW),
            ),
        ),
        (
            "type uint",
            root_with(one(), CborValue::Uint(1), CborValue::Bytes(&ACTOR_RAW)),
        ),
        (
            "type bytes",
            root_with(
                one(),
                CborValue::Bytes(b"sale"),
                CborValue::Bytes(&ACTOR_RAW),
            ),
        ),
        (
            "type text list",
            root_with(
                one(),
                CborValue::TextList(vec!["sale"]),
                CborValue::Bytes(&ACTOR_RAW),
            ),
        ),
        (
            "body is bytes",
            root_with_body(CborValue::Bytes(&ACTOR_RAW)),
        ),
        (
            "body is text",
            root_with_body(CborValue::Text(ACTOR_AS_TEXT)),
        ),
        ("body is uint", root_with_body(CborValue::Uint(1))),
        (
            "body is text list",
            root_with_body(CborValue::TextList(vec![KEY_ACTOR_ID])),
        ),
        ("body is empty map", root_with_body(CborValue::Map(vec![]))),
        (
            "body without actor_id",
            root_with_body(CborValue::Map(vec![("other", one())])),
        ),
        (
            "actor_id as uuid text",
            root_with(one(), sale(), CborValue::Text(ACTOR_AS_TEXT)),
        ),
        (
            "actor_id uint",
            root_with(one(), sale(), CborValue::Uint(1)),
        ),
        (
            "actor_id text list",
            root_with(one(), sale(), CborValue::TextList(vec![ACTOR_AS_TEXT])),
        ),
        (
            "actor_id empty bytes",
            root_with(one(), sale(), CborValue::Bytes(&[])),
        ),
        (
            "actor_id 15 bytes",
            root_with(one(), sale(), CborValue::Bytes(&SHORT_ACTOR)),
        ),
        (
            "actor_id 17 bytes",
            root_with(one(), sale(), CborValue::Bytes(&LONG_ACTOR)),
        ),
    ];
    for (name, case) in &cases {
        assert_eq!(
            check_required_keys(case),
            Err(RejectCode::Malformed),
            "{name}"
        );
    }
}
