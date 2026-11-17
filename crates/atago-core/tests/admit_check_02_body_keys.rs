//! admit() check #2, forbidden body keys (SAD 4.1, section 5; ADR-0011 item 3).
//! Only keys directly under `body` are checked. Each rejection is paired with accepted
//! controls so that an always-reject or always-accept stub both fail.

use atago_core::cbor::CborValue;
use atago_core::constants::{KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE, UUID_LEN};
use atago_core::decision::RejectCode;
use atago_core::ids::ActorId;
use atago_core::payload_shape::{check_required_keys, PayloadView};

const ACTOR_RAW: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1,
];

fn root_with_extra_body_key(key: &'static str) -> CborValue<'static> {
    root_with_body_entries(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&ACTOR_RAW)),
        (key, CborValue::Bytes(&ACTOR_RAW)),
    ])
}

fn root_with_body_entries(entries: Vec<(&'static str, CborValue<'static>)>) -> CborValue<'static> {
    CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text("sale")),
        (KEY_BODY, CborValue::Map(entries)),
    ])
}

fn expected_view() -> PayloadView<'static> {
    PayloadView {
        schema: 1,
        event_type: "sale",
        actor_id: ActorId::from_bytes(ACTOR_RAW),
    }
}

#[test]
fn forbidden_body_keys_are_rejected() {
    let control = root_with_extra_body_key("note");
    assert_eq!(
        check_required_keys(&control),
        Ok(expected_view()),
        "control"
    );
    let forbidden = [
        "event_id",
        "device_prev_hash",
        "sig_ed25519",
        "sig_mldsa65",
        "sig_actor_ed25519",
        "sig_approver_ed25519",
        "sig_",
        "sig_x",
    ];
    for key in forbidden {
        assert_eq!(
            check_required_keys(&root_with_extra_body_key(key)),
            Err(RejectCode::Malformed),
            "{key}"
        );
    }
}

#[test]
fn near_miss_body_keys_are_accepted() {
    let allowed = [
        "sig",
        "signature",
        "Sig_x",
        "my_sig_x",
        "event_id_hint",
        "device_prev_hash2",
        "note",
        "approver_actor_id",
    ];
    for key in allowed {
        assert_eq!(
            check_required_keys(&root_with_extra_body_key(key)),
            Ok(expected_view()),
            "{key}"
        );
    }
}

/// Decision 1 (ADR-0011 clarification): only keys directly under `body` are checked.
#[test]
fn forbidden_key_nested_below_body_is_accepted() {
    let nested = CborValue::Map(vec![("event_id", CborValue::Bytes(&ACTOR_RAW))]);
    let root = root_with_body_entries(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&ACTOR_RAW)),
        ("module_data", nested),
    ]);
    assert_eq!(check_required_keys(&root), Ok(expected_view()));
}
