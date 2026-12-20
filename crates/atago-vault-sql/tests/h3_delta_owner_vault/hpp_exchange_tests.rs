//! Option A anti-bypass tests for `supplier_container_exchange` in `hpp_guard.rs`.

use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::KEY_ACTOR_ID;
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{DeviceId, Hash32};
use atago_core::supplier_container_exchange::EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE;
use atago_vault_sql::peer_store::{
    PeerClockEffect, PeerEventInput, PeerEventStoreOutcome, VerifiedPeerStoreInput,
};
use atago_vault_sql::record::SignedRecordInput;

use crate::support::{
    event_id, open_main_guard, test_actor_id, test_device_signer, wrap_envelope, MockVaultSession,
    TempDirGuard, TestEntropy, DEK_MAIN, DEVICE_B, OCCURRED_AT_US,
};

fn cert_win() -> CertValidityWindow {
    CertValidityWindow::new(OCCURRED_AT_US - 10_000_000, OCCURRED_AT_US + 10_000_000)
        .expect("cert win")
}

fn exchange_body(extra: Vec<(&str, CborValue<'_>)>) -> Vec<u8> {
    let actor = test_actor_id();
    let mut fields = vec![(KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes()))];
    fields.extend(extra);
    encode(&CborValue::Map(fields)).expect("encode body")
}

fn exchange_payload(extra: Vec<(&str, CborValue<'_>)>) -> Vec<u8> {
    let actor = test_actor_id();
    let mut body = vec![(KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes()))];
    body.extend(extra);
    encode(&CborValue::Map(vec![
        ("body", CborValue::Map(body)),
        ("schema", CborValue::Uint(1)),
        (
            "type",
            CborValue::Text(EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE),
        ),
    ]))
    .expect("encode payload")
}

#[test]
fn exchange_line_cost_allowed_on_record_and_peer_store() {
    let dir = TempDirGuard::new("ex_ok");
    let db_path = dir.join("vault.db");
    let mut session = MockVaultSession::new_unlocked(DEK_MAIN);
    let mut guard = open_main_guard(&db_path, &mut session);
    let dev = test_device_signer();
    let mut entropy = TestEntropy(11);

    let body = exchange_body(vec![(
        "rows",
        CborValue::MapList(vec![vec![("line_cost_minor", CborValue::Uint(36_000))]]),
    )]);
    guard
        .record(
            &mut session,
            &dev,
            &mut entropy,
            MonotonicMicros(2_000),
            &SignedRecordInput {
                event_id: event_id(0x51),
                schema: 1,
                event_type: EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
                body_cbor: &body,
                occurred_at_micros: OCCURRED_AT_US,
                cert_validity: cert_win(),
                step_up: None,
            },
        )
        .expect("record exchange with line_cost_minor");

    let payload = exchange_payload(vec![(
        "rows",
        CborValue::MapList(vec![vec![("line_cost_minor", CborValue::Uint(36_000))]]),
    )]);
    let env = wrap_envelope(0x52, &payload);
    let outcome = guard
        .store_verified_peer_event(&VerifiedPeerStoreInput {
            event: PeerEventInput {
                device_id: DeviceId::from_bytes(DEVICE_B),
                event_id: event_id(0x52),
                occurred_at_micros: OCCURRED_AT_US,
                envelope_cbor: &env,
                received_at_micros: OCCURRED_AT_US,
                clock_warning: false,
            },
            expected_prev_head: Hash32::from_bytes([0u8; 32]),
            next_head: Hash32::from_bytes([2u8; 32]),
            clock_effect: PeerClockEffect::Hold,
        })
        .expect("peer exchange with line_cost_minor");
    assert_eq!(outcome, PeerEventStoreOutcome::Inserted);
}

#[test]
fn exchange_rejects_forbidden_cost_unit_cost_and_non_uint_line_cost() {
    let dir = TempDirGuard::new("ex_neg");
    let db_path = dir.join("vault.db");
    let mut session = MockVaultSession::new_unlocked(DEK_MAIN);
    let mut guard = open_main_guard(&db_path, &mut session);
    let dev = test_device_signer();
    let mut entropy = TestEntropy(21);

    let cases = [
        (0x61u8, ("cost_price_minor", CborValue::Uint(10_000))),
        (0x62u8, ("unit_cost_minor", CborValue::Uint(100))),
        (0x63u8, ("line_cost_minor", CborValue::Text("36000"))),
    ];
    for (id, field) in cases {
        let body = exchange_body(vec![field]);
        assert_eq!(
            guard.record(
                &mut session,
                &dev,
                &mut entropy,
                MonotonicMicros(2_000),
                &SignedRecordInput {
                    event_id: event_id(id),
                    schema: 1,
                    event_type: EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
                    body_cbor: &body,
                    occurred_at_micros: OCCURRED_AT_US,
                    cert_validity: cert_win(),
                    step_up: None,
                },
            ),
            Err(DomainError::InvalidPosPayload)
        );
    }
}

#[test]
fn stock_in_with_nonzero_line_cost_remains_rejected() {
    let dir = TempDirGuard::new("ex_bleed");
    let db_path = dir.join("vault.db");
    let mut session = MockVaultSession::new_unlocked(DEK_MAIN);
    let mut guard = open_main_guard(&db_path, &mut session);
    let dev = test_device_signer();
    let mut entropy = TestEntropy(31);

    let body = exchange_body(vec![
        ("unit_cost_minor", CborValue::Uint(0)),
        ("line_cost_minor", CborValue::Uint(36_000)),
    ]);
    assert_eq!(
        guard.record(
            &mut session,
            &dev,
            &mut entropy,
            MonotonicMicros(2_000),
            &SignedRecordInput {
                event_id: event_id(0x71),
                schema: 1,
                event_type: "stock_in",
                body_cbor: &body,
                occurred_at_micros: OCCURRED_AT_US,
                cert_validity: cert_win(),
                step_up: None,
            },
        ),
        Err(DomainError::InvalidPosPayload)
    );
}
