//! Tests for `review_inbox_triggers` and 3-point value-aware Zero-HPP guards.

use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, encode_catalog_price_update_payload, CatalogItemUpsertSpec,
    CatalogPriceUpdateSpec, CATALOG_SCHEMA_VERSION, EVENT_TYPE_CATALOG_ITEM_UPSERT,
    EVENT_TYPE_CATALOG_PRICE_UPDATE,
};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::KEY_ACTOR_ID;
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{DeviceId, Hash32};
use atago_vault_sql::lan_bucket_rows::LanBucketRowsError;
use atago_vault_sql::peer_store::{
    PeerClockEffect, PeerEventInput, PeerEventStoreOutcome, VerifiedPeerStoreInput,
};
use atago_vault_sql::record::SignedRecordInput;
use atago_vault_sql::review_inbox_triggers::NewReviewInboxTrigger;
use atago_vault_sql::review_resolutions::ReviewQueueKind;
use atago_vault_sql::{inspect_execute_sql, inspect_query_text};

use crate::support::{
    event_id, item_id, open_main_guard, test_actor_id, test_device_signer, wrap_envelope,
    MockVaultSession, TempDirGuard, TestEntropy, DEK_MAIN, DEVICE_B, OCCURRED_AT_US, TENANT_A,
};

fn body_from_payload(payload_cbor: &[u8]) -> Vec<u8> {
    let CborValue::Map(entries) = decode_deterministic(payload_cbor).expect("decode payload")
    else {
        panic!("payload must be map");
    };
    let body = entries
        .into_iter()
        .find_map(|(k, v)| (k == "body").then_some(v))
        .expect("payload body");
    encode(&body).expect("encode body")
}

fn cert_win() -> CertValidityWindow {
    CertValidityWindow::new(OCCURRED_AT_US - 10_000_000, OCCURRED_AT_US + 10_000_000)
        .expect("cert win")
}

fn payload_with_body(event_type: &str, body: Vec<(&str, CborValue<'_>)>) -> Vec<u8> {
    encode(&CborValue::Map(vec![
        ("body", CborValue::Map(body)),
        ("type", CborValue::Text(event_type)),
        ("schema", CborValue::Uint(1)),
    ]))
    .expect("encode payload")
}

#[test]
fn review_inbox_triggers_schema_and_crud() {
    let dir = TempDirGuard::new("triggers");
    let db_path = dir.join("vault.db");
    let mut session = MockVaultSession::new_unlocked(DEK_MAIN);
    let mut guard = open_main_guard(&db_path, &mut session);

    let cols = inspect_query_text(
        &db_path,
        &DEK_MAIN,
        "SELECT group_concat(name, ',') FROM pragma_table_info('review_inbox_triggers')",
    )
    .expect("table info")
    .expect("columns");
    assert!(!cols.contains("event_type"));
    assert!(!cols.contains("cost_price_minor"));
    assert!(!cols.contains("margin_minor"));

    let trigger = NewReviewInboxTrigger {
        tenant_id: &TENANT_A,
        queue: ReviewQueueKind::QuickSku,
        item_key: b"sku-key-1",
        source_event_id: &[0xE1; 16],
        trigger_at_micros: OCCURRED_AT_US,
    };
    guard
        .upsert_review_inbox_trigger(&mut session, MonotonicMicros(2_000), &trigger)
        .expect("upsert trigger");
    guard
        .upsert_review_inbox_trigger(&mut session, MonotonicMicros(2_100), &trigger)
        .expect("idempotent upsert");

    let listed = guard
        .list_review_inbox_triggers(&TENANT_A, ReviewQueueKind::QuickSku)
        .expect("list triggers");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].item_key, b"sku-key-1");

    // Empty and oversized (> 64 bytes) item_key must fail closed
    let empty = NewReviewInboxTrigger {
        item_key: b"",
        ..trigger
    };
    assert_eq!(
        guard
            .upsert_review_inbox_trigger(&mut session, MonotonicMicros(2_200), &empty)
            .err(),
        Some(DomainError::InvalidPosPayload)
    );
    let too_long_key = [0x42u8; 65];
    let too_long = NewReviewInboxTrigger {
        item_key: &too_long_key,
        ..trigger
    };
    assert_eq!(
        guard
            .upsert_review_inbox_trigger(&mut session, MonotonicMicros(2_300), &too_long)
            .err(),
        Some(DomainError::InvalidPosPayload)
    );

    assert!(guard
        .delete_review_inbox_trigger(
            &mut session,
            MonotonicMicros(2_400),
            &TENANT_A,
            ReviewQueueKind::QuickSku,
            b"sku-key-1"
        )
        .expect("delete trigger"));
    assert!(guard
        .list_review_inbox_triggers(&TENANT_A, ReviewQueueKind::QuickSku)
        .expect("list after delete")
        .is_empty());
}

#[test]
fn hpp_guard_record_point_1() {
    let dir = TempDirGuard::new("guard_p1");
    let db_path = dir.join("vault.db");
    let mut session = MockVaultSession::new_unlocked(DEK_MAIN);
    let mut guard = open_main_guard(&db_path, &mut session);
    let dev = test_device_signer();
    let mut entropy = TestEntropy(1);
    let actor = test_actor_id();

    let p_cost = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: actor,
        item_id: item_id(1),
        sku: Some("SKU-1".into()),
        item_name: Some("Item".into()),
        selling_price_minor: Some(15_000),
        cost_price_minor: Some(10_000),
        payout_minor: None,
        is_active: Some(true),
    })
    .expect("p_cost");
    assert_eq!(
        guard.record(
            &mut session,
            &dev,
            &mut entropy,
            MonotonicMicros(2_000),
            &SignedRecordInput {
                event_id: event_id(0x01),
                schema: CATALOG_SCHEMA_VERSION,
                event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
                body_cbor: &body_from_payload(&p_cost),
                occurred_at_micros: OCCURRED_AT_US,
                cert_validity: cert_win(),
                step_up: None,
            },
        ),
        Err(DomainError::InvalidPosPayload)
    );

    let p_payout = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: actor,
        item_id: item_id(1),
        selling_price_minor: Some(16_000),
        cost_price_minor: None,
        payout_minor: Some(1_000),
        is_active: Some(true),
    })
    .expect("p_payout");
    assert_eq!(
        guard.record(
            &mut session,
            &dev,
            &mut entropy,
            MonotonicMicros(2_100),
            &SignedRecordInput {
                event_id: event_id(0x02),
                schema: CATALOG_SCHEMA_VERSION,
                event_type: EVENT_TYPE_CATALOG_PRICE_UPDATE,
                body_cbor: &body_from_payload(&p_payout),
                occurred_at_micros: OCCURRED_AT_US,
                cert_validity: cert_win(),
                step_up: None,
            },
        ),
        Err(DomainError::InvalidPosPayload)
    );

    let stock_cost_body = encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        ("unit_cost_minor", CborValue::Uint(100)),
    ]))
    .expect("stock cost");
    assert_eq!(
        guard.record(
            &mut session,
            &dev,
            &mut entropy,
            MonotonicMicros(2_200),
            &SignedRecordInput {
                event_id: event_id(0x03),
                schema: 1,
                event_type: "stock_in",
                body_cbor: &stock_cost_body,
                occurred_at_micros: OCCURRED_AT_US,
                cert_validity: cert_win(),
                step_up: None,
            },
        ),
        Err(DomainError::InvalidPosPayload)
    );

    let ppob_body = encode(&CborValue::Map(vec![(
        KEY_ACTOR_ID,
        CborValue::Bytes(actor.as_bytes()),
    )]))
    .expect("ppob body");
    assert_eq!(
        guard.record(
            &mut session,
            &dev,
            &mut entropy,
            MonotonicMicros(2_300),
            &SignedRecordInput {
                event_id: event_id(0x04),
                schema: 1,
                event_type: "ppob_settled",
                body_cbor: &ppob_body,
                occurred_at_micros: OCCURRED_AT_US,
                cert_validity: cert_win(),
                step_up: None,
            },
        ),
        Err(DomainError::InvalidPosPayload)
    );

    let nested_body = encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        (
            "lines",
            CborValue::MapList(vec![vec![("margin_minor", CborValue::Uint(500))]]),
        ),
    ]))
    .expect("nested");
    assert_eq!(
        guard.record(
            &mut session,
            &dev,
            &mut entropy,
            MonotonicMicros(2_400),
            &SignedRecordInput {
                event_id: event_id(0x05),
                schema: 1,
                event_type: "catalog_item_upsert",
                body_cbor: &nested_body,
                occurred_at_micros: OCCURRED_AT_US,
                cert_validity: cert_win(),
                step_up: None,
            },
        ),
        Err(DomainError::InvalidPosPayload)
    );

    // Allowed: cost-free catalog_item_upsert
    let p_clean = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: actor,
        item_id: item_id(2),
        sku: Some("CLEAN-1".into()),
        item_name: Some("Clean".into()),
        selling_price_minor: Some(12_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: Some(true),
    })
    .expect("p_clean");
    guard
        .record(
            &mut session,
            &dev,
            &mut entropy,
            MonotonicMicros(2_500),
            &SignedRecordInput {
                event_id: event_id(0x06),
                schema: CATALOG_SCHEMA_VERSION,
                event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
                body_cbor: &body_from_payload(&p_clean),
                occurred_at_micros: OCCURRED_AT_US,
                cert_validity: cert_win(),
                step_up: None,
            },
        )
        .expect("cost-free catalog allowed");

    // Allowed: zero-cost bonus receipt
    let free_receipt_body = encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        (
            "lines",
            CborValue::MapList(vec![vec![
                ("unit_cost_minor", CborValue::Uint(0)),
                ("line_cost_minor", CborValue::Uint(0)),
            ]]),
        ),
    ]))
    .expect("free receipt");
    guard
        .record(
            &mut session,
            &dev,
            &mut entropy,
            MonotonicMicros(2_600),
            &SignedRecordInput {
                event_id: event_id(0x07),
                schema: 1,
                event_type: "stock_in_bonus",
                body_cbor: &free_receipt_body,
                occurred_at_micros: OCCURRED_AT_US,
                cert_validity: cert_win(),
                step_up: None,
            },
        )
        .expect("zero-cost bonus allowed");
}

#[test]
fn hpp_guard_peer_store_point_2() {
    let dir = TempDirGuard::new("guard_p2");
    let db_path = dir.join("vault.db");
    let mut session = MockVaultSession::new_unlocked(DEK_MAIN);
    let guard = open_main_guard(&db_path, &mut session);
    let actor = test_actor_id();
    let peer_dev = DeviceId::from_bytes(DEVICE_B);

    let bad_stock = payload_with_body(
        "stock_in",
        vec![
            (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
            ("unit_cost_minor", CborValue::Uint(500)),
        ],
    );
    let bad_env = wrap_envelope(0x11, &bad_stock);
    assert_eq!(
        guard.store_peer_event_with_clock(
            &PeerEventInput {
                device_id: peer_dev,
                event_id: event_id(0x11),
                occurred_at_micros: OCCURRED_AT_US,
                envelope_cbor: &bad_env,
                received_at_micros: OCCURRED_AT_US,
                clock_warning: false,
            },
            PeerClockEffect::Hold,
        ),
        Err(DomainError::InvalidPosPayload)
    );
    assert_eq!(
        guard.store_verified_peer_event(&VerifiedPeerStoreInput {
            event: PeerEventInput {
                device_id: peer_dev,
                event_id: event_id(0x12),
                occurred_at_micros: OCCURRED_AT_US,
                envelope_cbor: &bad_env,
                received_at_micros: OCCURRED_AT_US,
                clock_warning: false,
            },
            expected_prev_head: Hash32::from_bytes([0u8; 32]),
            next_head: Hash32::from_bytes([1u8; 32]),
            clock_effect: PeerClockEffect::Hold,
        }),
        Err(DomainError::InvalidPosPayload)
    );
    assert_eq!(
        inspect_query_text(
            &db_path,
            &DEK_MAIN,
            "SELECT CAST(count(*) AS TEXT) FROM peer_replicated_events"
        )
        .expect("count"),
        Some("0".to_owned())
    );

    let good_bonus = payload_with_body(
        "stock_in_bonus",
        vec![
            (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
            ("unit_cost_minor", CborValue::Uint(0)),
            ("line_cost_minor", CborValue::Uint(0)),
        ],
    );
    let good_env = wrap_envelope(0x13, &good_bonus);
    assert_eq!(
        guard
            .store_peer_event_with_clock(
                &PeerEventInput {
                    device_id: peer_dev,
                    event_id: event_id(0x13),
                    occurred_at_micros: OCCURRED_AT_US,
                    envelope_cbor: &good_env,
                    received_at_micros: OCCURRED_AT_US,
                    clock_warning: false,
                },
                PeerClockEffect::Hold,
            )
            .expect("good peer stored"),
        PeerEventStoreOutcome::Inserted
    );
}

#[test]
fn hpp_guard_lan_bucket_rows_point_3() {
    let dir = TempDirGuard::new("guard_p3");
    let db_path = dir.join("vault.db");
    let mut session = MockVaultSession::new_unlocked(DEK_MAIN);
    let guard = open_main_guard(&db_path, &mut session);
    let actor = test_actor_id();

    let poisoned_payload = payload_with_body(
        "catalog_item_upsert",
        vec![
            (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
            ("cost_price_minor", CborValue::Uint(9_999)),
        ],
    );
    let poisoned_env = wrap_envelope(0x21, &poisoned_payload);
    let hex: String = poisoned_env.iter().map(|b| format!("{b:02x}")).collect();
    inspect_execute_sql(
        &db_path,
        &DEK_MAIN,
        &format!(
            "INSERT INTO peer_replicated_events \
             (device_id, event_id, occurred_at, envelope_cbor, received_at, clock_warning) \
             VALUES (X'{}', X'{}', {OCCURRED_AT_US}, X'{hex}', {OCCURRED_AT_US}, 0);",
            "d2".repeat(16),
            "21".repeat(16)
        ),
    )
    .expect("inject poisoned peer row");

    let mut visited = 0usize;
    let res: Result<(), LanBucketRowsError<()>> =
        guard.for_each_lan_bucket_row(OCCURRED_AT_US - 1_000, OCCURRED_AT_US + 1_000, |_row| {
            visited += 1;
            Ok(())
        });
    assert_eq!(
        res,
        Err(LanBucketRowsError::Database(DomainError::InvalidPosPayload))
    );
    assert_eq!(visited, 0, "poisoned row must never reach visitor");
}
