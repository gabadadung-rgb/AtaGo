//! Tests for POS M-1 `"sale"` and `"sale_reversal"` contracts (ADR-0121 Irisan A).

use atago_core::cbor::{encode, CborValue};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::journal_rows::JournalSide;
use atago_core::payload::encode_validated_payload;
use atago_core::pos_m1::{
    encode_sale_payload, encode_sale_reversal_payload, parse_sale_payload,
    parse_sale_reversal_payload, register_pos_m1_types, verify_reversal_matches_parent_sale,
    SaleItemLine, SaleJournalIds, SaleReversalSpec, SaleSpec, ACCOUNT_CASH, ACCOUNT_SALES,
    EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION, QTY_SCALE,
};
use atago_core::type_registry::{JournalPolicy, TimePolicy, TypeRegistry};

fn actor() -> ActorId {
    ActorId::from_bytes([0xa1; 16])
}

fn item_a() -> ItemId {
    ItemId::from_bytes([0x11; 16])
}

fn item_b() -> ItemId {
    ItemId::from_bytes([0x22; 16])
}

fn sale_event_id() -> EventId {
    EventId::from_bytes([0xe1; 16])
}

fn sample_sale_spec() -> SaleSpec {
    // 1.5000 units @ Rp 10.000 = Rp 15.000; 2.0000 units @ Rp 2.500 = Rp 5.000 -> total Rp 20.000
    let line1 = SaleItemLine::from_qty_and_price(item_a(), 15_000, 10_000).expect("valid line1");
    let line2 =
        SaleItemLine::from_qty_and_price(item_b(), 2 * QTY_SCALE, 2_500).expect("valid line2");
    SaleSpec {
        actor_id: actor(),
        items: vec![line1, line2],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xd1; 16],
            credit_sales_entry_id: [0xc1; 16],
        },
    }
}

#[test]
fn register_pos_m1_types_sets_exact_policies() {
    let mut registry = TypeRegistry::new();
    register_pos_m1_types(&mut registry).expect("registration succeeds");

    assert!(!registry.requires_step_up(EVENT_TYPE_SALE));
    assert_eq!(
        registry.time_policy(EVENT_TYPE_SALE),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        registry.journal_policy(EVENT_TYPE_SALE),
        JournalPolicy::Required
    );

    assert!(registry.requires_step_up(EVENT_TYPE_SALE_REVERSAL));
    assert_eq!(
        registry.time_policy(EVENT_TYPE_SALE_REVERSAL),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        registry.journal_policy(EVENT_TYPE_SALE_REVERSAL),
        JournalPolicy::Required
    );
}

#[test]
fn sale_roundtrip_encodes_exact_scaled_items_and_journal() {
    let spec = sample_sale_spec();
    let payload = encode_sale_payload(&spec).expect("encode sale");
    let decoded = parse_sale_payload(&payload).expect("parse sale");

    assert_eq!(decoded.actor_id, actor());
    assert_eq!(decoded.total_minor, 20_000);
    assert_eq!(decoded.items.len(), 2);
    assert_eq!(decoded.items[0].subtotal_minor, 15_000);
    assert_eq!(decoded.items[1].subtotal_minor, 5_000);
    assert_eq!(decoded.entries.len(), 2);
    assert_eq!(decoded.entries[0].account_code, ACCOUNT_CASH);
    assert_eq!(decoded.entries[0].side, JournalSide::Debit);
    assert_eq!(decoded.entries[0].amount_minor, 20_000);
    assert_eq!(decoded.entries[1].account_code, ACCOUNT_SALES);
    assert_eq!(decoded.entries[1].side, JournalSide::Credit);
    assert_eq!(decoded.entries[1].amount_minor, 20_000);
}

#[test]
fn sale_rejects_zero_qty_non_exact_fraction_and_mismatched_total() {
    assert_eq!(
        SaleItemLine::from_qty_and_price(item_a(), 0, 10_000),
        Err(DomainError::InvalidPosPayload)
    );
    // 0.3333 * 100 = 33.33 -> non-integer minor currency unit rejected
    assert_eq!(
        SaleItemLine::from_qty_and_price(item_a(), 3_333, 100),
        Err(DomainError::InvalidPosPayload)
    );

    let mut bad_spec = sample_sale_spec();
    bad_spec.items[0].subtotal_minor = 14_999;
    assert_eq!(
        encode_sale_payload(&bad_spec),
        Err(DomainError::InvalidPosPayload)
    );
}

#[test]
fn sale_reversal_roundtrip_inverts_journal_without_independent_quantities() {
    let sale_bytes = encode_sale_payload(&sample_sale_spec()).expect("encode sale");
    let parent = parse_sale_payload(&sale_bytes).expect("parse sale");

    let rev_spec = SaleReversalSpec {
        actor_id: actor(),
        parent_event_id: sale_event_id(),
        parent_sale_payload: &sale_bytes,
        replacement_entry_ids: vec![[0xe2; 16], [0xe3; 16]],
    };
    let rev_bytes = encode_sale_reversal_payload(&rev_spec).expect("encode reversal");
    let decoded_rev = parse_sale_reversal_payload(&rev_bytes).expect("parse reversal");

    assert_eq!(decoded_rev.actor_id, actor());
    assert_eq!(decoded_rev.reversal_of, sale_event_id());
    assert_eq!(decoded_rev.entries.len(), 2);
    assert_eq!(decoded_rev.entries[0].account_code, ACCOUNT_CASH);
    assert_eq!(decoded_rev.entries[0].side, JournalSide::Credit);
    assert_eq!(decoded_rev.entries[0].amount_minor, 20_000);
    assert_eq!(decoded_rev.entries[1].account_code, ACCOUNT_SALES);
    assert_eq!(decoded_rev.entries[1].side, JournalSide::Debit);
    assert_eq!(decoded_rev.entries[1].amount_minor, 20_000);

    verify_reversal_matches_parent_sale(&parent, &decoded_rev)
        .expect("reversal matches parent sale");
}

#[test]
fn sale_reversal_parser_rejects_independent_quantity_or_items_keys() {
    let actor_val = actor();
    let parent_id = sale_event_id();
    let id1 = [0xf1; 16];
    let id2 = [0xf2; 16];
    let bad_body = CborValue::Map(vec![
        ("actor_id", CborValue::Bytes(actor_val.as_bytes())),
        ("reversal_of", CborValue::Bytes(parent_id.as_bytes())),
        ("qty_scaled", CborValue::Uint(5_000)),
        (
            "entries",
            CborValue::MapList(vec![
                vec![
                    ("entry_id", CborValue::Bytes(&id1)),
                    ("account_code", CborValue::Text(ACCOUNT_CASH)),
                    ("direction", CborValue::Text("CREDIT")),
                    ("amount_minor", CborValue::Uint(10_000)),
                ],
                vec![
                    ("entry_id", CborValue::Bytes(&id2)),
                    ("account_code", CborValue::Text(ACCOUNT_SALES)),
                    ("direction", CborValue::Text("DEBIT")),
                    ("amount_minor", CborValue::Uint(10_000)),
                ],
            ]),
        ),
    ]);
    let body_bytes = encode(&bad_body).expect("encode body");
    let payload = encode_validated_payload(
        POS_M1_SCHEMA_VERSION,
        EVENT_TYPE_SALE_REVERSAL,
        &body_bytes,
        &actor_val,
    )
    .expect("encode payload");

    assert_eq!(
        parse_sale_reversal_payload(&payload),
        Err(DomainError::InvalidPosPayload)
    );
}
