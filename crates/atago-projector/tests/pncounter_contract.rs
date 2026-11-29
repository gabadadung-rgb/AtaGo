//! Tests for pure PN-Counter stock reducer and CLI parser (ADR-0121 Irisan C).

use atago_core::cbor::{encode, CborValue};
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload::encode_validated_payload;
use atago_core::pos_m1::{
    encode_sale_payload, encode_sale_reversal_payload, parse_sale_payload,
    parse_sale_reversal_payload, SaleItemLine, SaleJournalIds, SaleReversalSpec, SaleSpec,
    ACCOUNT_CASH, ACCOUNT_SALES, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION, QTY_SCALE,
};
use atago_projector::cli::{
    parse_projector_args, run_projector_main, EXIT_CONFIG_OR_USAGE, EXIT_OK,
};
use atago_projector::error::ProjectorError;
use atago_projector::pncounter::{CatalogStockReducer, ReductionDisposition, StockPnCounter};

fn actor() -> ActorId {
    ActorId::from_bytes([0xa1; 16])
}

fn item_rice() -> ItemId {
    ItemId::from_bytes([0x11; 16])
}

fn item_oil() -> ItemId {
    ItemId::from_bytes([0x22; 16])
}

#[test]
fn pncounter_tracks_oversell_and_clears_after_reversal() {
    let mut counter = StockPnCounter::default();
    assert_eq!(counter.format_numeric_18_4().unwrap(), "0.0000");
    assert!(!counter.oversell_flag());

    // Sell 1.5000 units -> stock -1.5000 (oversell = true)
    counter.apply_sale(15_000);
    assert_eq!(counter.format_numeric_18_4().unwrap(), "-1.5000");
    assert!(counter.oversell_flag());

    // Reverse 1.5000 units -> stock 0.0000 (oversell = false)
    counter.apply_reversal(15_000);
    assert_eq!(counter.format_numeric_18_4().unwrap(), "0.0000");
    assert!(!counter.oversell_flag());
}

#[test]
fn pncounter_merge_is_commutative_and_idempotent() {
    let mut r1 = StockPnCounter::default();
    r1.apply_sale(20_000);
    r1.apply_reversal(5_000);

    let mut r2 = StockPnCounter::default();
    r2.apply_sale(30_000);
    r2.apply_reversal(5_000);

    let merged_ab = r1.merge(&r2);
    let merged_ba = r2.merge(&r1);
    assert_eq!(merged_ab, merged_ba);
    assert_eq!(merged_ab.merge(&r2), merged_ab);
    assert_eq!(merged_ab.format_numeric_18_4().unwrap(), "-2.5000");
}

#[test]
fn reducer_applies_sale_and_reversal_and_blocks_duplicate_or_tampered_reversal() {
    let mut reducer = CatalogStockReducer::new();
    let sale_id = EventId::from_bytes([0xe1; 16]);
    let spec = SaleSpec {
        actor_id: actor(),
        items: vec![
            SaleItemLine::from_qty_and_price(item_rice(), 2 * QTY_SCALE, 12_000).unwrap(),
            SaleItemLine::from_qty_and_price(item_oil(), 5_000, 16_000).unwrap(),
        ],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xd1; 16],
            credit_sales_entry_id: [0xc1; 16],
        },
    };
    let sale_payload = encode_sale_payload(&spec).unwrap();
    let decoded_sale = parse_sale_payload(&sale_payload).unwrap();

    assert_eq!(
        reducer
            .apply_event(sale_id, &sale_payload, &decoded_sale.entries)
            .unwrap(),
        ReductionDisposition::SaleApplied
    );
    // Duplicate apply is idempotent
    assert_eq!(
        reducer
            .apply_event(sale_id, &sale_payload, &decoded_sale.entries)
            .unwrap(),
        ReductionDisposition::AlreadyApplied
    );

    assert_eq!(
        reducer
            .counter_for(&item_rice())
            .format_numeric_18_4()
            .unwrap(),
        "-2.0000"
    );
    assert!(reducer.counter_for(&item_rice()).oversell_flag());

    // Tampered reversal with mismatched amount is rejected fail-closed
    let bad_rev_id = EventId::from_bytes([0xe2; 16]);
    let bad_entries = vec![
        JournalRow {
            entry_id: [0xf1; 16],
            account_code: ACCOUNT_CASH.to_owned(),
            side: JournalSide::Credit,
            amount_minor: 1_000,
        },
        JournalRow {
            entry_id: [0xf2; 16],
            account_code: ACCOUNT_SALES.to_owned(),
            side: JournalSide::Debit,
            amount_minor: 1_000,
        },
    ];
    let bad_body = encode(&CborValue::Map(vec![
        ("actor_id", CborValue::Bytes(actor().as_bytes())),
        ("reversal_of", CborValue::Bytes(sale_id.as_bytes())),
        (
            "entries",
            CborValue::MapList(vec![
                vec![
                    ("entry_id", CborValue::Bytes(&[0xf1; 16])),
                    ("account_code", CborValue::Text(ACCOUNT_CASH)),
                    ("direction", CborValue::Text("CREDIT")),
                    ("amount_minor", CborValue::Uint(1_000)),
                ],
                vec![
                    ("entry_id", CborValue::Bytes(&[0xf2; 16])),
                    ("account_code", CborValue::Text(ACCOUNT_SALES)),
                    ("direction", CborValue::Text("DEBIT")),
                    ("amount_minor", CborValue::Uint(1_000)),
                ],
            ]),
        ),
    ]))
    .unwrap();
    let bad_payload = encode_validated_payload(
        POS_M1_SCHEMA_VERSION,
        EVENT_TYPE_SALE_REVERSAL,
        &bad_body,
        &actor(),
    )
    .unwrap();

    assert_eq!(
        reducer.apply_event(bad_rev_id, &bad_payload, &bad_entries),
        Err(ProjectorError::JournalEntriesMismatch)
    );
    assert!(reducer.is_sale_active(&sale_id));

    // Valid reversal restores stock to 0.0000 and clears oversell_flag
    let rev_id = EventId::from_bytes([0xe3; 16]);
    let rev_spec = SaleReversalSpec {
        actor_id: actor(),
        parent_event_id: sale_id,
        parent_sale_payload: &sale_payload,
        replacement_entry_ids: vec![[0xb1; 16], [0xb2; 16]],
    };
    let rev_payload = encode_sale_reversal_payload(&rev_spec).unwrap();
    let decoded_rev = parse_sale_reversal_payload(&rev_payload).unwrap();

    assert_eq!(
        reducer
            .apply_event(rev_id, &rev_payload, &decoded_rev.entries)
            .unwrap(),
        ReductionDisposition::ReversalApplied
    );
    assert!(reducer.is_sale_reversed(&sale_id));
    assert_eq!(
        reducer
            .counter_for(&item_rice())
            .format_numeric_18_4()
            .unwrap(),
        "0.0000"
    );
    assert!(!reducer.counter_for(&item_rice()).oversell_flag());

    // Second reversal of the same parent sale is rejected
    let second_rev_id = EventId::from_bytes([0xe4; 16]);
    assert_eq!(
        reducer.apply_event(second_rev_id, &rev_payload, &decoded_rev.entries),
        Err(ProjectorError::DuplicateReversal)
    );
}

#[test]
fn cli_help_and_missing_flags_behave_cleanly() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(run_projector_main(["--help"], &mut out, &mut err), EXIT_OK);
    assert!(String::from_utf8(out).unwrap().contains("atago-projector"));

    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    assert_eq!(
        run_projector_main(["--db-host", "localhost"], &mut out2, &mut err2),
        EXIT_CONFIG_OR_USAGE
    );
    assert!(parse_projector_args([
        "--db-host",
        "/var/run/postgresql",
        "--db-name",
        "atago",
        "--db-user",
        "atago_projector",
        "--session-id",
        "019a1101000070008000000000000102",
        "--tenant-id",
        "019a1101000070008000000000000001",
    ])
    .is_ok());
}
