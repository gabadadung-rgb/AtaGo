//! Contract tests for Fase 12B-3H returnable-container event types:
//! `container_loan_return`, `container_deposit_refund`, and `supplier_container_exchange`
//! (RFC 12B-0 v5 §§6, 9, 10.7; ADR-0167 D3, D4).

#![forbid(unsafe_code)]

use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    EXT_NS_CONTAINER, EXT_NS_STEP_UP, INVENTORY_QTY_SCALE, MAX_AMOUNT_MINOR, UUID_LEN,
};
use atago_core::container_common::{
    DepositRefundMethod, ACCOUNT_CONTAINER_DEPOSIT, MAX_CONTAINER_NOTE_BYTES,
    MAX_SUPPLIER_REF_BYTES,
};
use atago_core::container_deposit_refund::{
    encode_container_deposit_refund, parse_and_validate_container_deposit_refund_with_journal,
    parse_container_deposit_refund, ContainerDepositRefund, ContainerDepositRefundRow,
    EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
};
use atago_core::container_loan_return::{
    encode_container_loan_return, parse_container_loan_return, ContainerLoanReturn,
    ContainerLoanReturnRow, EVENT_TYPE_CONTAINER_LOAN_RETURN,
};
use atago_core::error::DomainError;
use atago_core::ids::ItemId;
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_core::sale_container::MAX_CONTAINER_ROWS;
use atago_core::sale_journal_match::{
    ACCOUNT_BANK_QRIS, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER,
};
use atago_core::stock_journal_match::{ACCOUNT_AP_SUPPLIER, ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY};
use atago_core::supplier_container_exchange::{
    encode_supplier_container_exchange,
    parse_and_validate_supplier_container_exchange_with_journal, parse_supplier_container_exchange,
    SupplierContainerExchange, SupplierContainerExchangeRow,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
};
use atago_core::type_registry::{check_known_type, JournalPolicy, TimePolicy, TypeRegistry};
use atago_core::type_registry_3h::register_3h_types;

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn item(tag: u8) -> ItemId {
    ItemId::from_bytes(id(tag))
}

fn jrow(tag: u8, account: &str, side: JournalSide, amount_minor: i64) -> JournalRow {
    JournalRow {
        entry_id: id(tag),
        account_code: account.to_owned(),
        side,
        amount_minor,
    }
}

fn sort_map<'a>(entries: &mut Vec<(&'a str, CborValue<'a>)>) {
    entries.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
}

fn cbor_map<'a>(mut entries: Vec<(&'a str, CborValue<'a>)>) -> CborValue<'a> {
    sort_map(&mut entries);
    CborValue::Map(entries)
}

fn cbor_map_list<'a>(rows: Vec<Vec<(&'a str, CborValue<'a>)>>) -> CborValue<'a> {
    let sorted = rows
        .into_iter()
        .map(|mut row| {
            sort_map(&mut row);
            row
        })
        .collect();
    CborValue::MapList(sorted)
}

#[test]
fn register_3h_types_sets_exact_policies() -> Result<(), DomainError> {
    let mut reg = TypeRegistry::new();
    register_3h_types(&mut reg)?;

    assert!(!reg.requires_step_up(EVENT_TYPE_CONTAINER_LOAN_RETURN));
    assert_eq!(
        reg.time_policy(EVENT_TYPE_CONTAINER_LOAN_RETURN),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        reg.journal_policy(EVENT_TYPE_CONTAINER_LOAN_RETURN),
        JournalPolicy::Forbidden
    );

    assert!(reg.requires_step_up(EVENT_TYPE_CONTAINER_DEPOSIT_REFUND));
    assert_eq!(
        reg.time_policy(EVENT_TYPE_CONTAINER_DEPOSIT_REFUND),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        reg.journal_policy(EVENT_TYPE_CONTAINER_DEPOSIT_REFUND),
        JournalPolicy::Required
    );

    assert!(!reg.requires_step_up(EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE));
    assert_eq!(
        reg.time_policy(EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        reg.journal_policy(EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE),
        JournalPolicy::Required
    );

    let actor = id(0xAA);
    for ev_type in [
        EVENT_TYPE_CONTAINER_LOAN_RETURN,
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
    ] {
        let v1_bytes = encode(&cbor_map(vec![
            (
                "body",
                cbor_map(vec![("actor_id", CborValue::Bytes(&actor))]),
            ),
            ("schema", CborValue::Uint(1)),
            ("type", CborValue::Text(ev_type)),
        ]))?;
        let (_, view_v1) = decode_payload(&v1_bytes).map_err(|_| DomainError::MalformedCbor)?;
        assert!(check_known_type(&view_v1, &reg).is_ok());

        let v2_bytes = encode(&cbor_map(vec![
            (
                "body",
                cbor_map(vec![("actor_id", CborValue::Bytes(&actor))]),
            ),
            ("schema", CborValue::Uint(2)),
            ("type", CborValue::Text(ev_type)),
        ]))?;
        let (_, view_v2) = decode_payload(&v2_bytes).map_err(|_| DomainError::MalformedCbor)?;
        assert!(check_known_type(&view_v2, &reg).is_err());
    }
    Ok(())
}

#[test]
fn container_loan_return_roundtrip_single_and_multi_row() -> Result<(), DomainError> {
    let spec = ContainerLoanReturn {
        return_id: id(0x11),
        location_id: id(0x22),
        customer_id: id(0x33),
        note: "Pelanggan mengembalikan galon dan tabung".to_owned(),
        rows: vec![
            ContainerLoanReturnRow {
                container_item_id: item(0x41),
                empty_returned_qty_scaled: 2 * INVENTORY_QTY_SCALE,
            },
            ContainerLoanReturnRow {
                container_item_id: item(0x42),
                empty_returned_qty_scaled: INVENTORY_QTY_SCALE,
            },
        ],
    };
    let bytes = encode_container_loan_return(id(0xAA), &spec)?;
    let parsed = parse_container_loan_return(&bytes)?;
    assert_eq!(parsed, spec);
    Ok(())
}

#[test]
fn container_loan_return_rejects_invalid_inputs_and_raw_tampering() -> Result<(), DomainError> {
    let base = ContainerLoanReturn {
        return_id: id(0x11),
        location_id: id(0x22),
        customer_id: id(0x33),
        note: String::new(),
        rows: vec![ContainerLoanReturnRow {
            container_item_id: item(0x41),
            empty_returned_qty_scaled: INVENTORY_QTY_SCALE,
        }],
    };
    assert!(encode_container_loan_return(NIL_ID, &base).is_err());

    let mut nil_ret = base.clone();
    nil_ret.return_id = NIL_ID;
    assert!(encode_container_loan_return(id(0xAA), &nil_ret).is_err());

    let mut nil_cust = base.clone();
    nil_cust.customer_id = NIL_ID;
    assert!(encode_container_loan_return(id(0xAA), &nil_cust).is_err());

    let mut empty_rows = base.clone();
    empty_rows.rows.clear();
    assert!(encode_container_loan_return(id(0xAA), &empty_rows).is_err());

    let mut dup_item = base.clone();
    dup_item.rows.push(ContainerLoanReturnRow {
        container_item_id: item(0x41),
        empty_returned_qty_scaled: INVENTORY_QTY_SCALE,
    });
    assert!(encode_container_loan_return(id(0xAA), &dup_item).is_err());

    let mut zero_qty = base.clone();
    zero_qty.rows = vec![ContainerLoanReturnRow {
        container_item_id: item(0x41),
        empty_returned_qty_scaled: 0,
    }];
    assert!(encode_container_loan_return(id(0xAA), &zero_qty).is_err());

    let mut too_long_note = base.clone();
    too_long_note.note = "x".repeat(MAX_CONTAINER_NOTE_BYTES + 1);
    assert!(encode_container_loan_return(id(0xAA), &too_long_note).is_err());

    let mut ctrl_note = base.clone();
    ctrl_note.note = "baris1\nbaris2".to_owned();
    assert!(encode_container_loan_return(id(0xAA), &ctrl_note).is_err());

    let mut too_many = base;
    too_many.rows = (0..(MAX_CONTAINER_ROWS + 1))
        .map(|idx| {
            let hi = u8::try_from(idx / 256).unwrap_or(0);
            let lo = u8::try_from(idx % 256).unwrap_or(0);
            let raw = [
                0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60,
                hi, lo,
            ];
            ContainerLoanReturnRow {
                container_item_id: ItemId::from_bytes(raw),
                empty_returned_qty_scaled: INVENTORY_QTY_SCALE,
            }
        })
        .collect();
    assert!(encode_container_loan_return(id(0xAA), &too_many).is_err());

    // Raw CBOR with unexpected step_up on container_loan_return must fail.
    let (item_41, cust_33, loc_22, ret_11, actor_aa) =
        (id(0x41), id(0x33), id(0x22), id(0x11), id(0xAA));
    let raw_row = vec![
        ("container_item_id", CborValue::Bytes(&item_41)),
        (
            "empty_returned_qty_scaled",
            CborValue::Uint(INVENTORY_QTY_SCALE),
        ),
    ];
    let raw_container = cbor_map(vec![
        ("containers", cbor_map_list(vec![raw_row])),
        ("customer_id", CborValue::Bytes(&cust_33)),
        ("location_id", CborValue::Bytes(&loc_22)),
        ("return_id", CborValue::Bytes(&ret_11)),
    ]);
    let raw_step_up = cbor_map(vec![
        ("observed_value", CborValue::Uint(1)),
        ("reason_code", CborValue::Text("DEPOSIT_REFUND")),
        ("threshold_value", CborValue::Uint(0)),
    ]);
    let raw_root = cbor_map(vec![
        (
            "body",
            cbor_map(vec![
                ("actor_id", CborValue::Bytes(&actor_aa)),
                (
                    "ext",
                    cbor_map(vec![
                        (EXT_NS_CONTAINER, raw_container),
                        (EXT_NS_STEP_UP, raw_step_up),
                    ]),
                ),
            ]),
        ),
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text(EVENT_TYPE_CONTAINER_LOAN_RETURN)),
    ]);
    assert!(parse_container_loan_return(&encode(&raw_root)?).is_err());
    Ok(())
}

#[test]
fn container_deposit_refund_roundtrip_cash_bank_and_walk_in() -> Result<(), DomainError> {
    let cash_customer = ContainerDepositRefund {
        refund_id: id(0x12),
        location_id: id(0x22),
        customer_id: Some(id(0x33)),
        method: DepositRefundMethod::Cash,
        note: "Pengembalian jaminan 2 galon".to_owned(),
        rows: vec![
            ContainerDepositRefundRow {
                container_item_id: item(0x41),
                empty_returned_qty_scaled: 2 * INVENTORY_QTY_SCALE,
                refund_minor: 60_000,
            },
            ContainerDepositRefundRow {
                container_item_id: item(0x42),
                empty_returned_qty_scaled: INVENTORY_QTY_SCALE,
                refund_minor: 150_000,
            },
        ],
    };
    let bytes = encode_container_deposit_refund(id(0xAA), &cash_customer, id(0x01), id(0x02))?;
    let (parsed, journal) = parse_and_validate_container_deposit_refund_with_journal(&bytes)?;
    assert_eq!(parsed, cash_customer);
    assert_eq!(parsed.total_refund_minor()?, 210_000);
    assert_eq!(journal.len(), 2);
    assert_eq!(
        journal
            .first()
            .map(|r| (r.account_code.as_str(), r.side, r.amount_minor)),
        Some((ACCOUNT_CONTAINER_DEPOSIT, JournalSide::Debit, 210_000))
    );
    assert_eq!(
        journal
            .get(1)
            .map(|r| (r.account_code.as_str(), r.side, r.amount_minor)),
        Some((ACCOUNT_CASH_DRAWER, JournalSide::Credit, 210_000))
    );

    let bank_walk_in = ContainerDepositRefund {
        refund_id: id(0x13),
        location_id: id(0x22),
        customer_id: None,
        method: DepositRefundMethod::BankTransfer,
        note: String::new(),
        rows: vec![ContainerDepositRefundRow {
            container_item_id: item(0x41),
            empty_returned_qty_scaled: INVENTORY_QTY_SCALE,
            refund_minor: 50_000,
        }],
    };
    let bank_bytes = encode_container_deposit_refund(id(0xAA), &bank_walk_in, id(0x03), id(0x04))?;
    let parsed_walk_in = parse_container_deposit_refund(&bank_bytes)?;
    assert_eq!(parsed_walk_in, bank_walk_in);
    Ok(())
}

#[test]
fn container_deposit_refund_rejects_bad_step_up_journal_and_values() -> Result<(), DomainError> {
    let mut bad_nil_customer = ContainerDepositRefund {
        refund_id: id(0x12),
        location_id: id(0x22),
        customer_id: Some(NIL_ID),
        method: DepositRefundMethod::Cash,
        note: String::new(),
        rows: vec![ContainerDepositRefundRow {
            container_item_id: item(0x41),
            empty_returned_qty_scaled: INVENTORY_QTY_SCALE,
            refund_minor: 50_000,
        }],
    };
    assert!(encode_container_deposit_refund(id(0xAA), &bad_nil_customer, id(1), id(2)).is_err());

    bad_nil_customer.customer_id = None;
    assert!(encode_container_deposit_refund(id(0xAA), &bad_nil_customer, id(1), id(1)).is_err());

    let overflow_spec = ContainerDepositRefund {
        refund_id: id(0x12),
        location_id: id(0x22),
        customer_id: None,
        method: DepositRefundMethod::Cash,
        note: String::new(),
        rows: vec![
            ContainerDepositRefundRow {
                container_item_id: item(0x41),
                empty_returned_qty_scaled: INVENTORY_QTY_SCALE,
                refund_minor: MAX_AMOUNT_MINOR,
            },
            ContainerDepositRefundRow {
                container_item_id: item(0x42),
                empty_returned_qty_scaled: INVENTORY_QTY_SCALE,
                refund_minor: 1,
            },
        ],
    };
    assert!(encode_container_deposit_refund(id(0xAA), &overflow_spec, id(1), id(2)).is_err());

    // Raw CBOR with wrong step_up reason code must fail.
    let (item_41, loc_22, ref_12, e1, e2, actor_aa) =
        (id(0x41), id(0x22), id(0x12), id(0x01), id(0x02), id(0xAA));
    let raw_row = vec![
        ("container_item_id", CborValue::Bytes(&item_41)),
        (
            "empty_returned_qty_scaled",
            CborValue::Uint(INVENTORY_QTY_SCALE),
        ),
        ("refund_minor", CborValue::Uint(50_000)),
    ];
    let raw_container = cbor_map(vec![
        ("containers", cbor_map_list(vec![raw_row])),
        ("location_id", CborValue::Bytes(&loc_22)),
        ("method_code", CborValue::Text("CASH")),
        ("refund_id", CborValue::Bytes(&ref_12)),
    ]);
    let wrong_step_up = cbor_map(vec![
        ("observed_value", CborValue::Uint(50_000)),
        ("reason_code", CborValue::Text("CASH_PAYOUT")),
        ("threshold_value", CborValue::Uint(0)),
    ]);
    let entries = cbor_map_list(vec![
        vec![
            ("account_code", CborValue::Text(ACCOUNT_CONTAINER_DEPOSIT)),
            ("amount_minor", CborValue::Uint(50_000)),
            ("direction", CborValue::Text("DEBIT")),
            ("entry_id", CborValue::Bytes(&e1)),
        ],
        vec![
            ("account_code", CborValue::Text(ACCOUNT_CASH_DRAWER)),
            ("amount_minor", CborValue::Uint(50_000)),
            ("direction", CborValue::Text("CREDIT")),
            ("entry_id", CborValue::Bytes(&e2)),
        ],
    ]);
    let bad_reason_root = cbor_map(vec![
        (
            "body",
            cbor_map(vec![
                ("actor_id", CborValue::Bytes(&actor_aa)),
                ("entries", entries),
                (
                    "ext",
                    cbor_map(vec![
                        (EXT_NS_CONTAINER, raw_container),
                        (EXT_NS_STEP_UP, wrong_step_up),
                    ]),
                ),
            ]),
        ),
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text(EVENT_TYPE_CONTAINER_DEPOSIT_REFUND)),
    ]);
    assert!(parse_container_deposit_refund(&encode(&bad_reason_root)?).is_err());
    Ok(())
}

#[test]
fn supplier_container_exchange_roundtrip_single_and_split_credit() -> Result<(), DomainError> {
    let spec = SupplierContainerExchange {
        exchange_id: id(0x21),
        location_id: id(0x22),
        supplier_id: id(0x31),
        supplier_ref: "SJ-LPG-2026-001".to_owned(),
        note: "Tukar 5 kosong + beli 1 baru".to_owned(),
        rows: vec![
            SupplierContainerExchangeRow {
                container_item_id: item(0x41),
                sent_empty_qty_scaled: 5 * INVENTORY_QTY_SCALE,
                received_full_qty_scaled: 5 * INVENTORY_QTY_SCALE,
                line_cost_minor: 90_000,
            },
            SupplierContainerExchangeRow {
                container_item_id: item(0x42),
                sent_empty_qty_scaled: 0,
                received_full_qty_scaled: INVENTORY_QTY_SCALE,
                line_cost_minor: 160_000,
            },
        ],
    };
    let entries = vec![
        jrow(0x01, ACCOUNT_INVENTORY, JournalSide::Debit, 250_000),
        jrow(0x02, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 100_000),
        jrow(0x03, ACCOUNT_CASH_VAULT, JournalSide::Credit, 50_000),
        jrow(0x04, ACCOUNT_AP_SUPPLIER, JournalSide::Credit, 100_000),
    ];
    let bytes = encode_supplier_container_exchange(id(0xAA), &spec, &entries)?;
    let (parsed, parsed_entries) =
        parse_and_validate_supplier_container_exchange_with_journal(&bytes)?;
    assert_eq!(parsed, spec);
    assert_eq!(parsed.total_cost_minor()?, 250_000);
    assert_eq!(parsed_entries, entries);
    assert_eq!(parse_supplier_container_exchange(&bytes)?, spec);
    Ok(())
}

#[test]
fn supplier_container_exchange_rejects_invalid_journal_and_fields() -> Result<(), DomainError> {
    let spec = SupplierContainerExchange {
        exchange_id: id(0x21),
        location_id: id(0x22),
        supplier_id: id(0x31),
        supplier_ref: String::new(),
        note: String::new(),
        rows: vec![SupplierContainerExchangeRow {
            container_item_id: item(0x41),
            sent_empty_qty_scaled: INVENTORY_QTY_SCALE,
            received_full_qty_scaled: INVENTORY_QTY_SCALE,
            line_cost_minor: 18_000,
        }],
    };
    let valid_entries = vec![
        jrow(0x01, ACCOUNT_INVENTORY, JournalSide::Debit, 18_000),
        jrow(0x02, ACCOUNT_AP_SUPPLIER, JournalSide::Credit, 18_000),
    ];

    // Disallowed credit account (BANK_QRIS / BANK_TRANSFER)
    let bad_account = vec![
        jrow(0x01, ACCOUNT_INVENTORY, JournalSide::Debit, 18_000),
        jrow(0x02, ACCOUNT_BANK_QRIS, JournalSide::Credit, 18_000),
    ];
    assert!(encode_supplier_container_exchange(id(0xAA), &spec, &bad_account).is_err());

    let bad_bank = vec![
        jrow(0x01, ACCOUNT_INVENTORY, JournalSide::Debit, 18_000),
        jrow(0x02, ACCOUNT_BANK_TRANSFER, JournalSide::Credit, 18_000),
    ];
    assert!(encode_supplier_container_exchange(id(0xAA), &spec, &bad_bank).is_err());

    // Duplicate entry_id
    let dup_entry = vec![
        jrow(0x01, ACCOUNT_INVENTORY, JournalSide::Debit, 18_000),
        jrow(0x01, ACCOUNT_AP_SUPPLIER, JournalSide::Credit, 18_000),
    ];
    assert!(encode_supplier_container_exchange(id(0xAA), &spec, &dup_entry).is_err());

    // Mismatched journal sum
    let bad_sum = vec![
        jrow(0x01, ACCOUNT_INVENTORY, JournalSide::Debit, 18_000),
        jrow(0x02, ACCOUNT_AP_SUPPLIER, JournalSide::Credit, 17_000),
    ];
    assert!(encode_supplier_container_exchange(id(0xAA), &spec, &bad_sum).is_err());

    // received_full == 0 rejected
    let mut zero_received = spec.clone();
    zero_received.rows = vec![SupplierContainerExchangeRow {
        container_item_id: item(0x41),
        sent_empty_qty_scaled: INVENTORY_QTY_SCALE,
        received_full_qty_scaled: 0,
        line_cost_minor: 18_000,
    }];
    assert!(encode_supplier_container_exchange(id(0xAA), &zero_received, &valid_entries).is_err());

    // supplier_ref > 64 bytes rejected
    let mut long_ref = spec;
    long_ref.supplier_ref = "R".repeat(MAX_SUPPLIER_REF_BYTES + 1);
    assert!(encode_supplier_container_exchange(id(0xAA), &long_ref, &valid_entries).is_err());
    Ok(())
}
