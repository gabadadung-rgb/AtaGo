//! Contract tests for `sales_return` parser, step-up, journal matching, and registry
//! (Fase 12B-3, irisan 3E-2).

use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{INVENTORY_QTY_SCALE, MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::journal_rows::JournalSide;
use atago_core::sale_common::MAX_UOM_CODE_BYTES;
use atago_core::sale_journal_match::{
    ACCOUNT_AR_RECEIVABLE, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER,
    ACCOUNT_CUSTOMER_ADVANCE_LIABILITY, ACCOUNT_TAX_PAYABLE,
};
use atago_core::sales_return::{
    parse_sales_return, register_sales_return_type, RefundMethod, EVENT_TYPE_SALES_RETURN,
    MAX_RETURN_LINES,
};
use atago_core::sales_return_journal_match::{
    parse_and_validate_sales_return_with_journal, ACCOUNT_SALES_RETURN,
};
use atago_core::stock_movement_common::{MAX_SERIALS_PER_LINE, MAX_SERIAL_BYTES};
use atago_core::type_registry::{JournalPolicy, TimePolicy, TypeRegistry};

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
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

#[derive(Clone)]
struct ReturnLineDraft<'a> {
    item_id: [u8; UUID_LEN],
    uom_code: &'a str,
    qty_scaled: u64,
    base_qty_scaled: u64,
    refund_minor: u64,
    restock: u64,
    serial_numbers: Option<Vec<&'a str>>,
    extra_key: Option<(&'a str, CborValue<'a>)>,
}

impl<'a> ReturnLineDraft<'a> {
    fn simple(item_tag: u8, refund_minor: u64, restock: u64) -> Self {
        Self {
            item_id: id(item_tag),
            uom_code: "PCS",
            qty_scaled: INVENTORY_QTY_SCALE,
            base_qty_scaled: INVENTORY_QTY_SCALE,
            refund_minor,
            restock,
            serial_numbers: None,
            extra_key: None,
        }
    }

    fn to_cbor_map(&self) -> Vec<(&str, CborValue<'_>)> {
        let mut map = vec![
            ("base_qty_scaled", CborValue::Uint(self.base_qty_scaled)),
            ("item_id", CborValue::Bytes(&self.item_id)),
            ("qty_scaled", CborValue::Uint(self.qty_scaled)),
            ("refund_minor", CborValue::Uint(self.refund_minor)),
            ("restock", CborValue::Uint(self.restock)),
            ("uom_code", CborValue::Text(self.uom_code)),
        ];
        if let Some(serials) = &self.serial_numbers {
            map.push(("serial_numbers", CborValue::TextList(serials.clone())));
        }
        if let Some((k, v)) = &self.extra_key {
            map.push((*k, v.clone()));
        }
        map
    }
}

struct EntryDraft<'a> {
    tag: u8,
    account_code: &'a str,
    direction: &'a str,
    amount_minor: u64,
}

struct ReturnDraft<'a> {
    schema: u64,
    event_type: &'a str,
    return_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    original_sale_event_id: [u8; UUID_LEN],
    refund_method_code: &'a str,
    customer_id: Option<[u8; UUID_LEN]>,
    lines: Vec<ReturnLineDraft<'a>>,
    step_up_reason: &'a str,
    threshold_value: u64,
    observed_value: u64,
    include_step_up: bool,
    entries: Vec<EntryDraft<'a>>,
    extra_return_key: Option<(&'a str, CborValue<'a>)>,
    extra_ext_key: Option<(&'a str, CborValue<'a>)>,
}

impl<'a> ReturnDraft<'a> {
    fn cash(refund_minor: u64) -> Self {
        Self {
            schema: 1,
            event_type: EVENT_TYPE_SALES_RETURN,
            return_id: id(0x11),
            location_id: id(0x22),
            original_sale_event_id: id(0x33),
            refund_method_code: "CASH",
            customer_id: None,
            lines: vec![ReturnLineDraft::simple(0x44, refund_minor, 1)],
            step_up_reason: "SALES_RETURN",
            threshold_value: 0,
            observed_value: refund_minor,
            include_step_up: true,
            entries: vec![
                EntryDraft {
                    tag: 0x01,
                    account_code: ACCOUNT_SALES_RETURN,
                    direction: "DEBIT",
                    amount_minor: refund_minor,
                },
                EntryDraft {
                    tag: 0x02,
                    account_code: ACCOUNT_CASH_DRAWER,
                    direction: "CREDIT",
                    amount_minor: refund_minor,
                },
            ],
            extra_return_key: None,
            extra_ext_key: None,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, DomainError> {
        let line_maps: Vec<Vec<(&str, CborValue<'_>)>> = self
            .lines
            .iter()
            .map(ReturnLineDraft::to_cbor_map)
            .collect();
        let mut returns_entries = vec![
            ("lines", cbor_map_list(line_maps)),
            ("location_id", CborValue::Bytes(&self.location_id)),
            (
                "original_sale_event_id",
                CborValue::Bytes(&self.original_sale_event_id),
            ),
            (
                "refund_method_code",
                CborValue::Text(self.refund_method_code),
            ),
            ("return_id", CborValue::Bytes(&self.return_id)),
        ];
        if let Some(cid) = &self.customer_id {
            returns_entries.push(("customer_id", CborValue::Bytes(cid)));
        }
        if let Some((k, v)) = &self.extra_return_key {
            returns_entries.push((*k, v.clone()));
        }

        let mut ext_entries = vec![("returns", cbor_map(returns_entries))];
        if self.include_step_up {
            ext_entries.push((
                "step_up",
                cbor_map(vec![
                    ("observed_value", CborValue::Uint(self.observed_value)),
                    ("reason_code", CborValue::Text(self.step_up_reason)),
                    ("threshold_value", CborValue::Uint(self.threshold_value)),
                ]),
            ));
        }
        if let Some((k, v)) = &self.extra_ext_key {
            ext_entries.push((*k, v.clone()));
        }

        let entry_ids: Vec<[u8; UUID_LEN]> = self.entries.iter().map(|e| id(e.tag)).collect();
        let entry_maps: Vec<Vec<(&str, CborValue<'_>)>> = self
            .entries
            .iter()
            .zip(entry_ids.iter())
            .map(|(e, eid)| {
                vec![
                    ("account_code", CborValue::Text(e.account_code)),
                    ("amount_minor", CborValue::Uint(e.amount_minor)),
                    ("direction", CborValue::Text(e.direction)),
                    ("entry_id", CborValue::Bytes(eid)),
                ]
            })
            .collect();

        let actor = id(0xAA);
        let body = cbor_map(vec![
            ("actor_id", CborValue::Bytes(&actor)),
            ("entries", cbor_map_list(entry_maps)),
            ("ext", cbor_map(ext_entries)),
        ]);
        let root = cbor_map(vec![
            ("body", body),
            ("schema", CborValue::Uint(self.schema)),
            ("type", CborValue::Text(self.event_type)),
        ]);
        encode(&root)
    }
}

#[test]
fn registers_sales_return_with_contract_policies() -> Result<(), DomainError> {
    let mut registry = TypeRegistry::new();
    register_sales_return_type(&mut registry)?;
    assert!(registry.requires_step_up(EVENT_TYPE_SALES_RETURN));
    assert_eq!(
        registry.time_policy(EVENT_TYPE_SALES_RETURN),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        registry.journal_policy(EVENT_TYPE_SALES_RETURN),
        JournalPolicy::Required
    );
    Ok(())
}

#[test]
fn parses_and_matches_all_four_refund_methods_and_optional_tax() -> Result<(), DomainError> {
    let cases = [
        ("CASH", None, ACCOUNT_CASH_DRAWER, RefundMethod::Cash),
        (
            "BANK_TRANSFER",
            None,
            ACCOUNT_BANK_TRANSFER,
            RefundMethod::BankTransfer,
        ),
        (
            "AR_CREDIT",
            Some(id(0x55)),
            ACCOUNT_AR_RECEIVABLE,
            RefundMethod::ArCredit,
        ),
        (
            "CUSTOMER_ADVANCE",
            Some(id(0x66)),
            ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            RefundMethod::CustomerAdvance,
        ),
    ];
    for (method_code, customer_id, credit_acct, expected_method) in cases {
        let mut draft = ReturnDraft::cash(11_000);
        draft.refund_method_code = method_code;
        draft.customer_id = customer_id;
        draft.entries = vec![
            EntryDraft {
                tag: 0x01,
                account_code: ACCOUNT_SALES_RETURN,
                direction: "DEBIT",
                amount_minor: 10_000,
            },
            EntryDraft {
                tag: 0x02,
                account_code: ACCOUNT_TAX_PAYABLE,
                direction: "DEBIT",
                amount_minor: 1_000,
            },
            EntryDraft {
                tag: 0x03,
                account_code: credit_acct,
                direction: "CREDIT",
                amount_minor: 11_000,
            },
        ];
        let bytes = draft.encode()?;
        let (ret, rows) = parse_and_validate_sales_return_with_journal(&bytes)?;
        assert_eq!(ret.refund_method, expected_method);
        assert_eq!(ret.total_refund_minor, 11_000);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].side, JournalSide::Debit);
    }
    Ok(())
}

#[test]
fn allows_duplicate_item_uom_lines_and_serials_when_restock_false() -> Result<(), DomainError> {
    let mut draft = ReturnDraft::cash(30_000);
    let mut line_restock = ReturnLineDraft::simple(0x44, 20_000, 1);
    line_restock.qty_scaled = 20_000;
    line_restock.base_qty_scaled = 20_000;
    line_restock.serial_numbers = Some(vec!["SN-001", "SN-002"]);

    let mut line_damaged = ReturnLineDraft::simple(0x44, 10_000, 0);
    line_damaged.serial_numbers = Some(vec!["SN-003"]);

    draft.lines = vec![line_restock, line_damaged];
    let bytes = draft.encode()?;
    let (ret, _) = parse_and_validate_sales_return_with_journal(&bytes)?;
    assert_eq!(ret.lines.len(), 2);
    assert!(ret.lines[0].restock);
    assert!(!ret.lines[1].restock);
    Ok(())
}

#[test]
fn rejects_missing_customer_for_ar_credit_or_advance_and_nil_ids() -> Result<(), DomainError> {
    for method in ["AR_CREDIT", "CUSTOMER_ADVANCE"] {
        let mut draft = ReturnDraft::cash(10_000);
        draft.refund_method_code = method;
        draft.customer_id = None;
        assert!(parse_sales_return(&draft.encode()?).is_err());
    }

    let mut nil_ret = ReturnDraft::cash(10_000);
    nil_ret.return_id = [0; UUID_LEN];
    assert!(parse_sales_return(&nil_ret.encode()?).is_err());

    let mut nil_loc = ReturnDraft::cash(10_000);
    nil_loc.location_id = [0; UUID_LEN];
    assert!(parse_sales_return(&nil_loc.encode()?).is_err());

    let mut nil_orig = ReturnDraft::cash(10_000);
    nil_orig.original_sale_event_id = [0; UUID_LEN];
    assert!(parse_sales_return(&nil_orig.encode()?).is_err());

    let mut nil_cust = ReturnDraft::cash(10_000);
    nil_cust.customer_id = Some([0; UUID_LEN]);
    assert!(parse_sales_return(&nil_cust.encode()?).is_err());

    let mut nil_item = ReturnDraft::cash(10_000);
    nil_item.lines[0].item_id = [0; UUID_LEN];
    assert!(parse_sales_return(&nil_item.encode()?).is_err());
    Ok(())
}

#[test]
fn rejects_step_up_violations_and_closed_key_violations() -> Result<(), DomainError> {
    let mut missing_step_up = ReturnDraft::cash(10_000);
    missing_step_up.include_step_up = false;
    assert!(parse_sales_return(&missing_step_up.encode()?).is_err());

    let mut wrong_reason = ReturnDraft::cash(10_000);
    wrong_reason.step_up_reason = "PURCHASE_RETURN";
    assert!(parse_sales_return(&wrong_reason.encode()?).is_err());

    let mut nonzero_threshold = ReturnDraft::cash(10_000);
    nonzero_threshold.threshold_value = 1;
    assert!(parse_sales_return(&nonzero_threshold.encode()?).is_err());

    let mut mismatch_observed = ReturnDraft::cash(10_000);
    mismatch_observed.observed_value = 9_999;
    assert!(parse_sales_return(&mismatch_observed.encode()?).is_err());

    let mut extra_ret = ReturnDraft::cash(10_000);
    extra_ret.extra_return_key = Some(("extra", CborValue::Uint(1)));
    assert!(parse_sales_return(&extra_ret.encode()?).is_err());

    let mut extra_ext = ReturnDraft::cash(10_000);
    extra_ext.extra_ext_key = Some(("sembako_pack", CborValue::Map(vec![])));
    assert!(parse_sales_return(&extra_ext.encode()?).is_err());

    let mut extra_line = ReturnDraft::cash(10_000);
    extra_line.lines[0].extra_key = Some(("extra", CborValue::Uint(1)));
    assert!(parse_sales_return(&extra_line.encode()?).is_err());
    Ok(())
}

#[test]
fn rejects_serial_and_quantity_and_overflow_violations() -> Result<(), DomainError> {
    let mut dup_serial = ReturnDraft::cash(20_000);
    dup_serial.lines = vec![
        ReturnLineDraft {
            serial_numbers: Some(vec!["SN-1"]),
            ..ReturnLineDraft::simple(0x44, 10_000, 1)
        },
        ReturnLineDraft {
            serial_numbers: Some(vec!["SN-1"]),
            ..ReturnLineDraft::simple(0x45, 10_000, 1)
        },
    ];
    assert!(parse_sales_return(&dup_serial.encode()?).is_err());

    let mut fractional_serial = ReturnDraft::cash(10_000);
    fractional_serial.lines[0].base_qty_scaled = 15_000;
    fractional_serial.lines[0].serial_numbers = Some(vec!["SN-1"]);
    assert!(parse_sales_return(&fractional_serial.encode()?).is_err());

    let mut wrong_count_serial = ReturnDraft::cash(10_000);
    wrong_count_serial.lines[0].serial_numbers = Some(vec!["SN-1", "SN-2"]);
    assert!(parse_sales_return(&wrong_count_serial.encode()?).is_err());

    let mut zero_refund = ReturnDraft::cash(10_000);
    zero_refund.lines[0].refund_minor = 0;
    zero_refund.observed_value = 0;
    assert!(parse_sales_return(&zero_refund.encode()?).is_err());

    let mut overflow_sum = ReturnDraft::cash(MAX_AMOUNT_MINOR);
    overflow_sum.lines = vec![
        ReturnLineDraft::simple(0x44, MAX_AMOUNT_MINOR, 1),
        ReturnLineDraft::simple(0x45, 1, 1),
    ];
    assert!(parse_sales_return(&overflow_sum.encode()?).is_err());

    let long_uom = "A".repeat(MAX_UOM_CODE_BYTES + 1);
    let mut bad_uom = ReturnDraft::cash(10_000);
    bad_uom.lines[0].uom_code = &long_uom;
    assert!(parse_sales_return(&bad_uom.encode()?).is_err());

    let long_serial = "S".repeat(MAX_SERIAL_BYTES + 1);
    let mut bad_serial = ReturnDraft::cash(10_000);
    bad_serial.lines[0].serial_numbers = Some(vec![&long_serial]);
    assert!(parse_sales_return(&bad_serial.encode()?).is_err());

    assert_eq!(MAX_RETURN_LINES, 256);
    assert_eq!(MAX_SERIALS_PER_LINE, 1024);
    Ok(())
}

#[test]
fn rejects_journal_mismatches() -> Result<(), DomainError> {
    let mut wrong_credit = ReturnDraft::cash(10_000);
    wrong_credit.entries[1].account_code = ACCOUNT_BANK_TRANSFER;
    assert!(parse_and_validate_sales_return_with_journal(&wrong_credit.encode()?).is_err());

    let mut wrong_debit = ReturnDraft::cash(10_000);
    wrong_debit.entries[0].account_code = "SALES";
    assert!(parse_and_validate_sales_return_with_journal(&wrong_debit.encode()?).is_err());

    let mut unbalanced = ReturnDraft::cash(10_000);
    unbalanced.entries[1].amount_minor = 9_000;
    assert!(parse_and_validate_sales_return_with_journal(&unbalanced.encode()?).is_err());

    let mut tax_only = ReturnDraft::cash(10_000);
    tax_only.entries[0].account_code = ACCOUNT_TAX_PAYABLE;
    assert!(parse_and_validate_sales_return_with_journal(&tax_only.encode()?).is_err());

    let mut empty_entries = ReturnDraft::cash(10_000);
    empty_entries.entries.clear();
    assert!(parse_and_validate_sales_return_with_journal(&empty_entries.encode()?).is_err());
    Ok(())
}
