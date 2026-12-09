//! Contract tests for `sale` and `sale_authorized` schema 2 total recomputation and journal
//! matching (Fase 12B-3, irisan 3B-3).

use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{SALE_V2_SCHEMA_VERSION, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::sale_journal_match::{
    parse_and_validate_sale_v2_with_journal, validate_sale_v2_journal, validate_sale_v2_totals,
    ACCOUNT_AR_RECEIVABLE, ACCOUNT_BANK_QRIS, ACCOUNT_CASH_DRAWER,
    ACCOUNT_CUSTOMER_ADVANCE_LIABILITY, ACCOUNT_ROUNDING_GAIN, ACCOUNT_ROUNDING_LOSS,
    ACCOUNT_SALES, ACCOUNT_SALES_DISCOUNT, ACCOUNT_SERVICE_CHARGE_PAYABLE, ACCOUNT_TAX_PAYABLE,
};
use atago_core::sale_pricing::{PaymentLegKind, RoundingDirection, TaxMode};
use atago_core::sale_v2::{parse_sale_v2, EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};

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

struct LineSpec {
    item_tag: u8,
    qty_scaled: u64,
    unit_price_minor: u64,
    line_subtotal_minor: u64,
    line_discount_minor: u64,
    line_net_minor: u64,
}

impl LineSpec {
    fn simple(item_tag: u8, qty_scaled: u64, unit_price_minor: u64, subtotal: u64) -> Self {
        Self {
            item_tag,
            qty_scaled,
            unit_price_minor,
            line_subtotal_minor: subtotal,
            line_discount_minor: 0,
            line_net_minor: subtotal,
        }
    }
}

struct LegSpec<'a> {
    method_code: &'a str,
    amount_minor: u64,
    external_ref: &'a str,
}

struct EntrySpec<'a> {
    tag: u8,
    account_code: &'a str,
    direction: &'a str,
    amount_minor: u64,
}

struct SaleDraft<'a> {
    event_type: &'a str,
    customer_tag: Option<u8>,
    tax_mode: &'a str,
    service_charge_bps: u64,
    service_charge_minor: u64,
    tax_bps: u64,
    tax_minor: u64,
    manual_discount_minor: u64,
    rounding_direction: &'a str,
    rounding_minor: u64,
    lines: Vec<LineSpec>,
    legs: Vec<LegSpec<'a>>,
    entries: Option<Vec<EntrySpec<'a>>>,
    with_step_up: bool,
}

impl<'a> SaleDraft<'a> {
    fn cash_simple(amount_minor: u64) -> Self {
        Self {
            event_type: EVENT_TYPE_SALE_V2,
            customer_tag: None,
            tax_mode: "NONE",
            service_charge_bps: 0,
            service_charge_minor: 0,
            tax_bps: 0,
            tax_minor: 0,
            manual_discount_minor: 0,
            rounding_direction: "NONE",
            rounding_minor: 0,
            lines: vec![LineSpec::simple(10, 10_000, amount_minor, amount_minor)],
            legs: vec![LegSpec {
                method_code: "CASH",
                amount_minor,
                external_ref: "",
            }],
            entries: Some(vec![
                EntrySpec {
                    tag: 1,
                    account_code: ACCOUNT_CASH_DRAWER,
                    direction: "DEBIT",
                    amount_minor,
                },
                EntrySpec {
                    tag: 2,
                    account_code: ACCOUNT_SALES,
                    direction: "CREDIT",
                    amount_minor,
                },
            ]),
            with_step_up: false,
        }
    }

    fn encode_cbor(&self) -> Result<Vec<u8>, DomainError> {
        let actor_id = id(1);
        let client_intent_id = id(2);
        let location_id = id(3);
        let customer_bytes = self.customer_tag.map(id);
        let item_ids: Vec<[u8; UUID_LEN]> = self.lines.iter().map(|l| id(l.item_tag)).collect();
        let entry_ids: Vec<[u8; UUID_LEN]> = self
            .entries
            .as_ref()
            .map(|rows| rows.iter().map(|e| id(e.tag)).collect())
            .unwrap_or_default();

        let line_rows: Vec<Vec<(&str, CborValue<'_>)>> = self
            .lines
            .iter()
            .zip(item_ids.iter())
            .map(|(line, item_id)| {
                vec![
                    ("item_id", CborValue::Bytes(item_id)),
                    ("uom_code", CborValue::Text("PCS")),
                    ("qty_scaled", CborValue::Uint(line.qty_scaled)),
                    ("base_qty_scaled", CborValue::Uint(line.qty_scaled)),
                    ("unit_price_minor", CborValue::Uint(line.unit_price_minor)),
                    (
                        "line_subtotal_minor",
                        CborValue::Uint(line.line_subtotal_minor),
                    ),
                    (
                        "line_discount_minor",
                        CborValue::Uint(line.line_discount_minor),
                    ),
                    ("line_net_minor", CborValue::Uint(line.line_net_minor)),
                    ("serial_numbers", CborValue::TextList(Vec::new())),
                ]
            })
            .collect();

        let leg_rows: Vec<Vec<(&str, CborValue<'_>)>> = self
            .legs
            .iter()
            .map(|leg| {
                vec![
                    ("method_code", CborValue::Text(leg.method_code)),
                    ("amount_minor", CborValue::Uint(leg.amount_minor)),
                    ("external_ref", CborValue::Text(leg.external_ref)),
                ]
            })
            .collect();

        let mut pack_entries = vec![
            ("client_intent_id", CborValue::Bytes(&client_intent_id)),
            ("location_id", CborValue::Bytes(&location_id)),
            ("receipt_seq", CborValue::Uint(1)),
            ("order_label", CborValue::Text("")),
            ("policy_epoch", CborValue::Uint(1)),
            ("price_book_code", CborValue::Text("WALK_IN")),
            ("tax_mode", CborValue::Text(self.tax_mode)),
            (
                "service_charge_bps",
                CborValue::Uint(self.service_charge_bps),
            ),
            (
                "service_charge_minor",
                CborValue::Uint(self.service_charge_minor),
            ),
            ("tax_bps", CborValue::Uint(self.tax_bps)),
            ("tax_minor", CborValue::Uint(self.tax_minor)),
            ("lines", cbor_map_list(line_rows)),
            (
                "manual_discount_minor",
                CborValue::Uint(self.manual_discount_minor),
            ),
            (
                "rounding_direction",
                CborValue::Text(self.rounding_direction),
            ),
            ("rounding_minor", CborValue::Uint(self.rounding_minor)),
            ("payment_legs", cbor_map_list(leg_rows)),
        ];
        if let Some(cust) = customer_bytes.as_ref() {
            pack_entries.push(("customer_id", CborValue::Bytes(cust)));
        }

        let mut ext_entries = vec![("sembako_pack", cbor_map(pack_entries))];
        if self.with_step_up {
            ext_entries.push((
                "step_up",
                cbor_map(vec![
                    ("reason_code", CborValue::Text("CREDIT_LIMIT_EXCEEDED")),
                    ("threshold_value", CborValue::Uint(10_000)),
                    ("observed_value", CborValue::Uint(15_000)),
                ]),
            ));
        }

        let mut body_entries = vec![
            ("actor_id", CborValue::Bytes(&actor_id)),
            ("ext", cbor_map(ext_entries)),
        ];
        if let Some(entries) = self.entries.as_ref() {
            let entry_rows: Vec<Vec<(&str, CborValue<'_>)>> = entries
                .iter()
                .zip(entry_ids.iter())
                .map(|(entry, entry_id)| {
                    vec![
                        ("entry_id", CborValue::Bytes(entry_id)),
                        ("account_code", CborValue::Text(entry.account_code)),
                        ("direction", CborValue::Text(entry.direction)),
                        ("amount_minor", CborValue::Uint(entry.amount_minor)),
                    ]
                })
                .collect();
            body_entries.push(("entries", cbor_map_list(entry_rows)));
        }

        let root = cbor_map(vec![
            ("schema", CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
            ("type", CborValue::Text(self.event_type)),
            ("body", cbor_map(body_entries)),
        ]);
        encode(&root)
    }
}

fn jrow(tag: u8, account_code: &str, side: JournalSide, amount_minor: i64) -> JournalRow {
    JournalRow {
        entry_id: id(tag),
        account_code: account_code.to_owned(),
        side,
        amount_minor,
    }
}

#[test]
fn accepts_simple_cash_sale_without_tax() -> Result<(), DomainError> {
    let payload = SaleDraft::cash_simple(25_000).encode_cbor()?;
    let (sale, totals, rows) =
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &payload)?;
    assert_eq!(totals.gross_items_minor, 25_000);
    assert_eq!(totals.net_payable_minor, 25_000);
    assert_eq!(sale.tax_mode, TaxMode::None);
    assert_eq!(rows.len(), 2);
    Ok(())
}

#[test]
fn accepts_exclusive_tax_service_charge_discount_and_rounding_gain() -> Result<(), DomainError> {
    // gross = 10_000, manual_discount = 1_000 -> after = 9_000
    // service_charge 5% (500 bps) = 450 -> tax_base = 9_450
    // tax exclusive 10% (1000 bps) = 945
    // rounding gain = 55 -> net_payable = 9_000 + 450 + 945 + 55 = 10_450
    let mut draft = SaleDraft::cash_simple(10_000);
    draft.manual_discount_minor = 1_000;
    draft.service_charge_bps = 500;
    draft.service_charge_minor = 450;
    draft.tax_mode = "EXCLUSIVE";
    draft.tax_bps = 1_000;
    draft.tax_minor = 945;
    draft.rounding_direction = "GAIN";
    draft.rounding_minor = 55;
    draft.legs = vec![
        LegSpec {
            method_code: "CASH",
            amount_minor: 5_450,
            external_ref: "",
        },
        LegSpec {
            method_code: "BANK_QRIS",
            amount_minor: 5_000,
            external_ref: "QR-01",
        },
    ];
    draft.entries = Some(vec![
        EntrySpec {
            tag: 1,
            account_code: ACCOUNT_CASH_DRAWER,
            direction: "DEBIT",
            amount_minor: 5_450,
        },
        EntrySpec {
            tag: 2,
            account_code: ACCOUNT_BANK_QRIS,
            direction: "DEBIT",
            amount_minor: 5_000,
        },
        EntrySpec {
            tag: 3,
            account_code: ACCOUNT_SALES_DISCOUNT,
            direction: "DEBIT",
            amount_minor: 1_000,
        },
        EntrySpec {
            tag: 4,
            account_code: ACCOUNT_SALES,
            direction: "CREDIT",
            amount_minor: 10_000,
        },
        EntrySpec {
            tag: 5,
            account_code: ACCOUNT_SERVICE_CHARGE_PAYABLE,
            direction: "CREDIT",
            amount_minor: 450,
        },
        EntrySpec {
            tag: 6,
            account_code: ACCOUNT_TAX_PAYABLE,
            direction: "CREDIT",
            amount_minor: 945,
        },
        EntrySpec {
            tag: 7,
            account_code: ACCOUNT_ROUNDING_GAIN,
            direction: "CREDIT",
            amount_minor: 55,
        },
    ]);
    let payload = draft.encode_cbor()?;
    let (_sale, totals, _rows) =
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &payload)?;
    assert_eq!(totals.net_payable_minor, 10_450);
    Ok(())
}

#[test]
fn accepts_inclusive_tax_splits_sales_and_merges_same_payment_legs() -> Result<(), DomainError> {
    // gross = 11_000, inclusive tax 10% (1000 bps) -> tax_minor = 1_000
    // SALES = 11_000 - 1_000 = 10_000, TAX_PAYABLE = 1_000
    // rounding loss = 100 -> net_payable = 10_900
    // Two BANK_QRIS legs (4_000 + 3_900 = 7_900) merged into one DEBIT BANK_QRIS row
    let mut draft = SaleDraft::cash_simple(11_000);
    draft.tax_mode = "INCLUSIVE";
    draft.tax_bps = 1_000;
    draft.tax_minor = 1_000;
    draft.rounding_direction = "LOSS";
    draft.rounding_minor = 100;
    draft.legs = vec![
        LegSpec {
            method_code: "CASH",
            amount_minor: 3_000,
            external_ref: "",
        },
        LegSpec {
            method_code: "BANK_QRIS",
            amount_minor: 4_000,
            external_ref: "QR-A",
        },
        LegSpec {
            method_code: "BANK_QRIS",
            amount_minor: 3_900,
            external_ref: "QR-B",
        },
    ];
    draft.entries = Some(vec![
        EntrySpec {
            tag: 1,
            account_code: ACCOUNT_CASH_DRAWER,
            direction: "DEBIT",
            amount_minor: 3_000,
        },
        EntrySpec {
            tag: 2,
            account_code: ACCOUNT_BANK_QRIS,
            direction: "DEBIT",
            amount_minor: 7_900,
        },
        EntrySpec {
            tag: 3,
            account_code: ACCOUNT_ROUNDING_LOSS,
            direction: "DEBIT",
            amount_minor: 100,
        },
        EntrySpec {
            tag: 4,
            account_code: ACCOUNT_SALES,
            direction: "CREDIT",
            amount_minor: 10_000,
        },
        EntrySpec {
            tag: 5,
            account_code: ACCOUNT_TAX_PAYABLE,
            direction: "CREDIT",
            amount_minor: 1_000,
        },
    ]);
    let payload = draft.encode_cbor()?;
    let (sale, totals, _rows) =
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &payload)?;
    assert_eq!(sale.tax_mode, TaxMode::Inclusive);
    assert_eq!(totals.net_payable_minor, 10_900);
    Ok(())
}

#[test]
fn accepts_sale_authorized_with_ar_credit_and_customer_advance() -> Result<(), DomainError> {
    let mut draft = SaleDraft::cash_simple(20_000);
    draft.event_type = EVENT_TYPE_SALE_AUTHORIZED;
    draft.customer_tag = Some(99);
    draft.with_step_up = true;
    draft.legs = vec![
        LegSpec {
            method_code: "AR_CREDIT",
            amount_minor: 15_000,
            external_ref: "",
        },
        LegSpec {
            method_code: "CUSTOMER_ADVANCE",
            amount_minor: 5_000,
            external_ref: "",
        },
    ];
    draft.entries = Some(vec![
        EntrySpec {
            tag: 1,
            account_code: ACCOUNT_AR_RECEIVABLE,
            direction: "DEBIT",
            amount_minor: 15_000,
        },
        EntrySpec {
            tag: 2,
            account_code: ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            direction: "DEBIT",
            amount_minor: 5_000,
        },
        EntrySpec {
            tag: 3,
            account_code: ACCOUNT_SALES,
            direction: "CREDIT",
            amount_minor: 20_000,
        },
    ]);
    let payload = draft.encode_cbor()?;
    let (sale, totals, _rows) =
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_AUTHORIZED, &payload)?;
    assert!(sale.has_step_up);
    assert_eq!(totals.net_payable_minor, 20_000);
    assert_eq!(sale.legs_kind_check(), PaymentLegKind::ArCredit);
    Ok(())
}

trait SaleExtTest {
    fn legs_kind_check(&self) -> PaymentLegKind;
}

impl SaleExtTest for atago_core::sale_v2::SaleV2 {
    fn legs_kind_check(&self) -> PaymentLegKind {
        self.payment_legs
            .first()
            .map(|leg| leg.kind)
            .unwrap_or(PaymentLegKind::Cash)
    }
}

#[test]
fn rejects_line_subtotal_mismatch_from_half_up_scaling() -> Result<(), DomainError> {
    // 1.25 * 1_001 = 1_251.25 -> 1_251; claim 1_252 -> rejected
    let mut draft = SaleDraft::cash_simple(1_252);
    draft.lines = vec![LineSpec::simple(10, 12_500, 1_001, 1_252)];
    let payload = draft.encode_cbor()?;
    let sale = parse_sale_v2(EVENT_TYPE_SALE_V2, &payload)?;
    assert_eq!(
        validate_sale_v2_totals(&sale),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn rejects_service_charge_or_tax_mismatch() -> Result<(), DomainError> {
    let mut bad_sc = SaleDraft::cash_simple(10_000);
    bad_sc.service_charge_bps = 1_000;
    bad_sc.service_charge_minor = 999; // expected 1_000
    bad_sc.legs[0].amount_minor = 10_999;
    let payload_sc = bad_sc.encode_cbor()?;
    let sale_sc = parse_sale_v2(EVENT_TYPE_SALE_V2, &payload_sc)?;
    assert_eq!(
        validate_sale_v2_totals(&sale_sc),
        Err(DomainError::InvalidPosPayload)
    );

    let mut bad_tax = SaleDraft::cash_simple(10_000);
    bad_tax.tax_mode = "EXCLUSIVE";
    bad_tax.tax_bps = 1_000;
    bad_tax.tax_minor = 1_001; // expected 1_000; legs match net_payable 11_000
    bad_tax.legs[0].amount_minor = 11_000;
    let payload_tax = bad_tax.encode_cbor()?;
    let sale_tax = parse_sale_v2(EVENT_TYPE_SALE_V2, &payload_tax)?;
    assert_eq!(
        validate_sale_v2_totals(&sale_tax),
        Err(DomainError::InvalidPosPayload)
    );

    let mut bad_tax_inc = SaleDraft::cash_simple(11_000);
    bad_tax_inc.tax_mode = "INCLUSIVE";
    bad_tax_inc.tax_bps = 1_000;
    bad_tax_inc.tax_minor = 1_001; // expected 1_000; legs match net_payable 11_000
    let payload_tax_inc = bad_tax_inc.encode_cbor()?;
    let sale_tax_inc = parse_sale_v2(EVENT_TYPE_SALE_V2, &payload_tax_inc)?;
    assert_eq!(
        validate_sale_v2_totals(&sale_tax_inc),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn rejects_payment_legs_sum_mismatch_and_rounding_policy_violations() -> Result<(), DomainError> {
    let mut short_legs = SaleDraft::cash_simple(10_000);
    short_legs.legs[0].amount_minor = 9_999;
    let sale_short = parse_sale_v2(EVENT_TYPE_SALE_V2, &short_legs.encode_cbor()?)?;
    assert_eq!(
        validate_sale_v2_totals(&sale_short),
        Err(DomainError::InvalidPosPayload)
    );

    let mut no_cash = SaleDraft::cash_simple(10_000);
    no_cash.rounding_direction = "GAIN";
    no_cash.rounding_minor = 100;
    no_cash.legs = vec![LegSpec {
        method_code: "BANK_QRIS",
        amount_minor: 10_100,
        external_ref: "QR",
    }];
    let sale_no_cash = parse_sale_v2(EVENT_TYPE_SALE_V2, &no_cash.encode_cbor()?)?;
    assert_eq!(
        validate_sale_v2_totals(&sale_no_cash),
        Err(DomainError::InvalidPosPayload)
    );

    let mut with_credit = SaleDraft::cash_simple(10_000);
    with_credit.customer_tag = Some(77);
    with_credit.rounding_direction = "LOSS";
    with_credit.rounding_minor = 100;
    with_credit.legs = vec![
        LegSpec {
            method_code: "CASH",
            amount_minor: 4_900,
            external_ref: "",
        },
        LegSpec {
            method_code: "AR_CREDIT",
            amount_minor: 5_000,
            external_ref: "",
        },
    ];
    let sale_with_credit = parse_sale_v2(EVENT_TYPE_SALE_V2, &with_credit.encode_cbor()?)?;
    assert_eq!(
        validate_sale_v2_totals(&sale_with_credit),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn rejects_inclusive_tax_when_sales_credit_would_be_zero() -> Result<(), DomainError> {
    // gross = 10_000, service_charge 100% (10_000) -> bruto = 20_000
    // inclusive tax 100% (10_000) -> tax_minor = 10_000 -> SALES = 10_000 - 10_000 = 0
    let mut draft = SaleDraft::cash_simple(10_000);
    draft.service_charge_bps = 10_000;
    draft.service_charge_minor = 10_000;
    draft.tax_mode = "INCLUSIVE";
    draft.tax_bps = 10_000;
    draft.tax_minor = 10_000;
    draft.legs[0].amount_minor = 20_000;
    draft.entries = Some(vec![
        EntrySpec {
            tag: 1,
            account_code: ACCOUNT_CASH_DRAWER,
            direction: "DEBIT",
            amount_minor: 20_000,
        },
        EntrySpec {
            tag: 2,
            account_code: ACCOUNT_SERVICE_CHARGE_PAYABLE,
            direction: "CREDIT",
            amount_minor: 10_000,
        },
        EntrySpec {
            tag: 3,
            account_code: ACCOUNT_TAX_PAYABLE,
            direction: "CREDIT",
            amount_minor: 10_000,
        },
    ]);
    let payload = draft.encode_cbor()?;
    assert_eq!(
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &payload),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn rejects_missing_empty_or_unbalanced_entries() -> Result<(), DomainError> {
    let mut no_entries = SaleDraft::cash_simple(10_000);
    no_entries.entries = None;
    assert_eq!(
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &no_entries.encode_cbor()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut empty_entries = SaleDraft::cash_simple(10_000);
    empty_entries.entries = Some(Vec::new());
    assert_eq!(
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &empty_entries.encode_cbor()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut unbalanced = SaleDraft::cash_simple(10_000);
    unbalanced.entries = Some(vec![
        EntrySpec {
            tag: 1,
            account_code: ACCOUNT_CASH_DRAWER,
            direction: "DEBIT",
            amount_minor: 10_000,
        },
        EntrySpec {
            tag: 2,
            account_code: ACCOUNT_SALES,
            direction: "CREDIT",
            amount_minor: 9_999,
        },
    ]);
    assert_eq!(
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &unbalanced.encode_cbor()?),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn rejects_foreign_accounts_wrong_sides_duplicate_accounts_and_mismatched_rows(
) -> Result<(), DomainError> {
    let base_payload = SaleDraft::cash_simple(10_000).encode_cbor()?;
    let sale = parse_sale_v2(EVENT_TYPE_SALE_V2, &base_payload)?;
    let totals = validate_sale_v2_totals(&sale)?;

    let foreign = vec![
        jrow(1, ACCOUNT_CASH_DRAWER, JournalSide::Debit, 10_000),
        jrow(2, "CONTAINER_SALES", JournalSide::Credit, 10_000),
    ];
    let swapped = vec![
        jrow(1, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 10_000),
        jrow(2, ACCOUNT_SALES, JournalSide::Debit, 10_000),
    ];
    let duplicate_account = vec![
        jrow(1, ACCOUNT_CASH_DRAWER, JournalSide::Debit, 10_000),
        jrow(2, ACCOUNT_SALES, JournalSide::Credit, 5_000),
        jrow(3, ACCOUNT_SALES, JournalSide::Credit, 5_000),
    ];
    let extra_discount = vec![
        jrow(1, ACCOUNT_CASH_DRAWER, JournalSide::Debit, 10_000),
        jrow(2, ACCOUNT_SALES_DISCOUNT, JournalSide::Debit, 1_000),
        jrow(3, ACCOUNT_SALES, JournalSide::Credit, 11_000),
    ];
    let zero_row = vec![
        jrow(1, ACCOUNT_CASH_DRAWER, JournalSide::Debit, 10_000),
        jrow(2, ACCOUNT_SALES, JournalSide::Credit, 10_000),
        jrow(3, ACCOUNT_TAX_PAYABLE, JournalSide::Credit, 0),
    ];

    for rows in [
        foreign,
        swapped,
        duplicate_account,
        extra_discount,
        zero_row,
    ] {
        assert_eq!(
            validate_sale_v2_journal(&sale, &totals, &rows),
            Err(DomainError::InvalidPosPayload)
        );
    }
    assert_eq!(RoundingDirection::None, sale.rounding_direction);
    Ok(())
}
