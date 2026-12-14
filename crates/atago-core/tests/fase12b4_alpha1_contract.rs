//! Contract tests for Fase 12B-4, slice alpha-1 (ADR-0170 D2, D3, D4).
//!
//! Covers the three additive `PaymentLegKind` variants (`DIGITAL_CLEARING`, `EDC_DEBIT`,
//! `EDC_CREDIT`), the strengthened split-payment rounding rule, and step-up reason codes
//! #25..#27. Written first (TDD Red): this file does not compile until the new API exists.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, SALE_V2_SCHEMA_VERSION, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::ext_common::{encode_inventory_payload, open_ext};
use atago_core::ext_step_up::{
    parse_required_step_up, parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence,
    StepUpReasonCode, ALL_STEP_UP_REASON_CODES, ALL_STEP_UP_REASON_CODES_12B4,
};
use atago_core::ids::ActorId;
use atago_core::sale_journal_match::{
    parse_and_validate_sale_v2_with_journal, ACCOUNT_BANK_QRIS, ACCOUNT_CASH_DRAWER,
    ACCOUNT_CLEARING_DIGITAL_PAYMENT, ACCOUNT_CLEARING_EDC_CREDIT, ACCOUNT_CLEARING_EDC_DEBIT,
    ACCOUNT_ROUNDING_GAIN, ACCOUNT_ROUNDING_LOSS, ACCOUNT_SALES,
};
use atago_core::sale_pricing::{
    validate_payment_legs, validate_rounding_policy, PaymentLeg, PaymentLegKind, RoundingDirection,
};
use atago_core::sale_step_up::{is_sale_authorized_reason, parse_and_validate_sale_authorized};
use atago_core::sale_v2::{SaleV2, EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};

const NEW_KIND_ROWS: [(&str, &str); 3] = [
    ("DIGITAL_CLEARING", ACCOUNT_CLEARING_DIGITAL_PAYMENT),
    ("EDC_DEBIT", ACCOUNT_CLEARING_EDC_DEBIT),
    ("EDC_CREDIT", ACCOUNT_CLEARING_EDC_CREDIT),
];

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn sort_map<'a>(entries: &mut [(&'a str, CborValue<'a>)]) {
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

struct LegSpec {
    method_code: &'static str,
    amount_minor: u64,
    external_ref: String,
}

struct EntrySpec {
    account_code: &'static str,
    direction: &'static str,
    amount_minor: u64,
}

struct Draft {
    event_type: &'static str,
    line_minor: u64,
    rounding_direction: &'static str,
    rounding_minor: u64,
    legs: Vec<LegSpec>,
    entries: Vec<EntrySpec>,
    step_up_reason: Option<&'static str>,
}

fn leg(method_code: &'static str, amount_minor: u64, external_ref: &str) -> LegSpec {
    LegSpec {
        method_code,
        amount_minor,
        external_ref: external_ref.to_owned(),
    }
}

fn entry(account_code: &'static str, direction: &'static str, amount_minor: u64) -> EntrySpec {
    EntrySpec {
        account_code,
        direction,
        amount_minor,
    }
}

fn draft(line_minor: u64, legs: Vec<LegSpec>, entries: Vec<EntrySpec>) -> Draft {
    Draft {
        event_type: EVENT_TYPE_SALE_V2,
        line_minor,
        rounding_direction: "NONE",
        rounding_minor: 0,
        legs,
        entries,
        step_up_reason: None,
    }
}

fn rounded(mut d: Draft, direction: &'static str, minor: u64) -> Draft {
    d.rounding_direction = direction;
    d.rounding_minor = minor;
    d
}

fn one_leg_sale(method: &'static str, account: &'static str, external_ref: &str) -> Draft {
    draft(
        25_000,
        vec![leg(method, 25_000, external_ref)],
        vec![
            entry(account, "DEBIT", 25_000),
            entry(ACCOUNT_SALES, "CREDIT", 25_000),
        ],
    )
}

fn cash_sale() -> Draft {
    one_leg_sale("CASH", ACCOUNT_CASH_DRAWER, "")
}

impl Draft {
    fn encode_cbor(&self) -> Result<Vec<u8>, DomainError> {
        let actor_id = id(1);
        let client_intent_id = id(2);
        let location_id = id(3);
        let item_id = id(10);
        let entry_ids: Vec<[u8; UUID_LEN]> = (0..self.entries.len())
            .map(|i| id(u8::try_from(i + 1).unwrap_or(u8::MAX)))
            .collect();
        let line_row = vec![
            ("item_id", CborValue::Bytes(&item_id)),
            ("uom_code", CborValue::Text("PCS")),
            ("qty_scaled", CborValue::Uint(10_000)),
            ("base_qty_scaled", CborValue::Uint(10_000)),
            ("unit_price_minor", CborValue::Uint(self.line_minor)),
            ("line_subtotal_minor", CborValue::Uint(self.line_minor)),
            ("line_discount_minor", CborValue::Uint(0)),
            ("line_net_minor", CborValue::Uint(self.line_minor)),
            ("serial_numbers", CborValue::TextList(Vec::new())),
        ];
        let leg_rows: Vec<Vec<(&str, CborValue<'_>)>> = self
            .legs
            .iter()
            .map(|l| {
                vec![
                    ("method_code", CborValue::Text(l.method_code)),
                    ("amount_minor", CborValue::Uint(l.amount_minor)),
                    ("external_ref", CborValue::Text(&l.external_ref)),
                ]
            })
            .collect();
        let pack = cbor_map(vec![
            ("client_intent_id", CborValue::Bytes(&client_intent_id)),
            ("location_id", CborValue::Bytes(&location_id)),
            ("receipt_seq", CborValue::Uint(1)),
            ("order_label", CborValue::Text("")),
            ("policy_epoch", CborValue::Uint(1)),
            ("price_book_code", CborValue::Text("WALK_IN")),
            ("tax_mode", CborValue::Text("NONE")),
            ("service_charge_bps", CborValue::Uint(0)),
            ("service_charge_minor", CborValue::Uint(0)),
            ("tax_bps", CborValue::Uint(0)),
            ("tax_minor", CborValue::Uint(0)),
            ("lines", cbor_map_list(vec![line_row])),
            ("manual_discount_minor", CborValue::Uint(0)),
            (
                "rounding_direction",
                CborValue::Text(self.rounding_direction),
            ),
            ("rounding_minor", CborValue::Uint(self.rounding_minor)),
            ("payment_legs", cbor_map_list(leg_rows)),
        ]);
        let mut ext_entries = vec![("sembako_pack", pack)];
        if let Some(reason) = self.step_up_reason {
            ext_entries.push((
                "step_up",
                cbor_map(vec![
                    ("reason_code", CborValue::Text(reason)),
                    ("threshold_value", CborValue::Uint(0)),
                    ("observed_value", CborValue::Uint(1)),
                ]),
            ));
        }
        let entry_rows: Vec<Vec<(&str, CborValue<'_>)>> = self
            .entries
            .iter()
            .zip(entry_ids.iter())
            .map(|(e, entry_id)| {
                vec![
                    ("entry_id", CborValue::Bytes(entry_id)),
                    ("account_code", CborValue::Text(e.account_code)),
                    ("direction", CborValue::Text(e.direction)),
                    ("amount_minor", CborValue::Uint(e.amount_minor)),
                ]
            })
            .collect();
        let body = cbor_map(vec![
            ("actor_id", CborValue::Bytes(&actor_id)),
            ("ext", cbor_map(ext_entries)),
            ("entries", cbor_map_list(entry_rows)),
        ]);
        let root = cbor_map(vec![
            ("schema", CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
            ("type", CborValue::Text(self.event_type)),
            ("body", body),
        ]);
        encode(&root)
    }
}

fn accepted(d: &Draft) -> Result<SaleV2, DomainError> {
    let payload = d.encode_cbor()?;
    let (sale, _totals, _rows) = parse_and_validate_sale_v2_with_journal(d.event_type, &payload)?;
    Ok(sale)
}

fn is_rejected(d: &Draft) -> Result<bool, DomainError> {
    let payload = d.encode_cbor()?;
    Ok(parse_and_validate_sale_v2_with_journal(d.event_type, &payload).is_err())
}

// ---------------------------------------------------------------------------------------------
// D2: additive PaymentLegKind variants
// ---------------------------------------------------------------------------------------------

#[test]
fn digital_clearing_leg_posts_to_clearing_digital_payment() -> Result<(), DomainError> {
    let d = one_leg_sale(
        "DIGITAL_CLEARING",
        ACCOUNT_CLEARING_DIGITAL_PAYMENT,
        "INTENT-1",
    );
    let sale = accepted(&d)?;
    let first = sale
        .payment_legs
        .first()
        .ok_or(DomainError::MalformedCbor)?;
    assert_eq!(first.kind, PaymentLegKind::DigitalClearing);
    assert_eq!(first.external_ref, "INTENT-1");
    Ok(())
}

#[test]
fn edc_debit_and_edc_credit_legs_post_to_their_clearing_accounts() -> Result<(), DomainError> {
    let debit = one_leg_sale("EDC_DEBIT", ACCOUNT_CLEARING_EDC_DEBIT, "BCA:123456");
    let credit = one_leg_sale("EDC_CREDIT", ACCOUNT_CLEARING_EDC_CREDIT, "MANDIRI:654321");
    let debit_sale = accepted(&debit)?;
    let credit_sale = accepted(&credit)?;
    let debit_kind = debit_sale.payment_legs.first().map(|l| l.kind);
    let credit_kind = credit_sale.payment_legs.first().map(|l| l.kind);
    assert_eq!(debit_kind, Some(PaymentLegKind::EdcDebit));
    assert_eq!(credit_kind, Some(PaymentLegKind::EdcCredit));
    Ok(())
}

#[test]
fn legs_of_the_same_new_kind_merge_into_one_journal_row() -> Result<(), DomainError> {
    let legs = vec![
        leg("EDC_CREDIT", 10_000, "MANDIRI:111"),
        leg("EDC_CREDIT", 15_000, "MANDIRI:222"),
    ];
    let merged = draft(
        25_000,
        legs,
        vec![
            entry(ACCOUNT_CLEARING_EDC_CREDIT, "DEBIT", 25_000),
            entry(ACCOUNT_SALES, "CREDIT", 25_000),
        ],
    );
    let sale = accepted(&merged)?;
    assert_eq!(sale.payment_legs.len(), 2);
    let split_rows = draft(
        25_000,
        vec![
            leg("EDC_CREDIT", 10_000, "MANDIRI:111"),
            leg("EDC_CREDIT", 15_000, "MANDIRI:222"),
        ],
        vec![
            entry(ACCOUNT_CLEARING_EDC_CREDIT, "DEBIT", 10_000),
            entry(ACCOUNT_CLEARING_EDC_CREDIT, "DEBIT", 15_000),
            entry(ACCOUNT_SALES, "CREDIT", 25_000),
        ],
    );
    assert!(is_rejected(&split_rows)?);
    Ok(())
}

#[test]
fn new_kinds_require_a_well_formed_external_ref() -> Result<(), DomainError> {
    let too_long_ascii = "A".repeat(65);
    let too_long_utf8 = "\u{e9}".repeat(33);
    let bad_refs = [
        "",
        "   ",
        "A\u{7}B",
        too_long_ascii.as_str(),
        too_long_utf8.as_str(),
    ];
    let max_ref = "A".repeat(64);
    for (method, account) in NEW_KIND_ROWS {
        for bad in bad_refs {
            assert!(
                is_rejected(&one_leg_sale(method, account, bad))?,
                "{method} must reject external_ref {bad:?}"
            );
        }
        accepted(&one_leg_sale(method, account, &max_ref))?;
    }
    Ok(())
}

#[test]
fn existing_kinds_keep_their_optional_external_ref() -> Result<(), DomainError> {
    accepted(&cash_sale())?;
    Ok(())
}

#[test]
fn unknown_or_miscased_method_codes_are_rejected() -> Result<(), DomainError> {
    for bad in ["EDC_DEBITT", "edc_debit", "DIGITAL", "EDC"] {
        let d = one_leg_sale(bad, ACCOUNT_CLEARING_EDC_DEBIT, "REF-1");
        assert!(is_rejected(&d)?, "{bad} must be rejected");
    }
    Ok(())
}

#[test]
fn new_kind_posted_to_the_wrong_account_is_rejected() -> Result<(), DomainError> {
    for (method, _account) in NEW_KIND_ROWS {
        let d = one_leg_sale(method, ACCOUNT_CASH_DRAWER, "REF-1");
        assert!(is_rejected(&d)?, "{method} must not post to CASH_DRAWER");
    }
    Ok(())
}

#[test]
fn payment_legs_with_new_kinds_must_sum_to_net_payable() -> Result<(), DomainError> {
    let legs = [
        PaymentLeg {
            kind: PaymentLegKind::Cash,
            amount_minor: 100,
        },
        PaymentLeg {
            kind: PaymentLegKind::DigitalClearing,
            amount_minor: 900,
        },
    ];
    validate_payment_legs(&legs, 1_000, false)?;
    assert!(validate_payment_legs(&legs, 1_001, false).is_err());
    let edc = [PaymentLeg {
        kind: PaymentLegKind::EdcCredit,
        amount_minor: 1_000,
    }];
    validate_payment_legs(&edc, 1_000, false)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// D3: strengthened split-payment rounding rule (Gain: rounding <= sum(CASH); Loss: CASH >= 1)
// ---------------------------------------------------------------------------------------------

#[test]
fn gain_rounding_may_equal_but_not_exceed_the_cash_legs() -> Result<(), DomainError> {
    let at_limit = rounded(
        draft(
            10_000,
            vec![
                leg("CASH", 55, ""),
                leg("DIGITAL_CLEARING", 10_000, "INTENT-2"),
            ],
            vec![
                entry(ACCOUNT_CASH_DRAWER, "DEBIT", 55),
                entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "DEBIT", 10_000),
                entry(ACCOUNT_SALES, "CREDIT", 10_000),
                entry(ACCOUNT_ROUNDING_GAIN, "CREDIT", 55),
            ],
        ),
        "GAIN",
        55,
    );
    accepted(&at_limit)?;
    let over_limit = rounded(
        draft(
            10_000,
            vec![
                leg("CASH", 55, ""),
                leg("DIGITAL_CLEARING", 10_001, "INTENT-2"),
            ],
            vec![
                entry(ACCOUNT_CASH_DRAWER, "DEBIT", 55),
                entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "DEBIT", 10_001),
                entry(ACCOUNT_SALES, "CREDIT", 10_000),
                entry(ACCOUNT_ROUNDING_GAIN, "CREDIT", 56),
            ],
        ),
        "GAIN",
        56,
    );
    assert!(is_rejected(&over_limit)?);
    Ok(())
}

#[test]
fn gain_rule_applies_to_existing_non_cash_kinds_too() -> Result<(), DomainError> {
    let over_limit = rounded(
        draft(
            10_000,
            vec![leg("CASH", 55, ""), leg("BANK_QRIS", 10_001, "QR-1")],
            vec![
                entry(ACCOUNT_CASH_DRAWER, "DEBIT", 55),
                entry(ACCOUNT_BANK_QRIS, "DEBIT", 10_001),
                entry(ACCOUNT_SALES, "CREDIT", 10_000),
                entry(ACCOUNT_ROUNDING_GAIN, "CREDIT", 56),
            ],
        ),
        "GAIN",
        56,
    );
    assert!(is_rejected(&over_limit)?);
    Ok(())
}

#[test]
fn gain_rounding_sums_every_cash_leg() -> Result<(), DomainError> {
    let two_cash = rounded(
        draft(
            10_000,
            vec![
                leg("CASH", 30, ""),
                leg("CASH", 26, ""),
                leg("DIGITAL_CLEARING", 10_000, "INTENT-3"),
            ],
            vec![
                entry(ACCOUNT_CASH_DRAWER, "DEBIT", 56),
                entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "DEBIT", 10_000),
                entry(ACCOUNT_SALES, "CREDIT", 10_000),
                entry(ACCOUNT_ROUNDING_GAIN, "CREDIT", 56),
            ],
        ),
        "GAIN",
        56,
    );
    accepted(&two_cash)?;
    Ok(())
}

#[test]
fn loss_rounding_needs_at_least_one_cash_leg() -> Result<(), DomainError> {
    let with_cash = rounded(
        draft(
            10_000,
            vec![
                leg("CASH", 100, ""),
                leg("DIGITAL_CLEARING", 9_800, "INTENT-4"),
            ],
            vec![
                entry(ACCOUNT_CASH_DRAWER, "DEBIT", 100),
                entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "DEBIT", 9_800),
                entry(ACCOUNT_ROUNDING_LOSS, "DEBIT", 100),
                entry(ACCOUNT_SALES, "CREDIT", 10_000),
            ],
        ),
        "LOSS",
        100,
    );
    accepted(&with_cash)?;
    let without_cash = rounded(
        draft(
            10_000,
            vec![leg("DIGITAL_CLEARING", 9_900, "INTENT-4")],
            vec![
                entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "DEBIT", 9_900),
                entry(ACCOUNT_ROUNDING_LOSS, "DEBIT", 100),
                entry(ACCOUNT_SALES, "CREDIT", 10_000),
            ],
        ),
        "LOSS",
        100,
    );
    assert!(is_rejected(&without_cash)?);
    Ok(())
}

fn cash(amount_minor: u64) -> PaymentLeg {
    PaymentLeg {
        kind: PaymentLegKind::Cash,
        amount_minor,
    }
}

#[test]
fn rounding_policy_boundaries_for_gain() -> Result<(), DomainError> {
    validate_rounding_policy(RoundingDirection::Gain, 200, &[cash(200)])?;
    validate_rounding_policy(RoundingDirection::Gain, 200, &[cash(100), cash(100)])?;
    assert!(validate_rounding_policy(RoundingDirection::Gain, 200, &[cash(199)]).is_err());
    let digital_only = [PaymentLeg {
        kind: PaymentLegKind::DigitalClearing,
        amount_minor: 1_000,
    }];
    assert!(validate_rounding_policy(RoundingDirection::Gain, 200, &digital_only).is_err());
    let with_credit = [
        cash(500),
        PaymentLeg {
            kind: PaymentLegKind::ArCredit,
            amount_minor: 500,
        },
    ];
    assert!(validate_rounding_policy(RoundingDirection::Gain, 200, &with_credit).is_err());
    Ok(())
}

#[test]
fn rounding_policy_boundaries_for_loss_and_none() -> Result<(), DomainError> {
    validate_rounding_policy(RoundingDirection::Loss, 1, &[cash(1)])?;
    assert!(validate_rounding_policy(RoundingDirection::Loss, 1, &[]).is_err());
    let edc = [PaymentLeg {
        kind: PaymentLegKind::EdcDebit,
        amount_minor: 1_000,
    }];
    assert!(validate_rounding_policy(RoundingDirection::Loss, 1, &edc).is_err());
    validate_rounding_policy(RoundingDirection::None, 0, &edc)?;
    Ok(())
}

#[test]
fn rounding_policy_cash_sum_does_not_overflow() -> Result<(), DomainError> {
    // The legs are not amount-capped here, so their sum exceeds u64 and must be done in u128.
    let huge = [cash(u64::MAX), cash(u64::MAX)];
    validate_rounding_policy(RoundingDirection::Gain, MAX_AMOUNT_MINOR, &huge)?;
    // A rounding amount above the global amount cap stays rejected by the existing amount check.
    assert!(validate_rounding_policy(RoundingDirection::Gain, u64::MAX, &huge).is_err());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// D4: step-up reason codes #25..#27
// ---------------------------------------------------------------------------------------------

const NEW_REASONS: [(&str, StepUpReasonCode); 3] = [
    ("PPOB_DEPOSIT_TOPUP", StepUpReasonCode::PpobDepositTopup),
    (
        "PPOB_REFUND_FAILED_BILLER",
        StepUpReasonCode::PpobRefundFailedBiller,
    ),
    ("TENDER_SAGA_TAKEOVER", StepUpReasonCode::TenderSagaTakeover),
];

fn step_up_roundtrip(
    reason: StepUpReasonCode,
    expected: StepUpReasonCode,
) -> Result<StepUpEvidence, DomainError> {
    let evidence = StepUpEvidence {
        reason_code: reason,
        threshold_value: 0,
        observed_value: 7,
    };
    let inv = CborValue::Map(vec![("ok", CborValue::Uint(1))]);
    let bytes = encode_inventory_payload(
        "location_upsert",
        &ActorId::from_bytes([0x22; UUID_LEN]),
        inv,
        Some(to_step_up_cbor(&evidence)?),
    )?;
    let root = decode_deterministic(&bytes)?;
    let view = open_ext(&root, "location_upsert", true)?;
    assert_eq!(parse_required_step_up(view.ext)?, evidence);
    parse_required_step_up_with_reason(view.ext, expected)
}

#[test]
fn legacy_24_reason_codes_stay_intact_and_lead_the_27_list() {
    assert_eq!(ALL_STEP_UP_REASON_CODES.len(), 24);
    assert_eq!(ALL_STEP_UP_REASON_CODES_12B4.len(), 27);
    assert!(ALL_STEP_UP_REASON_CODES_12B4
        .iter()
        .take(24)
        .eq(ALL_STEP_UP_REASON_CODES.iter()));
}

#[test]
fn all_27_reason_codes_roundtrip_through_the_decoder() -> Result<(), DomainError> {
    for raw in ALL_STEP_UP_REASON_CODES_12B4 {
        let parsed = StepUpReasonCode::parse(raw)?;
        assert_eq!(parsed.as_str(), raw);
        assert_eq!(step_up_roundtrip(parsed, parsed)?.reason_code, parsed);
    }
    Ok(())
}

#[test]
fn new_reason_codes_map_to_their_wire_strings() -> Result<(), DomainError> {
    for (wire, code) in NEW_REASONS {
        assert_eq!(code.as_str(), wire);
        assert_eq!(StepUpReasonCode::parse(wire)?, code);
    }
    assert!(StepUpReasonCode::parse("PPOB_DEPOSIT_TOPUPX").is_err());
    assert!(StepUpReasonCode::parse("ppob_deposit_topup").is_err());
    Ok(())
}

#[test]
fn a_new_reason_is_rejected_where_another_reason_is_required() {
    let wrong = step_up_roundtrip(
        StepUpReasonCode::PpobRefundFailedBiller,
        StepUpReasonCode::PpobDepositTopup,
    );
    assert!(wrong.is_err());
}

#[test]
fn new_reason_codes_are_not_sale_authorized_reasons() -> Result<(), DomainError> {
    for (_wire, code) in NEW_REASONS {
        assert!(!is_sale_authorized_reason(code));
    }
    let mut d = cash_sale();
    d.event_type = EVENT_TYPE_SALE_AUTHORIZED;
    d.step_up_reason = Some("TENDER_SAGA_TAKEOVER");
    let payload = d.encode_cbor()?;
    assert!(parse_and_validate_sale_authorized(&payload).is_err());
    Ok(())
}
