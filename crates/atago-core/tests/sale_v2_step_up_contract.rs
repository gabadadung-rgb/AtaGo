use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    EXT_NS_SEMBAKO_PACK, EXT_NS_STEP_UP, INVENTORY_QTY_SCALE, SALE_V2_SCHEMA_VERSION, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};
use atago_core::sale_journal_match::{
    ACCOUNT_AR_RECEIVABLE, ACCOUNT_CASH_DRAWER, ACCOUNT_ROUNDING_GAIN, ACCOUNT_SALES,
    ACCOUNT_SALES_DISCOUNT,
};
use atago_core::sale_step_up::{
    is_sale_authorized_reason, parse_and_validate_sale_authorized, validate_sale_v2_step_up,
};
use atago_core::sale_v2::{parse_sale_v2, EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};

const ACTOR_ID: [u8; UUID_LEN] = [0x11; UUID_LEN];
const INTENT_ID: [u8; UUID_LEN] = [0x22; UUID_LEN];
const LOCATION_ID: [u8; UUID_LEN] = [0x33; UUID_LEN];
const ITEM_ID: [u8; UUID_LEN] = [0x44; UUID_LEN];
const CUSTOMER_ID: [u8; UUID_LEN] = [0x55; UUID_LEN];
const ENTRY_DEBIT: [u8; UUID_LEN] = [0xa1; UUID_LEN];
const ENTRY_DISC: [u8; UUID_LEN] = [0xa2; UUID_LEN];
const ENTRY_SALES: [u8; UUID_LEN] = [0xb1; UUID_LEN];
const ENTRY_ROUND: [u8; UUID_LEN] = [0xb2; UUID_LEN];

struct SaleFixture {
    event_type: &'static str,
    unit_price_minor: u64,
    line_discount_minor: u64,
    manual_discount_minor: u64,
    rounding_direction: &'static str,
    rounding_minor: u64,
    method_code: &'static str,
    customer_id: Option<[u8; UUID_LEN]>,
    step_up: Option<StepUpEvidence>,
}

impl Default for SaleFixture {
    fn default() -> Self {
        Self {
            event_type: EVENT_TYPE_SALE_AUTHORIZED,
            unit_price_minor: 10_000,
            line_discount_minor: 0,
            manual_discount_minor: 0,
            rounding_direction: "NONE",
            rounding_minor: 0,
            method_code: "CASH",
            customer_id: None,
            step_up: None,
        }
    }
}

fn debit_account(method_code: &str) -> &'static str {
    if method_code == "AR_CREDIT" {
        ACCOUNT_AR_RECEIVABLE
    } else {
        ACCOUNT_CASH_DRAWER
    }
}

fn build_entries(fix: &SaleFixture) -> Vec<Vec<(&'static str, CborValue<'static>)>> {
    let line_net = fix.unit_price_minor - fix.line_discount_minor;
    let base_payable = line_net - fix.manual_discount_minor;
    let net_payable = if fix.rounding_direction == "GAIN" {
        base_payable + fix.rounding_minor
    } else {
        base_payable
    };
    let mut rows = vec![
        vec![
            (
                "account_code",
                CborValue::Text(debit_account(fix.method_code)),
            ),
            ("amount_minor", CborValue::Uint(net_payable)),
            ("direction", CborValue::Text("DEBIT")),
            ("entry_id", CborValue::Bytes(&ENTRY_DEBIT)),
        ],
        vec![
            ("account_code", CborValue::Text(ACCOUNT_SALES)),
            ("amount_minor", CborValue::Uint(line_net)),
            ("direction", CborValue::Text("CREDIT")),
            ("entry_id", CborValue::Bytes(&ENTRY_SALES)),
        ],
    ];
    if fix.manual_discount_minor > 0 {
        rows.push(vec![
            ("account_code", CborValue::Text(ACCOUNT_SALES_DISCOUNT)),
            ("amount_minor", CborValue::Uint(fix.manual_discount_minor)),
            ("direction", CborValue::Text("DEBIT")),
            ("entry_id", CborValue::Bytes(&ENTRY_DISC)),
        ]);
    }
    if fix.rounding_direction == "GAIN" && fix.rounding_minor > 0 {
        rows.push(vec![
            ("account_code", CborValue::Text(ACCOUNT_ROUNDING_GAIN)),
            ("amount_minor", CborValue::Uint(fix.rounding_minor)),
            ("direction", CborValue::Text("CREDIT")),
            ("entry_id", CborValue::Bytes(&ENTRY_ROUND)),
        ]);
    }
    rows
}

fn build_pack<'a>(fix: &'a SaleFixture) -> Vec<(&'static str, CborValue<'a>)> {
    let line_net = fix.unit_price_minor - fix.line_discount_minor;
    let base_payable = line_net - fix.manual_discount_minor;
    let net_payable = if fix.rounding_direction == "GAIN" {
        base_payable + fix.rounding_minor
    } else {
        base_payable
    };
    let line = vec![
        ("base_qty_scaled", CborValue::Uint(INVENTORY_QTY_SCALE)),
        ("item_id", CborValue::Bytes(&ITEM_ID)),
        (
            "line_discount_minor",
            CborValue::Uint(fix.line_discount_minor),
        ),
        ("line_net_minor", CborValue::Uint(line_net)),
        ("line_subtotal_minor", CborValue::Uint(fix.unit_price_minor)),
        ("qty_scaled", CborValue::Uint(INVENTORY_QTY_SCALE)),
        ("serial_numbers", CborValue::TextList(Vec::new())),
        ("unit_price_minor", CborValue::Uint(fix.unit_price_minor)),
        ("uom_code", CborValue::Text("PCS")),
    ];
    let leg = vec![
        ("amount_minor", CborValue::Uint(net_payable)),
        ("method_code", CborValue::Text(fix.method_code)),
    ];
    let mut pack = vec![
        ("client_intent_id", CborValue::Bytes(&INTENT_ID)),
        ("lines", CborValue::MapList(vec![line])),
        ("location_id", CborValue::Bytes(&LOCATION_ID)),
        (
            "manual_discount_minor",
            CborValue::Uint(fix.manual_discount_minor),
        ),
        ("order_label", CborValue::Text("")),
        ("payment_legs", CborValue::MapList(vec![leg])),
        ("policy_epoch", CborValue::Uint(1)),
        ("price_book_code", CborValue::Text("WALK_IN")),
        ("receipt_seq", CborValue::Uint(1)),
        (
            "rounding_direction",
            CborValue::Text(fix.rounding_direction),
        ),
        ("rounding_minor", CborValue::Uint(fix.rounding_minor)),
        ("service_charge_bps", CborValue::Uint(0)),
        ("service_charge_minor", CborValue::Uint(0)),
        ("tax_bps", CborValue::Uint(0)),
        ("tax_minor", CborValue::Uint(0)),
        ("tax_mode", CborValue::Text("NONE")),
    ];
    if let Some(ref cid) = fix.customer_id {
        pack.push(("customer_id", CborValue::Bytes(cid)));
    }
    pack
}

fn encode_fixture(fix: &SaleFixture) -> Result<Vec<u8>, DomainError> {
    let mut ext = vec![(EXT_NS_SEMBAKO_PACK, CborValue::Map(build_pack(fix)))];
    if let Some(ev) = fix.step_up {
        ext.push((EXT_NS_STEP_UP, to_step_up_cbor(&ev)?));
    }
    let body = vec![
        ("actor_id", CborValue::Bytes(&ACTOR_ID)),
        ("entries", CborValue::MapList(build_entries(fix))),
        ("ext", CborValue::Map(ext)),
    ];
    let root = CborValue::Map(vec![
        ("body", CborValue::Map(body)),
        ("schema", CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
        ("type", CborValue::Text(fix.event_type)),
    ]);
    encode(&root)
}

#[test]
fn plain_sale_rejects_step_up_and_authorized_requires_it() -> Result<(), DomainError> {
    let plain_with_step_up = SaleFixture {
        event_type: EVENT_TYPE_SALE_V2,
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::NegativeStockOverride,
            threshold_value: 0,
            observed_value: 1,
        }),
        ..SaleFixture::default()
    };
    let bytes = encode_fixture(&plain_with_step_up)?;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &bytes),
        Err(DomainError::InvalidPosPayload)
    );

    let auth_without_step_up = SaleFixture::default();
    let missing_bytes = encode_fixture(&auth_without_step_up)?;
    assert_eq!(
        parse_and_validate_sale_authorized(&missing_bytes),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn rejects_all_17_non_sales_reason_codes() -> Result<(), DomainError> {
    let disallowed = [
        StepUpReasonCode::StockAdjustment,
        StepUpReasonCode::InitialStock,
        StepUpReasonCode::StockTransfer,
        StepUpReasonCode::PurchaseReturn,
        StepUpReasonCode::SalesReturn,
        StepUpReasonCode::ApSettlement,
        StepUpReasonCode::ArApAdjustment,
        StepUpReasonCode::TreasuryExpense,
        StepUpReasonCode::TreasuryTransfer,
        StepUpReasonCode::EquityMovement,
        StepUpReasonCode::ShiftVariance,
        StepUpReasonCode::CashPayout,
        StepUpReasonCode::DepositRefund,
        StepUpReasonCode::SaleReversal,
        StepUpReasonCode::LocationPolicy,
        StepUpReasonCode::CustomerPolicy,
        StepUpReasonCode::DailyClose,
    ];
    for reason in disallowed {
        assert!(!is_sale_authorized_reason(reason));
        let fix = SaleFixture {
            step_up: Some(StepUpEvidence {
                reason_code: reason,
                threshold_value: 0,
                observed_value: 1,
            }),
            ..SaleFixture::default()
        };
        let bytes = encode_fixture(&fix)?;
        assert_eq!(
            parse_and_validate_sale_authorized(&bytes),
            Err(DomainError::InvalidPosPayload)
        );
    }
    Ok(())
}

#[test]
fn validates_discount_over_threshold_and_fact_matching() -> Result<(), DomainError> {
    let valid = SaleFixture {
        line_discount_minor: 1_000,
        manual_discount_minor: 2_000,
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::DiscountOverThreshold,
            threshold_value: 2_500,
            observed_value: 3_000,
        }),
        ..SaleFixture::default()
    };
    let (_, _, _, ev) = parse_and_validate_sale_authorized(&encode_fixture(&valid)?)?;
    assert_eq!(ev.observed_value, 3_000);

    for (threshold, observed, line_disc, man_disc) in [
        (3_000, 3_000, 1_000, 2_000),
        (3_500, 3_000, 1_000, 2_000),
        (1_000, 2_000, 1_000, 2_000),
        (0, 0, 0, 0),
    ] {
        let bad = SaleFixture {
            line_discount_minor: line_disc,
            manual_discount_minor: man_disc,
            step_up: Some(StepUpEvidence {
                reason_code: StepUpReasonCode::DiscountOverThreshold,
                threshold_value: threshold,
                observed_value: observed,
            }),
            ..SaleFixture::default()
        };
        assert_eq!(
            parse_and_validate_sale_authorized(&encode_fixture(&bad)?),
            Err(DomainError::InvalidPosPayload)
        );
    }
    Ok(())
}

#[test]
fn validates_open_price_below_min_and_rounding_over_threshold() -> Result<(), DomainError> {
    let valid_open = SaleFixture {
        unit_price_minor: 7_500,
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::OpenPriceBelowMin,
            threshold_value: 8_000,
            observed_value: 7_500,
        }),
        ..SaleFixture::default()
    };
    assert!(parse_and_validate_sale_authorized(&encode_fixture(&valid_open)?).is_ok());

    for (threshold, observed, price) in [
        (8_000, 8_000, 8_000),
        (8_000, 8_500, 8_500),
        (8_000, 7_500, 9_000),
    ] {
        let bad = SaleFixture {
            unit_price_minor: price,
            step_up: Some(StepUpEvidence {
                reason_code: StepUpReasonCode::OpenPriceBelowMin,
                threshold_value: threshold,
                observed_value: observed,
            }),
            ..SaleFixture::default()
        };
        assert_eq!(
            parse_and_validate_sale_authorized(&encode_fixture(&bad)?),
            Err(DomainError::InvalidPosPayload)
        );
    }

    let valid_round = SaleFixture {
        rounding_direction: "GAIN",
        rounding_minor: 500,
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::RoundingOverThreshold,
            threshold_value: 200,
            observed_value: 500,
        }),
        ..SaleFixture::default()
    };
    assert!(parse_and_validate_sale_authorized(&encode_fixture(&valid_round)?).is_ok());

    let bad_round_mismatch = SaleFixture {
        rounding_direction: "GAIN",
        rounding_minor: 500,
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::RoundingOverThreshold,
            threshold_value: 200,
            observed_value: 400,
        }),
        ..SaleFixture::default()
    };
    assert_eq!(
        parse_and_validate_sale_authorized(&encode_fixture(&bad_round_mismatch)?),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn validates_credit_overdue_negative_stock_and_container_loan() -> Result<(), DomainError> {
    let valid_credit = SaleFixture {
        method_code: "AR_CREDIT",
        customer_id: Some(CUSTOMER_ID),
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::CreditLimitExceeded,
            threshold_value: 50_000,
            observed_value: 60_000,
        }),
        ..SaleFixture::default()
    };
    assert!(parse_and_validate_sale_authorized(&encode_fixture(&valid_credit)?).is_ok());

    let credit_no_ar = SaleFixture {
        method_code: "CASH",
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::CreditLimitExceeded,
            threshold_value: 50_000,
            observed_value: 60_000,
        }),
        ..SaleFixture::default()
    };
    assert_eq!(
        parse_and_validate_sale_authorized(&encode_fixture(&credit_no_ar)?),
        Err(DomainError::InvalidPosPayload)
    );

    let credit_too_small = SaleFixture {
        method_code: "AR_CREDIT",
        customer_id: Some(CUSTOMER_ID),
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::CreditLimitExceeded,
            threshold_value: 5_000,
            observed_value: 8_000,
        }),
        ..SaleFixture::default()
    };
    assert_eq!(
        parse_and_validate_sale_authorized(&encode_fixture(&credit_too_small)?),
        Err(DomainError::InvalidPosPayload)
    );

    let valid_overdue = SaleFixture {
        method_code: "AR_CREDIT",
        customer_id: Some(CUSTOMER_ID),
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::OverdueOverride,
            threshold_value: 0,
            observed_value: 1,
        }),
        ..SaleFixture::default()
    };
    assert!(parse_and_validate_sale_authorized(&encode_fixture(&valid_overdue)?).is_ok());

    let valid_neg_stock = SaleFixture {
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::NegativeStockOverride,
            threshold_value: 0,
            observed_value: 2,
        }),
        ..SaleFixture::default()
    };
    assert!(parse_and_validate_sale_authorized(&encode_fixture(&valid_neg_stock)?).is_ok());

    let valid_loan = SaleFixture {
        customer_id: Some(CUSTOMER_ID),
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::ContainerLoanOverThreshold,
            threshold_value: 2,
            observed_value: 3,
        }),
        ..SaleFixture::default()
    };
    let sale = parse_sale_v2(EVENT_TYPE_SALE_AUTHORIZED, &encode_fixture(&valid_loan)?)?;
    assert!(validate_sale_v2_step_up(&sale).is_ok());

    let loan_no_customer = SaleFixture {
        customer_id: None,
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::ContainerLoanOverThreshold,
            threshold_value: 2,
            observed_value: 3,
        }),
        ..SaleFixture::default()
    };
    assert_eq!(
        parse_and_validate_sale_authorized(&encode_fixture(&loan_no_customer)?),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}
