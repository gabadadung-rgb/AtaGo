//! Pure unit tests for Owner Report 1, 2, and 5 deterministic CBOR wire codecs
//! (Fase 12B-4 gamma 1b; E-106, E-247, E-248, E-261).

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{LEGACY_UNSCOPED_LOCATION_ID, UUID_LEN};
use atago_core::digital_payment_common::{ClearingChannel, ACCOUNT_CLEARING_EDC_DEBIT};
use atago_core::owner_report_common::{CursorPage, OwnerReportError};
use atago_core::owner_report_income::{IncomeStatementReport, MdrChannelBreakdown};
use atago_core::owner_report_shift_audit::{
    DailyCloseAuditSummary, NonCashChannelRecap, ShiftAuditCursor, ShiftAuditReport, ShiftAuditRow,
    ShiftAuditStatus, ShiftVarianceDirection, SHIFT_AUDIT_KNOWN_LIMITATIONS,
};
use atago_core::owner_report_trial_balance::{
    AgedClearingAlert, TrialBalanceAccountRow, TrialBalanceReport, TRIAL_BALANCE_INVENTORY_BASIS,
};
use atago_server::api_error::ServerError;
use atago_server::owner_report_shift_audit_loader::ShiftAuditExtras;
use atago_server::owner_report_wire::MAX_OWNER_REPORT_WIRE_PAGE_LIMIT;
use atago_server::owner_report_wire_extra::{
    decode_income_statement_request, decode_shift_audit_request, decode_trial_balance_request,
    encode_income_statement_reply, encode_shift_audit_reply, encode_trial_balance_reply,
    IncomeStatementRequest, ShiftAuditRequest, TrialBalanceRequest,
};
use atago_server::wire_cbor::WIRE_SCHEMA_V1;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const LOC_A: [u8; UUID_LEN] = [0xa1; UUID_LEN];
const SHIFT_1: [u8; UUID_LEN] = [0xb1; UUID_LEN];
const NOW_US: i64 = 1_765_756_800_000_000;

fn map_get<'a>(val: &'a CborValue<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    match val {
        CborValue::Map(entries) => entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v),
        _ => None,
    }
}

#[test]
fn requests_decode_valid_payloads_and_reject_invalid_ranges_or_keys() -> TestResult {
    let inc_raw = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2026-06-01")),
        ("to_date_utc", CborValue::Text("2026-06-30")),
        ("location_id", CborValue::Bytes(&LOC_A)),
    ]))?;
    assert_eq!(
        decode_income_statement_request(&inc_raw)?,
        IncomeStatementRequest {
            from_date_utc: "2026-06-01".to_owned(),
            to_date_utc: "2026-06-30".to_owned(),
            location_id: Some(LOC_A),
        }
    );

    let bad_range = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2026-07-01")),
        ("to_date_utc", CborValue::Text("2026-06-30")),
    ]))?;
    assert_eq!(
        decode_income_statement_request(&bad_range),
        Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidDateRange
        ))
    );

    let too_wide = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2025-01-01")),
        ("to_date_utc", CborValue::Text("2026-06-30")),
    ]))?;
    assert_eq!(
        decode_shift_audit_request(&too_wide),
        Err(ServerError::OwnerReportRejected(
            OwnerReportError::RangeTooLarge
        ))
    );

    let tb_raw = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
    ]))?;
    assert_eq!(
        decode_trial_balance_request(&tb_raw)?,
        TrialBalanceRequest {
            as_of_date_utc: "2026-06-30".to_owned(),
            location_id: None,
        }
    );

    let nil_loc = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        (
            "location_id",
            CborValue::Bytes(&LEGACY_UNSCOPED_LOCATION_ID),
        ),
    ]))?;
    assert_eq!(
        decode_trial_balance_request(&nil_loc),
        Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidLocationId
        ))
    );

    let sa_raw = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2026-06-01")),
        ("to_date_utc", CborValue::Text("2026-06-30")),
        (
            "after_cursor",
            CborValue::Map(vec![("shift_id", CborValue::Bytes(&SHIFT_1))]),
        ),
        ("limit", CborValue::Uint(256)),
    ]))?;
    assert_eq!(
        decode_shift_audit_request(&sa_raw)?,
        ShiftAuditRequest {
            from_date_utc: "2026-06-01".to_owned(),
            to_date_utc: "2026-06-30".to_owned(),
            location_id: None,
            after_cursor: Some(ShiftAuditCursor { shift_id: SHIFT_1 }),
            limit: Some(256),
        }
    );

    let over_limit = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2026-06-01")),
        ("to_date_utc", CborValue::Text("2026-06-30")),
        ("limit", CborValue::Uint(257)),
    ]))?;
    assert_eq!(
        decode_shift_audit_request(&over_limit),
        Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidPageLimit
        ))
    );

    let unknown_key = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        ("extra", CborValue::Uint(1)),
    ]))?;
    assert_eq!(
        decode_trial_balance_request(&unknown_key),
        Err(ServerError::MalformedWirePayload)
    );
    Ok(())
}

#[test]
fn income_statement_reply_roundtrips_signed_loss_and_mdr_breakdown() -> TestResult {
    let report = IncomeStatementReport {
        from_date_utc: "2026-06-01".to_owned(),
        to_date_utc: "2026-06-30".to_owned(),
        location_id: Some(LOC_A),
        gross_sales_minor: 100_000,
        sales_deductions_minor: 10_000,
        net_merchandise_revenue_minor: 90_000,
        net_ppob_revenue_minor: 5_000,
        other_operating_income_minor: -500,
        total_net_revenue_minor: 94_500,
        merchandise_cogs_minor: 80_000,
        ppob_biller_cost_minor: 4_000,
        gross_profit_minor: 10_500,
        mdr_gateway_fee_minor: 2_500,
        mdr_by_channel: vec![MdrChannelBreakdown {
            clearing_channel: ClearingChannel::QrisDynamic,
            mdr_fee_minor: 2_500,
            settlement_count: 2,
        }],
        operating_expenses_minor: 20_500,
        net_profit_minor: -10_000,
        needs_review_count: 3,
    };

    let bytes = encode_income_statement_reply(&report, NOW_US)?;
    let decoded = decode_deterministic(&bytes)?;
    assert_eq!(
        map_get(&decoded, "schema"),
        Some(&CborValue::Uint(WIRE_SCHEMA_V1))
    );
    assert_eq!(
        map_get(&decoded, "net_profit_minor_abs"),
        Some(&CborValue::Uint(10_000))
    );
    assert_eq!(
        map_get(&decoded, "net_profit_minor_negative"),
        Some(&CborValue::Uint(1))
    );
    assert_eq!(
        map_get(&decoded, "other_operating_income_minor_negative"),
        Some(&CborValue::Uint(1))
    );
    assert_eq!(
        map_get(&decoded, "gross_sales_minor_negative"),
        Some(&CborValue::Uint(0))
    );
    assert_eq!(
        map_get(&decoded, "needs_review_count"),
        Some(&CborValue::Uint(3))
    );
    Ok(())
}

#[test]
fn trial_balance_reply_roundtrips_and_enforces_c1_256_cap_on_alerts() -> TestResult {
    let mut report = TrialBalanceReport {
        as_of_date_utc: "2026-06-30".to_owned(),
        location_id: None,
        inventory_basis: TRIAL_BALANCE_INVENTORY_BASIS,
        accounts: vec![TrialBalanceAccountRow {
            account_code: "CASH_DRAWER".to_owned(),
            debit_minor: 50_000,
            credit_minor: 0,
            net_debit_minor: 50_000,
            net_credit_minor: 0,
            entry_count: 1,
        }],
        total_debit_minor: 50_000,
        total_credit_minor: 50_000,
        projected_merchandise_cogs_minor: 30_000,
        aged_clearing_alerts: vec![AgedClearingAlert {
            location_id: LOC_A,
            account_code: ACCOUNT_CLEARING_EDC_DEBIT.to_owned(),
            external_ref: "SLIP-99".to_owned(),
            amount_minor: 25_000,
            occurred_at_us: 1_000,
            age_micros: 172_800_000_001,
            age_hours: 48,
        }],
        needs_review_count: 1,
    };

    let bytes = encode_trial_balance_reply(&report, NOW_US)?;
    let decoded = decode_deterministic(&bytes)?;
    assert_eq!(
        map_get(&decoded, "inventory_basis"),
        Some(&CborValue::Text(TRIAL_BALANCE_INVENTORY_BASIS))
    );
    assert_eq!(map_get(&decoded, "location_id"), None);
    assert_eq!(
        map_get(&decoded, "total_debit_minor"),
        Some(&CborValue::Uint(50_000))
    );

    report.aged_clearing_alerts = (0..=MAX_OWNER_REPORT_WIRE_PAGE_LIMIT)
        .map(|i| AgedClearingAlert {
            location_id: LOC_A,
            account_code: ACCOUNT_CLEARING_EDC_DEBIT.to_owned(),
            external_ref: format!("SLIP-{i}"),
            amount_minor: 1_000,
            occurred_at_us: 1_000,
            age_micros: 172_800_000_001,
            age_hours: 48,
        })
        .collect();
    assert_eq!(
        encode_trial_balance_reply(&report, NOW_US),
        Err(ServerError::ReportSourceTooLarge {
            max: MAX_OWNER_REPORT_WIRE_PAGE_LIMIT
        })
    );
    Ok(())
}

#[test]
fn shift_audit_reply_roundtrips_extras_reviews_and_enforces_c1_cap() -> TestResult {
    let mut report = ShiftAuditReport {
        from_date_utc: "2026-06-01".to_owned(),
        to_date_utc: "2026-06-30".to_owned(),
        location_id: Some(LOC_A),
        total_shifts: 1,
        open_shift_count: 0,
        closed_shift_count: 1,
        total_opening_cash_minor: 100_000,
        total_expected_cash_minor: 150_000,
        total_counted_cash_minor: 145_000,
        total_payout_minor: 10_000,
        total_over_variance_minor: 0,
        total_short_variance_minor: 5_000,
        net_cash_variance_minor: -5_000,
        treasury_movement_count: 1,
        treasury_movement_total_minor: 10_000,
        daily_closes: vec![DailyCloseAuditSummary {
            location_id: LOC_A,
            business_date_utc: "2026-06-30".to_owned(),
            closed_shift_count: 1,
            total_net_sales_minor: 60_000,
            needs_review: false,
        }],
        total_non_cash_minor: 35_000,
        non_cash_by_channel: vec![NonCashChannelRecap {
            clearing_channel: ClearingChannel::VirtualAccount,
            total_minor: 35_000,
            transaction_count: 2,
        }],
        shifts_page: CursorPage {
            items: vec![ShiftAuditRow {
                shift_id: SHIFT_1,
                location_id: LOC_A,
                business_date_utc: "2026-06-30".to_owned(),
                status: ShiftAuditStatus::Closed,
                opening_cash_minor: Some(100_000),
                expected_cash_minor: Some(150_000),
                counted_cash_minor: Some(145_000),
                variance_direction: Some(ShiftVarianceDirection::Short),
                variance_minor: Some(5_000),
                signed_variance_minor: -5_000,
                total_payout_minor: 10_000,
                daily_close_included: true,
                daily_close_needs_review: false,
                non_cash_by_channel: vec![NonCashChannelRecap {
                    clearing_channel: ClearingChannel::VirtualAccount,
                    total_minor: 20_000,
                    transaction_count: 1,
                }],
                needs_review: true,
            }],
            next_cursor: Some(ShiftAuditCursor { shift_id: SHIFT_1 }),
            has_more: true,
            total_matching: 2,
        },
        aged_clearing_alerts: Vec::new(),
        needs_review_count: 1,
        known_limitations: SHIFT_AUDIT_KNOWN_LIMITATIONS,
    };
    let extras = ShiftAuditExtras {
        unattributed_non_cash_count: 1,
        unattributed_non_cash_minor: 15_000,
        unattributed_review_count: 1,
    };

    let bytes = encode_shift_audit_reply(&report, &extras, NOW_US)?;
    let decoded = decode_deterministic(&bytes)?;
    assert_eq!(
        map_get(&decoded, "net_cash_variance_minor_abs"),
        Some(&CborValue::Uint(5_000))
    );
    assert_eq!(
        map_get(&decoded, "net_cash_variance_minor_negative"),
        Some(&CborValue::Uint(1))
    );
    assert_eq!(
        map_get(&decoded, "unattributed_non_cash_count"),
        Some(&CborValue::Uint(1))
    );
    assert_eq!(
        map_get(&decoded, "unattributed_non_cash_minor"),
        Some(&CborValue::Uint(15_000))
    );
    assert_eq!(
        map_get(&decoded, "needs_review_count"),
        Some(&CborValue::Uint(2))
    );

    report.daily_closes = (0..=MAX_OWNER_REPORT_WIRE_PAGE_LIMIT)
        .map(|_| DailyCloseAuditSummary {
            location_id: LOC_A,
            business_date_utc: "2026-06-30".to_owned(),
            closed_shift_count: 1,
            total_net_sales_minor: 0,
            needs_review: false,
        })
        .collect();
    assert_eq!(
        encode_shift_audit_reply(&report, &extras, NOW_US),
        Err(ServerError::ReportSourceTooLarge {
            max: MAX_OWNER_REPORT_WIRE_PAGE_LIMIT
        })
    );
    Ok(())
}
