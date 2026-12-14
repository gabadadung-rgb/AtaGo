//! Contract tests for Fase 12B-4, slice alpha-3 (ADR-0170 D6, D8, R2, R4; RFC 12B-4 sections 7.1-7.2).
//!
//! Covers pure integer ISO-8601 date arithmetic, anti-DoS bounds, `OwnerReportError` neutral
//! Indonesian display text, Report 1 (Income Statement), Report 2 (Trial Balance + >48h
//! `aged_clearing_alerts`), location scope isolation, random-order determinism, overflow
//! fail-closed protection, and the R2 Zero-HPP client isolation guard. Written first (TDD Red).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use atago_core::ar_credit_common::{ACCOUNT_BAD_DEBT_EXPENSE, ACCOUNT_OTHER_INCOME};
use atago_core::constants::{LEGACY_UNSCOPED_LOCATION_ID, UUID_LEN};
use atago_core::digital_payment_common::{
    ClearingChannel, ACCOUNT_BANK_QRIS, ACCOUNT_CLEARING_DIGITAL_PAYMENT,
    ACCOUNT_CLEARING_EDC_CREDIT, ACCOUNT_CLEARING_EDC_DEBIT, ACCOUNT_PAYMENT_GATEWAY_FEE,
};
use atago_core::owner_report_common::{
    i128_to_i64, is_leap_year, net_credit, net_debit, validate_location_scope, validate_page_limit,
    AccountRollupInput, AccountTotals128, IsoDate, OwnerReportError, ReportDateRange,
    ReturnCogsRestockInput, SaleCogsAllocationInput, ACCOUNT_PPOB_BILLER_COST,
    ACCOUNT_PPOB_DEPOSIT_BALANCE, ACCOUNT_PPOB_SALES, CLEARING_AGING_THRESHOLD_HOURS,
    CLEARING_AGING_THRESHOLD_MICROS, DEFAULT_REPORT_PAGE_LIMIT, MAX_REPORT_PAGE_LIMIT,
    MAX_REPORT_RANGE_DAYS, MAX_TRIAL_BALANCE_ACCOUNTS,
};
use atago_core::owner_report_income::{
    compute_income_statement, IncomeStatementInput, MdrChannelBreakdown, MdrSettlementInput,
};
use atago_core::owner_report_trial_balance::{
    compute_trial_balance, TrialBalanceInput, UnsettledClearingInput, TRIAL_BALANCE_INVENTORY_BASIS,
};
use atago_core::sale_journal_match::{
    ACCOUNT_CASH_DRAWER, ACCOUNT_CONTAINER_SALES, ACCOUNT_ROUNDING_GAIN, ACCOUNT_ROUNDING_LOSS,
    ACCOUNT_SALES, ACCOUNT_SALES_DISCOUNT,
};
use atago_core::sales_return_journal_match::ACCOUNT_SALES_RETURN;
use atago_core::shift_cash_common::{ACCOUNT_CASH_OVER_SHORT, ACCOUNT_OPERATING_EXPENSE};
use atago_core::stock_journal_match::ACCOUNT_INVENTORY_ADJUSTMENT;

const HOURS_48_MICROS: i64 = 48 * 3_600 * 1_000_000;
const BASE_AS_OF_MICROS: i64 = 1_765_756_800_000_000;

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn rollup(
    location_id: [u8; UUID_LEN],
    date: &str,
    account: &str,
    debit_minor: i64,
    credit_minor: i64,
    entry_count: i64,
) -> AccountRollupInput {
    AccountRollupInput {
        location_id,
        business_date_utc: String::from(date),
        account_code: String::from(account),
        debit_minor,
        credit_minor,
        entry_count,
    }
}

fn sale_cogs(
    location_id: [u8; UUID_LEN],
    date: &str,
    cost_minor: i64,
    is_active: bool,
    needs_review: bool,
) -> SaleCogsAllocationInput {
    SaleCogsAllocationInput {
        location_id,
        business_date_utc: String::from(date),
        cost_minor,
        is_active,
        needs_review,
    }
}

fn return_cogs(
    location_id: [u8; UUID_LEN],
    date: &str,
    cost_minor: i64,
    restocked: bool,
    needs_review: bool,
) -> ReturnCogsRestockInput {
    ReturnCogsRestockInput {
        location_id,
        business_date_utc: String::from(date),
        cost_minor,
        restocked,
        needs_review,
    }
}

fn mdr_row(
    location_id: [u8; UUID_LEN],
    date: &str,
    channel: ClearingChannel,
    mdr_fee_minor: i64,
    needs_review: bool,
) -> MdrSettlementInput {
    MdrSettlementInput {
        location_id,
        business_date_utc: String::from(date),
        clearing_channel: channel,
        mdr_fee_minor,
        needs_review,
    }
}

fn clearing_item(
    location_id: [u8; UUID_LEN],
    account_code: &str,
    external_ref: &str,
    amount_minor: i64,
    occurred_at_us: i64,
) -> UnsettledClearingInput {
    UnsettledClearingInput {
        location_id,
        account_code: String::from(account_code),
        external_ref: String::from(external_ref),
        amount_minor,
        occurred_at_us,
    }
}

fn collect_rs_files_sorted(root: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(root)?
        .map(|res| res.map(|entry| entry.path()))
        .collect::<std::io::Result<_>>()?;
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files_sorted(&path, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 1. Common constants, ISO-8601 integer calendar, anti-DoS bounds, and OwnerReportError display
// ---------------------------------------------------------------------------------------------

#[test]
fn constants_and_ppob_account_codes_match_rfc_and_adr() {
    assert_eq!(MAX_REPORT_RANGE_DAYS, 366);
    assert_eq!(DEFAULT_REPORT_PAGE_LIMIT, 100);
    assert_eq!(MAX_REPORT_PAGE_LIMIT, 1_000);
    assert_eq!(MAX_TRIAL_BALANCE_ACCOUNTS, 256);
    assert_eq!(CLEARING_AGING_THRESHOLD_HOURS, 48);
    assert_eq!(CLEARING_AGING_THRESHOLD_MICROS, HOURS_48_MICROS);
    assert_eq!(TRIAL_BALANCE_INVENTORY_BASIS, "PRE_MAC_COGS_ADJUSTMENT");
    assert_eq!(ACCOUNT_PPOB_DEPOSIT_BALANCE, "PPOB_DEPOSIT_BALANCE");
    assert_eq!(ACCOUNT_PPOB_SALES, "PPOB_SALES");
    assert_eq!(ACCOUNT_PPOB_BILLER_COST, "PPOB_BILLER_COST");
}

#[test]
fn iso_date_calendar_leap_years_and_range_bounds_are_exact() -> Result<(), OwnerReportError> {
    assert!(is_leap_year(2000));
    assert!(is_leap_year(2024));
    assert!(!is_leap_year(1900));
    assert!(!is_leap_year(2025));
    assert!(!is_leap_year(2100));

    let epoch = IsoDate::parse("1970-01-01")?;
    assert_eq!(epoch.days_since_unix_epoch(), 0);
    assert_eq!(IsoDate::parse("1970-01-02")?.days_since_unix_epoch(), 1);
    assert_eq!(IsoDate::parse("1969-12-31")?.days_since_unix_epoch(), -1);

    let leap_day = IsoDate::parse("2024-02-29")?;
    let next_day = IsoDate::parse("2024-03-01")?;
    assert_eq!(
        next_day.days_since_unix_epoch() - leap_day.days_since_unix_epoch(),
        1
    );
    assert_eq!(IsoDate::days_between_inclusive(leap_day, next_day)?, 2);
    assert!(IsoDate::parse("2000-02-29").is_ok());

    let bad_dates = [
        "",
        "2025-02-29",
        "2100-02-29",
        "1900-02-29",
        "0000-01-01",
        "2026-02-30",
        "2026-04-31",
        "2026-13-01",
        "2026-00-10",
        "2026-01-00",
        "2026-1-01",
        "2026/01/01",
        "2026-01-01 ",
        "+026-01-01",
        "abcd-01-01",
    ];
    for raw in bad_dates {
        assert_eq!(
            IsoDate::parse(raw),
            Err(OwnerReportError::InvalidDate),
            "date {raw:?} must fail with InvalidDate"
        );
    }

    // 1-day range and exact 366-day leap & cross-year ranges succeed.
    let single = ReportDateRange::parse("2026-12-14", "2026-12-14")?;
    assert_eq!(single.inclusive_days, 1);
    assert!(single.contains(IsoDate::parse("2026-12-14")?));
    assert!(!single.contains(IsoDate::parse("2026-12-13")?));

    let full_leap = ReportDateRange::parse("2024-01-01", "2024-12-31")?;
    assert_eq!(full_leap.inclusive_days, 366);

    let cross_year_366 = ReportDateRange::parse("2025-01-01", "2026-01-01")?;
    assert_eq!(cross_year_366.inclusive_days, 366);

    // 367-day ranges fail with RangeTooLarge; reversed dates fail with InvalidDateRange.
    assert_eq!(
        ReportDateRange::parse("2024-01-01", "2025-01-01"),
        Err(OwnerReportError::RangeTooLarge)
    );
    assert_eq!(
        ReportDateRange::parse("2025-01-01", "2026-01-02"),
        Err(OwnerReportError::RangeTooLarge)
    );
    assert_eq!(
        ReportDateRange::parse("2026-12-15", "2026-12-14"),
        Err(OwnerReportError::InvalidDateRange)
    );
    Ok(())
}

#[test]
fn page_limit_location_scope_net_helpers_and_error_display_are_enforced(
) -> Result<(), OwnerReportError> {
    assert_eq!(
        validate_page_limit(0),
        Err(OwnerReportError::InvalidPageLimit)
    );
    assert_eq!(validate_page_limit(1)?, 1);
    assert_eq!(
        validate_page_limit(DEFAULT_REPORT_PAGE_LIMIT)?,
        DEFAULT_REPORT_PAGE_LIMIT
    );
    assert_eq!(
        validate_page_limit(MAX_REPORT_PAGE_LIMIT)?,
        MAX_REPORT_PAGE_LIMIT
    );
    assert_eq!(
        validate_page_limit(MAX_REPORT_PAGE_LIMIT + 1),
        Err(OwnerReportError::InvalidPageLimit)
    );

    assert_eq!(validate_location_scope(None)?, None);
    assert_eq!(validate_location_scope(Some(id(0x0a)))?, Some(id(0x0a)));
    assert_eq!(
        validate_location_scope(Some(LEGACY_UNSCOPED_LOCATION_ID)),
        Err(OwnerReportError::InvalidLocationId)
    );

    assert_eq!(i128_to_i64(i128::from(i64::MAX))?, i64::MAX);
    assert_eq!(i128_to_i64(i128::from(i64::MIN))?, i64::MIN);
    assert_eq!(
        i128_to_i64(i128::from(i64::MAX) + 1),
        Err(OwnerReportError::AmountOverflow)
    );
    assert_eq!(
        i128_to_i64(i128::from(i64::MIN) - 1),
        Err(OwnerReportError::AmountOverflow)
    );

    let mut totals = BTreeMap::new();
    totals.insert(
        String::from(ACCOUNT_SALES),
        AccountTotals128 {
            debit_minor: 20_000,
            credit_minor: 150_000,
            entry_count: 4,
        },
    );
    assert_eq!(net_credit(&totals, ACCOUNT_SALES)?, 130_000);
    assert_eq!(net_debit(&totals, ACCOUNT_SALES)?, -130_000);
    assert_eq!(net_credit(&totals, "UNKNOWN_ACCOUNT")?, 0);
    assert_eq!(net_debit(&totals, "UNKNOWN_ACCOUNT")?, 0);

    let all_errors = [
        OwnerReportError::RangeTooLarge,
        OwnerReportError::InvalidDateRange,
        OwnerReportError::InvalidPageLimit,
        OwnerReportError::TooManyAccounts,
        OwnerReportError::AmountOverflow,
        OwnerReportError::LedgerImbalance,
        OwnerReportError::InvalidDate,
        OwnerReportError::InvalidLocationId,
        OwnerReportError::NegativeAmount,
    ];
    let mut unique_messages = BTreeSet::new();
    for err in all_errors {
        let msg = err.to_string();
        assert!(!msg.trim().is_empty(), "empty Display for {err:?}");
        let lower = msg.to_lowercase();
        assert!(
            !lower.contains("anda salah") && !lower.contains("kesalahan anda"),
            "Display text must be neutral no-blame Indonesian: {msg}"
        );
        assert!(
            unique_messages.insert(msg),
            "Display message must be distinct for {err:?}"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 2. Report 1: Income Statement (RFC 12B-4 section 7.2 item 1)
// ---------------------------------------------------------------------------------------------

#[test]
fn income_statement_matches_hand_calculated_rfc_formulas_and_filters_scope(
) -> Result<(), OwnerReportError> {
    let loc_a = id(0x0a);
    let loc_b = id(0x0b);

    let rollups = vec![
        // In-scope rows for loc_a within 2026-12-01..=2026-12-14
        rollup(loc_a, "2026-12-01", ACCOUNT_SALES, 20_000, 1_020_000, 12),
        rollup(loc_a, "2026-12-02", ACCOUNT_CONTAINER_SALES, 0, 50_000, 2),
        rollup(
            loc_a,
            "2026-12-03",
            ACCOUNT_SALES_DISCOUNT,
            30_000,
            5_000,
            4,
        ),
        rollup(loc_a, "2026-12-04", ACCOUNT_SALES_RETURN, 40_000, 0, 1),
        rollup(loc_a, "2026-12-05", ACCOUNT_PPOB_SALES, 50_000, 250_000, 6),
        rollup(loc_a, "2026-12-06", ACCOUNT_OTHER_INCOME, 0, 15_000, 1),
        rollup(loc_a, "2026-12-07", ACCOUNT_ROUNDING_GAIN, 0, 1_200, 3),
        rollup(loc_a, "2026-12-08", ACCOUNT_ROUNDING_LOSS, 700, 0, 2),
        rollup(loc_a, "2026-12-09", ACCOUNT_PPOB_BILLER_COST, 185_000, 0, 5),
        rollup(
            loc_a,
            "2026-12-10",
            ACCOUNT_PAYMENT_GATEWAY_FEE,
            12_500,
            0,
            3,
        ),
        rollup(
            loc_a,
            "2026-12-11",
            ACCOUNT_OPERATING_EXPENSE,
            100_000,
            0,
            2,
        ),
        rollup(loc_a, "2026-12-12", ACCOUNT_BAD_DEBT_EXPENSE, 10_000, 0, 1),
        rollup(
            loc_a,
            "2026-12-13",
            ACCOUNT_CASH_OVER_SHORT,
            2_000,
            5_000,
            2,
        ),
        rollup(
            loc_a,
            "2026-12-14",
            ACCOUNT_INVENTORY_ADJUSTMENT,
            8_000,
            1_000,
            2,
        ),
        // Out-of-range dates for loc_a (must be ignored)
        rollup(loc_a, "2026-11-30", ACCOUNT_SALES, 0, 999_000, 1),
        rollup(loc_a, "2026-12-15", ACCOUNT_SALES, 0, 888_000, 1),
        // Different branch loc_b within date range (must be ignored when scoped to loc_a)
        rollup(loc_b, "2026-12-05", ACCOUNT_SALES, 0, 777_000, 1),
        rollup(loc_b, "2026-12-05", ACCOUNT_OPERATING_EXPENSE, 55_000, 0, 1),
    ];

    let sale_allocs = vec![
        sale_cogs(loc_a, "2026-12-01", 600_000, true, false),
        sale_cogs(loc_a, "2026-12-14", 50_000, true, true),
        // Reversed / inactive sale allocation excluded from COGS
        sale_cogs(loc_a, "2026-12-03", 99_000, false, false),
        // Out-of-range and other-branch allocations excluded
        sale_cogs(loc_a, "2026-11-30", 70_000, true, true),
        sale_cogs(loc_b, "2026-12-05", 80_000, true, true),
    ];

    let return_restocks = vec![
        return_cogs(loc_a, "2026-12-04", 20_000, true, true),
        // Damaged non-restocked return excluded from COGS deduction
        return_cogs(loc_a, "2026-12-04", 15_000, false, false),
        // Out-of-range and other-branch excluded
        return_cogs(loc_a, "2026-12-15", 10_000, true, true),
        return_cogs(loc_b, "2026-12-05", 12_000, true, true),
    ];

    let mdr_settlements = vec![
        mdr_row(
            loc_a,
            "2026-12-10",
            ClearingChannel::QrisDynamic,
            5_000,
            false,
        ),
        mdr_row(loc_a, "2026-12-10", ClearingChannel::EdcCredit, 4_500, true),
        mdr_row(
            loc_a,
            "2026-12-12",
            ClearingChannel::QrisDynamic,
            3_000,
            false,
        ),
        mdr_row(loc_a, "2026-11-30", ClearingChannel::EdcDebit, 9_000, true),
        mdr_row(
            loc_b,
            "2026-12-10",
            ClearingChannel::VirtualAccount,
            6_000,
            true,
        ),
    ];

    let report = compute_income_statement(&IncomeStatementInput {
        from_date_utc: "2026-12-01",
        to_date_utc: "2026-12-14",
        location_id: Some(loc_a),
        rollup_rows: &rollups,
        sale_cogs_allocations: &sale_allocs,
        return_cogs_restocks: &return_restocks,
        mdr_settlements: &mdr_settlements,
    })?;

    assert_eq!(report.from_date_utc, "2026-12-01");
    assert_eq!(report.to_date_utc, "2026-12-14");
    assert_eq!(report.location_id, Some(loc_a));
    assert_eq!(report.gross_sales_minor, 1_050_000);
    assert_eq!(report.sales_deductions_minor, 65_000);
    assert_eq!(report.net_merchandise_revenue_minor, 985_000);
    assert_eq!(report.net_ppob_revenue_minor, 200_000);
    assert_eq!(report.other_operating_income_minor, 15_500);
    assert_eq!(report.total_net_revenue_minor, 1_200_500);
    assert_eq!(report.merchandise_cogs_minor, 630_000);
    assert_eq!(report.ppob_biller_cost_minor, 185_000);
    assert_eq!(report.gross_profit_minor, 385_500);
    assert_eq!(report.mdr_gateway_fee_minor, 12_500);
    assert_eq!(
        report.mdr_by_channel,
        vec![
            MdrChannelBreakdown {
                clearing_channel: ClearingChannel::EdcCredit,
                mdr_fee_minor: 4_500,
                settlement_count: 1,
            },
            MdrChannelBreakdown {
                clearing_channel: ClearingChannel::QrisDynamic,
                mdr_fee_minor: 8_000,
                settlement_count: 2,
            },
        ]
    );
    assert_eq!(report.operating_expenses_minor, 126_500);
    assert_eq!(report.net_profit_minor, 259_000);
    assert_eq!(report.needs_review_count, 3);

    // Consolidated mode (`location_id: None`) merges loc_a + loc_b inside the date range.
    let consolidated = compute_income_statement(&IncomeStatementInput {
        from_date_utc: "2026-12-01",
        to_date_utc: "2026-12-14",
        location_id: None,
        rollup_rows: &rollups,
        sale_cogs_allocations: &sale_allocs,
        return_cogs_restocks: &return_restocks,
        mdr_settlements: &mdr_settlements,
    })?;
    assert_eq!(consolidated.location_id, None);
    assert_eq!(consolidated.gross_sales_minor, 1_050_000 + 777_000);
    assert_eq!(
        consolidated.merchandise_cogs_minor,
        630_000 + 80_000 - 12_000
    );
    assert_eq!(consolidated.operating_expenses_minor, 126_500 + 55_000);
    assert_eq!(consolidated.mdr_by_channel.len(), 3);
    assert_eq!(consolidated.needs_review_count, 6);
    Ok(())
}

#[test]
fn income_statement_is_deterministic_under_permuted_inputs_and_fails_closed_on_overflow(
) -> Result<(), OwnerReportError> {
    let loc_a = id(0x11);
    let loc_legacy = LEGACY_UNSCOPED_LOCATION_ID;

    let rollups_a = vec![
        rollup(loc_a, "2026-12-01", ACCOUNT_SALES, 0, 200_000, 2),
        rollup(loc_legacy, "2026-12-02", ACCOUNT_SALES, 0, 100_000, 1),
        rollup(loc_a, "2026-12-02", ACCOUNT_OPERATING_EXPENSE, 40_000, 0, 1),
        rollup(
            loc_a,
            "2026-12-03",
            ACCOUNT_PAYMENT_GATEWAY_FEE,
            2_000,
            0,
            1,
        ),
    ];
    let mut rollups_b = rollups_a.clone();
    rollups_b.reverse();

    let allocs_a = vec![
        sale_cogs(loc_a, "2026-12-01", 80_000, true, false),
        sale_cogs(loc_legacy, "2026-12-02", 40_000, true, true),
    ];
    let mut allocs_b = allocs_a.clone();
    allocs_b.reverse();

    let mdr_a = vec![
        mdr_row(
            loc_a,
            "2026-12-03",
            ClearingChannel::QrisStatic,
            1_200,
            false,
        ),
        mdr_row(loc_a, "2026-12-03", ClearingChannel::EdcDebit, 800, false),
    ];
    let mut mdr_b = mdr_a.clone();
    mdr_b.reverse();

    let rep_a = compute_income_statement(&IncomeStatementInput {
        from_date_utc: "2026-12-01",
        to_date_utc: "2026-12-10",
        location_id: None,
        rollup_rows: &rollups_a,
        sale_cogs_allocations: &allocs_a,
        return_cogs_restocks: &[],
        mdr_settlements: &mdr_a,
    })?;
    let rep_b = compute_income_statement(&IncomeStatementInput {
        from_date_utc: "2026-12-01",
        to_date_utc: "2026-12-10",
        location_id: None,
        rollup_rows: &rollups_b,
        sale_cogs_allocations: &allocs_b,
        return_cogs_restocks: &[],
        mdr_settlements: &mdr_b,
    })?;
    assert_eq!(rep_a, rep_b);
    assert_eq!(rep_a.gross_sales_minor, 300_000);
    assert_eq!(rep_a.merchandise_cogs_minor, 120_000);
    assert_eq!(rep_a.net_profit_minor, 138_000);

    // Positive i128 -> i64 overflow fails closed.
    let overflow_pos = vec![
        rollup(loc_a, "2026-12-01", ACCOUNT_SALES, 0, i64::MAX, 1),
        rollup(loc_a, "2026-12-02", ACCOUNT_SALES, 0, 1, 1),
    ];
    assert_eq!(
        compute_income_statement(&IncomeStatementInput {
            from_date_utc: "2026-12-01",
            to_date_utc: "2026-12-10",
            location_id: Some(loc_a),
            rollup_rows: &overflow_pos,
            sale_cogs_allocations: &[],
            return_cogs_restocks: &[],
            mdr_settlements: &[],
        }),
        Err(OwnerReportError::AmountOverflow)
    );

    // Negative i128 -> i64 underflow below i64::MIN fails closed.
    let underflow_rollups = vec![rollup(
        loc_a,
        "2026-12-01",
        ACCOUNT_SALES_DISCOUNT,
        i64::MAX,
        0,
        1,
    )];
    let underflow_cogs = vec![sale_cogs(loc_a, "2026-12-01", 2, true, false)];
    assert_eq!(
        compute_income_statement(&IncomeStatementInput {
            from_date_utc: "2026-12-01",
            to_date_utc: "2026-12-10",
            location_id: Some(loc_a),
            rollup_rows: &underflow_rollups,
            sale_cogs_allocations: &underflow_cogs,
            return_cogs_restocks: &[],
            mdr_settlements: &[],
        }),
        Err(OwnerReportError::AmountOverflow)
    );

    // Negative input amount and nil location filter fail closed.
    let negative_rollup = vec![rollup(loc_a, "2026-12-01", ACCOUNT_SALES, -1, 0, 1)];
    assert_eq!(
        compute_income_statement(&IncomeStatementInput {
            from_date_utc: "2026-12-01",
            to_date_utc: "2026-12-10",
            location_id: Some(loc_a),
            rollup_rows: &negative_rollup,
            sale_cogs_allocations: &[],
            return_cogs_restocks: &[],
            mdr_settlements: &[],
        }),
        Err(OwnerReportError::NegativeAmount)
    );
    assert_eq!(
        compute_income_statement(&IncomeStatementInput {
            from_date_utc: "2026-12-01",
            to_date_utc: "2026-12-10",
            location_id: Some(LEGACY_UNSCOPED_LOCATION_ID),
            rollup_rows: &[],
            sale_cogs_allocations: &[],
            return_cogs_restocks: &[],
            mdr_settlements: &[],
        }),
        Err(OwnerReportError::InvalidLocationId)
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 3. Report 2: Trial Balance & exact >48h aged_clearing_alerts (RFC 12B-4 section 7.2 item 2)
// ---------------------------------------------------------------------------------------------

#[test]
fn trial_balance_verifies_balance_ascii_order_metadata_and_exact_48h_clearing_alerts(
) -> Result<(), OwnerReportError> {
    let loc_a = id(0x21);
    let loc_b = id(0x22);

    let rollups = vec![
        rollup(loc_a, "2026-12-10", ACCOUNT_SALES, 10_000, 310_000, 5),
        rollup(loc_a, "2026-12-10", ACCOUNT_CASH_DRAWER, 120_000, 20_000, 4),
        rollup(
            loc_a,
            "2026-12-12",
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            200_000,
            0,
            2,
        ),
        // After as_of_date_utc: must be ignored
        rollup(loc_a, "2026-12-15", ACCOUNT_CASH_DRAWER, 50_000, 0, 1),
        rollup(loc_a, "2026-12-15", ACCOUNT_SALES, 0, 50_000, 1),
        // Other branch: ignored when scoped to loc_a
        rollup(loc_b, "2026-12-11", ACCOUNT_CASH_DRAWER, 75_000, 0, 1),
        rollup(loc_b, "2026-12-11", ACCOUNT_SALES, 0, 75_000, 1),
    ];

    let sale_allocs = vec![
        sale_cogs(loc_a, "2026-12-10", 180_000, true, true),
        sale_cogs(loc_a, "2026-12-15", 90_000, true, true),
    ];
    let return_restocks = vec![return_cogs(loc_a, "2026-12-12", 15_000, true, false)];

    let clearing_items = vec![
        // 48h - 1us -> NOT aged
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "REF-48H-MINUS-1US",
            10_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS - 1),
        ),
        // Exact 48h (172_800_000_000 us) -> NOT aged (strictly > 48h)
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "REF-EXACT-48H",
            20_000,
            BASE_AS_OF_MICROS - HOURS_48_MICROS,
        ),
        // 48h + 1us -> AGED (CLEARING_DIGITAL_PAYMENT)
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "REF-48H-PLUS-1US",
            30_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS + 1),
        ),
        // 49h -> AGED (CLEARING_EDC_DEBIT)
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_EDC_DEBIT,
            "REF-EDC-DEBIT-49H",
            45_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS + 3_600_000_000),
        ),
        // 96h -> AGED (CLEARING_EDC_CREDIT)
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_EDC_CREDIT,
            "REF-EDC-CREDIT-96H",
            60_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS * 2),
        ),
        // Non-clearing account > 48h -> ignored
        clearing_item(
            loc_a,
            ACCOUNT_BANK_QRIS,
            "REF-NON-CLEARING",
            50_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS * 3),
        ),
        // Zero balance -> ignored
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "REF-ZERO-BALANCE",
            0,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS * 3),
        ),
        // Future occurred_at_us -> ignored
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "REF-FUTURE",
            15_000,
            BASE_AS_OF_MICROS + 1_000,
        ),
        // Other branch -> ignored when scoped to loc_a
        clearing_item(
            loc_b,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "REF-OTHER-BRANCH",
            99_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS * 2),
        ),
    ];

    let report = compute_trial_balance(&TrialBalanceInput {
        as_of_date_utc: "2026-12-14",
        as_of_micros: BASE_AS_OF_MICROS,
        location_id: Some(loc_a),
        rollup_rows: &rollups,
        sale_cogs_allocations: &sale_allocs,
        return_cogs_restocks: &return_restocks,
        unsettled_clearing_items: &clearing_items,
    })?;

    assert_eq!(report.as_of_date_utc, "2026-12-14");
    assert_eq!(report.location_id, Some(loc_a));
    assert_eq!(report.inventory_basis, TRIAL_BALANCE_INVENTORY_BASIS);
    assert_eq!(report.total_debit_minor, 330_000);
    assert_eq!(report.total_credit_minor, 330_000);
    assert_eq!(report.projected_merchandise_cogs_minor, 165_000);
    assert_eq!(report.needs_review_count, 1);

    let codes: Vec<&str> = report
        .accounts
        .iter()
        .map(|row| row.account_code.as_str())
        .collect();
    assert_eq!(
        codes,
        vec![
            ACCOUNT_CASH_DRAWER,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            ACCOUNT_SALES
        ]
    );
    let cash_row = report
        .accounts
        .first()
        .ok_or(OwnerReportError::InvalidDate)?;
    assert_eq!(cash_row.debit_minor, 120_000);
    assert_eq!(cash_row.credit_minor, 20_000);
    assert_eq!(cash_row.net_debit_minor, 100_000);
    assert_eq!(cash_row.net_credit_minor, 0);

    let sales_row = report
        .accounts
        .get(2)
        .ok_or(OwnerReportError::InvalidDate)?;
    assert_eq!(sales_row.net_debit_minor, 0);
    assert_eq!(sales_row.net_credit_minor, 300_000);

    // Exactly 3 aged alerts (> 48h) sorted canonically by account_code ASCII.
    assert_eq!(report.aged_clearing_alerts.len(), 3);
    let alert_refs: Vec<(&str, &str, i64, i64)> = report
        .aged_clearing_alerts
        .iter()
        .map(|a| {
            (
                a.account_code.as_str(),
                a.external_ref.as_str(),
                a.age_micros,
                a.age_hours,
            )
        })
        .collect();
    assert_eq!(
        alert_refs,
        vec![
            (
                ACCOUNT_CLEARING_DIGITAL_PAYMENT,
                "REF-48H-PLUS-1US",
                HOURS_48_MICROS + 1,
                48
            ),
            (
                ACCOUNT_CLEARING_EDC_CREDIT,
                "REF-EDC-CREDIT-96H",
                HOURS_48_MICROS * 2,
                96
            ),
            (
                ACCOUNT_CLEARING_EDC_DEBIT,
                "REF-EDC-DEBIT-49H",
                HOURS_48_MICROS + 3_600_000_000,
                49
            ),
        ]
    );

    // Determinism under reversed inputs.
    let mut rev_rollups = rollups.clone();
    rev_rollups.reverse();
    let mut rev_clearing = clearing_items.clone();
    rev_clearing.reverse();
    let reversed_report = compute_trial_balance(&TrialBalanceInput {
        as_of_date_utc: "2026-12-14",
        as_of_micros: BASE_AS_OF_MICROS,
        location_id: Some(loc_a),
        rollup_rows: &rev_rollups,
        sale_cogs_allocations: &sale_allocs,
        return_cogs_restocks: &return_restocks,
        unsettled_clearing_items: &rev_clearing,
    })?;
    assert_eq!(report, reversed_report);
    Ok(())
}

#[test]
fn trial_balance_enforces_256_account_limit_imbalance_and_overflow() -> Result<(), OwnerReportError>
{
    let loc = id(0x31);

    // Exactly 256 unique accounts (balanced) succeeds.
    let mut rows_256 = Vec::with_capacity(MAX_TRIAL_BALANCE_ACCOUNTS);
    for idx in 0..MAX_TRIAL_BALANCE_ACCOUNTS {
        let code = format!("ACC_{idx:03}");
        if idx < MAX_TRIAL_BALANCE_ACCOUNTS / 2 {
            rows_256.push(rollup(loc, "2026-12-14", &code, 1_000, 0, 1));
        } else {
            rows_256.push(rollup(loc, "2026-12-14", &code, 0, 1_000, 1));
        }
    }
    let ok_256 = compute_trial_balance(&TrialBalanceInput {
        as_of_date_utc: "2026-12-14",
        as_of_micros: BASE_AS_OF_MICROS,
        location_id: Some(loc),
        rollup_rows: &rows_256,
        sale_cogs_allocations: &[],
        return_cogs_restocks: &[],
        unsettled_clearing_items: &[],
    })?;
    assert_eq!(ok_256.accounts.len(), MAX_TRIAL_BALANCE_ACCOUNTS);
    assert_eq!(ok_256.total_debit_minor, 128_000);
    assert_eq!(ok_256.total_credit_minor, 128_000);

    // 257 unique accounts fails with TooManyAccounts.
    let mut rows_257 = rows_256;
    rows_257.push(rollup(loc, "2026-12-14", "ACC_256", 1_000, 0, 1));
    rows_257.push(rollup(loc, "2026-12-14", "ACC_255", 0, 1_000, 1));
    assert_eq!(
        compute_trial_balance(&TrialBalanceInput {
            as_of_date_utc: "2026-12-14",
            as_of_micros: BASE_AS_OF_MICROS,
            location_id: Some(loc),
            rollup_rows: &rows_257,
            sale_cogs_allocations: &[],
            return_cogs_restocks: &[],
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::TooManyAccounts)
    );

    // 1-minor debit/credit mismatch fails with LedgerImbalance.
    let imbalanced = vec![
        rollup(loc, "2026-12-14", ACCOUNT_CASH_DRAWER, 10_000, 0, 1),
        rollup(loc, "2026-12-14", ACCOUNT_SALES, 0, 9_999, 1),
    ];
    assert_eq!(
        compute_trial_balance(&TrialBalanceInput {
            as_of_date_utc: "2026-12-14",
            as_of_micros: BASE_AS_OF_MICROS,
            location_id: Some(loc),
            rollup_rows: &imbalanced,
            sale_cogs_allocations: &[],
            return_cogs_restocks: &[],
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::LedgerImbalance)
    );

    // Overflow in i128 -> i64 totals fails with AmountOverflow.
    let overflow_rows = vec![
        rollup(loc, "2026-12-13", ACCOUNT_CASH_DRAWER, i64::MAX, 0, 1),
        rollup(loc, "2026-12-14", ACCOUNT_CASH_DRAWER, 1, 0, 1),
        rollup(loc, "2026-12-13", ACCOUNT_SALES, 0, i64::MAX, 1),
        rollup(loc, "2026-12-14", ACCOUNT_SALES, 0, 1, 1),
    ];
    assert_eq!(
        compute_trial_balance(&TrialBalanceInput {
            as_of_date_utc: "2026-12-14",
            as_of_micros: BASE_AS_OF_MICROS,
            location_id: Some(loc),
            rollup_rows: &overflow_rows,
            sale_cogs_allocations: &[],
            return_cogs_restocks: &[],
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::AmountOverflow)
    );

    // Negative as_of_micros fails with InvalidDate.
    assert_eq!(
        compute_trial_balance(&TrialBalanceInput {
            as_of_date_utc: "2026-12-14",
            as_of_micros: -1,
            location_id: Some(loc),
            rollup_rows: &[],
            sale_cogs_allocations: &[],
            return_cogs_restocks: &[],
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::InvalidDate)
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 4. R2 Zero-HPP Isolation Guard (ADR-0170 R2, SAD section 8.2)
// ---------------------------------------------------------------------------------------------

#[test]
fn r2_zero_hpp_client_crates_contain_zero_owner_report_references() -> std::io::Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = manifest_dir
        .parent()
        .ok_or_else(|| std::io::Error::other("missing crates parent directory"))?;

    let protected_crates = [
        "atago-client-engine",
        "atago-ffi",
        "atago-agent",
        "atago-wasm",
    ];
    let mut total_scanned: usize = 0;

    for crate_name in protected_crates {
        let src_dir = crates_dir.join(crate_name).join("src");
        assert!(
            src_dir.is_dir(),
            "R2 guard expected source directory to exist: {}",
            src_dir.display()
        );
        let mut files = Vec::new();
        collect_rs_files_sorted(&src_dir, &mut files)?;
        assert!(
            !files.is_empty(),
            "R2 guard expected non-empty Rust sources in {}",
            src_dir.display()
        );
        for file_path in files {
            total_scanned += 1;
            let content = fs::read_to_string(&file_path)?;
            assert!(
                !content.contains("owner_report"),
                "R2 Zero-HPP isolation violation: forbidden `owner_report` reference in {}",
                file_path.display()
            );
        }
    }

    assert!(total_scanned >= 4);
    Ok(())
}
