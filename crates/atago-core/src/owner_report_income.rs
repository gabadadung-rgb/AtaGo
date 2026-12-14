//! Pure computation engine for Owner Report 1: Income Statement (Laba Rugi)
//! (RFC 12B-4 section 7.2 item 1; ADR-0170 D6, D8).

use std::collections::BTreeMap;

use crate::ar_credit_common::{ACCOUNT_BAD_DEBT_EXPENSE, ACCOUNT_OTHER_INCOME};
use crate::constants::UUID_LEN;
use crate::digital_payment_common::{ClearingChannel, ACCOUNT_PAYMENT_GATEWAY_FEE};
use crate::owner_report_common::{
    add_rollup_to_map, checked_add_i128, checked_inc_review, checked_sub_i128,
    compute_merchandise_cogs, i128_to_i64, location_matches, net_credit, net_debit,
    validate_location_scope, validate_rollup_row, AccountRollupInput, AccountTotals128, IsoDate,
    OwnerReportError, ReportDateRange, ReturnCogsRestockInput, SaleCogsAllocationInput,
    ACCOUNT_PPOB_BILLER_COST, ACCOUNT_PPOB_SALES,
};
use crate::sale_journal_match::{
    ACCOUNT_CONTAINER_SALES, ACCOUNT_ROUNDING_GAIN, ACCOUNT_ROUNDING_LOSS, ACCOUNT_SALES,
    ACCOUNT_SALES_DISCOUNT,
};
use crate::sales_return_journal_match::ACCOUNT_SALES_RETURN;
use crate::shift_cash_common::{ACCOUNT_CASH_OVER_SHORT, ACCOUNT_OPERATING_EXPENSE};
use crate::stock_journal_match::ACCOUNT_INVENTORY_ADJUSTMENT;

/// Optional settlement row from `atago.digital_payment_settlements` for per-channel MDR breakdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdrSettlementInput {
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub clearing_channel: ClearingChannel,
    pub mdr_fee_minor: i64,
    pub needs_review: bool,
}

/// Pure inputs for Report 1 (Income Statement).
#[derive(Debug, Clone)]
pub struct IncomeStatementInput<'a> {
    pub from_date_utc: &'a str,
    pub to_date_utc: &'a str,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub rollup_rows: &'a [AccountRollupInput],
    pub sale_cogs_allocations: &'a [SaleCogsAllocationInput],
    pub return_cogs_restocks: &'a [ReturnCogsRestockInput],
    pub mdr_settlements: &'a [MdrSettlementInput],
}

/// Aggregated MDR gateway fee for one payment channel, sorted by ASCII `clearing_channel.as_code()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MdrChannelBreakdown {
    pub clearing_channel: ClearingChannel,
    pub mdr_fee_minor: i64,
    pub settlement_count: u64,
}

/// Computed Owner Report 1: Income Statement (RFC 12B-4 §7.2 item 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomeStatementReport {
    pub from_date_utc: String,
    pub to_date_utc: String,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub gross_sales_minor: i64,
    pub sales_deductions_minor: i64,
    pub net_merchandise_revenue_minor: i64,
    pub net_ppob_revenue_minor: i64,
    pub other_operating_income_minor: i64,
    pub total_net_revenue_minor: i64,
    pub merchandise_cogs_minor: i64,
    pub ppob_biller_cost_minor: i64,
    pub gross_profit_minor: i64,
    pub mdr_gateway_fee_minor: i64,
    pub mdr_by_channel: Vec<MdrChannelBreakdown>,
    pub operating_expenses_minor: i64,
    pub net_profit_minor: i64,
    pub needs_review_count: u64,
}

struct RevenueParts128 {
    gross_sales: i128,
    sales_deductions: i128,
    net_merchandise_revenue: i128,
    net_ppob_revenue: i128,
    other_operating_income: i128,
    total_net_revenue: i128,
}

fn aggregate_rollups_in_range(
    range: ReportDateRange,
    scope: Option<[u8; UUID_LEN]>,
    rows: &[AccountRollupInput],
) -> Result<BTreeMap<String, AccountTotals128>, OwnerReportError> {
    let mut totals = BTreeMap::new();
    for row in rows {
        let date = validate_rollup_row(row)?;
        if range.contains(date) && location_matches(scope, row.location_id) {
            add_rollup_to_map(&mut totals, row, None)?;
        }
    }
    Ok(totals)
}

fn aggregate_mdr_by_channel(
    range: ReportDateRange,
    scope: Option<[u8; UUID_LEN]>,
    rows: &[MdrSettlementInput],
) -> Result<(Vec<MdrChannelBreakdown>, u64), OwnerReportError> {
    let mut by_code: BTreeMap<&'static str, (ClearingChannel, i128, u64)> = BTreeMap::new();
    let mut review_count: u64 = 0;
    for row in rows {
        if row.mdr_fee_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        let date = IsoDate::parse(&row.business_date_utc)?;
        if !range.contains(date) || !location_matches(scope, row.location_id) {
            continue;
        }
        review_count = checked_inc_review(review_count, row.needs_review)?;
        let key = row.clearing_channel.as_code();
        if let Some((_, sum, count)) = by_code.get_mut(key) {
            *sum = checked_add_i128(*sum, i128::from(row.mdr_fee_minor))?;
            *count = count
                .checked_add(1)
                .ok_or(OwnerReportError::AmountOverflow)?;
        } else {
            by_code.insert(
                key,
                (row.clearing_channel, i128::from(row.mdr_fee_minor), 1),
            );
        }
    }
    let mut breakdown = Vec::with_capacity(by_code.len());
    for (_, (clearing_channel, sum, settlement_count)) in by_code {
        breakdown.push(MdrChannelBreakdown {
            clearing_channel,
            mdr_fee_minor: i128_to_i64(sum)?,
            settlement_count,
        });
    }
    Ok((breakdown, review_count))
}

fn compute_revenue_parts(
    totals: &BTreeMap<String, AccountTotals128>,
) -> Result<RevenueParts128, OwnerReportError> {
    let gross_sales = checked_add_i128(
        net_credit(totals, ACCOUNT_SALES)?,
        net_credit(totals, ACCOUNT_CONTAINER_SALES)?,
    )?;
    let sales_deductions = checked_add_i128(
        net_debit(totals, ACCOUNT_SALES_DISCOUNT)?,
        net_debit(totals, ACCOUNT_SALES_RETURN)?,
    )?;
    let net_merchandise_revenue = checked_sub_i128(gross_sales, sales_deductions)?;
    let net_ppob_revenue = net_credit(totals, ACCOUNT_PPOB_SALES)?;
    let other_with_gain = checked_add_i128(
        net_credit(totals, ACCOUNT_OTHER_INCOME)?,
        net_credit(totals, ACCOUNT_ROUNDING_GAIN)?,
    )?;
    let other_operating_income =
        checked_sub_i128(other_with_gain, net_debit(totals, ACCOUNT_ROUNDING_LOSS)?)?;
    let merch_and_ppob = checked_add_i128(net_merchandise_revenue, net_ppob_revenue)?;
    let total_net_revenue = checked_add_i128(merch_and_ppob, other_operating_income)?;
    Ok(RevenueParts128 {
        gross_sales,
        sales_deductions,
        net_merchandise_revenue,
        net_ppob_revenue,
        other_operating_income,
        total_net_revenue,
    })
}

fn compute_operating_expenses(
    totals: &BTreeMap<String, AccountTotals128>,
) -> Result<(i128, i128), OwnerReportError> {
    let mdr_fee = net_debit(totals, ACCOUNT_PAYMENT_GATEWAY_FEE)?;
    let mut opex = checked_add_i128(net_debit(totals, ACCOUNT_OPERATING_EXPENSE)?, mdr_fee)?;
    opex = checked_add_i128(opex, net_debit(totals, ACCOUNT_BAD_DEBT_EXPENSE)?)?;
    opex = checked_add_i128(opex, net_debit(totals, ACCOUNT_CASH_OVER_SHORT)?)?;
    opex = checked_add_i128(opex, net_debit(totals, ACCOUNT_INVENTORY_ADJUSTMENT)?)?;
    Ok((mdr_fee, opex))
}

/// Computes Report 1 (Income Statement) purely from validated rollup, COGS, and MDR slices.
pub fn compute_income_statement(
    input: &IncomeStatementInput<'_>,
) -> Result<IncomeStatementReport, OwnerReportError> {
    let range = ReportDateRange::parse(input.from_date_utc, input.to_date_utc)?;
    let scope = validate_location_scope(input.location_id)?;
    let totals = aggregate_rollups_in_range(range, scope, input.rollup_rows)?;
    let revenue = compute_revenue_parts(&totals)?;
    let (merchandise_cogs, cogs_reviews) = compute_merchandise_cogs(
        scope,
        |date| range.contains(date),
        input.sale_cogs_allocations,
        input.return_cogs_restocks,
    )?;
    let ppob_biller_cost = net_debit(&totals, ACCOUNT_PPOB_BILLER_COST)?;
    let gross_profit = checked_sub_i128(
        checked_sub_i128(revenue.total_net_revenue, merchandise_cogs)?,
        ppob_biller_cost,
    )?;
    let (mdr_fee, operating_expenses) = compute_operating_expenses(&totals)?;
    let net_profit = checked_sub_i128(gross_profit, operating_expenses)?;
    let (mdr_by_channel, mdr_reviews) =
        aggregate_mdr_by_channel(range, scope, input.mdr_settlements)?;
    let needs_review_count = cogs_reviews
        .checked_add(mdr_reviews)
        .ok_or(OwnerReportError::AmountOverflow)?;

    Ok(IncomeStatementReport {
        from_date_utc: input.from_date_utc.to_owned(),
        to_date_utc: input.to_date_utc.to_owned(),
        location_id: scope,
        gross_sales_minor: i128_to_i64(revenue.gross_sales)?,
        sales_deductions_minor: i128_to_i64(revenue.sales_deductions)?,
        net_merchandise_revenue_minor: i128_to_i64(revenue.net_merchandise_revenue)?,
        net_ppob_revenue_minor: i128_to_i64(revenue.net_ppob_revenue)?,
        other_operating_income_minor: i128_to_i64(revenue.other_operating_income)?,
        total_net_revenue_minor: i128_to_i64(revenue.total_net_revenue)?,
        merchandise_cogs_minor: i128_to_i64(merchandise_cogs)?,
        ppob_biller_cost_minor: i128_to_i64(ppob_biller_cost)?,
        gross_profit_minor: i128_to_i64(gross_profit)?,
        mdr_gateway_fee_minor: i128_to_i64(mdr_fee)?,
        mdr_by_channel,
        operating_expenses_minor: i128_to_i64(operating_expenses)?,
        net_profit_minor: i128_to_i64(net_profit)?,
        needs_review_count,
    })
}
