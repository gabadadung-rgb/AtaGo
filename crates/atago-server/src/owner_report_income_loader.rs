//! Bounded source-row loader for Owner Report 1, Income Statement / Laba Rugi (E-245, E-246,
//! E-260, E-261).
//!
//! Runs inside a verified `atago_owner_reader` read transaction. Tenant isolation comes from
//! row-level security; the total number of source rows across all four queries is capped and a
//! larger input is rejected fail-closed, never truncated.

use atago_core::ar_credit_common::{ACCOUNT_BAD_DEBT_EXPENSE, ACCOUNT_OTHER_INCOME};
use atago_core::constants::UUID_LEN;
use atago_core::digital_payment_common::{ClearingChannel, ACCOUNT_PAYMENT_GATEWAY_FEE};
use atago_core::owner_report_common::{
    validate_location_scope, AccountRollupInput, ReportDateRange, ReturnCogsRestockInput,
    SaleCogsAllocationInput, ACCOUNT_PPOB_BILLER_COST, ACCOUNT_PPOB_SALES,
};
use atago_core::owner_report_income::MdrSettlementInput;
use atago_core::sale_journal_match::{
    ACCOUNT_CONTAINER_SALES, ACCOUNT_ROUNDING_GAIN, ACCOUNT_ROUNDING_LOSS, ACCOUNT_SALES,
    ACCOUNT_SALES_DISCOUNT,
};
use atago_core::sales_return_journal_match::ACCOUNT_SALES_RETURN;
use atago_core::shift_cash_common::{ACCOUNT_CASH_OVER_SHORT, ACCOUNT_OPERATING_EXPENSE};
use atago_core::stock_journal_match::ACCOUNT_INVENTORY_ADJUSTMENT;

use crate::api_error::ServerError;
use crate::owner_report_clearing::{parse_leg_active_status, UTC_DAY_EXPR_SQL};
use crate::owner_report_session::{
    col, hex_uuid, run_budgeted_query, uuid_column, RowBudget, VerifiedOwnerReadTx,
    MAX_REPORT_SOURCE_ROWS,
};

const INCOME_STATEMENT_ACCOUNTS: [&str; 14] = [
    ACCOUNT_SALES,
    ACCOUNT_CONTAINER_SALES,
    ACCOUNT_SALES_DISCOUNT,
    ACCOUNT_SALES_RETURN,
    ACCOUNT_ROUNDING_GAIN,
    ACCOUNT_ROUNDING_LOSS,
    ACCOUNT_PPOB_SALES,
    ACCOUNT_OTHER_INCOME,
    ACCOUNT_PPOB_BILLER_COST,
    ACCOUNT_PAYMENT_GATEWAY_FEE,
    ACCOUNT_OPERATING_EXPENSE,
    ACCOUNT_INVENTORY_ADJUSTMENT,
    ACCOUNT_CASH_OVER_SHORT,
    ACCOUNT_BAD_DEBT_EXPENSE,
];

/// Owned source rows for one Income Statement report, ready to borrow into `IncomeStatementInput`.
#[derive(Debug, Clone, Default)]
pub struct IncomeStatementSources {
    pub rollup_rows: Vec<AccountRollupInput>,
    pub sale_cogs_allocations: Vec<SaleCogsAllocationInput>,
    pub return_cogs_restocks: Vec<ReturnCogsRestockInput>,
    pub mdr_settlements: Vec<MdrSettlementInput>,
    pub ppob_needs_review_count: u64,
}

fn load_income_rollups(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    from: &str,
    to: &str,
    scope: &Option<String>,
) -> Result<Vec<AccountRollupInput>, ServerError> {
    let accounts: &[&str] = &INCOME_STATEMENT_ACCOUNTS;
    let sql = "SELECT uuid_send(location_id), to_char(business_date_utc, 'YYYY-MM-DD'), \
                      account_code, debit_minor, credit_minor, entry_count \
               FROM atago.daily_account_rollups \
               WHERE business_date_utc BETWEEN $1::text::date AND $2::text::date \
                 AND account_code = ANY($3::text[]) \
                 AND ($4::text IS NULL OR location_id = $4::text::uuid) \
               ORDER BY business_date_utc, location_id, account_code \
               LIMIT $5";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[&from, &to, &accounts, scope, &limit])?;
    rows.iter()
        .map(|r| {
            Ok(AccountRollupInput {
                location_id: uuid_column(r, 0)?,
                business_date_utc: col(r, 1)?,
                account_code: col(r, 2)?,
                debit_minor: col(r, 3)?,
                credit_minor: col(r, 4)?,
                entry_count: col(r, 5)?,
            })
        })
        .collect()
}

fn load_sale_cogs_allocations(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    from: &str,
    to: &str,
    scope: &Option<String>,
) -> Result<Vec<SaleCogsAllocationInput>, ServerError> {
    let sql = "SELECT uuid_send(ssa.location_id), \
                      to_char((DATE '1970-01-01' + (spl.occurred_at_us / 86400000000)::int), 'YYYY-MM-DD'), \
                      ssa.cost_minor, spl.status, ssa.needs_review \
               FROM atago.sale_stock_allocations ssa \
               JOIN ( \
                   SELECT DISTINCT ON (sale_event_id) sale_event_id, occurred_at_us, status \
                   FROM atago.sale_payment_legs \
                   ORDER BY sale_event_id, leg_no ASC \
               ) spl ON spl.sale_event_id = ssa.sale_event_id \
               WHERE (DATE '1970-01-01' + (spl.occurred_at_us / 86400000000)::int) \
                     BETWEEN $1::text::date AND $2::text::date \
                 AND ($3::text IS NULL OR ssa.location_id = $3::text::uuid) \
               ORDER BY ssa.sale_event_id, ssa.line_no, ssa.item_id, ssa.batch_code, ssa.expiry_date \
               LIMIT $4";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[&from, &to, scope, &limit])?;
    rows.iter()
        .map(|r| {
            let status_raw: String = col(r, 3)?;
            Ok(SaleCogsAllocationInput {
                location_id: uuid_column(r, 0)?,
                business_date_utc: col(r, 1)?,
                cost_minor: col(r, 2)?,
                is_active: parse_leg_active_status(&status_raw)?,
                needs_review: col(r, 4)?,
            })
        })
        .collect()
}

fn load_return_cogs_restocks(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    from: &str,
    to: &str,
    scope: &Option<String>,
) -> Result<Vec<ReturnCogsRestockInput>, ServerError> {
    let sql = format!(
        "SELECT uuid_send(location_id), to_char({UTC_DAY_EXPR_SQL}, 'YYYY-MM-DD'), \
                cost_minor, restocked, needs_review \
         FROM atago.sales_return_line_costs \
         WHERE {UTC_DAY_EXPR_SQL} BETWEEN $1::text::date AND $2::text::date \
           AND ($3::text IS NULL OR location_id = $3::text::uuid) \
         ORDER BY return_event_id, return_line_no \
         LIMIT $4"
    );
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, &sql, &[&from, &to, scope, &limit])?;
    rows.iter()
        .map(|r| {
            Ok(ReturnCogsRestockInput {
                location_id: uuid_column(r, 0)?,
                business_date_utc: col(r, 1)?,
                cost_minor: col(r, 2)?,
                restocked: col(r, 3)?,
                needs_review: col(r, 4)?,
            })
        })
        .collect()
}

fn load_mdr_settlements(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    from: &str,
    to: &str,
    scope: &Option<String>,
) -> Result<Vec<MdrSettlementInput>, ServerError> {
    let sql = format!(
        "SELECT uuid_send(location_id), to_char({UTC_DAY_EXPR_SQL}, 'YYYY-MM-DD'), \
                clearing_channel, mdr_fee_minor, needs_review \
         FROM atago.digital_payment_settlements \
         WHERE {UTC_DAY_EXPR_SQL} BETWEEN $1::text::date AND $2::text::date \
           AND ($3::text IS NULL OR location_id = $3::text::uuid) \
         ORDER BY occurred_at_us, event_id \
         LIMIT $4"
    );
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, &sql, &[&from, &to, scope, &limit])?;
    rows.iter()
        .map(|r| {
            let channel_raw: String = col(r, 2)?;
            let clearing_channel = ClearingChannel::parse_code(&channel_raw)
                .map_err(|_| ServerError::InvalidDatabaseValue)?;
            Ok(MdrSettlementInput {
                location_id: uuid_column(r, 0)?,
                business_date_utc: col(r, 1)?,
                clearing_channel,
                mdr_fee_minor: col(r, 3)?,
                needs_review: col(r, 4)?,
            })
        })
        .collect()
}

fn load_ppob_needs_review_count(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    from: &str,
    to: &str,
    scope: &Option<String>,
) -> Result<u64, ServerError> {
    let sql = format!(
        "SELECT 1 \
         FROM atago.ppob_transactions \
         WHERE {UTC_DAY_EXPR_SQL} BETWEEN $1::text::date AND $2::text::date \
           AND ($3::text IS NULL OR location_id = $3::text::uuid) \
           AND needs_review \
         ORDER BY occurred_at_us, event_id \
         LIMIT $4"
    );
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, &sql, &[&from, &to, scope, &limit])?;
    u64::try_from(rows.len()).map_err(|_| ServerError::InternalServerError)
}

/// Loads the source slices of Report 1 under `MAX_REPORT_SOURCE_ROWS`.
pub fn load_income_sources(
    tx: &mut VerifiedOwnerReadTx<'_>,
    from_date_utc: &str,
    to_date_utc: &str,
    location_id: Option<[u8; UUID_LEN]>,
) -> Result<IncomeStatementSources, ServerError> {
    load_income_sources_with_limit(
        tx,
        from_date_utc,
        to_date_utc,
        location_id,
        MAX_REPORT_SOURCE_ROWS,
    )
}

/// Same as [`load_income_sources`] with an explicit row ceiling (for rejection tests).
pub fn load_income_sources_with_limit(
    tx: &mut VerifiedOwnerReadTx<'_>,
    from_date_utc: &str,
    to_date_utc: &str,
    location_id: Option<[u8; UUID_LEN]>,
    max_rows: usize,
) -> Result<IncomeStatementSources, ServerError> {
    ReportDateRange::parse(from_date_utc, to_date_utc).map_err(ServerError::OwnerReportRejected)?;
    validate_location_scope(location_id).map_err(ServerError::OwnerReportRejected)?;
    let scope = location_id.as_ref().map(hex_uuid);
    let mut budget = RowBudget::new(max_rows);
    Ok(IncomeStatementSources {
        rollup_rows: load_income_rollups(tx, &mut budget, from_date_utc, to_date_utc, &scope)?,
        sale_cogs_allocations: load_sale_cogs_allocations(
            tx,
            &mut budget,
            from_date_utc,
            to_date_utc,
            &scope,
        )?,
        return_cogs_restocks: load_return_cogs_restocks(
            tx,
            &mut budget,
            from_date_utc,
            to_date_utc,
            &scope,
        )?,
        mdr_settlements: load_mdr_settlements(tx, &mut budget, from_date_utc, to_date_utc, &scope)?,
        ppob_needs_review_count: load_ppob_needs_review_count(
            tx,
            &mut budget,
            from_date_utc,
            to_date_utc,
            &scope,
        )?,
    })
}
