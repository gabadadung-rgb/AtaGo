//! Bounded source-row loader for Owner Report 2, Trial Balance / Neraca Saldo (E-245, E-246,
//! E-248, E-260, E-261).
//!
//! Runs inside a verified `atago_owner_reader` read transaction. All source queries share a single
//! `RowBudget` ceiling so large inputs are rejected fail-closed with `REPORT_SOURCE_TOO_LARGE`.

use atago_core::constants::UUID_LEN;
use atago_core::owner_report_common::{
    validate_location_scope, AccountRollupInput, IsoDate, OwnerReportError, ReturnCogsRestockInput,
    SaleCogsAllocationInput,
};
use atago_core::owner_report_trial_balance::UnsettledClearingInput;

use crate::api_error::ServerError;
use crate::owner_report_clearing::{
    load_unsettled_clearing_items, parse_leg_active_status, UTC_DAY_EXPR_SQL,
};
use crate::owner_report_session::{
    col, hex_uuid, run_budgeted_query, uuid_column, RowBudget, VerifiedOwnerReadTx,
    MAX_REPORT_SOURCE_ROWS,
};

/// Owned source rows for one Trial Balance report, ready to borrow into `TrialBalanceInput`.
#[derive(Debug, Clone, Default)]
pub struct TrialBalanceSources {
    pub rollup_rows: Vec<AccountRollupInput>,
    pub sale_cogs_allocations: Vec<SaleCogsAllocationInput>,
    pub return_cogs_restocks: Vec<ReturnCogsRestockInput>,
    pub unsettled_clearing_items: Vec<UnsettledClearingInput>,
}

fn load_cumulative_rollups(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    as_of_date_utc: &str,
    scope: &Option<String>,
) -> Result<Vec<AccountRollupInput>, ServerError> {
    let sql = "SELECT uuid_send(location_id), to_char(business_date_utc, 'YYYY-MM-DD'), \
                      account_code, debit_minor, credit_minor, entry_count \
               FROM atago.daily_account_rollups \
               WHERE business_date_utc <= $1::text::date \
                 AND ($2::text IS NULL OR location_id = $2::text::uuid) \
               ORDER BY business_date_utc, location_id, account_code \
               LIMIT $3";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[&as_of_date_utc, scope, &limit])?;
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

fn load_cumulative_sale_cogs(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    as_of_date_utc: &str,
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
                     <= $1::text::date \
                 AND ($2::text IS NULL OR ssa.location_id = $2::text::uuid) \
               ORDER BY ssa.sale_event_id, ssa.line_no, ssa.item_id, ssa.batch_code, ssa.expiry_date \
               LIMIT $3";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[&as_of_date_utc, scope, &limit])?;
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

fn load_cumulative_return_cogs(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    as_of_date_utc: &str,
    scope: &Option<String>,
) -> Result<Vec<ReturnCogsRestockInput>, ServerError> {
    let sql = format!(
        "SELECT uuid_send(location_id), to_char({UTC_DAY_EXPR_SQL}, 'YYYY-MM-DD'), \
                cost_minor, restocked, needs_review \
         FROM atago.sales_return_line_costs \
         WHERE {UTC_DAY_EXPR_SQL} <= $1::text::date \
           AND ($2::text IS NULL OR location_id = $2::text::uuid) \
         ORDER BY return_event_id, return_line_no \
         LIMIT $3"
    );
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, &sql, &[&as_of_date_utc, scope, &limit])?;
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

/// Loads all Trial Balance source slices under `MAX_REPORT_SOURCE_ROWS`.
pub fn load_trial_balance_sources(
    tx: &mut VerifiedOwnerReadTx<'_>,
    as_of_date_utc: &str,
    as_of_micros: i64,
    location_id: Option<[u8; UUID_LEN]>,
) -> Result<TrialBalanceSources, ServerError> {
    load_trial_balance_sources_with_limit(
        tx,
        as_of_date_utc,
        as_of_micros,
        location_id,
        MAX_REPORT_SOURCE_ROWS,
    )
}

/// Same as [`load_trial_balance_sources`] with an explicit row ceiling (for rejection tests).
pub fn load_trial_balance_sources_with_limit(
    tx: &mut VerifiedOwnerReadTx<'_>,
    as_of_date_utc: &str,
    as_of_micros: i64,
    location_id: Option<[u8; UUID_LEN]>,
    max_rows: usize,
) -> Result<TrialBalanceSources, ServerError> {
    IsoDate::parse(as_of_date_utc).map_err(ServerError::OwnerReportRejected)?;
    validate_location_scope(location_id).map_err(ServerError::OwnerReportRejected)?;
    if as_of_micros < 0 {
        return Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidDate,
        ));
    }
    let scope = location_id.as_ref().map(hex_uuid);
    let mut budget = RowBudget::new(max_rows);
    Ok(TrialBalanceSources {
        rollup_rows: load_cumulative_rollups(tx, &mut budget, as_of_date_utc, &scope)?,
        sale_cogs_allocations: load_cumulative_sale_cogs(tx, &mut budget, as_of_date_utc, &scope)?,
        return_cogs_restocks: load_cumulative_return_cogs(tx, &mut budget, as_of_date_utc, &scope)?,
        unsettled_clearing_items: load_unsettled_clearing_items(
            tx,
            &mut budget,
            as_of_micros,
            &scope,
        )?,
    })
}
