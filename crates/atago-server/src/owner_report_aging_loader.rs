//! Bounded source-row loader for Owner Report 3, AR/AP Aging (E-249, E-260).
//!
//! Runs inside a verified `atago_owner_reader` read transaction. Tenant isolation comes from
//! row-level security; the total number of source rows per report is capped and a larger input
//! is rejected, never truncated.

use atago_core::ar_credit_common::{ACCOUNT_AP_CONSIGNMENT, ACCOUNT_AP_SUPPLIER};
use atago_core::constants::UUID_LEN;
use atago_core::owner_report_aging::{
    ApLiabilityKind, ArInvoiceStatus, ArOpenInvoiceInput, CustomerAdvanceBalanceInput,
    SupplierApSettlementInput,
};
use atago_core::owner_report_common::{AccountRollupInput, IsoDate};
use atago_core::sale_journal_match::ACCOUNT_AR_RECEIVABLE;

use crate::api_error::ServerError;
use crate::owner_report_session::{
    col, hex_uuid, run_budgeted_query, uuid_column, RowBudget, VerifiedOwnerReadTx,
    MAX_REPORT_SOURCE_ROWS,
};

/// SQL expression: UTC calendar day of a microsecond timestamp, by integer day arithmetic only.
const UTC_DAY_SQL: &str = "(DATE '1970-01-01' + (occurred_at_us / 86400000000)::int)";

/// Owned source rows for one Aging report, ready to borrow into `ArApAgingInput`.
#[derive(Debug, Clone, Default)]
pub struct AgingSources {
    pub open_invoices: Vec<ArOpenInvoiceInput>,
    pub customer_advance_balances: Vec<CustomerAdvanceBalanceInput>,
    pub supplier_ap_settlements: Vec<SupplierApSettlementInput>,
    pub rollup_rows: Vec<AccountRollupInput>,
}

fn parse_invoice_status(raw: &str) -> Result<ArInvoiceStatus, ServerError> {
    match raw {
        "OPEN" => Ok(ArInvoiceStatus::Open),
        "PARTIAL" => Ok(ArInvoiceStatus::Partial),
        "PAID" => Ok(ArInvoiceStatus::Paid),
        "REVERSED" => Ok(ArInvoiceStatus::Reversed),
        _ => Err(ServerError::InvalidDatabaseValue),
    }
}

fn parse_liability_kind(raw: &str) -> Result<ApLiabilityKind, ServerError> {
    match raw {
        ACCOUNT_AP_SUPPLIER => Ok(ApLiabilityKind::ApSupplier),
        ACCOUNT_AP_CONSIGNMENT => Ok(ApLiabilityKind::ApConsignment),
        _ => Err(ServerError::InvalidDatabaseValue),
    }
}

/// Open or review-flagged invoices; the issue date stands in for the due date (no due column).
fn load_invoices(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    scope: &Option<String>,
) -> Result<Vec<ArOpenInvoiceInput>, ServerError> {
    let sql = format!(
        "SELECT uuid_send(sale_event_id), uuid_send(customer_id), uuid_send(location_id), \
         to_char({UTC_DAY_SQL}, 'YYYY-MM-DD'), original_minor, remaining_minor, status, needs_review \
         FROM atago.ar_open_invoices \
         WHERE (status IN ('OPEN', 'PARTIAL') OR needs_review) \
           AND ($1::text IS NULL OR location_id = $1::text::uuid) \
         ORDER BY sale_event_id LIMIT $2"
    );
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, &sql, &[scope, &limit])?;
    rows.iter()
        .map(|r| {
            let status: String = col(r, 6)?;
            Ok(ArOpenInvoiceInput {
                sale_event_id: uuid_column(r, 0)?,
                customer_id: uuid_column(r, 1)?,
                location_id: uuid_column(r, 2)?,
                due_or_issue_date_utc: col(r, 3)?,
                original_minor: col(r, 4)?,
                remaining_minor: col(r, 5)?,
                status: parse_invoice_status(&status)?,
                needs_review: col(r, 7)?,
            })
        })
        .collect()
}

/// Advance balances carry no branch column, so `location_id` is always `None`.
fn load_advances(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
) -> Result<Vec<CustomerAdvanceBalanceInput>, ServerError> {
    let sql = "SELECT uuid_send(customer_id), balance_minor, needs_review \
               FROM atago.customer_advance_balances ORDER BY customer_id LIMIT $1";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[&limit])?;
    rows.iter()
        .map(|r| {
            Ok(CustomerAdvanceBalanceInput {
                customer_id: uuid_column(r, 0)?,
                location_id: None,
                balance_minor: col(r, 1)?,
                needs_review: col(r, 2)?,
            })
        })
        .collect()
}

fn load_settlements(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    as_of: &str,
    scope: &Option<String>,
) -> Result<Vec<SupplierApSettlementInput>, ServerError> {
    let sql = format!(
        "SELECT uuid_send(event_id), uuid_send(supplier_id), uuid_send(location_id), \
         to_char({UTC_DAY_SQL}, 'YYYY-MM-DD'), liability_type, amount_minor \
         FROM atago.supplier_ap_settlements \
         WHERE {UTC_DAY_SQL} <= $1::text::date \
           AND ($2::text IS NULL OR location_id = $2::text::uuid) \
         ORDER BY event_id LIMIT $3"
    );
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, &sql, &[&as_of, scope, &limit])?;
    rows.iter()
        .map(|r| {
            let kind: String = col(r, 4)?;
            Ok(SupplierApSettlementInput {
                event_id: uuid_column(r, 0)?,
                supplier_id: uuid_column(r, 1)?,
                location_id: uuid_column(r, 2)?,
                business_date_utc: col(r, 3)?,
                liability_kind: parse_liability_kind(&kind)?,
                amount_minor: col(r, 5)?,
                needs_review: false,
            })
        })
        .collect()
}

fn load_rollups(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    as_of: &str,
    scope: &Option<String>,
) -> Result<Vec<AccountRollupInput>, ServerError> {
    let sql = "SELECT uuid_send(location_id), to_char(business_date_utc, 'YYYY-MM-DD'), \
               account_code, debit_minor, credit_minor, entry_count \
               FROM atago.daily_account_rollups \
               WHERE business_date_utc <= $1::text::date \
                 AND account_code IN ($2, $3, $4) \
                 AND ($5::text IS NULL OR location_id = $5::text::uuid) \
               ORDER BY business_date_utc, location_id, account_code LIMIT $6";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(
        tx,
        budget,
        sql,
        &[
            &as_of,
            &ACCOUNT_AR_RECEIVABLE,
            &ACCOUNT_AP_SUPPLIER,
            &ACCOUNT_AP_CONSIGNMENT,
            scope,
            &limit,
        ],
    )?;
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

/// Loads the four source slices of Report 3 under the approved per-report row ceiling.
pub fn load_aging_sources(
    tx: &mut VerifiedOwnerReadTx<'_>,
    as_of_date_utc: &str,
    location_id: Option<[u8; UUID_LEN]>,
) -> Result<AgingSources, ServerError> {
    load_aging_sources_with_limit(tx, as_of_date_utc, location_id, MAX_REPORT_SOURCE_ROWS)
}

/// Same as [`load_aging_sources`] with an explicit ceiling (lets tests prove the rejection path).
pub fn load_aging_sources_with_limit(
    tx: &mut VerifiedOwnerReadTx<'_>,
    as_of_date_utc: &str,
    location_id: Option<[u8; UUID_LEN]>,
    max_rows: usize,
) -> Result<AgingSources, ServerError> {
    IsoDate::parse(as_of_date_utc).map_err(|_| ServerError::MalformedWirePayload)?;
    let scope = location_id.as_ref().map(hex_uuid);
    let mut budget = RowBudget::new(max_rows);
    Ok(AgingSources {
        open_invoices: load_invoices(tx, &mut budget, &scope)?,
        customer_advance_balances: load_advances(tx, &mut budget)?,
        supplier_ap_settlements: load_settlements(tx, &mut budget, as_of_date_utc, &scope)?,
        rollup_rows: load_rollups(tx, &mut budget, as_of_date_utc, &scope)?,
    })
}
