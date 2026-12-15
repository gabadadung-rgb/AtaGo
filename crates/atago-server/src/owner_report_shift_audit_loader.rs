//! Bounded source-row loader for Owner Report 5, Cashier Shift Audit & EDC Settlement Slip
//! Reconciliation (E-246, E-247, E-248, E-260, E-261).
//!
//! Runs inside a verified `atago_owner_reader` read transaction. Non-cash legs whose `shift_id`
//! is `NULL` (no unique shift matched, `E-247`) remain included in report totals via the nil
//! shift sentinel `[0u8; 16]` and are also explicitly summarized in [`ShiftAuditExtras`].

use atago_core::constants::UUID_LEN;
use atago_core::digital_payment_common::ClearingChannel;
use atago_core::owner_report_common::{validate_location_scope, OwnerReportError, ReportDateRange};
use atago_core::owner_report_shift_audit::{
    CashierShiftAuditInput, DailyCloseAuditInput, ShiftAuditStatus, ShiftNonCashLegInput,
    ShiftVarianceDirection, TreasuryMovementAuditInput,
};
use atago_core::owner_report_trial_balance::UnsettledClearingInput;

use crate::api_error::ServerError;
use crate::owner_report_clearing::{load_unsettled_clearing_items, UTC_DAY_EXPR_SQL};
use crate::owner_report_session::{
    col, hex_uuid, run_budgeted_query, uuid_column, RowBudget, VerifiedOwnerReadTx,
    MAX_REPORT_SOURCE_ROWS,
};

/// Server-level summary of active non-cash legs that could not be attributed to a unique shift
/// (`shift_id IS NULL`, `E-247`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShiftAuditExtras {
    pub unattributed_non_cash_count: u64,
    pub unattributed_non_cash_minor: i64,
    pub unattributed_review_count: u64,
}

/// Owned source rows for one Shift Audit report, ready to borrow into `ShiftAuditInput`.
#[derive(Debug, Clone, Default)]
pub struct ShiftAuditSources {
    pub cashier_shifts: Vec<CashierShiftAuditInput>,
    pub treasury_movements: Vec<TreasuryMovementAuditInput>,
    pub daily_closes: Vec<DailyCloseAuditInput>,
    pub non_cash_legs: Vec<ShiftNonCashLegInput>,
    pub unsettled_clearing_items: Vec<UnsettledClearingInput>,
    pub extras: ShiftAuditExtras,
}

fn parse_shift_status(raw: &str) -> Result<ShiftAuditStatus, ServerError> {
    match raw {
        "OPEN" => Ok(ShiftAuditStatus::Open),
        "CLOSED" => Ok(ShiftAuditStatus::Closed),
        _ => Err(ServerError::InvalidDatabaseValue),
    }
}

fn parse_variance_direction(
    raw: Option<String>,
) -> Result<Option<ShiftVarianceDirection>, ServerError> {
    match raw.as_deref() {
        None => Ok(None),
        Some("NONE") => Ok(Some(ShiftVarianceDirection::None)),
        Some("OVER") => Ok(Some(ShiftVarianceDirection::Over)),
        Some("SHORT") => Ok(Some(ShiftVarianceDirection::Short)),
        Some(_) => Err(ServerError::InvalidDatabaseValue),
    }
}

fn parse_non_cash_channel(
    method_code: &str,
    is_virtual_account: bool,
) -> Result<ClearingChannel, ServerError> {
    match method_code {
        "BANK_QRIS" => Ok(ClearingChannel::QrisStatic),
        "EDC_DEBIT" => Ok(ClearingChannel::EdcDebit),
        "EDC_CREDIT" => Ok(ClearingChannel::EdcCredit),
        "DIGITAL_CLEARING" => Ok(if is_virtual_account {
            ClearingChannel::VirtualAccount
        } else {
            ClearingChannel::QrisDynamic
        }),
        _ => Err(ServerError::InvalidDatabaseValue),
    }
}

fn decode_uuid_array(raw_list: Vec<Vec<u8>>) -> Result<Vec<[u8; UUID_LEN]>, ServerError> {
    raw_list
        .into_iter()
        .map(|bytes| {
            <[u8; UUID_LEN]>::try_from(bytes).map_err(|_| ServerError::InvalidDatabaseValue)
        })
        .collect()
}

fn load_cashier_shifts(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    from: &str,
    to: &str,
    scope: &Option<String>,
) -> Result<Vec<CashierShiftAuditInput>, ServerError> {
    let sql = "WITH shifts_dated AS ( \
                   SELECT cs.shift_id, cs.location_id, cs.status, \
                          cs.opening_cash_minor, cs.expected_cash_minor, cs.counted_cash_minor, \
                          cs.variance_direction, cs.variance_minor, cs.total_payout_minor, \
                          cs.needs_review, \
                          COALESCE( \
                              cs.opened_at_us, \
                              cs.closed_at_us, \
                              (SELECT MIN(tm.occurred_at_us) \
                               FROM atago.treasury_movements tm \
                               WHERE tm.tenant_id = cs.tenant_id AND tm.ref_id = cs.shift_id) \
                          ) AS eff_us \
                   FROM atago.cashier_shifts cs \
                   WHERE ($3::text IS NULL OR cs.location_id = $3::text::uuid) \
               ) \
               SELECT uuid_send(shift_id), uuid_send(location_id), \
                      to_char((DATE '1970-01-01' + (eff_us / 86400000000)::int), 'YYYY-MM-DD'), \
                      status, opening_cash_minor, expected_cash_minor, counted_cash_minor, \
                      variance_direction, variance_minor, total_payout_minor, needs_review \
               FROM shifts_dated \
               WHERE eff_us IS NOT NULL \
                 AND (DATE '1970-01-01' + (eff_us / 86400000000)::int) \
                     BETWEEN $1::text::date AND $2::text::date \
               ORDER BY shift_id \
               LIMIT $4";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[&from, &to, scope, &limit])?;
    rows.iter()
        .map(|r| {
            let status_raw: String = col(r, 3)?;
            let var_dir_raw: Option<String> = col(r, 7)?;
            Ok(CashierShiftAuditInput {
                shift_id: uuid_column(r, 0)?,
                location_id: uuid_column(r, 1)?,
                business_date_utc: col(r, 2)?,
                status: parse_shift_status(&status_raw)?,
                opening_cash_minor: col(r, 4)?,
                expected_cash_minor: col(r, 5)?,
                counted_cash_minor: col(r, 6)?,
                variance_direction: parse_variance_direction(var_dir_raw)?,
                variance_minor: col(r, 8)?,
                total_payout_minor: col(r, 9)?,
                needs_review: col(r, 10)?,
            })
        })
        .collect()
}

fn load_treasury_movements(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    from: &str,
    to: &str,
    scope: &Option<String>,
) -> Result<Vec<TreasuryMovementAuditInput>, ServerError> {
    let sql = format!(
        "SELECT uuid_send(event_id), uuid_send(location_id), \
                to_char({UTC_DAY_EXPR_SQL}, 'YYYY-MM-DD'), \
                event_type, debit_account, credit_account, amount_minor \
         FROM atago.treasury_movements \
         WHERE {UTC_DAY_EXPR_SQL} BETWEEN $1::text::date AND $2::text::date \
           AND ($3::text IS NULL OR location_id = $3::text::uuid) \
         ORDER BY event_id \
         LIMIT $4"
    );
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, &sql, &[&from, &to, scope, &limit])?;
    rows.iter()
        .map(|r| {
            Ok(TreasuryMovementAuditInput {
                event_id: uuid_column(r, 0)?,
                location_id: uuid_column(r, 1)?,
                business_date_utc: col(r, 2)?,
                event_type: col(r, 3)?,
                debit_account: col(r, 4)?,
                credit_account: col(r, 5)?,
                amount_minor: col(r, 6)?,
            })
        })
        .collect()
}

fn load_daily_closes(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    from: &str,
    to: &str,
    scope: &Option<String>,
) -> Result<Vec<DailyCloseAuditInput>, ServerError> {
    let sql = "SELECT uuid_send(location_id), to_char(business_date_utc, 'YYYY-MM-DD'), \
                      ARRAY( \
                          SELECT uuid_send(u) \
                          FROM unnest(closed_shift_ids) WITH ORDINALITY AS t(u, ord) \
                          ORDER BY ord \
                      ), \
                      total_net_sales_minor, needs_review \
               FROM atago.daily_closes \
               WHERE business_date_utc BETWEEN $1::text::date AND $2::text::date \
                 AND ($3::text IS NULL OR location_id = $3::text::uuid) \
               ORDER BY business_date_utc, location_id \
               LIMIT $4";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[&from, &to, scope, &limit])?;
    rows.iter()
        .map(|r| {
            let raw_shift_ids: Vec<Vec<u8>> = col(r, 2)?;
            Ok(DailyCloseAuditInput {
                location_id: uuid_column(r, 0)?,
                business_date_utc: col(r, 1)?,
                closed_shift_ids: decode_uuid_array(raw_shift_ids)?,
                total_net_sales_minor: col(r, 3)?,
                needs_review: col(r, 4)?,
            })
        })
        .collect()
}

fn load_non_cash_legs(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    from: &str,
    to: &str,
    scope: &Option<String>,
) -> Result<(Vec<ShiftNonCashLegInput>, ShiftAuditExtras), ServerError> {
    let sql = "SELECT uuid_send(l.shift_id), uuid_send(l.location_id), \
                      to_char((DATE '1970-01-01' + (l.occurred_at_us / 86400000000)::int), 'YYYY-MM-DD'), \
                      l.method_code, l.amount_minor, l.needs_review, \
                      CASE \
                          WHEN l.method_code = 'DIGITAL_CLEARING' AND btrim(l.external_ref) <> '' THEN \
                              EXISTS ( \
                                  SELECT 1 FROM atago.digital_payment_intents dpi \
                                  WHERE dpi.tenant_id = l.tenant_id \
                                    AND dpi.external_ref = l.external_ref \
                                    AND dpi.channel_kind = 'VIRTUAL_ACCOUNT' \
                              ) OR EXISTS ( \
                                  SELECT 1 FROM atago.digital_payment_settlements dps \
                                  WHERE dps.tenant_id = l.tenant_id \
                                    AND dps.external_ref = l.external_ref \
                                    AND dps.clearing_channel = 'VIRTUAL_ACCOUNT' \
                              ) \
                          ELSE false \
                      END AS is_virtual_account \
               FROM atago.sale_payment_legs l \
               WHERE l.status = 'ACTIVE' \
                 AND l.method_code IN ('BANK_QRIS', 'DIGITAL_CLEARING', 'EDC_DEBIT', 'EDC_CREDIT') \
                 AND (DATE '1970-01-01' + (l.occurred_at_us / 86400000000)::int) \
                     BETWEEN $1::text::date AND $2::text::date \
                 AND ($3::text IS NULL OR l.location_id = $3::text::uuid) \
               ORDER BY l.occurred_at_us, l.sale_event_id, l.leg_no \
               LIMIT $4";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[&from, &to, scope, &limit])?;
    let mut out = Vec::with_capacity(rows.len());
    let mut unattr_count: u64 = 0;
    let mut unattr_minor: i128 = 0;
    let mut unattr_reviews: u64 = 0;

    for r in &rows {
        let shift_opt: Option<Vec<u8>> = col(r, 0)?;
        let amount_minor: i64 = col(r, 4)?;
        if amount_minor < 0 {
            return Err(ServerError::InvalidDatabaseValue);
        }
        let needs_review: bool = col(r, 5)?;
        let shift_id = match shift_opt {
            Some(bytes) => {
                <[u8; UUID_LEN]>::try_from(bytes).map_err(|_| ServerError::InvalidDatabaseValue)?
            }
            None => {
                unattr_count = unattr_count
                    .checked_add(1)
                    .ok_or(ServerError::InvalidDatabaseValue)?;
                unattr_minor = unattr_minor
                    .checked_add(i128::from(amount_minor))
                    .ok_or(ServerError::InvalidDatabaseValue)?;
                [0u8; UUID_LEN]
            }
        };
        if needs_review {
            unattr_reviews = unattr_reviews
                .checked_add(1)
                .ok_or(ServerError::InvalidDatabaseValue)?;
        }
        let method_code: String = col(r, 3)?;
        let is_va: bool = col(r, 6)?;
        out.push(ShiftNonCashLegInput {
            shift_id,
            location_id: uuid_column(r, 1)?,
            business_date_utc: col(r, 2)?,
            clearing_channel: parse_non_cash_channel(&method_code, is_va)?,
            amount_minor,
            transaction_count: 1,
        });
    }

    let extras = ShiftAuditExtras {
        unattributed_non_cash_count: unattr_count,
        unattributed_non_cash_minor: i64::try_from(unattr_minor)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        unattributed_review_count: unattr_reviews,
    };
    Ok((out, extras))
}

/// Loads all Shift Audit source slices under `MAX_REPORT_SOURCE_ROWS`.
pub fn load_shift_audit_sources(
    tx: &mut VerifiedOwnerReadTx<'_>,
    from_date_utc: &str,
    to_date_utc: &str,
    as_of_micros: i64,
    location_id: Option<[u8; UUID_LEN]>,
) -> Result<ShiftAuditSources, ServerError> {
    load_shift_audit_sources_with_limit(
        tx,
        from_date_utc,
        to_date_utc,
        as_of_micros,
        location_id,
        MAX_REPORT_SOURCE_ROWS,
    )
}

/// Same as [`load_shift_audit_sources`] with an explicit row ceiling (for rejection tests).
pub fn load_shift_audit_sources_with_limit(
    tx: &mut VerifiedOwnerReadTx<'_>,
    from_date_utc: &str,
    to_date_utc: &str,
    as_of_micros: i64,
    location_id: Option<[u8; UUID_LEN]>,
    max_rows: usize,
) -> Result<ShiftAuditSources, ServerError> {
    ReportDateRange::parse(from_date_utc, to_date_utc).map_err(ServerError::OwnerReportRejected)?;
    validate_location_scope(location_id).map_err(ServerError::OwnerReportRejected)?;
    if as_of_micros < 0 {
        return Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidDate,
        ));
    }
    let scope = location_id.as_ref().map(hex_uuid);
    let mut budget = RowBudget::new(max_rows);
    let cashier_shifts = load_cashier_shifts(tx, &mut budget, from_date_utc, to_date_utc, &scope)?;
    let treasury_movements =
        load_treasury_movements(tx, &mut budget, from_date_utc, to_date_utc, &scope)?;
    let daily_closes = load_daily_closes(tx, &mut budget, from_date_utc, to_date_utc, &scope)?;
    let (non_cash_legs, extras) =
        load_non_cash_legs(tx, &mut budget, from_date_utc, to_date_utc, &scope)?;
    let unsettled_clearing_items =
        load_unsettled_clearing_items(tx, &mut budget, as_of_micros, &scope)?;
    Ok(ShiftAuditSources {
        cashier_shifts,
        treasury_movements,
        daily_closes,
        non_cash_legs,
        unsettled_clearing_items,
        extras,
    })
}
