//! Pure computation engine for Owner Report 2: Trial Balance (Neraca Saldo)
//! and deterministic `> 48` hour clearing settlement aging alerts
//! (RFC 12B-4 section 7.2 item 2; ADR-0170 D6, D8).

use std::collections::BTreeMap;

use crate::constants::UUID_LEN;
use crate::digital_payment_common::{
    ACCOUNT_CLEARING_DIGITAL_PAYMENT, ACCOUNT_CLEARING_EDC_CREDIT, ACCOUNT_CLEARING_EDC_DEBIT,
};
use crate::owner_report_common::{
    add_rollup_to_map, checked_add_i128, checked_sub_i128, compute_merchandise_cogs, i128_to_i64,
    location_matches, validate_location_scope, validate_rollup_row, AccountRollupInput,
    AccountTotals128, IsoDate, OwnerReportError, ReturnCogsRestockInput, SaleCogsAllocationInput,
    CLEARING_AGING_THRESHOLD_MICROS, MAX_TRIAL_BALANCE_ACCOUNTS, MICROS_PER_HOUR,
};

/// Mandatory inventory valuation basis metadata on Trial Balance reports (RFC 12B-4 §7.2 item 2).
pub const TRIAL_BALANCE_INVENTORY_BASIS: &str = "PRE_MAC_COGS_ADJUSTMENT";

/// One unsettled clearing item evaluated against the strict `> 48` hour settlement threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsettledClearingInput {
    pub location_id: [u8; UUID_LEN],
    pub account_code: String,
    pub external_ref: String,
    pub amount_minor: i64,
    pub occurred_at_us: i64,
}

/// Pure inputs for Report 2 (Trial Balance).
#[derive(Debug, Clone)]
pub struct TrialBalanceInput<'a> {
    pub as_of_date_utc: &'a str,
    pub as_of_micros: i64,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub rollup_rows: &'a [AccountRollupInput],
    pub sale_cogs_allocations: &'a [SaleCogsAllocationInput],
    pub return_cogs_restocks: &'a [ReturnCogsRestockInput],
    pub unsettled_clearing_items: &'a [UnsettledClearingInput],
}

/// One account line in the Trial Balance, ordered by ASCII `account_code`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrialBalanceAccountRow {
    pub account_code: String,
    pub debit_minor: i64,
    pub credit_minor: i64,
    pub net_debit_minor: i64,
    pub net_credit_minor: i64,
    pub entry_count: i64,
}

/// Deterministic alert for an unsettled clearing balance older than strictly `48` hours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgedClearingAlert {
    pub location_id: [u8; UUID_LEN],
    pub account_code: String,
    pub external_ref: String,
    pub amount_minor: i64,
    pub occurred_at_us: i64,
    pub age_micros: i64,
    pub age_hours: i64,
}

/// Computed Owner Report 2: Trial Balance (RFC 12B-4 §7.2 item 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrialBalanceReport {
    pub as_of_date_utc: String,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub inventory_basis: &'static str,
    pub accounts: Vec<TrialBalanceAccountRow>,
    pub total_debit_minor: i64,
    pub total_credit_minor: i64,
    pub projected_merchandise_cogs_minor: i64,
    pub aged_clearing_alerts: Vec<AgedClearingAlert>,
    pub needs_review_count: u64,
}

fn is_monitored_clearing_account(account_code: &str) -> bool {
    matches!(
        account_code,
        ACCOUNT_CLEARING_DIGITAL_PAYMENT | ACCOUNT_CLEARING_EDC_DEBIT | ACCOUNT_CLEARING_EDC_CREDIT
    )
}

fn aggregate_rollups_as_of(
    as_of: IsoDate,
    scope: Option<[u8; UUID_LEN]>,
    rows: &[AccountRollupInput],
) -> Result<BTreeMap<String, AccountTotals128>, OwnerReportError> {
    let mut totals = BTreeMap::new();
    for row in rows {
        let date = validate_rollup_row(row)?;
        if date <= as_of && location_matches(scope, row.location_id) {
            add_rollup_to_map(&mut totals, row, Some(MAX_TRIAL_BALANCE_ACCOUNTS))?;
        }
    }
    Ok(totals)
}

fn build_account_rows_and_verify_balance(
    totals: BTreeMap<String, AccountTotals128>,
) -> Result<(Vec<TrialBalanceAccountRow>, i64, i64), OwnerReportError> {
    let mut rows = Vec::with_capacity(totals.len());
    let mut total_debit: i128 = 0;
    let mut total_credit: i128 = 0;

    for (account_code, acc) in totals {
        total_debit = checked_add_i128(total_debit, acc.debit_minor)?;
        total_credit = checked_add_i128(total_credit, acc.credit_minor)?;
        let (net_debit, net_credit) = if acc.debit_minor >= acc.credit_minor {
            (checked_sub_i128(acc.debit_minor, acc.credit_minor)?, 0)
        } else {
            (0, checked_sub_i128(acc.credit_minor, acc.debit_minor)?)
        };
        rows.push(TrialBalanceAccountRow {
            account_code,
            debit_minor: i128_to_i64(acc.debit_minor)?,
            credit_minor: i128_to_i64(acc.credit_minor)?,
            net_debit_minor: i128_to_i64(net_debit)?,
            net_credit_minor: i128_to_i64(net_credit)?,
            entry_count: i128_to_i64(acc.entry_count)?,
        });
    }

    if total_debit != total_credit {
        return Err(OwnerReportError::LedgerImbalance);
    }
    Ok((rows, i128_to_i64(total_debit)?, i128_to_i64(total_credit)?))
}

fn evaluate_aged_clearing_alerts(
    as_of_micros: i64,
    scope: Option<[u8; UUID_LEN]>,
    items: &[UnsettledClearingInput],
) -> Result<Vec<AgedClearingAlert>, OwnerReportError> {
    let threshold = i128::from(CLEARING_AGING_THRESHOLD_MICROS);
    let mut alerts = Vec::new();
    for item in items {
        if item.amount_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        if item.occurred_at_us < 0 {
            return Err(OwnerReportError::InvalidDate);
        }
        if !location_matches(scope, item.location_id)
            || !is_monitored_clearing_account(&item.account_code)
            || item.amount_minor == 0
        {
            continue;
        }
        let age = checked_sub_i128(i128::from(as_of_micros), i128::from(item.occurred_at_us))?;
        if age > threshold {
            let age_micros = i128_to_i64(age)?;
            let age_hours = age_micros / MICROS_PER_HOUR;
            alerts.push(AgedClearingAlert {
                location_id: item.location_id,
                account_code: item.account_code.clone(),
                external_ref: item.external_ref.clone(),
                amount_minor: item.amount_minor,
                occurred_at_us: item.occurred_at_us,
                age_micros,
                age_hours,
            });
        }
    }
    alerts.sort_by(|a, b| {
        a.account_code
            .cmp(&b.account_code)
            .then_with(|| a.location_id.cmp(&b.location_id))
            .then_with(|| a.occurred_at_us.cmp(&b.occurred_at_us))
            .then_with(|| a.external_ref.cmp(&b.external_ref))
            .then_with(|| a.amount_minor.cmp(&b.amount_minor))
    });
    Ok(alerts)
}

/// Computes Report 2 (Trial Balance) purely from validated rollup, COGS, and clearing slices.
pub fn compute_trial_balance(
    input: &TrialBalanceInput<'_>,
) -> Result<TrialBalanceReport, OwnerReportError> {
    let as_of = IsoDate::parse(input.as_of_date_utc)?;
    if input.as_of_micros < 0 {
        return Err(OwnerReportError::InvalidDate);
    }
    let scope = validate_location_scope(input.location_id)?;
    let totals = aggregate_rollups_as_of(as_of, scope, input.rollup_rows)?;
    let (accounts, total_debit_minor, total_credit_minor) =
        build_account_rows_and_verify_balance(totals)?;
    let (projected_cogs, needs_review_count) = compute_merchandise_cogs(
        scope,
        |date| date <= as_of,
        input.sale_cogs_allocations,
        input.return_cogs_restocks,
    )?;
    let aged_clearing_alerts =
        evaluate_aged_clearing_alerts(input.as_of_micros, scope, input.unsettled_clearing_items)?;

    Ok(TrialBalanceReport {
        as_of_date_utc: input.as_of_date_utc.to_owned(),
        location_id: scope,
        inventory_basis: TRIAL_BALANCE_INVENTORY_BASIS,
        accounts,
        total_debit_minor,
        total_credit_minor,
        projected_merchandise_cogs_minor: i128_to_i64(projected_cogs)?,
        aged_clearing_alerts,
        needs_review_count,
    })
}
