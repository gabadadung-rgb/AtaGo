//! Ledger balance, PPOB deposit conservation, and Owner Report 1 income checks for Scenario 31.

use std::collections::BTreeMap;

use atago_core::constants::UUID_LEN;
use atago_core::journal_rows::JournalSide;
use atago_core::owner_report_common::AccountRollupInput;
use atago_core::owner_report_income::{compute_income_statement, IncomeStatementInput};
use atago_core::ppob_common::{
    ACCOUNT_PPOB_BILLER_COST, ACCOUNT_PPOB_DEPOSIT_BALANCE, ACCOUNT_PPOB_SALES,
};
use atago_core::sale_journal_match::{ACCOUNT_CASH_DRAWER, ACCOUNT_CLEARING_EDC_DEBIT};
use atago_sim::error::SimError;
use atago_sim::types::AppliedLedgerRow;

pub struct PpobLedgerAudit {
    pub total_debit_minor: i128,
    pub total_credit_minor: i128,
    pub remaining_deposit_minor: i128,
    pub net_ppob_revenue_minor: i64,
    pub ppob_biller_cost_minor: i64,
    pub gross_profit_minor: i64,
}

fn aggregate_accounts(
    rows: &[AppliedLedgerRow],
) -> (BTreeMap<String, (i128, i128, i64)>, i128, i128) {
    let mut totals: BTreeMap<String, (i128, i128, i64)> = BTreeMap::new();
    let mut total_dr: i128 = 0;
    let mut total_cr: i128 = 0;
    for row in rows {
        for entry in &row.entries {
            let amt = i128::from(entry.amount_minor);
            let slot = totals
                .entry(entry.account_code.clone())
                .or_insert((0, 0, 0));
            match entry.side {
                JournalSide::Debit => {
                    slot.0 += amt;
                    total_dr += amt;
                }
                JournalSide::Credit => {
                    slot.1 += amt;
                    total_cr += amt;
                }
            }
            slot.2 = slot.2.saturating_add(1);
        }
    }
    (totals, total_dr, total_cr)
}

fn assert_account(
    totals: &BTreeMap<String, (i128, i128, i64)>,
    code: &str,
    exp_dr: i128,
    exp_cr: i128,
) -> Result<(), SimError> {
    let (dr, cr, _) = totals.get(code).copied().unwrap_or((0, 0, 0));
    if dr != exp_dr || cr != exp_cr {
        return Err(SimError::Invariant(format!(
            "account {code} mismatch: got ({dr}, {cr}), expected ({exp_dr}, {exp_cr})"
        )));
    }
    Ok(())
}

pub fn verify_ppob_ledger_and_income_statement(
    rows: &[AppliedLedgerRow],
    location_id: [u8; UUID_LEN],
) -> Result<PpobLedgerAudit, SimError> {
    let (totals, total_dr, total_cr) = aggregate_accounts(rows);
    if total_dr == 0 || total_dr != total_cr {
        return Err(SimError::Invariant(format!(
            "global imbalance: dr={total_dr} cr={total_cr}"
        )));
    }
    assert_account(&totals, ACCOUNT_PPOB_DEPOSIT_BALANCE, 500_000, 198_300)?;
    assert_account(&totals, ACCOUNT_PPOB_SALES, 26_500, 232_000)?;
    assert_account(&totals, ACCOUNT_PPOB_BILLER_COST, 198_300, 0)?;
    assert_account(&totals, ACCOUNT_CASH_DRAWER, 79_000, 26_500)?;
    assert_account(&totals, ACCOUNT_CLEARING_EDC_DEBIT, 153_000, 0)?;

    let mut rollup_rows = Vec::with_capacity(totals.len());
    for (account_code, (dr, cr, cnt)) in &totals {
        let debit_minor =
            i64::try_from(*dr).map_err(|_| SimError::Invariant("rollup debit overflow".into()))?;
        let credit_minor =
            i64::try_from(*cr).map_err(|_| SimError::Invariant("rollup credit overflow".into()))?;
        rollup_rows.push(AccountRollupInput {
            location_id,
            business_date_utc: "2026-12-17".to_owned(),
            account_code: account_code.clone(),
            debit_minor,
            credit_minor,
            entry_count: *cnt,
        });
    }
    let report = compute_income_statement(&IncomeStatementInput {
        from_date_utc: "2026-12-17",
        to_date_utc: "2026-12-17",
        location_id: Some(location_id),
        rollup_rows: &rollup_rows,
        sale_cogs_allocations: &[],
        return_cogs_restocks: &[],
        mdr_settlements: &[],
    })
    .map_err(|e| SimError::Invariant(format!("income statement error: {e}")))?;
    if report.net_ppob_revenue_minor != 205_500
        || report.ppob_biller_cost_minor != 198_300
        || report.gross_profit_minor != 7_200
        || report.net_profit_minor != 7_200
    {
        return Err(SimError::Invariant(format!(
            "unexpected Report 1 PPOB metrics: {report:?}"
        )));
    }
    Ok(PpobLedgerAudit {
        total_debit_minor: total_dr,
        total_credit_minor: total_cr,
        remaining_deposit_minor: 500_000 - 198_300,
        net_ppob_revenue_minor: report.net_ppob_revenue_minor,
        ppob_biller_cost_minor: report.ppob_biller_cost_minor,
        gross_profit_minor: report.gross_profit_minor,
    })
}
