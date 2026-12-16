//! Ledger double-entry, clearing-zero, MDR fee, and orphan liability verification for Scenario 30.

use std::collections::BTreeMap;

use atago_core::digital_payment_common::{
    ACCOUNT_CLEARING_DIGITAL_PAYMENT, ACCOUNT_CLEARING_EDC_CREDIT, ACCOUNT_CLEARING_EDC_DEBIT,
    ACCOUNT_CUSTOMER_OVERPAYMENT_LIABILITY, ACCOUNT_PAYMENT_GATEWAY_FEE,
    EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
};
use atago_core::journal_rows::JournalSide;
use atago_sim::error::SimError;
use atago_sim::types::AppliedLedgerRow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerAuditTotals {
    pub total_debit_minor: i128,
    pub total_credit_minor: i128,
    pub total_mdr_fee_minor: i128,
    pub orphan_liability_minor: i128,
    pub ledger_settlement_rows: u64,
}

fn aggregate_ledger_accounts(
    rows: &[AppliedLedgerRow],
) -> (BTreeMap<String, (i128, i128)>, i128, i128, u64) {
    let mut totals: BTreeMap<String, (i128, i128)> = BTreeMap::new();
    let mut total_debit: i128 = 0;
    let mut total_credit: i128 = 0;
    let mut settlement_rows: u64 = 0;
    for row in rows {
        if row.event_type == EVENT_TYPE_DIGITAL_PAYMENT_SETTLED {
            settlement_rows = settlement_rows.saturating_add(1);
        }
        for entry in &row.entries {
            let amt = i128::from(entry.amount_minor);
            let acc = totals.entry(entry.account_code.clone()).or_insert((0, 0));
            match entry.side {
                JournalSide::Debit => {
                    acc.0 += amt;
                    total_debit += amt;
                }
                JournalSide::Credit => {
                    acc.1 += amt;
                    total_credit += amt;
                }
            }
        }
    }
    (totals, total_debit, total_credit, settlement_rows)
}

fn assert_clearing_accounts_net_zero(
    totals: &BTreeMap<String, (i128, i128)>,
) -> Result<(), SimError> {
    for clearing_code in [
        ACCOUNT_CLEARING_DIGITAL_PAYMENT,
        ACCOUNT_CLEARING_EDC_DEBIT,
        ACCOUNT_CLEARING_EDC_CREDIT,
    ] {
        let (dr, cr) = totals.get(clearing_code).copied().unwrap_or((0, 0));
        if dr == 0 || dr != cr {
            return Err(SimError::Invariant(format!(
                "clearing account {clearing_code} did not net to zero: debit={dr} credit={cr}"
            )));
        }
    }
    Ok(())
}

fn assert_exact_account(
    totals: &BTreeMap<String, (i128, i128)>,
    code: &str,
    expected_dr: i128,
    expected_cr: i128,
) -> Result<(i128, i128), SimError> {
    let (dr, cr) = totals.get(code).copied().unwrap_or((0, 0));
    if dr != expected_dr || cr != expected_cr {
        return Err(SimError::Invariant(format!(
            "unexpected {code} balance: debit={dr} credit={cr} expected=({expected_dr},{expected_cr})"
        )));
    }
    Ok((dr, cr))
}

pub fn verify_ledger_balances(
    rows: &[AppliedLedgerRow],
    expected_mdr_minor: i128,
    expected_orphan_minor: i128,
    expected_settlements: u64,
) -> Result<LedgerAuditTotals, SimError> {
    let (totals, total_debit, total_credit, settlement_rows) = aggregate_ledger_accounts(rows);
    if total_debit == 0 || total_debit != total_credit {
        return Err(SimError::Invariant(format!(
            "global ledger imbalance: debit={total_debit} credit={total_credit}"
        )));
    }
    assert_clearing_accounts_net_zero(&totals)?;
    let (mdr_dr, _) =
        assert_exact_account(&totals, ACCOUNT_PAYMENT_GATEWAY_FEE, expected_mdr_minor, 0)?;
    let (_, orphan_cr) = assert_exact_account(
        &totals,
        ACCOUNT_CUSTOMER_OVERPAYMENT_LIABILITY,
        0,
        expected_orphan_minor,
    )?;
    if settlement_rows != expected_settlements {
        return Err(SimError::Invariant(format!(
            "ledger settlement rows {settlement_rows} != admitted {expected_settlements}"
        )));
    }
    Ok(LedgerAuditTotals {
        total_debit_minor: total_debit,
        total_credit_minor: total_credit,
        total_mdr_fee_minor: mdr_dr,
        orphan_liability_minor: orphan_cr,
        ledger_settlement_rows: settlement_rows,
    })
}
