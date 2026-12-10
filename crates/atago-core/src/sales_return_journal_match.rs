//! Journal matching for `sales_return` (`body.entries`, RFC 12B-0 v5 §9, §10.4, §11).
//!
//! Enforces `DEBIT SALES_RETURN` (plus optional `DEBIT TAX_PAYABLE`) equal to `total_refund_minor`
//! and a single `CREDIT` row on the mapped refund settlement account.

use crate::cbor::decode_deterministic;
use crate::error::DomainError;
use crate::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use crate::sale_journal_match::{
    ACCOUNT_AR_RECEIVABLE, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER,
    ACCOUNT_CUSTOMER_ADVANCE_LIABILITY, ACCOUNT_TAX_PAYABLE,
};
use crate::sales_return::{parse_sales_return, RefundMethod, SalesReturn};

/// Account code for sales returns (`RFC 12B-0 v5` §11).
pub const ACCOUNT_SALES_RETURN: &str = "SALES_RETURN";

const MIN_RETURN_JOURNAL_ROWS: usize = 2;
const MAX_RETURN_JOURNAL_ROWS: usize = 3;

struct MatchedAmounts {
    sales_return_debit: i64,
    tax_debit: i64,
    credit_amount: i64,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Maps [`RefundMethod`] to its official credit account code (`RFC 12B-0 v5` §9, §10.4, §11).
pub const fn refund_credit_account(method: RefundMethod) -> &'static str {
    match method {
        RefundMethod::Cash => ACCOUNT_CASH_DRAWER,
        RefundMethod::BankTransfer => ACCOUNT_BANK_TRANSFER,
        RefundMethod::ArCredit => ACCOUNT_AR_RECEIVABLE,
        RefundMethod::CustomerAdvance => ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
    }
}

fn match_journal_rows(
    rows: &[JournalRow],
    credit_account: &str,
) -> Result<MatchedAmounts, DomainError> {
    let mut sales_return_debit: Option<i64> = None;
    let mut tax_debit: Option<i64> = None;
    let mut credit_amount: Option<i64> = None;
    for row in rows {
        if row.amount_minor <= 0 {
            return Err(invalid());
        }
        match (row.account_code.as_str(), row.side) {
            (ACCOUNT_SALES_RETURN, JournalSide::Debit) if sales_return_debit.is_none() => {
                sales_return_debit = Some(row.amount_minor);
            }
            (ACCOUNT_TAX_PAYABLE, JournalSide::Debit) if tax_debit.is_none() => {
                tax_debit = Some(row.amount_minor);
            }
            (acct, JournalSide::Credit) if acct == credit_account && credit_amount.is_none() => {
                credit_amount = Some(row.amount_minor);
            }
            _ => return Err(invalid()),
        }
    }
    Ok(MatchedAmounts {
        sales_return_debit: sales_return_debit.ok_or_else(invalid)?,
        tax_debit: tax_debit.unwrap_or(0),
        credit_amount: credit_amount.ok_or_else(invalid)?,
    })
}

/// Validates that `rows` match `ret` 1:1 with no duplicate accounts or zero amounts.
pub fn validate_sales_return_journal(
    ret: &SalesReturn,
    rows: &[JournalRow],
) -> Result<(), DomainError> {
    if !(MIN_RETURN_JOURNAL_ROWS..=MAX_RETURN_JOURNAL_ROWS).contains(&rows.len()) {
        return Err(invalid());
    }
    let expected_total = i64::try_from(ret.total_refund_minor).map_err(|_| invalid())?;
    if expected_total <= 0 {
        return Err(invalid());
    }
    let matched = match_journal_rows(rows, refund_credit_account(ret.refund_method))?;
    let total_debit = matched
        .sales_return_debit
        .checked_add(matched.tax_debit)
        .ok_or_else(invalid)?;
    if matched.credit_amount != expected_total || total_debit != expected_total {
        return Err(invalid());
    }
    Ok(())
}

/// Parses a `sales_return` payload and validates its `body.entries` 1:1.
pub fn parse_and_validate_sales_return_with_journal(
    payload: &[u8],
) -> Result<(SalesReturn, Vec<JournalRow>), DomainError> {
    let ret = parse_sales_return(payload)?;
    let root = decode_deterministic(payload)?;
    let rows = extract_journal_rows(&root).map_err(|_| invalid())?;
    if rows.is_empty() {
        return Err(invalid());
    }
    validate_sales_return_journal(&ret, &rows)?;
    Ok((ret, rows))
}
