//! Journal-to-stock matching for journaled stock movements (`initial_stock`, `stock_in`,
//! `stock_adjustment`, `purchase_return`, RFC 12B-0 v5, chapters 9 and 11).
//!
//! Pure functions only. Balance (`sum(DEBIT) == sum(CREDIT)`) stays in `journal_check`; this module
//! only proves that the rows describe the stock document. `atago_core::admit()` is not touched.

use std::collections::BTreeSet;

use crate::error::DomainError;
use crate::journal_rows::{JournalRow, JournalSide};

/// Account codes of the 12B-0 v5 chart (chapter 11) used by stock movements.
pub const ACCOUNT_INVENTORY: &str = "INVENTORY";
pub const ACCOUNT_CASH_VAULT: &str = "CASH_VAULT";
pub const ACCOUNT_AP_SUPPLIER: &str = "AP_SUPPLIER";
pub const ACCOUNT_OPENING_EQUITY: &str = "OPENING_EQUITY";
pub const ACCOUNT_INVENTORY_ADJUSTMENT: &str = "INVENTORY_ADJUSTMENT";
pub const ACCOUNT_OPERATING_EXPENSE: &str = "OPERATING_EXPENSE";

/// Shape of the journal of one stock movement: one `INVENTORY` row on `inventory_side`, and
/// counter rows (opposite side) taken from `counter_accounts`, at most one row per account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalTemplate {
    pub inventory_side: JournalSide,
    pub counter_accounts: &'static [&'static str],
}

/// `initial_stock`: DEBIT `INVENTORY` / CREDIT `OPENING_EQUITY`.
pub const INITIAL_STOCK_TEMPLATE: JournalTemplate = JournalTemplate {
    inventory_side: JournalSide::Debit,
    counter_accounts: &[ACCOUNT_OPENING_EQUITY],
};

/// `stock_in`: DEBIT `INVENTORY` / CREDIT `CASH_VAULT` and/or `AP_SUPPLIER`.
pub const STOCK_IN_TEMPLATE: JournalTemplate = JournalTemplate {
    inventory_side: JournalSide::Debit,
    counter_accounts: &[ACCOUNT_CASH_VAULT, ACCOUNT_AP_SUPPLIER],
};

/// `purchase_return`: DEBIT `AP_SUPPLIER` and/or `CASH_VAULT` / CREDIT `INVENTORY`.
pub const PURCHASE_RETURN_TEMPLATE: JournalTemplate = JournalTemplate {
    inventory_side: JournalSide::Credit,
    counter_accounts: &[ACCOUNT_AP_SUPPLIER, ACCOUNT_CASH_VAULT],
};

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

const fn opposite_side(side: JournalSide) -> JournalSide {
    match side {
        JournalSide::Debit => JournalSide::Credit,
        JournalSide::Credit => JournalSide::Debit,
    }
}

fn validate_inventory_row(
    template: &JournalTemplate,
    total: i64,
    rows: &[JournalRow],
) -> Result<(), DomainError> {
    let mut inventory = rows
        .iter()
        .filter(|row| row.account_code == ACCOUNT_INVENTORY);
    let first = inventory.next().ok_or_else(invalid)?;
    let single = inventory.next().is_none();
    if single && first.side == template.inventory_side && first.amount_minor == total {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn validate_counter_rows(
    template: &JournalTemplate,
    total: i64,
    rows: &[JournalRow],
) -> Result<(), DomainError> {
    let counter_side = opposite_side(template.inventory_side);
    let counters: Vec<&JournalRow> = rows
        .iter()
        .filter(|row| row.account_code != ACCOUNT_INVENTORY)
        .collect();
    let each_ok = counters.iter().all(|row| {
        row.side == counter_side
            && row.amount_minor > 0
            && template
                .counter_accounts
                .contains(&row.account_code.as_str())
    });
    let distinct: BTreeSet<&str> = counters
        .iter()
        .map(|row| row.account_code.as_str())
        .collect();
    let sum = counters
        .iter()
        .try_fold(0_i64, |acc, row| acc.checked_add(row.amount_minor));
    if each_ok && distinct.len() == counters.len() && sum == Some(total) {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Checks that `rows` match `template` and that the inventory row equals `inventory_total_minor`.
///
/// Rules: errata E-031, E-032 (ratified 2026-12-06).
pub fn validate_journal_matches(
    template: &JournalTemplate,
    inventory_total_minor: u64,
    rows: &[JournalRow],
) -> Result<(), DomainError> {
    let total = i64::try_from(inventory_total_minor).map_err(|_| invalid())?;
    if total <= 0 {
        return Err(invalid());
    }
    validate_inventory_row(template, total, rows)?;
    validate_counter_rows(template, total, rows)
}

/// `true` when at least one row uses `account_code`.
pub fn journal_uses_account(rows: &[JournalRow], account_code: &str) -> bool {
    rows.iter().any(|row| row.account_code == account_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY_ID_LEN: usize = 16;
    const TOTAL: u64 = 14_000;
    const TOTAL_I64: i64 = 14_000;

    fn row(id: u8, account: &str, side: JournalSide, amount_minor: i64) -> JournalRow {
        JournalRow {
            entry_id: [id; ENTRY_ID_LEN],
            account_code: account.to_owned(),
            side,
            amount_minor,
        }
    }

    fn stock_in_cash() -> Vec<JournalRow> {
        vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Debit, TOTAL_I64),
            row(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, TOTAL_I64),
        ]
    }

    fn check(template: &JournalTemplate, rows: &[JournalRow]) -> Result<(), DomainError> {
        validate_journal_matches(template, TOTAL, rows)
    }

    #[test]
    fn accepts_cash_only_credit() {
        assert_eq!(check(&STOCK_IN_TEMPLATE, &stock_in_cash()), Ok(()));
    }

    #[test]
    fn accepts_credit_split_between_cash_and_supplier() {
        let rows = vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Debit, TOTAL_I64),
            row(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 4_000),
            row(3, ACCOUNT_AP_SUPPLIER, JournalSide::Credit, 10_000),
        ];
        assert_eq!(check(&STOCK_IN_TEMPLATE, &rows), Ok(()));
        assert!(journal_uses_account(&rows, ACCOUNT_AP_SUPPLIER));
        assert!(!journal_uses_account(&stock_in_cash(), ACCOUNT_AP_SUPPLIER));
    }

    #[test]
    fn initial_stock_accepts_only_opening_equity() {
        let good = vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Debit, TOTAL_I64),
            row(2, ACCOUNT_OPENING_EQUITY, JournalSide::Credit, TOTAL_I64),
        ];
        assert_eq!(check(&INITIAL_STOCK_TEMPLATE, &good), Ok(()));
        assert_eq!(
            check(&INITIAL_STOCK_TEMPLATE, &stock_in_cash()),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn purchase_return_credits_inventory() {
        let rows = vec![
            row(1, ACCOUNT_AP_SUPPLIER, JournalSide::Debit, 9_000),
            row(2, ACCOUNT_CASH_VAULT, JournalSide::Debit, 5_000),
            row(3, ACCOUNT_INVENTORY, JournalSide::Credit, TOTAL_I64),
        ];
        assert_eq!(check(&PURCHASE_RETURN_TEMPLATE, &rows), Ok(()));
        assert_eq!(
            check(&STOCK_IN_TEMPLATE, &rows),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn rejects_missing_or_duplicated_inventory_row() {
        let missing = vec![row(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, TOTAL_I64)];
        assert_eq!(
            check(&STOCK_IN_TEMPLATE, &missing),
            Err(DomainError::InvalidPosPayload)
        );
        let split = vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Debit, 7_000),
            row(2, ACCOUNT_INVENTORY, JournalSide::Debit, 7_000),
            row(3, ACCOUNT_CASH_VAULT, JournalSide::Credit, TOTAL_I64),
        ];
        assert_eq!(
            check(&STOCK_IN_TEMPLATE, &split),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn rejects_inventory_amount_or_counter_total_mismatch() {
        let short = vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Debit, 13_999),
            row(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 13_999),
        ];
        assert_eq!(
            check(&STOCK_IN_TEMPLATE, &short),
            Err(DomainError::InvalidPosPayload)
        );
        let counter_short = vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Debit, TOTAL_I64),
            row(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 13_999),
        ];
        assert_eq!(
            check(&STOCK_IN_TEMPLATE, &counter_short),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn rejects_foreign_account_wrong_side_and_duplicate_counter() {
        let foreign = vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Debit, TOTAL_I64),
            row(2, "SALES", JournalSide::Credit, TOTAL_I64),
        ];
        let wrong_side = vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Credit, TOTAL_I64),
            row(2, ACCOUNT_CASH_VAULT, JournalSide::Debit, TOTAL_I64),
        ];
        let duplicate = vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Debit, TOTAL_I64),
            row(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 7_000),
            row(3, ACCOUNT_CASH_VAULT, JournalSide::Credit, 7_000),
        ];
        for rows in [foreign, wrong_side, duplicate] {
            assert_eq!(
                check(&STOCK_IN_TEMPLATE, &rows),
                Err(DomainError::InvalidPosPayload)
            );
        }
    }

    #[test]
    fn rejects_zero_or_negative_counter_rows() {
        let zero = vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Debit, TOTAL_I64),
            row(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, TOTAL_I64),
            row(3, ACCOUNT_AP_SUPPLIER, JournalSide::Credit, 0),
        ];
        let negative = vec![
            row(1, ACCOUNT_INVENTORY, JournalSide::Debit, TOTAL_I64),
            row(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 20_000),
            row(3, ACCOUNT_AP_SUPPLIER, JournalSide::Credit, -6_000),
        ];
        for rows in [zero, negative] {
            assert_eq!(
                check(&STOCK_IN_TEMPLATE, &rows),
                Err(DomainError::InvalidPosPayload)
            );
        }
    }

    #[test]
    fn rejects_total_that_does_not_fit_journal_amounts() {
        assert_eq!(
            validate_journal_matches(&STOCK_IN_TEMPLATE, u64::MAX, &stock_in_cash()),
            Err(DomainError::InvalidPosPayload)
        );
    }
}
