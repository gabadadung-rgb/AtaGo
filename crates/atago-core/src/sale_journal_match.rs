//! Bill-total recomputation and 1:1 journal matching for `sale` and `sale_authorized` schema 2
//! (Fase 12B-3, irisan 3B-3).
//!
//! Covers RFC 12B-0 v5 sections 4.2, 9, 10.1, 11 and errata E-110..E-121.

use std::collections::{BTreeMap, BTreeSet};

use crate::cbor::decode_deterministic;
use crate::error::DomainError;
use crate::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use crate::sale_pricing::{
    compute_bill_totals, scale_amount, validate_payment_legs, validate_rounding_policy, BillInput,
    BillTotals, PaymentLeg, PaymentLegKind, RoundingDirection, TaxMode,
};
use crate::sale_step_up::validate_sale_v2_step_up;
use crate::sale_v2::{parse_sale_v2, SaleV2};

pub const ACCOUNT_CASH_DRAWER: &str = "CASH_DRAWER";
pub const ACCOUNT_BANK_QRIS: &str = "BANK_QRIS";
pub const ACCOUNT_BANK_TRANSFER: &str = "BANK_TRANSFER";
pub const ACCOUNT_AR_RECEIVABLE: &str = "AR_RECEIVABLE";
pub const ACCOUNT_CUSTOMER_ADVANCE_LIABILITY: &str = "CUSTOMER_ADVANCE_LIABILITY";
pub const ACCOUNT_SALES_DISCOUNT: &str = "SALES_DISCOUNT";
pub const ACCOUNT_ROUNDING_LOSS: &str = "ROUNDING_LOSS";
pub const ACCOUNT_SALES: &str = "SALES";
pub const ACCOUNT_CONTAINER_SALES: &str = "CONTAINER_SALES";
pub const ACCOUNT_CONTAINER_DEPOSIT: &str = "CONTAINER_DEPOSIT";
pub const ACCOUNT_SERVICE_CHARGE_PAYABLE: &str = "SERVICE_CHARGE_PAYABLE";
pub const ACCOUNT_TAX_PAYABLE: &str = "TAX_PAYABLE";
pub const ACCOUNT_ROUNDING_GAIN: &str = "ROUNDING_GAIN";
pub const ACCOUNT_CLEARING_DIGITAL_PAYMENT: &str = "CLEARING_DIGITAL_PAYMENT";
pub const ACCOUNT_CLEARING_EDC_DEBIT: &str = "CLEARING_EDC_DEBIT";
pub const ACCOUNT_CLEARING_EDC_CREDIT: &str = "CLEARING_EDC_CREDIT";

type ExpectedJournalMap = BTreeMap<&'static str, (JournalSide, i64)>;

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn to_positive_i64(value: u64) -> Result<i64, DomainError> {
    let signed = i64::try_from(value).map_err(|_| invalid())?;
    if signed <= 0 {
        return Err(invalid());
    }
    Ok(signed)
}

const fn leg_account_code(kind: PaymentLegKind) -> &'static str {
    match kind {
        PaymentLegKind::Cash => ACCOUNT_CASH_DRAWER,
        PaymentLegKind::BankQris => ACCOUNT_BANK_QRIS,
        PaymentLegKind::BankTransfer => ACCOUNT_BANK_TRANSFER,
        PaymentLegKind::ArCredit => ACCOUNT_AR_RECEIVABLE,
        PaymentLegKind::CustomerAdvance => ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
        PaymentLegKind::DigitalClearing => ACCOUNT_CLEARING_DIGITAL_PAYMENT,
        PaymentLegKind::EdcDebit => ACCOUNT_CLEARING_EDC_DEBIT,
        PaymentLegKind::EdcCredit => ACCOUNT_CLEARING_EDC_CREDIT,
    }
}

fn verify_line_subtotals(sale: &SaleV2) -> Result<Vec<u64>, DomainError> {
    let mut line_nets = Vec::with_capacity(sale.lines.len());
    for line in &sale.lines {
        let expected_subtotal = scale_amount(line.qty_scaled, line.unit_price_minor)?;
        if line.line_subtotal_minor != expected_subtotal {
            return Err(invalid());
        }
        if line
            .line_subtotal_minor
            .checked_sub(line.line_discount_minor)
            != Some(line.line_net_minor)
        {
            return Err(invalid());
        }
        line_nets.push(line.line_net_minor);
    }
    Ok(line_nets)
}

fn to_pricing_legs(sale: &SaleV2) -> Vec<PaymentLeg> {
    sale.payment_legs
        .iter()
        .map(|leg| PaymentLeg {
            kind: leg.kind,
            amount_minor: leg.amount_minor,
        })
        .collect()
}

/// Recomputes and validates line subtotals, bill totals, payment legs, and rounding policy.
pub fn validate_sale_v2_totals(sale: &SaleV2) -> Result<BillTotals, DomainError> {
    let line_nets = verify_line_subtotals(sale)?;
    let totals = compute_bill_totals(&BillInput {
        line_nets: &line_nets,
        manual_discount_minor: sale.manual_discount_minor,
        service_charge_bps: sale.service_charge_bps,
        tax_mode: sale.tax_mode,
        tax_bps: sale.tax_bps,
        rounding_direction: sale.rounding_direction,
        rounding_minor: sale.rounding_minor,
    })?;
    if totals.service_charge_minor != sale.service_charge_minor
        || totals.tax_minor != sale.tax_minor
    {
        return Err(invalid());
    }
    let legs = to_pricing_legs(sale);
    validate_payment_legs(&legs, totals.net_payable_minor, sale.customer_id.is_some())?;
    validate_rounding_policy(sale.rounding_direction, sale.rounding_minor, &legs)?;
    Ok(totals)
}

fn add_debit_legs(sale: &SaleV2, expected: &mut ExpectedJournalMap) -> Result<(), DomainError> {
    for leg in &sale.payment_legs {
        let account = leg_account_code(leg.kind);
        let amount = to_positive_i64(leg.amount_minor)?;
        if let Some((_side, existing)) = expected.get_mut(account) {
            *existing = existing.checked_add(amount).ok_or_else(invalid)?;
        } else {
            expected.insert(account, (JournalSide::Debit, amount));
        }
    }
    Ok(())
}

fn insert_if_positive(
    expected: &mut ExpectedJournalMap,
    account: &'static str,
    side: JournalSide,
    amount_minor: u64,
) -> Result<(), DomainError> {
    if amount_minor == 0 {
        return Ok(());
    }
    let amount = to_positive_i64(amount_minor)?;
    if expected.insert(account, (side, amount)).is_some() {
        return Err(invalid());
    }
    Ok(())
}

fn expected_sales_credit_minor(sale: &SaleV2, totals: &BillTotals) -> Result<u64, DomainError> {
    let sales_minor = match sale.tax_mode {
        TaxMode::Inclusive if totals.tax_minor > 0 => totals
            .gross_items_minor
            .checked_sub(totals.tax_minor)
            .ok_or_else(invalid)?,
        _ => totals.gross_items_minor,
    };
    if sales_minor == 0 {
        return Err(invalid());
    }
    Ok(sales_minor)
}

fn add_debit_adjustments(
    totals: &BillTotals,
    expected: &mut ExpectedJournalMap,
) -> Result<(), DomainError> {
    insert_if_positive(
        expected,
        ACCOUNT_SALES_DISCOUNT,
        JournalSide::Debit,
        totals.manual_discount_minor,
    )?;
    if totals.rounding_direction == RoundingDirection::Loss {
        insert_if_positive(
            expected,
            ACCOUNT_ROUNDING_LOSS,
            JournalSide::Debit,
            totals.rounding_minor,
        )?;
    }
    Ok(())
}

fn is_sales_or_container_credit_account(account_code: &str) -> bool {
    matches!(
        account_code,
        ACCOUNT_SALES | ACCOUNT_CONTAINER_SALES | ACCOUNT_CONTAINER_DEPOSIT
    )
}

fn sale_allows_container_credit_split(sale: &SaleV2) -> bool {
    sale.container.as_ref().is_some_and(|ext| {
        ext.rows
            .iter()
            .any(|row| row.bought_or_deposit_qty_scaled > 0)
    })
}

fn add_non_sales_credit_rows(
    totals: &BillTotals,
    expected: &mut ExpectedJournalMap,
) -> Result<(), DomainError> {
    insert_if_positive(
        expected,
        ACCOUNT_SERVICE_CHARGE_PAYABLE,
        JournalSide::Credit,
        totals.service_charge_minor,
    )?;
    insert_if_positive(
        expected,
        ACCOUNT_TAX_PAYABLE,
        JournalSide::Credit,
        totals.tax_minor,
    )?;
    if totals.rounding_direction == RoundingDirection::Gain {
        insert_if_positive(
            expected,
            ACCOUNT_ROUNDING_GAIN,
            JournalSide::Credit,
            totals.rounding_minor,
        )?;
    }
    Ok(())
}

fn build_expected_journal(
    sale: &SaleV2,
    totals: &BillTotals,
    include_sales_row: bool,
) -> Result<(ExpectedJournalMap, i64), DomainError> {
    let sales_credit = expected_sales_credit_minor(sale, totals)?;
    let sales_credit_i64 = to_positive_i64(sales_credit)?;
    let mut expected = BTreeMap::new();
    add_debit_legs(sale, &mut expected)?;
    add_debit_adjustments(totals, &mut expected)?;
    if include_sales_row {
        insert_if_positive(
            &mut expected,
            ACCOUNT_SALES,
            JournalSide::Credit,
            sales_credit,
        )?;
    }
    add_non_sales_credit_rows(totals, &mut expected)?;
    Ok((expected, sales_credit_i64))
}

fn validate_split_container_journal(
    mut expected: ExpectedJournalMap,
    expected_sales_i64: i64,
    rows: &[JournalRow],
) -> Result<(), DomainError> {
    let mut seen_credit_accounts: BTreeSet<&str> = BTreeSet::new();
    let mut credit_sum: i64 = 0;
    for row in rows {
        if row.amount_minor <= 0 {
            return Err(invalid());
        }
        if is_sales_or_container_credit_account(&row.account_code) {
            if row.side != JournalSide::Credit
                || !seen_credit_accounts.insert(row.account_code.as_str())
            {
                return Err(invalid());
            }
            credit_sum = credit_sum
                .checked_add(row.amount_minor)
                .ok_or_else(invalid)?;
            continue;
        }
        let Some((expected_side, expected_amount)) = expected.remove(row.account_code.as_str())
        else {
            return Err(invalid());
        };
        if row.side != expected_side || row.amount_minor != expected_amount {
            return Err(invalid());
        }
    }
    if !expected.is_empty() || seen_credit_accounts.is_empty() || credit_sum != expected_sales_i64 {
        return Err(invalid());
    }
    Ok(())
}

/// Validates that `body.entries` (`JournalRow`) match the bill 1:1 with no duplicate accounts.
pub fn validate_sale_v2_journal(
    sale: &SaleV2,
    totals: &BillTotals,
    rows: &[JournalRow],
) -> Result<(), DomainError> {
    if sale_allows_container_credit_split(sale) {
        let (expected, sales_credit_i64) = build_expected_journal(sale, totals, false)?;
        return validate_split_container_journal(expected, sales_credit_i64, rows);
    }
    let (mut expected, _) = build_expected_journal(sale, totals, true)?;
    if rows.len() != expected.len() {
        return Err(invalid());
    }
    for row in rows {
        if row.amount_minor <= 0 {
            return Err(invalid());
        }
        let Some((expected_side, expected_amount)) = expected.remove(row.account_code.as_str())
        else {
            return Err(invalid());
        };
        if row.side != expected_side || row.amount_minor != expected_amount {
            return Err(invalid());
        }
    }
    if !expected.is_empty() {
        return Err(invalid());
    }
    Ok(())
}

/// Parses a `sale` / `sale_authorized` schema-2 payload and validates totals and journal rows.
pub fn parse_and_validate_sale_v2_with_journal(
    event_type: &str,
    payload: &[u8],
) -> Result<(SaleV2, BillTotals, Vec<JournalRow>), DomainError> {
    let sale = parse_sale_v2(event_type, payload)?;
    let root = decode_deterministic(payload)?;
    let rows = extract_journal_rows(&root).map_err(|_| invalid())?;
    if rows.is_empty() {
        return Err(invalid());
    }
    validate_sale_v2_step_up(&sale)?;
    let totals = validate_sale_v2_totals(&sale)?;
    validate_sale_v2_journal(&sale, &totals, &rows)?;
    Ok((sale, totals, rows))
}
