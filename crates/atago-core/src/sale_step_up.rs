//! Validation of `body.ext.step_up` for `sale_authorized` schema 2 (Fase 12B-3, irisan 3B-4).
//!
//! Enforces the 7 sales reason codes from RFC 12B-0 v5 §10.2, comparison direction against
//! `threshold_value`, and consistency with bill facts (`E-127`, `E-130..E-132`).

use crate::error::DomainError;
use crate::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use crate::journal_rows::JournalRow;
use crate::sale_journal_match::parse_and_validate_sale_v2_with_journal;
use crate::sale_pricing::{BillTotals, PaymentLegKind, RoundingDirection};
use crate::sale_v2::{SaleV2, EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Returns `true` if `reason` is one of the 7 sales-scoped step-up reasons (`RFC §10.2`).
pub const fn is_sale_authorized_reason(reason: StepUpReasonCode) -> bool {
    matches!(
        reason,
        StepUpReasonCode::DiscountOverThreshold
            | StepUpReasonCode::OpenPriceBelowMin
            | StepUpReasonCode::RoundingOverThreshold
            | StepUpReasonCode::CreditLimitExceeded
            | StepUpReasonCode::OverdueOverride
            | StepUpReasonCode::NegativeStockOverride
            | StepUpReasonCode::ContainerLoanOverThreshold
    )
}

fn total_discount_minor(sale: &SaleV2) -> Result<u64, DomainError> {
    let line_sum = sale
        .lines
        .iter()
        .try_fold(0_u64, |acc, line| acc.checked_add(line.line_discount_minor))
        .ok_or_else(invalid)?;
    line_sum
        .checked_add(sale.manual_discount_minor)
        .ok_or_else(invalid)
}

fn ar_credit_amount_minor(sale: &SaleV2) -> Option<u64> {
    sale.payment_legs
        .iter()
        .find(|leg| leg.kind == PaymentLegKind::ArCredit)
        .map(|leg| leg.amount_minor)
}

fn validate_discount_reason(sale: &SaleV2, ev: &StepUpEvidence) -> Result<(), DomainError> {
    let total = total_discount_minor(sale)?;
    if ev.observed_value <= ev.threshold_value || total == 0 || ev.observed_value != total {
        return Err(invalid());
    }
    Ok(())
}

fn validate_open_price_reason(sale: &SaleV2, ev: &StepUpEvidence) -> Result<(), DomainError> {
    let has_matching_line = sale
        .lines
        .iter()
        .any(|line| line.unit_price_minor == ev.observed_value);
    if ev.observed_value >= ev.threshold_value || !has_matching_line {
        return Err(invalid());
    }
    Ok(())
}

fn validate_rounding_reason(sale: &SaleV2, ev: &StepUpEvidence) -> Result<(), DomainError> {
    if ev.observed_value <= ev.threshold_value
        || sale.rounding_direction == RoundingDirection::None
        || sale.rounding_minor == 0
        || ev.observed_value != sale.rounding_minor
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_credit_or_overdue_reason(
    sale: &SaleV2,
    ev: &StepUpEvidence,
) -> Result<(), DomainError> {
    let Some(ar_amount) = ar_credit_amount_minor(sale) else {
        return Err(invalid());
    };
    if ev.observed_value <= ev.threshold_value {
        return Err(invalid());
    }
    if ev.reason_code == StepUpReasonCode::CreditLimitExceeded && ev.observed_value < ar_amount {
        return Err(invalid());
    }
    Ok(())
}

fn validate_stock_or_container_reason(
    sale: &SaleV2,
    ev: &StepUpEvidence,
) -> Result<(), DomainError> {
    if ev.observed_value <= ev.threshold_value {
        return Err(invalid());
    }
    if ev.reason_code == StepUpReasonCode::ContainerLoanOverThreshold && sale.customer_id.is_none()
    {
        return Err(invalid());
    }
    Ok(())
}

/// Validates `body.ext.step_up` rules against a parsed `sale_authorized` payload.
pub fn validate_sale_step_up(sale: &SaleV2, evidence: &StepUpEvidence) -> Result<(), DomainError> {
    if sale.event_type != EVENT_TYPE_SALE_AUTHORIZED
        || !sale.has_step_up
        || !is_sale_authorized_reason(evidence.reason_code)
    {
        return Err(invalid());
    }
    match evidence.reason_code {
        StepUpReasonCode::DiscountOverThreshold => validate_discount_reason(sale, evidence),
        StepUpReasonCode::OpenPriceBelowMin => validate_open_price_reason(sale, evidence),
        StepUpReasonCode::RoundingOverThreshold => validate_rounding_reason(sale, evidence),
        StepUpReasonCode::CreditLimitExceeded | StepUpReasonCode::OverdueOverride => {
            validate_credit_or_overdue_reason(sale, evidence)
        }
        StepUpReasonCode::NegativeStockOverride | StepUpReasonCode::ContainerLoanOverThreshold => {
            validate_stock_or_container_reason(sale, evidence)
        }
        _ => Err(invalid()),
    }
}

/// Validates step-up presence and rules for both `sale` (`None`) and `sale_authorized` (`Some`).
pub fn validate_sale_v2_step_up(sale: &SaleV2) -> Result<(), DomainError> {
    match sale.event_type.as_str() {
        EVENT_TYPE_SALE_V2 => {
            if sale.has_step_up || sale.step_up.is_some() {
                Err(invalid())
            } else {
                Ok(())
            }
        }
        EVENT_TYPE_SALE_AUTHORIZED => {
            let Some(evidence) = sale.step_up.as_ref() else {
                return Err(invalid());
            };
            validate_sale_step_up(sale, evidence)
        }
        _ => Err(invalid()),
    }
}

/// Parses and validates a `sale_authorized` schema-2 payload including totals, journal, and step-up.
pub fn parse_and_validate_sale_authorized(
    payload: &[u8],
) -> Result<(SaleV2, BillTotals, Vec<JournalRow>, StepUpEvidence), DomainError> {
    let (sale, totals, rows) =
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_AUTHORIZED, payload)?;
    let evidence = sale.step_up.ok_or_else(invalid)?;
    Ok((sale, totals, rows, evidence))
}
