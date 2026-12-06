//! Cost rules shared by journaled stock movements (`initial_stock`, `stock_in`,
//! `stock_adjustment`, `purchase_return`, RFC 12B-0 v5, chapters 9 and 10.3).
//!
//! Pure functions only: no I/O, no clock. `atago_core::admit()` is not touched.

use crate::constants::{INVENTORY_QTY_SCALE, MAX_AMOUNT_MINOR};
use crate::error::DomainError;
use crate::stock_movement_common::StockLineSpec;

/// Doubling factor used to round a division half up with integers only.
const HALF_UP_FACTOR: u128 = 2;

/// How strictly each line must carry a cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineCostRule {
    /// Every line cost is greater than zero (`stock_in`).
    EveryLinePositive,
    /// A line may cost zero, but the document total must be greater than zero.
    ZeroLineAllowed,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Unit cost implied by a line total: `line_cost * QTY_SCALE / base_qty`, rounded half up.
///
/// Rules: errata E-028 (ratified 2026-12-06).
pub fn derive_unit_cost_minor(
    line_cost_minor: u64,
    base_qty_scaled: u64,
) -> Result<u64, DomainError> {
    let qty = u128::from(base_qty_scaled);
    let numerator = u128::from(line_cost_minor)
        .checked_mul(u128::from(INVENTORY_QTY_SCALE))
        .ok_or_else(invalid)?;
    let doubled = numerator
        .checked_mul(HALF_UP_FACTOR)
        .and_then(|value| value.checked_add(qty))
        .ok_or_else(invalid)?;
    let divisor = qty.checked_mul(HALF_UP_FACTOR).ok_or_else(invalid)?;
    let unit = doubled.checked_div(divisor).ok_or_else(invalid)?;
    let unit = u64::try_from(unit).map_err(|_| invalid())?;
    if unit > MAX_AMOUNT_MINOR {
        Err(invalid())
    } else {
        Ok(unit)
    }
}

fn validate_one_line(line: &StockLineSpec, rule: LineCostRule) -> Result<u64, DomainError> {
    let derived = derive_unit_cost_minor(line.line_cost_minor, line.base_qty_scaled)?;
    let positive_ok = rule != LineCostRule::EveryLinePositive || line.line_cost_minor > 0;
    if derived != line.unit_cost_minor || !positive_ok {
        return Err(invalid());
    }
    Ok(line.line_cost_minor)
}

/// Checks every line cost and returns the sum of all line costs.
///
/// Rules: errata E-029, E-030 (ratified 2026-12-06).
pub fn validate_line_costs(
    lines: &[StockLineSpec],
    rule: LineCostRule,
) -> Result<u64, DomainError> {
    let total = lines.iter().try_fold(0_u64, |sum, line| {
        let cost = validate_one_line(line, rule)?;
        sum.checked_add(cost)
            .filter(|next| *next <= MAX_AMOUNT_MINOR)
            .ok_or_else(invalid)
    })?;
    if total == 0 {
        Err(invalid())
    } else {
        Ok(total)
    }
}

/// Inventory value of a document: line costs plus freight, never above `MAX_AMOUNT_MINOR`.
pub fn inventory_total_minor(lines_total: u64, freight_minor: u64) -> Result<u64, DomainError> {
    lines_total
        .checked_add(freight_minor)
        .filter(|total| *total <= MAX_AMOUNT_MINOR)
        .ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE_UNIT: u64 = INVENTORY_QTY_SCALE;
    const THREE_UNITS: u64 = 30_000;

    fn line(base_qty_scaled: u64, unit_cost_minor: u64, line_cost_minor: u64) -> StockLineSpec {
        StockLineSpec {
            item_id: [0x51; 16],
            base_qty_scaled,
            unit_cost_minor,
            line_cost_minor,
            batch_code: String::new(),
            expiry_date_utc: String::new(),
            serial_numbers: Vec::new(),
        }
    }

    #[test]
    fn derive_rounds_half_up() {
        assert_eq!(derive_unit_cost_minor(10_000, THREE_UNITS), Ok(3_333));
        assert_eq!(derive_unit_cost_minor(1, 20_000), Ok(1));
        assert_eq!(derive_unit_cost_minor(1, THREE_UNITS), Ok(0));
        assert_eq!(derive_unit_cost_minor(2, THREE_UNITS), Ok(1));
        assert_eq!(derive_unit_cost_minor(0, ONE_UNIT), Ok(0));
    }

    #[test]
    fn derive_rejects_zero_quantity_and_overflow() {
        assert_eq!(
            derive_unit_cost_minor(5, 0),
            Err(DomainError::InvalidPosPayload)
        );
        assert_eq!(
            derive_unit_cost_minor(MAX_AMOUNT_MINOR, 1),
            Err(DomainError::InvalidPosPayload)
        );
        assert_eq!(
            derive_unit_cost_minor(MAX_AMOUNT_MINOR, ONE_UNIT),
            Ok(MAX_AMOUNT_MINOR)
        );
    }

    #[test]
    fn costs_sum_for_valid_lines() {
        let lines = [
            line(ONE_UNIT, 4_000, 4_000),
            line(THREE_UNITS, 3_333, 10_000),
        ];
        assert_eq!(
            validate_line_costs(&lines, LineCostRule::EveryLinePositive),
            Ok(14_000)
        );
        assert_eq!(
            validate_line_costs(&lines, LineCostRule::ZeroLineAllowed),
            Ok(14_000)
        );
    }

    #[test]
    fn costs_reject_unit_cost_that_does_not_match_line_total() {
        let lines = [line(ONE_UNIT, 3_999, 4_000)];
        assert_eq!(
            validate_line_costs(&lines, LineCostRule::ZeroLineAllowed),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn positive_rule_rejects_a_free_line() {
        let lines = [line(ONE_UNIT, 4_000, 4_000), line(ONE_UNIT, 0, 0)];
        assert_eq!(
            validate_line_costs(&lines, LineCostRule::EveryLinePositive),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn zero_allowed_rule_needs_positive_document_total() {
        let mixed = [line(ONE_UNIT, 4_000, 4_000), line(ONE_UNIT, 0, 0)];
        assert_eq!(
            validate_line_costs(&mixed, LineCostRule::ZeroLineAllowed),
            Ok(4_000)
        );
        let all_free = [line(ONE_UNIT, 0, 0)];
        assert_eq!(
            validate_line_costs(&all_free, LineCostRule::ZeroLineAllowed),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn costs_reject_sum_overflow_and_accept_single_maximum() {
        let huge = line(ONE_UNIT, MAX_AMOUNT_MINOR, MAX_AMOUNT_MINOR);
        assert_eq!(
            validate_line_costs(std::slice::from_ref(&huge), LineCostRule::EveryLinePositive),
            Ok(MAX_AMOUNT_MINOR)
        );
        assert_eq!(
            validate_line_costs(&[huge.clone(), huge], LineCostRule::EveryLinePositive),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn inventory_total_adds_freight_within_limit() {
        assert_eq!(inventory_total_minor(100, 20), Ok(120));
        assert_eq!(
            inventory_total_minor(MAX_AMOUNT_MINOR, 1),
            Err(DomainError::InvalidPosPayload)
        );
    }
}
