//! Pure integer financial arithmetic aligned with `12B-3` (`sale_pricing`, zero floats).

use crate::constants::{BPS_SCALE, NEURO_MAX_AMOUNT_MINOR, NEURO_QTY_SCALE};
use crate::error::NeuroError;

/// Overflow-free half-up integer division over `u128` (`r / d >= 1/2` rounds up).
pub fn divide_half_up_u128(numerator: u128, denominator: u128) -> Result<u128, NeuroError> {
    if denominator == 0 {
        return Err(NeuroError::InvalidQuantity);
    }
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    let complement = denominator
        .checked_sub(remainder)
        .ok_or(NeuroError::InvalidAmount)?;
    if remainder >= complement {
        quotient.checked_add(1).ok_or(NeuroError::InvalidAmount)
    } else {
        Ok(quotient)
    }
}

/// Computes `half_up(qty_scaled * unit_price_minor / 10_000)` fail-closed before `u128`.
pub fn scale_amount_half_up(qty_scaled: u64, unit_price_minor: i64) -> Result<i64, NeuroError> {
    if unit_price_minor < 0 {
        return Err(NeuroError::InvalidAmount);
    }
    if qty_scaled == 0 || qty_scaled > NEURO_MAX_AMOUNT_MINOR {
        return Err(NeuroError::InvalidQuantity);
    }
    let price_u128 = u128::try_from(unit_price_minor).map_err(|_| NeuroError::InvalidAmount)?;
    let product = u128::from(qty_scaled)
        .checked_mul(price_u128)
        .ok_or(NeuroError::InvalidAmount)?;
    let scaled = divide_half_up_u128(product, u128::from(NEURO_QTY_SCALE))?;
    i64::try_from(scaled).map_err(|_| NeuroError::InvalidAmount)
}

/// Computes exact line net total (`gross - line_discount_minor`) fail-closed on negative/excess.
pub fn compute_line_total(
    qty_scaled: u64,
    unit_price_minor: i64,
    line_discount_minor: i64,
) -> Result<i64, NeuroError> {
    if unit_price_minor < 0 || line_discount_minor < 0 {
        return Err(NeuroError::InvalidAmount);
    }
    let gross = scale_amount_half_up(qty_scaled, unit_price_minor)?;
    if line_discount_minor > gross {
        return Err(NeuroError::InvalidAmount);
    }
    gross
        .checked_sub(line_discount_minor)
        .ok_or(NeuroError::InvalidAmount)
}

/// Computes `sum(lines) - bill_discount + tax + fee + rounding` (supports signed `rounding`).
pub fn compute_grand_total(
    line_totals: &[i64],
    bill_discount_minor: i64,
    tax_minor: i64,
    fee_minor: i64,
    rounding_minor: i64,
) -> Result<i64, NeuroError> {
    if bill_discount_minor < 0 || tax_minor < 0 || fee_minor < 0 || rounding_minor == i64::MIN {
        return Err(NeuroError::InvalidAmount);
    }
    let mut subtotal: i128 = 0;
    for &line in line_totals {
        if line < 0 {
            return Err(NeuroError::InvalidAmount);
        }
        subtotal = subtotal
            .checked_add(i128::from(line))
            .ok_or(NeuroError::InvalidAmount)?;
    }
    let disc = i128::from(bill_discount_minor);
    if disc > subtotal {
        return Err(NeuroError::InvalidAmount);
    }
    let total = subtotal
        .checked_sub(disc)
        .and_then(|v| v.checked_add(i128::from(tax_minor)))
        .and_then(|v| v.checked_add(i128::from(fee_minor)))
        .and_then(|v| v.checked_add(i128::from(rounding_minor)))
        .ok_or(NeuroError::InvalidAmount)?;
    if total < 0 {
        return Err(NeuroError::InvalidAmount);
    }
    i64::try_from(total).map_err(|_| NeuroError::InvalidAmount)
}

/// Computes relative deviation in basis points (`|observed - reference| * 10_000 / reference`).
pub fn deviation_bps(observed_minor: i64, reference_minor: i64) -> Result<u16, NeuroError> {
    if observed_minor < 0 || reference_minor <= 0 {
        return Err(NeuroError::InvalidAmount);
    }
    let diff = observed_minor.abs_diff(reference_minor);
    let num = u128::from(diff)
        .checked_mul(u128::from(BPS_SCALE))
        .ok_or(NeuroError::InvalidAmount)?;
    let den = u128::try_from(reference_minor).map_err(|_| NeuroError::InvalidAmount)?;
    let bps = divide_half_up_u128(num, den)?;
    Ok(u16::try_from(bps).unwrap_or(u16::MAX))
}
