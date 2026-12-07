//! Pure 128-bit Moving-Average Cost (HPP MAC), freight allocation, and FEFO batch deduction
//! planners for Phase 12B-1A slice D3 (`SPEC-12B1A-026`, `E-065`..`E-072`).

use std::cmp::Ordering;

use atago_core::constants::INVENTORY_QTY_SCALE;

use crate::error::ProjectorError;

/// Maximum scaled quantity representable in `NUMERIC(18,4)` (`99_999_999_999_999.9999`).
pub const MAX_NUMERIC_18_4_SCALED: i128 = 999_999_999_999_999_999;
const NO_EXPIRY_DATE: &str = "infinity";

/// Per-location owned inventory valuation and moving-average unit cost state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MacCostState {
    pub owned_qty_scaled: i128,
    pub total_cost_minor: i64,
    pub avg_unit_cost_minor: i64,
    pub needs_review: bool,
}

/// Physical stock balance slot in `atago.stock_balances` for one `(batch_code, expiry_date)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StockBatchSlot {
    pub batch_code: String,
    pub expiry_date: String,
    pub qty_scaled: i128,
}

/// Planned FEFO deduction slice from one `(batch_code, expiry_date)` slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FefoSlice {
    pub batch_code: String,
    pub expiry_date: String,
    pub deducted_qty_scaled: i128,
    pub needs_review: bool,
}

fn check_qty_bounds(qty_scaled: i128) -> Result<(), ProjectorError> {
    if !(-MAX_NUMERIC_18_4_SCALED..=MAX_NUMERIC_18_4_SCALED).contains(&qty_scaled) {
        return Err(ProjectorError::NumericOverflow);
    }
    Ok(())
}

fn qty_scale_u128() -> u128 {
    u128::from(INVENTORY_QTY_SCALE)
}

fn div_round_half_up_u128(num: u128, den: u128) -> Result<i64, ProjectorError> {
    if den == 0 {
        return Err(ProjectorError::NumericOverflow);
    }
    let half = den / 2;
    let rounded = num
        .checked_add(half)
        .ok_or(ProjectorError::NumericOverflow)?
        / den;
    i64::try_from(rounded).map_err(|_| ProjectorError::NumericOverflow)
}

fn compute_avg_unit_cost(
    total_cost_minor: i64,
    owned_qty_scaled: i128,
) -> Result<i64, ProjectorError> {
    if total_cost_minor < 0 || owned_qty_scaled <= 0 {
        return Err(ProjectorError::NumericOverflow);
    }
    let cost_u128 =
        u128::try_from(total_cost_minor).map_err(|_| ProjectorError::NumericOverflow)?;
    let qty_u128 = u128::try_from(owned_qty_scaled).map_err(|_| ProjectorError::NumericOverflow)?;
    let num = cost_u128
        .checked_mul(qty_scale_u128())
        .ok_or(ProjectorError::NumericOverflow)?;
    div_round_half_up_u128(num, qty_u128)
}

fn mul_qty_by_unit_cost_half_up(
    qty_scaled: u64,
    unit_cost_minor: i64,
) -> Result<i64, ProjectorError> {
    if unit_cost_minor < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let q = u128::from(qty_scaled);
    let c = u128::try_from(unit_cost_minor).map_err(|_| ProjectorError::NumericOverflow)?;
    let num = q.checked_mul(c).ok_or(ProjectorError::NumericOverflow)?;
    div_round_half_up_u128(num, qty_scale_u128())
}

/// Allocates `freight_minor` proportionally across `line_costs_minor` using 128-bit floor
/// division and assigns the remaining minor units to the line with the largest `line_cost_minor`
/// (earliest index breaks ties).
pub fn allocate_freight_minor(
    freight_minor: u64,
    line_costs_minor: &[u64],
) -> Result<Vec<i64>, ProjectorError> {
    if line_costs_minor.is_empty() {
        return if freight_minor == 0 {
            Ok(Vec::new())
        } else {
            Err(ProjectorError::MalformedEventPayload)
        };
    }
    if freight_minor == 0 {
        return Ok(vec![0; line_costs_minor.len()]);
    }

    let mut total_line_cost: u128 = 0;
    let mut best_idx: usize = 0;
    let mut best_cost: u64 = 0;
    for (idx, &cost) in line_costs_minor.iter().enumerate() {
        total_line_cost = total_line_cost
            .checked_add(u128::from(cost))
            .ok_or(ProjectorError::NumericOverflow)?;
        if idx == 0 || cost > best_cost {
            best_idx = idx;
            best_cost = cost;
        }
    }
    if total_line_cost == 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }

    let freight_u128 = u128::from(freight_minor);
    let mut allocated = Vec::with_capacity(line_costs_minor.len());
    let mut allocated_sum: u128 = 0;
    for &cost in line_costs_minor {
        let num = freight_u128
            .checked_mul(u128::from(cost))
            .ok_or(ProjectorError::NumericOverflow)?;
        let share_u128 = num / total_line_cost;
        allocated_sum = allocated_sum
            .checked_add(share_u128)
            .ok_or(ProjectorError::NumericOverflow)?;
        let share_i64 = i64::try_from(share_u128).map_err(|_| ProjectorError::NumericOverflow)?;
        allocated.push(share_i64);
    }

    let remainder_u128 = freight_u128
        .checked_sub(allocated_sum)
        .ok_or(ProjectorError::NumericOverflow)?;
    let remainder_i64 =
        i64::try_from(remainder_u128).map_err(|_| ProjectorError::NumericOverflow)?;
    if let Some(target) = allocated.get_mut(best_idx) {
        *target = target
            .checked_add(remainder_i64)
            .ok_or(ProjectorError::NumericOverflow)?;
    }
    Ok(allocated)
}

/// Updates moving-average cost state on inbound stock (`initial_stock`, `stock_in`,
/// `stock_in_bonus`, and `stock_adjustment` IN).
pub fn apply_mac_inbound(
    current: MacCostState,
    added_qty_scaled: u64,
    added_cost_minor: i64,
) -> Result<MacCostState, ProjectorError> {
    if added_qty_scaled == 0 || added_cost_minor < 0 || current.total_cost_minor < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let added_qty = i128::from(added_qty_scaled);
    let new_qty = current
        .owned_qty_scaled
        .checked_add(added_qty)
        .ok_or(ProjectorError::NumericOverflow)?;
    check_qty_bounds(new_qty)?;

    // Edge case #1: prior offline oversell (`owned_qty_scaled < 0`). Do not divide inbound cost
    // by a tiny net positive remainder; value the recovered positive units at the inbound rate
    // (or preserve prior avg cost if still <= 0) and flag for owner review.
    if current.owned_qty_scaled < 0 {
        let inbound_unit_cost = compute_avg_unit_cost(added_cost_minor, added_qty)?;
        if new_qty <= 0 {
            return Ok(MacCostState {
                owned_qty_scaled: new_qty,
                total_cost_minor: 0,
                avg_unit_cost_minor: inbound_unit_cost,
                needs_review: true,
            });
        }
        let pos_qty_u64 = u64::try_from(new_qty).map_err(|_| ProjectorError::NumericOverflow)?;
        let pos_val = mul_qty_by_unit_cost_half_up(pos_qty_u64, inbound_unit_cost)?;
        let avg = compute_avg_unit_cost(pos_val, new_qty)?;
        return Ok(MacCostState {
            owned_qty_scaled: new_qty,
            total_cost_minor: pos_val,
            avg_unit_cost_minor: avg,
            needs_review: true,
        });
    }

    let new_total_cost = current
        .total_cost_minor
        .checked_add(added_cost_minor)
        .ok_or(ProjectorError::NumericOverflow)?;
    let new_avg = compute_avg_unit_cost(new_total_cost, new_qty)?;
    Ok(MacCostState {
        owned_qty_scaled: new_qty,
        total_cost_minor: new_total_cost,
        avg_unit_cost_minor: new_avg,
        needs_review: current.needs_review,
    })
}

/// Computes the outbound valuation for a branch-to-branch `stock_transfer` using source MAC.
/// Returns `(transfer_cost_minor, needs_review)`.
pub fn compute_transfer_cost_minor(
    source: MacCostState,
    transfer_qty_scaled: u64,
) -> Result<(i64, bool), ProjectorError> {
    if transfer_qty_scaled == 0 || source.total_cost_minor < 0 || source.avg_unit_cost_minor < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let req_qty = i128::from(transfer_qty_scaled);
    if source.owned_qty_scaled <= 0 {
        return Ok((0, true));
    }
    if req_qty >= source.owned_qty_scaled {
        let short = req_qty > source.owned_qty_scaled;
        return Ok((source.total_cost_minor, source.needs_review || short));
    }
    let raw = mul_qty_by_unit_cost_half_up(transfer_qty_scaled, source.avg_unit_cost_minor)?;
    let capped = raw.min(source.total_cost_minor);
    Ok((capped, source.needs_review))
}

/// Updates moving-average cost state on outbound stock (`purchase_return`, `stock_adjustment` OUT,
/// and `stock_transfer` source).
pub fn apply_mac_outbound(
    current: MacCostState,
    removed_qty_scaled: u64,
    outbound_cost_minor: i64,
    check_expected_match: bool,
) -> Result<MacCostState, ProjectorError> {
    if removed_qty_scaled == 0 || outbound_cost_minor < 0 || current.total_cost_minor < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let rem_qty = i128::from(removed_qty_scaled);
    let new_qty = current
        .owned_qty_scaled
        .checked_sub(rem_qty)
        .ok_or(ProjectorError::NumericOverflow)?;
    check_qty_bounds(new_qty)?;

    let expected_cost =
        mul_qty_by_unit_cost_half_up(removed_qty_scaled, current.avg_unit_cost_minor)?;
    let cost_mismatch = check_expected_match && expected_cost != outbound_cost_minor;
    let went_negative = new_qty < 0;
    let underflow_cost = outbound_cost_minor > current.total_cost_minor;

    if new_qty <= 0 {
        // Edge case #2: zeroing residual dust cost when owned stock reaches 0 or goes negative.
        let dust_left = new_qty == 0 && current.total_cost_minor != outbound_cost_minor;
        return Ok(MacCostState {
            owned_qty_scaled: new_qty,
            total_cost_minor: 0,
            avg_unit_cost_minor: current.avg_unit_cost_minor,
            needs_review: current.needs_review
                || cost_mismatch
                || went_negative
                || underflow_cost
                || dust_left,
        });
    }

    let remaining_cost = current.total_cost_minor.saturating_sub(outbound_cost_minor);
    let new_avg = compute_avg_unit_cost(remaining_cost, new_qty)?;
    Ok(MacCostState {
        owned_qty_scaled: new_qty,
        total_cost_minor: remaining_cost,
        avg_unit_cost_minor: new_avg,
        needs_review: current.needs_review || cost_mismatch || underflow_cost,
    })
}

fn compare_fefo_slots(a: &StockBatchSlot, b: &StockBatchSlot) -> Ordering {
    match (
        a.expiry_date == NO_EXPIRY_DATE,
        b.expiry_date == NO_EXPIRY_DATE,
    ) {
        (true, true) => a.batch_code.cmp(&b.batch_code),
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => a
            .expiry_date
            .cmp(&b.expiry_date)
            .then_with(|| a.batch_code.cmp(&b.batch_code)),
    }
}

/// Plans FEFO (`expiry_date ASC`, `'infinity'` last, `batch_code ASC`) deductions across positive
/// `available_slots`, falling back to `('', 'infinity')` if physical stock is short.
pub fn plan_fefo_deductions(
    available_slots: &[StockBatchSlot],
    requested_qty_scaled: u64,
    mark_shortfall_review: bool,
) -> Result<Vec<FefoSlice>, ProjectorError> {
    if requested_qty_scaled == 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let mut sorted: Vec<StockBatchSlot> = available_slots
        .iter()
        .filter(|s| s.qty_scaled > 0)
        .cloned()
        .collect();
    sorted.sort_by(compare_fefo_slots);

    let mut remaining = i128::from(requested_qty_scaled);
    let mut slices = Vec::new();
    for slot in sorted {
        if remaining <= 0 {
            break;
        }
        let take = remaining.min(slot.qty_scaled);
        remaining = remaining
            .checked_sub(take)
            .ok_or(ProjectorError::NumericOverflow)?;
        slices.push(FefoSlice {
            batch_code: slot.batch_code,
            expiry_date: slot.expiry_date,
            deducted_qty_scaled: take,
            needs_review: false,
        });
    }

    if remaining > 0 {
        slices.push(FefoSlice {
            batch_code: String::new(),
            expiry_date: NO_EXPIRY_DATE.to_owned(),
            deducted_qty_scaled: remaining,
            needs_review: mark_shortfall_review,
        });
    }
    Ok(slices)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freight_allocation_assigns_remainder_to_largest_line_with_earliest_tie_break() {
        // Equal lines (full tie): remainder 1 goes to index 0.
        let eq = allocate_freight_minor(10_000, &[50_000, 50_000, 50_000]).unwrap_or_default();
        assert_eq!(eq, vec![3_334, 3_333, 3_333]);

        // Unequal lines: remainder goes to the highest-value line (index 1).
        let uneq = allocate_freight_minor(100, &[10_000, 30_000, 20_000]).unwrap_or_default();
        assert_eq!(uneq, vec![16, 51, 33]);
        assert_eq!(uneq.iter().sum::<i64>(), 100);
    }

    #[test]
    fn mac_inbound_and_bonus_dilute_average_cost_without_float() {
        let s0 = MacCostState::default();
        let s1 = apply_mac_inbound(s0, 100_000, 100_000).unwrap_or_default();
        assert_eq!(s1.owned_qty_scaled, 100_000);
        assert_eq!(s1.total_cost_minor, 100_000);
        assert_eq!(s1.avg_unit_cost_minor, 10_000);
        assert!(!s1.needs_review);

        // Purchase 10 more @ 12_000 + freight 20_000 = 140_000 -> total 240_000 / 20 = 12_000.
        let s2 = apply_mac_inbound(s1, 100_000, 140_000).unwrap_or_default();
        assert_eq!(s2.owned_qty_scaled, 200_000);
        assert_eq!(s2.total_cost_minor, 240_000);
        assert_eq!(s2.avg_unit_cost_minor, 12_000);

        // Bonus 2 units @ 0 -> 240_000 / 22 = 10_909.09 -> 10_909.
        let s3 = apply_mac_inbound(s2, 20_000, 0).unwrap_or_default();
        assert_eq!(s3.owned_qty_scaled, 220_000);
        assert_eq!(s3.total_cost_minor, 240_000);
        assert_eq!(s3.avg_unit_cost_minor, 10_909);
    }

    #[test]
    fn offline_oversell_recovery_does_not_inflate_unit_cost() {
        let oversold = MacCostState {
            owned_qty_scaled: -50_000,
            total_cost_minor: 0,
            avg_unit_cost_minor: 9_000,
            needs_review: true,
        };
        // Inbound 10 units @ 10_000 (100_000 total). Net owned becomes +5 units,
        // valued at 5 * 10_000 = 50_000 (NOT 100_000 / 5 = 20_000).
        let recovered = apply_mac_inbound(oversold, 100_000, 100_000).unwrap_or_default();
        assert_eq!(recovered.owned_qty_scaled, 50_000);
        assert_eq!(recovered.total_cost_minor, 50_000);
        assert_eq!(recovered.avg_unit_cost_minor, 10_000);
        assert!(recovered.needs_review);
    }

    #[test]
    fn outbound_zeroing_clears_dust_cost_and_retains_last_avg_cost() {
        let state = MacCostState {
            owned_qty_scaled: 30_000,
            total_cost_minor: 10_000,
            avg_unit_cost_minor: 3_333,
            needs_review: false,
        };
        let after = apply_mac_outbound(state, 30_000, 9_999, true).unwrap_or_default();
        assert_eq!(after.owned_qty_scaled, 0);
        assert_eq!(after.total_cost_minor, 0);
        assert_eq!(after.avg_unit_cost_minor, 3_333);
        assert!(after.needs_review);
    }

    #[test]
    fn fefo_orders_earliest_expiry_first_infinity_last_and_handles_shortfall() {
        let slots = vec![
            StockBatchSlot {
                batch_code: String::new(),
                expiry_date: NO_EXPIRY_DATE.to_owned(),
                qty_scaled: 20_000,
            },
            StockBatchSlot {
                batch_code: "B-LATE".to_owned(),
                expiry_date: "2027-06-01".to_owned(),
                qty_scaled: 30_000,
            },
            StockBatchSlot {
                batch_code: "B-EARLY".to_owned(),
                expiry_date: "2026-01-01".to_owned(),
                qty_scaled: 10_000,
            },
        ];
        // Request 7.5 units when only 6.0 units exist across batches -> 1.5 shortfall.
        let slices = plan_fefo_deductions(&slots, 75_000, true).unwrap_or_default();
        assert_eq!(slices.len(), 4);
        assert_eq!(
            slices.first().map(|s| s.batch_code.as_str()),
            Some("B-EARLY")
        );
        assert_eq!(slices.first().map(|s| s.deducted_qty_scaled), Some(10_000));
        assert_eq!(slices.get(1).map(|s| s.batch_code.as_str()), Some("B-LATE"));
        assert_eq!(slices.get(1).map(|s| s.deducted_qty_scaled), Some(30_000));
        assert_eq!(
            slices.get(2).map(|s| s.expiry_date.as_str()),
            Some("infinity")
        );
        assert_eq!(slices.get(2).map(|s| s.deducted_qty_scaled), Some(20_000));
        assert_eq!(slices.get(3).map(|s| s.deducted_qty_scaled), Some(15_000));
        assert_eq!(slices.get(3).map(|s| s.needs_review), Some(true));
    }

    #[test]
    fn overflow_returns_numeric_overflow_error() {
        let err = apply_mac_inbound(MacCostState::default(), 1, i64::MAX);
        assert_eq!(err, Err(ProjectorError::NumericOverflow));
    }
}
