//! Allocation log of schema-2 sales (Fase 12B-3, irisan 3E-1a): for every deduction, the batch
//! slices taken and their share of the HPP, so a later void or return can restore stock to the
//! original batch at the original cost. Rows are append-only (migration `0040`).

use atago_core::constants::{INVENTORY_QTY_SCALE, UUID_LEN};
use postgres::Transaction;

use crate::cost_mac::FefoSlice;
use crate::error::{map_pg_error, ProjectorError};

const HALF_DIVISOR: i128 = 2;

const SQL_INSERT_ALLOCATION: &str = "INSERT INTO atago.sale_stock_allocations ( \
     tenant_id, sale_event_id, line_no, item_id, location_id, batch_code, expiry_date, \
     qty, cost_minor, costed, needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, $6, $7::text::date, \
     $8::bigint::numeric / $9::bigint::numeric, $10, $11, $12 \
 )";

/// Where an allocation belongs: the tenant, the sale, its line, and the branch deducted from.
pub(crate) struct AllocationScope<'a> {
    pub(crate) tenant: &'a [u8],
    pub(crate) sale_event: &'a [u8],
    pub(crate) location: &'a [u8; UUID_LEN],
    pub(crate) line_no: i32,
}

/// Merges slices that share `(batch_code, expiry_date)`, keeping first-seen order. An oversell
/// slice reuses the key of an existing `('', 'infinity')` slot, and the table key is unique.
pub(crate) fn merge_slices(slices: &[FefoSlice]) -> Result<Vec<FefoSlice>, ProjectorError> {
    let mut merged: Vec<FefoSlice> = Vec::with_capacity(slices.len());
    for slice in slices {
        let same = merged
            .iter_mut()
            .find(|m| m.batch_code == slice.batch_code && m.expiry_date == slice.expiry_date);
        match same {
            Some(existing) => {
                existing.deducted_qty_scaled = existing
                    .deducted_qty_scaled
                    .checked_add(slice.deducted_qty_scaled)
                    .ok_or(ProjectorError::NumericOverflow)?;
                existing.needs_review = existing.needs_review || slice.needs_review;
            }
            None => merged.push(slice.clone()),
        }
    }
    Ok(merged)
}

fn half_up_share(total_cost: i128, qty: i128, total_qty: i128) -> Result<i128, ProjectorError> {
    let product = total_cost
        .checked_mul(qty)
        .ok_or(ProjectorError::NumericOverflow)?;
    let half = total_qty
        .checked_div(HALF_DIVISOR)
        .ok_or(ProjectorError::NumericOverflow)?;
    product
        .checked_add(half)
        .and_then(|v| v.checked_div(total_qty))
        .ok_or(ProjectorError::NumericOverflow)
}

/// Splits `total_cost_minor` over the slices in proportion to their quantity (half-up). The last
/// slice takes the remainder, and no share exceeds what is left, so the parts sum exactly.
pub(crate) fn split_cost_minor(
    slices: &[FefoSlice],
    total_cost_minor: i64,
) -> Result<Vec<i64>, ProjectorError> {
    let total_qty = slices
        .iter()
        .try_fold(0i128, |acc, s| acc.checked_add(s.deducted_qty_scaled))
        .ok_or(ProjectorError::NumericOverflow)?;
    if total_qty <= 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let total_cost = i128::from(total_cost_minor);
    let last = slices.len().saturating_sub(1);
    let mut remaining = total_cost;
    let mut shares = Vec::with_capacity(slices.len());
    for (idx, slice) in slices.iter().enumerate() {
        let share = if idx == last {
            remaining
        } else {
            half_up_share(total_cost, slice.deducted_qty_scaled, total_qty)?.min(remaining)
        };
        remaining = remaining
            .checked_sub(share)
            .ok_or(ProjectorError::NumericOverflow)?;
        shares.push(i64::try_from(share).map_err(|_| ProjectorError::NumericOverflow)?);
    }
    Ok(shares)
}

fn insert_allocation(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    item: &[u8; UUID_LEN],
    row: (&FefoSlice, i64),
    costed: bool,
) -> Result<(), ProjectorError> {
    let (slice, cost_minor) = row;
    let item_b: &[u8] = item;
    let loc_b: &[u8] = scope.location;
    let qty =
        i64::try_from(slice.deducted_qty_scaled).map_err(|_| ProjectorError::NumericOverflow)?;
    let scale = i64::try_from(INVENTORY_QTY_SCALE).map_err(|_| ProjectorError::NumericOverflow)?;
    tx.execute(
        SQL_INSERT_ALLOCATION,
        &[
            &scope.tenant,
            &scope.sale_event,
            &scope.line_no,
            &item_b,
            &loc_b,
            &slice.batch_code,
            &slice.expiry_date,
            &qty,
            &scale,
            &cost_minor,
            &costed,
            &slice.needs_review,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

/// Records the slices of one deduction. `cost_minor` is `None` when HPP was not touched
/// (consignment): rows are then stored uncosted with zero cost.
pub(crate) fn record_allocations(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    item: &[u8; UUID_LEN],
    slices: &[FefoSlice],
    cost_minor: Option<i64>,
) -> Result<(), ProjectorError> {
    let merged = merge_slices(slices)?;
    let costs = split_cost_minor(&merged, cost_minor.unwrap_or(0))?;
    let costed = cost_minor.is_some();
    for row in merged.iter().zip(costs) {
        insert_allocation(tx, scope, item, row, costed)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{merge_slices, split_cost_minor};
    use crate::cost_mac::FefoSlice;
    use crate::error::ProjectorError;

    const NO_EXPIRY: &str = "infinity";

    fn slice(batch: &str, expiry: &str, qty_scaled: i128, review: bool) -> FefoSlice {
        FefoSlice {
            batch_code: batch.to_owned(),
            expiry_date: expiry.to_owned(),
            deducted_qty_scaled: qty_scaled,
            needs_review: review,
        }
    }

    #[test]
    fn split_gives_the_rounding_remainder_to_the_last_slice() -> Result<(), ProjectorError> {
        let slices = [
            slice("A", "2027-02-15", 10_000, false),
            slice("B", "2027-06-01", 20_000, false),
        ];
        assert_eq!(split_cost_minor(&slices, 1_000)?, vec![333, 667]);
        Ok(())
    }

    #[test]
    fn split_never_exceeds_the_total_even_when_every_share_rounds_up() -> Result<(), ProjectorError>
    {
        let slices: Vec<FefoSlice> = (0..6)
            .map(|i| slice(&format!("B{i}"), NO_EXPIRY, 10_000, false))
            .collect();
        let shares = split_cost_minor(&slices, 4)?;
        assert_eq!(shares, vec![1, 1, 1, 1, 0, 0]);
        assert_eq!(shares.iter().sum::<i64>(), 4);
        Ok(())
    }

    #[test]
    fn split_gives_the_whole_remainder_to_the_last_slice_when_shares_round_down(
    ) -> Result<(), ProjectorError> {
        let slices: Vec<FefoSlice> = (0..3)
            .map(|i| slice(&format!("B{i}"), NO_EXPIRY, 10_000, false))
            .collect();
        assert_eq!(split_cost_minor(&slices, 100)?, vec![33, 33, 34]);
        Ok(())
    }

    #[test]
    fn split_rejects_an_empty_or_zero_quantity_plan() {
        assert_eq!(
            split_cost_minor(&[], 10),
            Err(ProjectorError::MalformedEventPayload)
        );
        assert_eq!(
            split_cost_minor(&[slice("A", NO_EXPIRY, 0, false)], 10),
            Err(ProjectorError::MalformedEventPayload)
        );
    }

    #[test]
    fn merge_combines_slices_with_the_same_key_and_keeps_first_seen_order(
    ) -> Result<(), ProjectorError> {
        let slices = [
            slice("", NO_EXPIRY, 40_000, false),
            slice("N1", "2027-02-15", 10_000, false),
            slice("", NO_EXPIRY, 60_000, true),
        ];
        let merged = merge_slices(&slices)?;
        assert_eq!(
            merged,
            vec![
                slice("", NO_EXPIRY, 100_000, true),
                slice("N1", "2027-02-15", 10_000, false),
            ]
        );
        Ok(())
    }
}
