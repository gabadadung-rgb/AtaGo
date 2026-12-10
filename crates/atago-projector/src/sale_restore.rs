//! Restores stock, HPP and serials of a voided schema-2 sale (Fase 12B-3, irisan 3E-1b).
//! With allocation rows (`0040`) every slice returns to its original batch at its original
//! cost. Without them (sale projected before `0040`) the current recipe and the current
//! average cost are used, into the synthetic slot, flagged `needs_review`.

use std::collections::BTreeMap;

use atago_core::constants::{INVENTORY_QTY_SCALE, UUID_LEN};
use atago_core::ids::EventId;
use atago_core::sale_v2::SaleV2Line;
use postgres::{Row, Transaction};

use crate::cost_mac::apply_mac_inbound;
use crate::error::{map_pg_error, ProjectorError};
use crate::sale_allocation::AllocationScope;
use crate::sale_stock_writer::{expand_line, lookup_tracking, Deduction, Tracking};
use crate::serial_writer::{project_sale_reversal_serials, SaleSerialInput};
use crate::stock_writer::{apply_delta, load_mac_state, save_mac_state, BalanceDelta};

const HALF_DIVISOR: i128 = 2;
const NO_EXPIRY_DATE: &str = "infinity";

const SQL_LOAD_ALLOCATIONS: &str = "SELECT uuid_send(item_id), batch_code, expiry_date::text, \
     (qty * $4::bigint)::bigint, cost_minor, costed, needs_review \
 FROM atago.sale_stock_allocations \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND sale_event_id = encode($2::bytea, 'hex')::uuid \
   AND line_no = $3 \
 ORDER BY item_id, expiry_date, batch_code";

struct AllocatedSlice {
    item_id: [u8; UUID_LEN],
    batch_code: String,
    expiry_date: String,
    qty_scaled: i64,
    cost_minor: i64,
    costed: bool,
    needs_review: bool,
}

#[derive(Default)]
struct HppRestore {
    qty_scaled: u64,
    cost_minor: i64,
    needs_review: bool,
}

fn read_slice(row: &Row) -> Result<AllocatedSlice, ProjectorError> {
    let raw: Vec<u8> = row
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let item_id =
        <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let bad = |_| ProjectorError::InvalidDatabaseValue;
    Ok(AllocatedSlice {
        item_id,
        batch_code: row.try_get(1).map_err(bad)?,
        expiry_date: row.try_get(2).map_err(bad)?,
        qty_scaled: row.try_get(3).map_err(bad)?,
        cost_minor: row.try_get(4).map_err(bad)?,
        costed: row.try_get(5).map_err(bad)?,
        needs_review: row.try_get(6).map_err(bad)?,
    })
}

fn load_allocations(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
) -> Result<Vec<AllocatedSlice>, ProjectorError> {
    let scale = i64::try_from(INVENTORY_QTY_SCALE).map_err(|_| ProjectorError::NumericOverflow)?;
    let rows = tx
        .query(
            SQL_LOAD_ALLOCATIONS,
            &[&scope.tenant, &scope.sale_event, &scope.line_no, &scale],
        )
        .map_err(|e| map_pg_error(&e))?;
    rows.iter().map(read_slice).collect()
}

fn restore_balance(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    slice: &AllocatedSlice,
    force_review: bool,
) -> Result<(), ProjectorError> {
    let delta = BalanceDelta {
        location_id: *scope.location,
        item_id: slice.item_id,
        batch_code: slice.batch_code.clone(),
        expiry_date: slice.expiry_date.clone(),
        delta_scaled: i128::from(slice.qty_scaled),
        needs_review: slice.needs_review || force_review,
    };
    apply_delta(tx, scope.tenant, &delta)
}

fn accumulate_hpp(
    hpp: &mut BTreeMap<[u8; UUID_LEN], HppRestore>,
    slice: &AllocatedSlice,
) -> Result<(), ProjectorError> {
    let qty = u64::try_from(slice.qty_scaled).map_err(|_| ProjectorError::NumericOverflow)?;
    let entry = hpp.entry(slice.item_id).or_default();
    entry.qty_scaled = entry
        .qty_scaled
        .checked_add(qty)
        .ok_or(ProjectorError::NumericOverflow)?;
    entry.cost_minor = entry
        .cost_minor
        .checked_add(slice.cost_minor)
        .ok_or(ProjectorError::NumericOverflow)?;
    entry.needs_review = entry.needs_review || slice.needs_review;
    Ok(())
}

fn restore_hpp(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    item: &[u8; UUID_LEN],
    hpp: &HppRestore,
) -> Result<(), ProjectorError> {
    if hpp.qty_scaled == 0 {
        return Ok(());
    }
    let state = load_mac_state(tx, scope.tenant, scope.location, item)?;
    let mut next = apply_mac_inbound(state, hpp.qty_scaled, hpp.cost_minor)?;
    next.needs_review = next.needs_review || hpp.needs_review;
    save_mac_state(tx, scope.tenant, scope.location, item, next)
}

fn restore_from_allocations(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    slices: &[AllocatedSlice],
    force_review: bool,
) -> Result<(), ProjectorError> {
    let mut hpp: BTreeMap<[u8; UUID_LEN], HppRestore> = BTreeMap::new();
    for slice in slices {
        restore_balance(tx, scope, slice, force_review)?;
        if slice.costed {
            accumulate_hpp(&mut hpp, slice)?;
        }
    }
    for (item, restore) in &hpp {
        let flagged = HppRestore {
            qty_scaled: restore.qty_scaled,
            cost_minor: restore.cost_minor,
            needs_review: restore.needs_review || force_review,
        };
        restore_hpp(tx, scope, item, &flagged)?;
    }
    Ok(())
}

/// Half-up value of `qty_scaled` base units at `avg_unit_cost_minor` per unit.
fn fallback_cost_minor(qty_scaled: u64, avg_unit_cost_minor: i64) -> Result<i64, ProjectorError> {
    let scale = i128::from(INVENTORY_QTY_SCALE);
    let half = scale
        .checked_div(HALF_DIVISOR)
        .ok_or(ProjectorError::NumericOverflow)?;
    let value = i128::from(qty_scaled)
        .checked_mul(i128::from(avg_unit_cost_minor))
        .and_then(|v| v.checked_add(half))
        .and_then(|v| v.checked_div(scale))
        .ok_or(ProjectorError::NumericOverflow)?;
    i64::try_from(value).map_err(|_| ProjectorError::NumericOverflow)
}

fn restore_fallback_cost(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    d: &Deduction,
) -> Result<(), ProjectorError> {
    let state = load_mac_state(tx, scope.tenant, scope.location, &d.item_id)?;
    let cost = fallback_cost_minor(d.qty_scaled, state.avg_unit_cost_minor)?;
    let mut next = apply_mac_inbound(state, d.qty_scaled, cost)?;
    next.needs_review = true;
    save_mac_state(tx, scope.tenant, scope.location, &d.item_id, next)
}

fn restore_fallback_item(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    d: &Deduction,
) -> Result<(), ProjectorError> {
    let tracking = lookup_tracking(tx, scope.tenant, scope.location, &d.item_id)?;
    if matches!(tracking, Tracking::Untracked) || d.qty_scaled == 0 {
        return Ok(());
    }
    let delta = BalanceDelta {
        location_id: *scope.location,
        item_id: d.item_id,
        batch_code: String::new(),
        expiry_date: NO_EXPIRY_DATE.to_owned(),
        delta_scaled: i128::from(d.qty_scaled),
        needs_review: true,
    };
    apply_delta(tx, scope.tenant, &delta)?;
    if matches!(tracking, Tracking::Tracked { consignment: true }) {
        return Ok(());
    }
    restore_fallback_cost(tx, scope, d)
}

fn restore_by_fallback(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    item: &[u8; UUID_LEN],
    base_qty_scaled: u64,
) -> Result<(), ProjectorError> {
    for deduction in expand_line(tx, scope.tenant, item, base_qty_scaled)? {
        restore_fallback_item(tx, scope, &deduction)?;
    }
    Ok(())
}

/// Restores one line of a voided sale: stock and HPP first, then its serial numbers.
pub(crate) fn restore_sale_line(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    event_id: &EventId,
    line: &SaleV2Line,
    force_review: bool,
) -> Result<(), ProjectorError> {
    let item = *line.item_id.as_bytes();
    let slices = load_allocations(tx, scope)?;
    if slices.is_empty() {
        restore_by_fallback(tx, scope, &item, line.base_qty_scaled)?;
    } else {
        restore_from_allocations(tx, scope, &slices, force_review)?;
    }
    let serial_input = SaleSerialInput {
        event_id,
        location_id: scope.location,
        item_id: &item,
        serials: &line.serial_numbers,
    };
    project_sale_reversal_serials(tx, scope.tenant, &serial_input)
}

#[cfg(test)]
mod tests {
    use super::fallback_cost_minor;
    use crate::error::ProjectorError;

    #[test]
    fn fallback_cost_is_exact_for_whole_units() {
        assert_eq!(fallback_cost_minor(50_000, 1_000), Ok(5_000));
    }

    #[test]
    fn fallback_cost_rounds_half_up() {
        assert_eq!(fallback_cost_minor(1, 5_000), Ok(1));
        assert_eq!(fallback_cost_minor(1, 4_999), Ok(0));
    }

    #[test]
    fn fallback_cost_reports_overflow() {
        assert_eq!(
            fallback_cost_minor(u64::MAX, i64::MAX),
            Err(ProjectorError::NumericOverflow)
        );
    }
}
