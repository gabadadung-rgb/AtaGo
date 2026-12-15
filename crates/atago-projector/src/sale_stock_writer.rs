//! Schema-2 `sale` / `sale_authorized` stock projection: FEFO deduction, HPP MAC, recipe (BOM)
//! component deduction, and serial `SOLD` marking (Fase 12B-3, irisan 3C; `SPEC-12B1B-002`,
//! `-004`, `-010`). Oversell is accepted and flagged, never rejected (`E-060`).

use atago_core::constants::{INVENTORY_QTY_SCALE, UUID_LEN};
use atago_core::ids::EventId;
use atago_core::journal_rows::JournalRow;
use atago_core::pos_m1::POS_M1_SCHEMA_VERSION;
use atago_core::sale_journal_match::parse_and_validate_sale_v2_with_journal;
use atago_core::sale_v2::{SaleV2Line, EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};
use postgres::Transaction;

use crate::cost_mac::{
    apply_mac_outbound, compute_transfer_cost_minor, plan_fefo_deductions, FefoSlice,
};
use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::verify_ledger_entries_match;
use crate::sale_allocation::{record_allocations, AllocationScope};
use crate::serial_writer::{project_sale_serials, SaleSerialInput};
use crate::stock_writer::{
    apply_delta, load_fefo_slots, load_mac_state, save_mac_state, BalanceDelta,
};

const HALF_DIVISOR: i128 = 2;

const SQL_LOOKUP_TRACKING: &str = "SELECT track_inventory, is_consignment \
 FROM atago.catalog_uoms \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND item_id = encode($2::bytea, 'hex')::uuid \
   AND location_id IN ( \
       encode($3::bytea, 'hex')::uuid, \
       '00000000-0000-0000-0000-000000000000'::uuid \
   ) \
 ORDER BY (location_id = encode($3::bytea, 'hex')::uuid) DESC \
 LIMIT 1";

const SQL_LOAD_RECIPE: &str = "SELECT uuid_send(component_item_id), component_base_qty_scaled \
 FROM atago.item_bom_components \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND parent_item_id = encode($2::bytea, 'hex')::uuid \
 ORDER BY component_item_id";

const SQL_PROJECTED: &str = "INSERT INTO atago.projected_events ( \
     tenant_id, event_id, event_type, status, reversed_by_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
 )";

/// How the catalog classifies an item for stock purposes (`Q3`).
pub(crate) enum Tracking {
    Missing,
    Untracked,
    Tracked { consignment: bool },
}

pub(crate) struct Deduction {
    pub(crate) item_id: [u8; UUID_LEN],
    pub(crate) qty_scaled: u64,
}

/// Returns `true` for schema-2 `sale` and for `sale_authorized`, which only exists in schema 2.
pub(crate) fn is_sale_v2_event(event_type: &str, schema: u64) -> bool {
    (event_type == EVENT_TYPE_SALE_V2 && schema != POS_M1_SCHEMA_VERSION)
        || event_type == EVENT_TYPE_SALE_AUTHORIZED
}

/// Half-up (`E-110`) quantity of one recipe component for a sold base quantity.
fn component_qty_scaled(
    line_qty_scaled: u64,
    component_scaled: i64,
) -> Result<u64, ProjectorError> {
    let scale = i128::from(INVENTORY_QTY_SCALE);
    let product = i128::from(line_qty_scaled)
        .checked_mul(i128::from(component_scaled))
        .ok_or(ProjectorError::NumericOverflow)?;
    let half = scale
        .checked_div(HALF_DIVISOR)
        .ok_or(ProjectorError::NumericOverflow)?;
    let rounded = product
        .checked_add(half)
        .and_then(|v| v.checked_div(scale))
        .ok_or(ProjectorError::NumericOverflow)?;
    u64::try_from(rounded).map_err(|_| ProjectorError::NumericOverflow)
}

pub(crate) fn lookup_tracking(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8; UUID_LEN],
    item: &[u8; UUID_LEN],
) -> Result<Tracking, ProjectorError> {
    let (loc_b, item_b): (&[u8], &[u8]) = (loc, item);
    let Some(row) = tx
        .query_opt(SQL_LOOKUP_TRACKING, &[&tenant, &item_b, &loc_b])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(Tracking::Missing);
    };
    let track: bool = row
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let consignment: bool = row
        .try_get(1)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    Ok(if track {
        Tracking::Tracked { consignment }
    } else {
        Tracking::Untracked
    })
}

fn load_recipe(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    item: &[u8; UUID_LEN],
) -> Result<Vec<([u8; UUID_LEN], i64)>, ProjectorError> {
    let item_b: &[u8] = item;
    let rows = tx
        .query(SQL_LOAD_RECIPE, &[&tenant, &item_b])
        .map_err(|e| map_pg_error(&e))?;
    let mut parts = Vec::with_capacity(rows.len());
    for row in &rows {
        let raw: Vec<u8> = row
            .try_get(0)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let component =
            <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let qty: i64 = row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        parts.push((component, qty));
    }
    Ok(parts)
}

/// A recipe item deducts its components only (`Q2`, one level, no recursion); others deduct themselves.
pub(crate) fn expand_line(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    item: &[u8; UUID_LEN],
    base_qty_scaled: u64,
) -> Result<Vec<Deduction>, ProjectorError> {
    let recipe = load_recipe(tx, tenant, item)?;
    if recipe.is_empty() {
        return Ok(vec![Deduction {
            item_id: *item,
            qty_scaled: base_qty_scaled,
        }]);
    }
    let mut out = Vec::with_capacity(recipe.len());
    for (component, component_scaled) in recipe {
        let qty_scaled = component_qty_scaled(base_qty_scaled, component_scaled)?;
        if qty_scaled > 0 {
            out.push(Deduction {
                item_id: component,
                qty_scaled,
            });
        }
    }
    Ok(out)
}

/// Deducts FEFO batches and returns the slices taken; a slice is flagged `needs_review` when
/// physical stock was short (oversell) or the catalog row is missing.
fn deduct_balances(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8; UUID_LEN],
    d: &Deduction,
    catalog_missing: bool,
) -> Result<Vec<FefoSlice>, ProjectorError> {
    let slots = load_fefo_slots(tx, tenant, loc, &d.item_id)?;
    let mut slices = plan_fefo_deductions(&slots, d.qty_scaled, true)?;
    for slice in &mut slices {
        slice.needs_review = slice.needs_review || catalog_missing;
        let delta = BalanceDelta {
            location_id: *loc,
            item_id: d.item_id,
            batch_code: slice.batch_code.clone(),
            expiry_date: slice.expiry_date.clone(),
            delta_scaled: -slice.deducted_qty_scaled,
            needs_review: slice.needs_review,
        };
        apply_delta(tx, tenant, &delta)?;
    }
    Ok(slices)
}

fn deduct_mac(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8; UUID_LEN],
    d: &Deduction,
    review: bool,
) -> Result<i64, ProjectorError> {
    let current = load_mac_state(tx, tenant, loc, &d.item_id)?;
    let (cost, cost_review) = compute_transfer_cost_minor(current, d.qty_scaled)?;
    let mut next = apply_mac_outbound(current, d.qty_scaled, cost, false)?;
    next.needs_review = next.needs_review || cost_review || review;
    save_mac_state(tx, tenant, loc, &d.item_id, next)?;
    Ok(cost)
}

fn deduct_stock(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    d: &Deduction,
) -> Result<(), ProjectorError> {
    let (tenant, loc) = (scope.tenant, scope.location);
    let tracking = lookup_tracking(tx, tenant, loc, &d.item_id)?;
    if matches!(tracking, Tracking::Untracked) {
        return Ok(());
    }
    let missing = matches!(tracking, Tracking::Missing);
    let slices = deduct_balances(tx, tenant, loc, d, missing)?;
    let short = slices.iter().any(|s| s.needs_review);
    let consignment = matches!(tracking, Tracking::Tracked { consignment: true });
    let cost = if consignment {
        None
    } else {
        Some(deduct_mac(tx, tenant, loc, d, short)?)
    };
    record_allocations(tx, scope, &d.item_id, &slices, cost)
}

fn project_sale_line(
    tx: &mut Transaction<'_>,
    scope: &AllocationScope<'_>,
    event_id: &EventId,
    line: &SaleV2Line,
) -> Result<(), ProjectorError> {
    let item = *line.item_id.as_bytes();
    for deduction in expand_line(tx, scope.tenant, &item, line.base_qty_scaled)? {
        deduct_stock(tx, scope, &deduction)?;
    }
    let serial_input = SaleSerialInput {
        event_id,
        location_id: scope.location,
        item_id: &item,
        serials: &line.serial_numbers,
    };
    project_sale_serials(tx, scope.tenant, &serial_input)
}

/// Projects one schema-2 `sale` / `sale_authorized`: validates the payload, matches the ledger
/// journal, deducts stock and HPP per line, and records the event as projected.
pub(crate) fn project_sale_v2_event(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    occurred_at_us: i64,
    event_id: &EventId,
    event_type: &str,
    payload: &[u8],
    ledger_entries: &[JournalRow],
) -> Result<(), ProjectorError> {
    let (sale, _totals, rows) = parse_and_validate_sale_v2_with_journal(event_type, payload)
        .map_err(|_| ProjectorError::MalformedEventPayload)?;
    verify_ledger_entries_match(&rows, ledger_entries)?;
    let loc = *sale.location_id.as_bytes();
    let event_bytes: &[u8] = event_id.as_bytes();
    for (idx, line) in sale.lines.iter().enumerate() {
        let line_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;
        let scope = AllocationScope {
            tenant,
            sale_event: event_bytes,
            location: &loc,
            line_no,
        };
        project_sale_line(tx, &scope, event_id, line)?;
    }
    crate::ar_invoice_writer::apply_sale_ar_and_advance_hooks(
        tx,
        tenant,
        occurred_at_us,
        event_id,
        event_type,
        &sale,
    )?;
    crate::container_writer::apply_sale_container_hooks(
        tx,
        tenant,
        &crate::container_writer::SaleContainerInput {
            occurred_at_us,
            event_id,
            event_type,
            sale: &sale,
            ledger_entries,
        },
    )?;
    crate::sale_payment_leg_writer::project_sale_payment_legs(
        tx,
        tenant,
        occurred_at_us,
        event_id,
        &sale,
    )?;
    tx.execute(SQL_PROJECTED, &[&tenant, &event_bytes, &event_type])
        .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{component_qty_scaled, is_sale_v2_event};
    use crate::error::ProjectorError;

    #[test]
    fn component_quantity_rounds_half_up_and_allows_zero() {
        assert_eq!(component_qty_scaled(5_000, 3_333), Ok(1_667));
        assert_eq!(component_qty_scaled(1, 1), Ok(0));
        assert_eq!(
            component_qty_scaled(u64::MAX, i64::MAX),
            Err(ProjectorError::NumericOverflow)
        );
    }

    #[test]
    fn schema_two_sale_and_sale_authorized_take_the_new_path() {
        assert!(is_sale_v2_event("sale", 2));
        assert!(!is_sale_v2_event("sale", 1));
        assert!(is_sale_v2_event("sale_authorized", 2));
        assert!(!is_sale_v2_event("stock_in", 2));
    }
}
