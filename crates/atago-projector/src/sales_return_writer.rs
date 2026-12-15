//! Schema-1 `sales_return` stock, HPP MAC, serial, and partial-return tracker projection
//! (Fase 12B-3, irisan 3E-3; `SPEC-12B3-034`, `SPEC-12B3-038`, `-041`..`-043`, `E-156`, `E-164`..`E-174`).

use std::collections::BTreeMap;

use atago_core::constants::{INVENTORY_QTY_SCALE, UUID_LEN};
use atago_core::ids::EventId;
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_core::sale_journal_match::{
    parse_and_validate_sale_v2_with_journal, ACCOUNT_TAX_PAYABLE,
};
use atago_core::sale_v2::{SaleV2, EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};
use atago_core::sales_return::{SalesReturn, SalesReturnLine, EVENT_TYPE_SALES_RETURN};
use atago_core::sales_return_journal_match::parse_and_validate_sales_return_with_journal;
use postgres::{Row, Transaction};

use crate::cost_mac::apply_mac_inbound;
use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::verify_ledger_entries_match;
use crate::sale_stock_writer::{
    expand_line, is_sale_v2_event, lookup_tracking, Deduction, Tracking,
};
use crate::serial_writer::{project_sales_return_serials, SaleSerialInput};
use crate::stock_writer::{apply_delta, load_mac_state, save_mac_state, BalanceDelta};

const HALF_DIVISOR: i128 = 2;
const NO_EXPIRY_DATE: &str = "infinity";
const STATUS_ACTIVE: &str = "ACTIVE";
const STATUS_REVERSED: &str = "REVERSED";

const SQL_LOCK_PARENT: &str = "SELECT event_type, status \
 FROM atago.projected_events \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND event_id = encode($2::bytea, 'hex')::uuid \
 FOR UPDATE";

const SQL_PARENT_PAYLOAD: &str = "SELECT payload \
 FROM atago.append_only_ledger \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND event_id = encode($2::bytea, 'hex')::uuid";

const SQL_SUM_PRIOR_TAX: &str = "SELECT COALESCE(SUM(le.amount_minor), 0)::bigint \
 FROM atago.ledger_entries le \
 WHERE le.tenant_id = encode($1::bytea, 'hex')::uuid \
   AND le.account_code = $3 \
   AND le.side = 'DEBIT' \
   AND le.event_id IN ( \
       SELECT DISTINCT return_event_id \
       FROM atago.sales_return_lines \
       WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
         AND original_sale_event_id = encode($2::bytea, 'hex')::uuid \
   )";

const SQL_PRIOR_ITEM_QTY: &str = "SELECT COALESCE((SUM(base_qty_scaled) * $4::bigint)::bigint, 0) \
 FROM atago.sales_return_lines \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND original_sale_event_id = encode($2::bytea, 'hex')::uuid \
   AND item_id = encode($3::bytea, 'hex')::uuid";

const SQL_PRIOR_TOTAL_REFUND: &str = "SELECT COALESCE(SUM(refund_minor), 0)::bigint \
 FROM atago.sales_return_lines \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND original_sale_event_id = encode($2::bytea, 'hex')::uuid";

const SQL_LOAD_LINE_ALLOCATIONS: &str =
    "SELECT uuid_send(item_id), batch_code, expiry_date::text, \
     (qty * $4::bigint)::bigint, cost_minor, costed, needs_review \
 FROM atago.sale_stock_allocations \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND sale_event_id = encode($2::bytea, 'hex')::uuid \
   AND line_no = $3 \
 ORDER BY item_id, expiry_date, batch_code";

const SQL_INSERT_RETURN_LINE: &str = "INSERT INTO atago.sales_return_lines ( \
     tenant_id, return_event_id, return_line_no, original_sale_event_id, item_id, location_id, \
     base_qty_scaled, refund_minor, restock, needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, \
     encode($6::bytea, 'hex')::uuid, $7::bigint::numeric / $8::bigint::numeric, \
     $9, $10, $11 \
 )";

const SQL_INSERT_RETURN_LINE_COST: &str = "INSERT INTO atago.sales_return_line_costs ( \
     tenant_id, return_event_id, return_line_no, location_id, occurred_at_us, \
     cost_minor, restocked, needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, $5, $6, $7, $8 \
 )";

const SQL_RECORD_PROJECTED: &str = "INSERT INTO atago.projected_events ( \
     tenant_id, event_id, event_type, status, reversed_by_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
 )";

#[derive(Debug, Clone, PartialEq, Eq)]
struct AllocSlice {
    item_id: [u8; UUID_LEN],
    batch_code: String,
    expiry_date: String,
    qty_scaled: u64,
    cost_minor: i64,
    costed: bool,
    needs_review: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlannedReturnSlice {
    batch_code: String,
    expiry_date: String,
    qty_scaled: u64,
    cost_minor: i64,
    costed: bool,
    needs_review: bool,
}

#[derive(Default)]
struct MacRestore {
    qty_scaled: u64,
    cost_minor: i64,
    needs_review: bool,
}

enum ParentState {
    Active {
        sale: Box<SaleV2>,
        tax_minor: u64,
        net_payable_minor: u64,
    },
    Missing,
    Reversed,
    NonSchema2,
}

impl ParentState {
    fn active_sale(&self) -> Option<&SaleV2> {
        match self {
            Self::Active { sale, .. } => Some(sale),
            Self::Missing | Self::Reversed | Self::NonSchema2 => None,
        }
    }

    fn is_restorable_parent(&self) -> bool {
        matches!(self, Self::Active { .. } | Self::Missing)
    }
}

fn bad_db<E>(_: E) -> ProjectorError {
    ProjectorError::InvalidDatabaseValue
}

fn half_up_share_i128(num: i128, mul: i128, den: i128) -> Result<i128, ProjectorError> {
    if den <= 0 {
        return Err(ProjectorError::NumericOverflow);
    }
    let product = num
        .checked_mul(mul)
        .ok_or(ProjectorError::NumericOverflow)?;
    let half = den
        .checked_div(HALF_DIVISOR)
        .ok_or(ProjectorError::NumericOverflow)?;
    product
        .checked_add(half)
        .and_then(|v| v.checked_div(den))
        .ok_or(ProjectorError::NumericOverflow)
}

fn fallback_cost_minor(qty_scaled: u64, avg_unit_cost_minor: i64) -> Result<i64, ProjectorError> {
    let scale = i128::from(INVENTORY_QTY_SCALE);
    let value = half_up_share_i128(
        i128::from(qty_scaled),
        i128::from(avg_unit_cost_minor),
        scale,
    )?;
    i64::try_from(value).map_err(|_| ProjectorError::NumericOverflow)
}

fn extract_tax_debit(rows: &[JournalRow]) -> Result<i64, ProjectorError> {
    let mut sum = 0i64;
    for row in rows {
        if row.side == JournalSide::Debit && row.account_code == ACCOUNT_TAX_PAYABLE {
            sum = sum
                .checked_add(row.amount_minor)
                .ok_or(ProjectorError::NumericOverflow)?;
        }
    }
    Ok(sum)
}

fn is_tax_excess(
    parent_tax_minor: u64,
    prior_tax_debit: i64,
    current_tax_debit: i64,
) -> Result<bool, ProjectorError> {
    let prior =
        u128::try_from(prior_tax_debit).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let curr =
        u128::try_from(current_tax_debit).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let claimed = prior
        .checked_add(curr)
        .ok_or(ProjectorError::NumericOverflow)?;
    Ok(claimed > u128::from(parent_tax_minor))
}

fn build_planned_slice(
    s: &AllocSlice,
    take: u64,
    force_review: bool,
) -> Result<PlannedReturnSlice, ProjectorError> {
    let cost = if take == s.qty_scaled {
        s.cost_minor
    } else {
        let c = half_up_share_i128(
            i128::from(s.cost_minor),
            i128::from(take),
            i128::from(s.qty_scaled),
        )?;
        i64::try_from(c).map_err(|_| ProjectorError::NumericOverflow)?
    };
    Ok(PlannedReturnSlice {
        batch_code: s.batch_code.clone(),
        expiry_date: s.expiry_date.clone(),
        qty_scaled: take,
        cost_minor: cost,
        costed: s.costed,
        needs_review: s.needs_review || force_review,
    })
}

fn plan_return_slices(
    slices: &[AllocSlice],
    target_qty: u64,
    force_review: bool,
) -> Result<(Vec<PlannedReturnSlice>, u64), ProjectorError> {
    let total_alloc = slices.iter().try_fold(0u64, |acc, s| {
        acc.checked_add(s.qty_scaled)
            .ok_or(ProjectorError::NumericOverflow)
    })?;
    if total_alloc == 0 || target_qty == 0 {
        return Ok((Vec::new(), target_qty));
    }
    let take_total = target_qty.min(total_alloc);
    let last = slices.len().saturating_sub(1);
    let mut remaining = take_total;
    let mut out = Vec::with_capacity(slices.len());
    for (idx, s) in slices.iter().enumerate() {
        let take = if idx == last {
            remaining.min(s.qty_scaled)
        } else {
            let share = half_up_share_i128(
                i128::from(take_total),
                i128::from(s.qty_scaled),
                i128::from(total_alloc),
            )?;
            u64::try_from(share)
                .map_err(|_| ProjectorError::NumericOverflow)?
                .min(remaining)
                .min(s.qty_scaled)
        };
        remaining = remaining.saturating_sub(take);
        if take > 0 {
            out.push(build_planned_slice(s, take, force_review)?);
        }
    }
    Ok((out, target_qty.saturating_sub(total_alloc)))
}

fn decode_parent_sale(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
    parent_type: &str,
) -> Result<Option<(SaleV2, u64, u64)>, ProjectorError> {
    let Some(row) = tx
        .query_opt(SQL_PARENT_PAYLOAD, &[&tenant, &parent])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };
    let payload: Vec<u8> = row.try_get(0).map_err(bad_db)?;
    let (_, view) = decode_payload(&payload).map_err(bad_db)?;
    if !is_sale_v2_event(view.event_type, view.schema) {
        return Ok(None);
    }
    let (sale, totals, _) = parse_and_validate_sale_v2_with_journal(parent_type, &payload)
        .map_err(|_| ProjectorError::InvalidReversalTarget)?;
    Ok(Some((sale, totals.tax_minor, totals.net_payable_minor)))
}

fn resolve_parent_state(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
) -> Result<ParentState, ProjectorError> {
    let Some(row) = tx
        .query_opt(SQL_LOCK_PARENT, &[&tenant, &parent])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(ParentState::Missing);
    };
    let parent_type: String = row.try_get(0).map_err(bad_db)?;
    let status: String = row.try_get(1).map_err(bad_db)?;
    if parent_type != EVENT_TYPE_SALE_V2 && parent_type != EVENT_TYPE_SALE_AUTHORIZED {
        return Ok(ParentState::NonSchema2);
    }
    let decoded = decode_parent_sale(tx, tenant, parent, &parent_type)?;
    if status == STATUS_REVERSED {
        return Ok(match decoded {
            Some(_) => ParentState::Reversed,
            None => ParentState::NonSchema2,
        });
    }
    if status != STATUS_ACTIVE {
        return Ok(ParentState::NonSchema2);
    }
    Ok(match decoded {
        Some((sale, tax_minor, net_payable_minor)) => ParentState::Active {
            sale: Box::new(sale),
            tax_minor,
            net_payable_minor,
        },
        None => ParentState::NonSchema2,
    })
}

fn load_prior_tax_debit(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
) -> Result<i64, ProjectorError> {
    let row = tx
        .query_one(SQL_SUM_PRIOR_TAX, &[&tenant, &parent, &ACCOUNT_TAX_PAYABLE])
        .map_err(|e| map_pg_error(&e))?;
    row.try_get(0).map_err(bad_db)
}

fn load_prior_item_qty(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
    item: &[u8; UUID_LEN],
) -> Result<u64, ProjectorError> {
    let item_b: &[u8] = item;
    let scale = i64::try_from(INVENTORY_QTY_SCALE).map_err(|_| ProjectorError::NumericOverflow)?;
    let row = tx
        .query_one(SQL_PRIOR_ITEM_QTY, &[&tenant, &parent, &item_b, &scale])
        .map_err(|e| map_pg_error(&e))?;
    let val: i64 = row.try_get(0).map_err(bad_db)?;
    u64::try_from(val).map_err(|_| ProjectorError::NumericOverflow)
}

fn load_prior_total_refund(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
) -> Result<u64, ProjectorError> {
    let row = tx
        .query_one(SQL_PRIOR_TOTAL_REFUND, &[&tenant, &parent])
        .map_err(|e| map_pg_error(&e))?;
    let val: i64 = row.try_get(0).map_err(bad_db)?;
    u64::try_from(val).map_err(|_| ProjectorError::NumericOverflow)
}

fn read_alloc_row(row: &Row) -> Result<AllocSlice, ProjectorError> {
    let raw: Vec<u8> = row.try_get(0).map_err(bad_db)?;
    let item_id = <[u8; UUID_LEN]>::try_from(raw).map_err(bad_db)?;
    let qty_i64: i64 = row.try_get(3).map_err(bad_db)?;
    Ok(AllocSlice {
        item_id,
        batch_code: row.try_get(1).map_err(bad_db)?,
        expiry_date: row.try_get(2).map_err(bad_db)?,
        qty_scaled: u64::try_from(qty_i64).map_err(|_| ProjectorError::NumericOverflow)?,
        cost_minor: row.try_get(4).map_err(bad_db)?,
        costed: row.try_get(5).map_err(bad_db)?,
        needs_review: row.try_get(6).map_err(bad_db)?,
    })
}

fn load_matching_allocations(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
    parent_sale: &SaleV2,
    item_id: &[u8; UUID_LEN],
) -> Result<Vec<AllocSlice>, ProjectorError> {
    let scale = i64::try_from(INVENTORY_QTY_SCALE).map_err(|_| ProjectorError::NumericOverflow)?;
    let mut all = Vec::new();
    for (idx, line) in parent_sale.lines.iter().enumerate() {
        if line.item_id.as_bytes() != item_id {
            continue;
        }
        let line_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;
        let rows = tx
            .query(
                SQL_LOAD_LINE_ALLOCATIONS,
                &[&tenant, &parent, &line_no, &scale],
            )
            .map_err(|e| map_pg_error(&e))?;
        for row in &rows {
            all.push(read_alloc_row(row)?);
        }
    }
    Ok(all)
}

fn restock_fallback_item(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8; UUID_LEN],
    d: &Deduction,
) -> Result<i64, ProjectorError> {
    let tracking = lookup_tracking(tx, tenant, loc, &d.item_id)?;
    if matches!(tracking, Tracking::Untracked) || d.qty_scaled == 0 {
        return Ok(0);
    }
    apply_delta(
        tx,
        tenant,
        &BalanceDelta {
            location_id: *loc,
            item_id: d.item_id,
            batch_code: String::new(),
            expiry_date: NO_EXPIRY_DATE.to_owned(),
            delta_scaled: i128::from(d.qty_scaled),
            needs_review: true,
        },
    )?;
    if matches!(tracking, Tracking::Tracked { consignment: true }) {
        return Ok(0);
    }
    let state = load_mac_state(tx, tenant, loc, &d.item_id)?;
    let cost = fallback_cost_minor(d.qty_scaled, state.avg_unit_cost_minor)?;
    let mut next = apply_mac_inbound(state, d.qty_scaled, cost)?;
    next.needs_review = true;
    save_mac_state(tx, tenant, loc, &d.item_id, next)?;
    Ok(cost)
}

fn accumulate_slice_mac(
    mac: &mut MacRestore,
    slice: &PlannedReturnSlice,
) -> Result<(), ProjectorError> {
    if slice.costed {
        mac.qty_scaled = mac
            .qty_scaled
            .checked_add(slice.qty_scaled)
            .ok_or(ProjectorError::NumericOverflow)?;
        mac.cost_minor = mac
            .cost_minor
            .checked_add(slice.cost_minor)
            .ok_or(ProjectorError::NumericOverflow)?;
        mac.needs_review = mac.needs_review || slice.needs_review;
    }
    Ok(())
}

fn restock_component_slices(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8; UUID_LEN],
    comp_item: &[u8; UUID_LEN],
    planned: &[PlannedReturnSlice],
    excess_qty: u64,
) -> Result<i64, ProjectorError> {
    let mut mac = MacRestore::default();
    for s in planned {
        apply_delta(
            tx,
            tenant,
            &BalanceDelta {
                location_id: *loc,
                item_id: *comp_item,
                batch_code: s.batch_code.clone(),
                expiry_date: s.expiry_date.clone(),
                delta_scaled: i128::from(s.qty_scaled),
                needs_review: s.needs_review,
            },
        )?;
        accumulate_slice_mac(&mut mac, s)?;
    }
    if mac.qty_scaled > 0 {
        let state = load_mac_state(tx, tenant, loc, comp_item)?;
        let mut next = apply_mac_inbound(state, mac.qty_scaled, mac.cost_minor)?;
        next.needs_review = next.needs_review || mac.needs_review;
        save_mac_state(tx, tenant, loc, comp_item, next)?;
    }
    let excess_cost = if excess_qty > 0 {
        restock_fallback_item(
            tx,
            tenant,
            loc,
            &Deduction {
                item_id: *comp_item,
                qty_scaled: excess_qty,
            },
        )?
    } else {
        0
    };
    mac.cost_minor
        .checked_add(excess_cost)
        .ok_or(ProjectorError::NumericOverflow)
}

fn restock_from_allocations(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8; UUID_LEN],
    allocs: &[AllocSlice],
    ret_qty: u64,
    sold_qty: u64,
    force_review: bool,
) -> Result<i64, ProjectorError> {
    let mut by_item: BTreeMap<[u8; UUID_LEN], Vec<AllocSlice>> = BTreeMap::new();
    for a in allocs {
        by_item.entry(a.item_id).or_default().push(a.clone());
    }
    let mut total_cost = 0i64;
    for (comp_item, comp_slices) in &by_item {
        let comp_total = comp_slices.iter().try_fold(0u64, |acc, s| {
            acc.checked_add(s.qty_scaled)
                .ok_or(ProjectorError::NumericOverflow)
        })?;
        let target_i128 = half_up_share_i128(
            i128::from(comp_total),
            i128::from(ret_qty),
            i128::from(sold_qty),
        )?;
        let target_qty = u64::try_from(target_i128).map_err(|_| ProjectorError::NumericOverflow)?;
        let (planned, excess) = plan_return_slices(comp_slices, target_qty, force_review)?;
        let comp_cost = restock_component_slices(tx, tenant, loc, comp_item, &planned, excess)?;
        total_cost = total_cost
            .checked_add(comp_cost)
            .ok_or(ProjectorError::NumericOverflow)?;
    }
    Ok(total_cost)
}

struct ReturnCtx<'a> {
    tenant: &'a [u8],
    occurred_at_us: i64,
    event_id: &'a EventId,
    ret: &'a SalesReturn,
    parent: &'a ParentState,
    force_review: bool,
}

fn insert_return_line(
    tx: &mut Transaction<'_>,
    ctx: &ReturnCtx<'_>,
    line_no: i32,
    line: &SalesReturnLine,
    needs_review: bool,
) -> Result<(), ProjectorError> {
    let (ev_b, par_b): (&[u8], &[u8]) = (
        ctx.event_id.as_bytes(),
        ctx.ret.original_sale_event_id.as_bytes(),
    );
    let (item_b, loc_b): (&[u8], &[u8]) = (line.item_id.as_bytes(), ctx.ret.location_id.as_bytes());
    let qty = i64::try_from(line.base_qty_scaled).map_err(|_| ProjectorError::NumericOverflow)?;
    let scale = i64::try_from(INVENTORY_QTY_SCALE).map_err(|_| ProjectorError::NumericOverflow)?;
    let refund = i64::try_from(line.refund_minor).map_err(|_| ProjectorError::NumericOverflow)?;
    tx.execute(
        SQL_INSERT_RETURN_LINE,
        &[
            &ctx.tenant,
            &ev_b,
            &line_no,
            &par_b,
            &item_b,
            &loc_b,
            &qty,
            &scale,
            &refund,
            &line.restock,
            &needs_review,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn sold_item_qty(sale: &SaleV2, item: &[u8; UUID_LEN]) -> Result<u64, ProjectorError> {
    sale.lines
        .iter()
        .filter(|sl| sl.item_id.as_bytes() == item)
        .try_fold(0u64, |acc, sl| {
            acc.checked_add(sl.base_qty_scaled)
                .ok_or(ProjectorError::NumericOverflow)
        })
}

fn compute_parent_force_review(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
    parent_state: &ParentState,
    ledger_entries: &[JournalRow],
    ret: &SalesReturn,
) -> Result<bool, ProjectorError> {
    let ParentState::Active {
        tax_minor,
        net_payable_minor,
        ..
    } = parent_state
    else {
        let non_active_review = true;
        return Ok(non_active_review);
    };
    let current_tax = extract_tax_debit(ledger_entries)?;
    let prior_tax = load_prior_tax_debit(tx, tenant, parent)?;
    let tax_excess = is_tax_excess(*tax_minor, prior_tax, current_tax)?;
    let prior_refund = load_prior_total_refund(tx, tenant, parent)?;
    let over_refund = prior_refund.saturating_add(ret.total_refund_minor) > *net_payable_minor;
    Ok(tax_excess || over_refund)
}

fn compute_line_review(
    tx: &mut Transaction<'_>,
    ctx: &ReturnCtx<'_>,
    item: &[u8; UUID_LEN],
    sold_qty: u64,
    line: &SalesReturnLine,
) -> Result<bool, ProjectorError> {
    if ctx.force_review {
        return Ok(true);
    }
    let Some(sale) = ctx.parent.active_sale() else {
        return Ok(false);
    };
    let parent = ctx.ret.original_sale_event_id.as_bytes();
    let prior_qty = load_prior_item_qty(tx, ctx.tenant, parent, item)?;
    let over_qty = sold_qty == 0 || prior_qty.saturating_add(line.base_qty_scaled) > sold_qty;
    let wrong_loc = ctx.ret.location_id != sale.location_id;
    Ok(wrong_loc || over_qty)
}

fn insert_return_line_cost(
    tx: &mut Transaction<'_>,
    ctx: &ReturnCtx<'_>,
    line_no: i32,
    cost_minor: i64,
    restocked: bool,
    needs_review: bool,
) -> Result<(), ProjectorError> {
    if cost_minor < 0 {
        return Err(ProjectorError::InvalidDatabaseValue);
    }
    let (ev_b, loc_b): (&[u8], &[u8]) = (ctx.event_id.as_bytes(), ctx.ret.location_id.as_bytes());
    tx.execute(
        SQL_INSERT_RETURN_LINE_COST,
        &[
            &ctx.tenant,
            &ev_b,
            &line_no,
            &loc_b,
            &ctx.occurred_at_us,
            &cost_minor,
            &restocked,
            &needs_review,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

/// Reconstructs exact proportional HPP restock cost for historical backfill (`E-260`).
/// Returns `Ok(None)` when the parent is not `ACTIVE` schema 2 or allocations do not fully cover
/// the returned quantity without historical MAC fallback.
pub(crate) fn reconstruct_exact_return_line_cost(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent_sale_event_id: &[u8],
    item_id: &[u8; UUID_LEN],
    base_qty_scaled: u64,
) -> Result<Option<i64>, ProjectorError> {
    let parent_state = resolve_parent_state(tx, tenant, parent_sale_event_id)?;
    let Some(sale) = parent_state.active_sale() else {
        return Ok(None);
    };
    let sold_qty = sold_item_qty(sale, item_id)?;
    if sold_qty == 0 || base_qty_scaled > sold_qty {
        return Ok(None);
    }
    let allocs = load_matching_allocations(tx, tenant, parent_sale_event_id, sale, item_id)?;
    if allocs.is_empty() {
        return Ok(None);
    }
    let mut by_item: BTreeMap<[u8; UUID_LEN], Vec<AllocSlice>> = BTreeMap::new();
    for a in allocs {
        by_item.entry(a.item_id).or_default().push(a);
    }
    let mut total_cost = 0i64;
    for comp_slices in by_item.values() {
        let comp_total = comp_slices.iter().try_fold(0u64, |acc, s| {
            acc.checked_add(s.qty_scaled)
                .ok_or(ProjectorError::NumericOverflow)
        })?;
        let target_i128 = half_up_share_i128(
            i128::from(comp_total),
            i128::from(base_qty_scaled),
            i128::from(sold_qty),
        )?;
        let target_qty = u64::try_from(target_i128).map_err(|_| ProjectorError::NumericOverflow)?;
        let (planned, excess) = plan_return_slices(comp_slices, target_qty, false)?;
        if excess > 0 {
            return Ok(None);
        }
        for s in &planned {
            if s.costed {
                total_cost = total_cost
                    .checked_add(s.cost_minor)
                    .ok_or(ProjectorError::NumericOverflow)?;
            }
        }
    }
    Ok(Some(total_cost))
}

fn restore_line_stock(
    tx: &mut Transaction<'_>,
    ctx: &ReturnCtx<'_>,
    item: &[u8; UUID_LEN],
    sold_qty: u64,
    base_qty_scaled: u64,
    needs_review: bool,
) -> Result<i64, ProjectorError> {
    let loc = *ctx.ret.location_id.as_bytes();
    let parent = ctx.ret.original_sale_event_id.as_bytes();
    let allocs = match ctx.parent.active_sale() {
        Some(sale) => load_matching_allocations(tx, ctx.tenant, parent, sale, item)?,
        None => Vec::new(),
    };
    if allocs.is_empty() || sold_qty == 0 {
        let mut total_cost = 0i64;
        for d in expand_line(tx, ctx.tenant, item, base_qty_scaled)? {
            let cost = restock_fallback_item(tx, ctx.tenant, &loc, &d)?;
            total_cost = total_cost
                .checked_add(cost)
                .ok_or(ProjectorError::NumericOverflow)?;
        }
        return Ok(total_cost);
    }
    restock_from_allocations(
        tx,
        ctx.tenant,
        &loc,
        &allocs,
        base_qty_scaled,
        sold_qty,
        needs_review,
    )
}

fn project_return_line(
    tx: &mut Transaction<'_>,
    ctx: &ReturnCtx<'_>,
    line_no: i32,
    line: &SalesReturnLine,
) -> Result<(), ProjectorError> {
    let item = *line.item_id.as_bytes();
    let loc = *ctx.ret.location_id.as_bytes();
    let sold_qty = match ctx.parent.active_sale() {
        Some(sale) => sold_item_qty(sale, &item)?,
        None => 0,
    };
    let needs_review = compute_line_review(tx, ctx, &item, sold_qty, line)?;
    let actual_restocked = ctx.parent.is_restorable_parent() && line.restock;
    let restored_cost_minor = if ctx.parent.is_restorable_parent() {
        let cost = if line.restock {
            restore_line_stock(tx, ctx, &item, sold_qty, line.base_qty_scaled, needs_review)?
        } else {
            0
        };
        let ser = SaleSerialInput {
            event_id: ctx.event_id,
            location_id: &loc,
            item_id: &item,
            serials: &line.serial_numbers,
        };
        project_sales_return_serials(tx, ctx.tenant, &ser, line.restock, needs_review)?;
        cost
    } else {
        0
    };
    insert_return_line(tx, ctx, line_no, line, needs_review)?;
    insert_return_line_cost(
        tx,
        ctx,
        line_no,
        restored_cost_minor,
        actual_restocked,
        needs_review,
    )
}

/// Projects a `sales_return` event (`SPEC-12B3-034`, `E-164`..`E-174`): classifies parent
/// (`Active`, `Missing`, `Reversed`, `NonSchema2`), flags anomalies and excess `TAX_PAYABLE`
/// with `needs_review = true`, restores stock/HPP/serials only for `Active` or `Missing` parents,
/// and records `atago.sales_return_lines` (`SPEC-12B3-038`).
pub fn project_sales_return_event(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    occurred_at_us: i64,
    event_id: &EventId,
    payload: &[u8],
    ledger_entries: &[JournalRow],
) -> Result<(), ProjectorError> {
    let (ret, rows) = parse_and_validate_sales_return_with_journal(payload)
        .map_err(|_| ProjectorError::MalformedEventPayload)?;
    verify_ledger_entries_match(&rows, ledger_entries)?;
    let parent = ret.original_sale_event_id.as_bytes();
    let parent_state = resolve_parent_state(tx, tenant, parent)?;
    let parent_force_review =
        compute_parent_force_review(tx, tenant, parent, &parent_state, ledger_entries, &ret)?;
    let ar_review = crate::ar_invoice_writer::apply_sales_return_ar_and_advance_hooks(
        tx,
        tenant,
        &crate::ar_invoice_writer::SalesReturnArInput {
            occurred_at_us,
            event_id,
            ret: &ret,
            parent_restorable: parent_state.is_restorable_parent(),
            force_review: parent_force_review,
        },
    )?;
    let container_review = parent_state.active_sale().is_some_and(|parent_sale| {
        crate::container_writer::sales_return_touches_parent_container(parent_sale, &ret)
    });
    let ctx = ReturnCtx {
        tenant,
        occurred_at_us,
        event_id,
        ret: &ret,
        parent: &parent_state,
        force_review: parent_force_review || ar_review || container_review,
    };
    for (idx, line) in ret.lines.iter().enumerate() {
        let line_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;
        project_return_line(tx, &ctx, line_no, line)?;
    }
    let ev_b: &[u8] = event_id.as_bytes();
    tx.execute(
        SQL_RECORD_PROJECTED,
        &[&tenant, &ev_b, &EVENT_TYPE_SALES_RETURN],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{fallback_cost_minor, is_tax_excess, plan_return_slices, AllocSlice};

    #[test]
    fn tax_excess_flags_overclaim_and_zero_tax_parent() {
        assert_eq!(is_tax_excess(1_000, 400, 600), Ok(false));
        assert_eq!(is_tax_excess(1_000, 500, 600), Ok(true));
        assert_eq!(is_tax_excess(0, 0, 100), Ok(true));
    }

    #[test]
    fn plan_return_slices_splits_proportionally_across_batches() {
        let item = [1u8; 16];
        let slices = vec![
            AllocSlice {
                item_id: item,
                batch_code: "B1".to_owned(),
                expiry_date: "2027-02-15".to_owned(),
                qty_scaled: 20_000,
                cost_minor: 2_000,
                costed: true,
                needs_review: false,
            },
            AllocSlice {
                item_id: item,
                batch_code: "B2".to_owned(),
                expiry_date: "2027-06-01".to_owned(),
                qty_scaled: 20_000,
                cost_minor: 2_000,
                costed: true,
                needs_review: false,
            },
        ];
        let (planned, excess) = match plan_return_slices(&slices, 20_000, false) {
            Ok(v) => v,
            Err(e) => unreachable!("plan failed: {e:?}"),
        };
        assert_eq!(excess, 0);
        assert_eq!(planned.len(), 2);
        assert_eq!(
            planned.first().map(|s| (s.qty_scaled, s.cost_minor)),
            Some((10_000, 1_000))
        );
        assert_eq!(
            planned.get(1).map(|s| (s.qty_scaled, s.cost_minor)),
            Some((10_000, 1_000))
        );
    }

    #[test]
    fn fallback_cost_rounds_half_up() {
        assert_eq!(fallback_cost_minor(1, 5_000), Ok(1));
        assert_eq!(fallback_cost_minor(1, 4_999), Ok(0));
    }
}
