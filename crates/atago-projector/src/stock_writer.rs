//! Per-location stock-balance, HPP MAC costing, freight allocation, and FEFO projection writer
//! (Fase 12B-1A slices D2 & D3; `SPEC-12B1A-026`, `E-061`, `E-065`..`E-072`).

use std::str::FromStr;

use atago_core::consignment_stock_in::{
    parse_consignment_stock_in_payload, EVENT_TYPE_CONSIGNMENT_STOCK_IN,
};
use atago_core::constants::{INVENTORY_QTY_SCALE, UUID_LEN};
use atago_core::ids::EventId;
use atago_core::initial_stock::{parse_initial_stock, EVENT_TYPE_INITIAL_STOCK};
use atago_core::purchase_return::{parse_purchase_return, EVENT_TYPE_PURCHASE_RETURN};
use atago_core::stock_adjustment::{parse_stock_adjustment, EVENT_TYPE_STOCK_ADJUSTMENT};
use atago_core::stock_assembly::{
    parse_stock_assembly, AssemblyInputLine, StockAssemblySpec, EVENT_TYPE_STOCK_ASSEMBLY,
};
use atago_core::stock_in::{parse_stock_in, EVENT_TYPE_STOCK_IN};
use atago_core::stock_in_bonus::{parse_stock_in_bonus_payload, EVENT_TYPE_STOCK_IN_BONUS};
use atago_core::stock_movement_common::{MovementDirection, StockLineSpec, StockMovementSpec};
use atago_core::stock_transfer::{
    parse_stock_transfer, StockTransferSpec, EVENT_TYPE_STOCK_TRANSFER,
};
use postgres::Transaction;

use crate::cost_mac::{
    allocate_freight_minor, apply_mac_inbound, apply_mac_outbound, compute_transfer_cost_minor,
    plan_fefo_deductions, MacCostState, StockBatchSlot,
};
use crate::error::{map_pg_error, ProjectorError};
use crate::serial_writer::{project_movement_serials, project_transfer_serials, SerialMoveInput};

const NO_EXPIRY_DATE: &str = "infinity";

const SQL_UPSERT_BALANCE: &str = "INSERT INTO atago.stock_balances ( \
     tenant_id, location_id, item_id, batch_code, expiry_date, qty, needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4, $5::text::date, $6::text::numeric(18,4), $7 \
 ) ON CONFLICT (tenant_id, location_id, item_id, batch_code, expiry_date) DO UPDATE SET \
     qty = atago.stock_balances.qty + EXCLUDED.qty, \
     needs_review = atago.stock_balances.needs_review OR EXCLUDED.needs_review";

const SQL_LOOKUP_EXPIRY: &str = "SELECT expiry_date::text \
 FROM atago.stock_balances \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND location_id = encode($2::bytea, 'hex')::uuid \
   AND item_id = encode($3::bytea, 'hex')::uuid \
   AND batch_code = $4 \
 FOR UPDATE";

const SQL_LOCK_FEFO_SLOTS: &str = "SELECT batch_code, expiry_date::text, qty::text \
 FROM atago.stock_balances \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND location_id = encode($2::bytea, 'hex')::uuid \
   AND item_id = encode($3::bytea, 'hex')::uuid \
   AND qty > 0 \
 FOR UPDATE";

const SQL_LOCK_MAC_STATE: &str =
    "SELECT owned_qty::text, total_cost_minor, avg_unit_cost_minor, needs_review \
 FROM atago.stock_cost_balances \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND location_id = encode($2::bytea, 'hex')::uuid \
   AND item_id = encode($3::bytea, 'hex')::uuid \
 FOR UPDATE";

const SQL_UPSERT_MAC_STATE: &str = "INSERT INTO atago.stock_cost_balances ( \
     tenant_id, location_id, item_id, owned_qty, total_cost_minor, avg_unit_cost_minor, needs_review, updated_at \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4::text::numeric(18,4), $5, $6, $7, now() \
 ) ON CONFLICT (tenant_id, location_id, item_id) DO UPDATE SET \
     owned_qty = EXCLUDED.owned_qty, \
     total_cost_minor = EXCLUDED.total_cost_minor, \
     avg_unit_cost_minor = EXCLUDED.avg_unit_cost_minor, \
     needs_review = EXCLUDED.needs_review, \
     updated_at = now()";

const SQL_LOOKUP_ASSEMBLY_CATALOG: &str = "SELECT track_inventory, is_consignment, require_serial \
 FROM atago.catalog_uoms \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND item_id = encode($2::bytea, 'hex')::uuid \
   AND location_id IN ( \
       encode($3::bytea, 'hex')::uuid, \
       '00000000-0000-0000-0000-000000000000'::uuid \
   ) \
 ORDER BY (location_id = encode($3::bytea, 'hex')::uuid) DESC \
 LIMIT 1";

const SQL_PROJECTED: &str = "INSERT INTO atago.projected_events ( \
     tenant_id, event_id, event_type, status, reversed_by_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
 )";

pub(crate) struct BalanceDelta {
    pub(crate) location_id: [u8; UUID_LEN],
    pub(crate) item_id: [u8; UUID_LEN],
    pub(crate) batch_code: String,
    pub(crate) expiry_date: String,
    pub(crate) delta_scaled: i128,
    pub(crate) needs_review: bool,
}

#[derive(Clone, Copy)]
enum CostPolicy {
    InboundDirect,
    InboundWithFreight,
    BonusZeroCost,
    ConsignmentExcluded,
    OutboundLedgerMatch,
}

/// Returns `true` for the seven stock-movement types handled by slices D2 & D3.
pub fn is_stock_event_type(event_type: &str) -> bool {
    matches!(
        event_type,
        EVENT_TYPE_INITIAL_STOCK
            | EVENT_TYPE_STOCK_IN
            | EVENT_TYPE_STOCK_ADJUSTMENT
            | EVENT_TYPE_PURCHASE_RETURN
            | EVENT_TYPE_STOCK_IN_BONUS
            | EVENT_TYPE_CONSIGNMENT_STOCK_IN
            | EVENT_TYPE_STOCK_TRANSFER
            | EVENT_TYPE_STOCK_ASSEMBLY
    )
}

/// Returns `true` when the stock event type requires ledger journal rows (`JournalPolicy::Required`).
pub fn expects_journal(event_type: &str) -> bool {
    matches!(
        event_type,
        EVENT_TYPE_INITIAL_STOCK
            | EVENT_TYPE_STOCK_IN
            | EVENT_TYPE_STOCK_ADJUSTMENT
            | EVENT_TYPE_PURCHASE_RETURN
    )
}

fn malformed<E>(_: E) -> ProjectorError {
    ProjectorError::MalformedEventPayload
}

fn format_qty_scaled(delta_scaled: i128) -> String {
    let scale = i128::from(INVENTORY_QTY_SCALE).unsigned_abs();
    let sign = if delta_scaled < 0 { "-" } else { "" };
    let abs = delta_scaled.unsigned_abs();
    let whole = abs / scale;
    let frac = abs % scale;
    format!("{sign}{whole}.{frac:04}")
}

fn parse_numeric_18_4_scaled(raw: &str) -> Result<i128, ProjectorError> {
    let trimmed = raw.trim();
    let (neg, unsigned) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    let (whole_str, frac_str) = match unsigned.split_once('.') {
        Some((w, f)) => (w, f),
        None => (unsigned, ""),
    };
    if frac_str.len() > 4 {
        return Err(ProjectorError::InvalidDatabaseValue);
    }
    let whole = i128::from_str(whole_str).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let mut padded = String::with_capacity(4);
    padded.push_str(frac_str);
    while padded.len() < 4 {
        padded.push('0');
    }
    let frac = i128::from_str(&padded).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let mag = whole
        .checked_mul(i128::from(INVENTORY_QTY_SCALE))
        .and_then(|v| v.checked_add(frac))
        .ok_or(ProjectorError::NumericOverflow)?;
    Ok(if neg { -mag } else { mag })
}

pub(crate) fn load_mac_state(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    location_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
) -> Result<MacCostState, ProjectorError> {
    let loc_b: &[u8] = location_id;
    let item_b: &[u8] = item_id;
    let Some(row) = tx
        .query_opt(SQL_LOCK_MAC_STATE, &[&tenant, &loc_b, &item_b])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(MacCostState::default());
    };
    let qty_raw: String = row
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    Ok(MacCostState {
        owned_qty_scaled: parse_numeric_18_4_scaled(&qty_raw)?,
        total_cost_minor: row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        avg_unit_cost_minor: row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        needs_review: row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
    })
}

pub(crate) fn save_mac_state(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    location_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
    state: MacCostState,
) -> Result<(), ProjectorError> {
    let loc_b: &[u8] = location_id;
    let item_b: &[u8] = item_id;
    let qty_text = format_qty_scaled(state.owned_qty_scaled);
    tx.execute(
        SQL_UPSERT_MAC_STATE,
        &[
            &tenant,
            &loc_b,
            &item_b,
            &qty_text,
            &state.total_cost_minor,
            &state.avg_unit_cost_minor,
            &state.needs_review,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

pub(crate) fn load_fefo_slots(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    location_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
) -> Result<Vec<StockBatchSlot>, ProjectorError> {
    let loc_b: &[u8] = location_id;
    let item_b: &[u8] = item_id;
    let rows = tx
        .query(SQL_LOCK_FEFO_SLOTS, &[&tenant, &loc_b, &item_b])
        .map_err(|e| map_pg_error(&e))?;
    let mut slots = Vec::with_capacity(rows.len());
    for row in &rows {
        let batch_code: String = row
            .try_get(0)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let expiry_date: String = row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let qty_raw: String = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        slots.push(StockBatchSlot {
            batch_code,
            expiry_date,
            qty_scaled: parse_numeric_18_4_scaled(&qty_raw)?,
        });
    }
    Ok(slots)
}

fn resolve_explicit_batch_expiry(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    location_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
    batch_code: &str,
    default_if_missing: bool,
) -> Result<(String, bool), ProjectorError> {
    let loc_b: &[u8] = location_id;
    let item_b: &[u8] = item_id;
    let rows = tx
        .query(SQL_LOOKUP_EXPIRY, &[&tenant, &loc_b, &item_b, &batch_code])
        .map_err(|e| map_pg_error(&e))?;
    match rows.as_slice() {
        [] if default_if_missing => Ok((NO_EXPIRY_DATE.to_owned(), true)),
        [] => Err(ProjectorError::MalformedEventPayload),
        [row] => {
            let expiry: String = row
                .try_get(0)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
            Ok((expiry, false))
        }
        _ => Err(ProjectorError::MalformedEventPayload),
    }
}

pub(crate) fn apply_delta(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    delta: &BalanceDelta,
) -> Result<(), ProjectorError> {
    let loc: &[u8] = &delta.location_id;
    let item: &[u8] = &delta.item_id;
    let qty_text = format_qty_scaled(delta.delta_scaled);
    tx.execute(
        SQL_UPSERT_BALANCE,
        &[
            &tenant,
            &loc,
            &item,
            &delta.batch_code,
            &delta.expiry_date,
            &qty_text,
            &delta.needs_review,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn build_outbound_line_deltas(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    location_id: [u8; UUID_LEN],
    line: &StockLineSpec,
) -> Result<Vec<BalanceDelta>, ProjectorError> {
    if line.batch_code.is_empty() {
        let slots = load_fefo_slots(tx, tenant, &location_id, &line.item_id)?;
        let slices = plan_fefo_deductions(&slots, line.base_qty_scaled, false)?;
        return Ok(slices
            .into_iter()
            .map(|s| BalanceDelta {
                location_id,
                item_id: line.item_id,
                batch_code: s.batch_code,
                expiry_date: s.expiry_date,
                delta_scaled: -s.deducted_qty_scaled,
                needs_review: s.needs_review,
            })
            .collect());
    }
    let expiry_date = if !line.expiry_date_utc.is_empty() {
        line.expiry_date_utc.clone()
    } else {
        let (exp, _) = resolve_explicit_batch_expiry(
            tx,
            tenant,
            &location_id,
            &line.item_id,
            &line.batch_code,
            true,
        )?;
        exp
    };
    Ok(vec![BalanceDelta {
        location_id,
        item_id: line.item_id,
        batch_code: line.batch_code.clone(),
        expiry_date,
        delta_scaled: -i128::from(line.base_qty_scaled),
        needs_review: false,
    }])
}

fn apply_movement_balances(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    spec: &StockMovementSpec,
) -> Result<(), ProjectorError> {
    let location_id = *spec.location_id.as_bytes();
    for line in &spec.lines {
        let deltas = match spec.direction {
            MovementDirection::In => {
                let expiry_date = if line.expiry_date_utc.is_empty() {
                    NO_EXPIRY_DATE.to_owned()
                } else {
                    line.expiry_date_utc.clone()
                };
                vec![BalanceDelta {
                    location_id,
                    item_id: line.item_id,
                    batch_code: line.batch_code.clone(),
                    expiry_date,
                    delta_scaled: i128::from(line.base_qty_scaled),
                    needs_review: false,
                }]
            }
            MovementDirection::Out => build_outbound_line_deltas(tx, tenant, location_id, line)?,
        };
        for delta in &deltas {
            apply_delta(tx, tenant, delta)?;
        }
    }
    Ok(())
}

fn line_cost_i64(raw: u64) -> Result<i64, ProjectorError> {
    i64::try_from(raw).map_err(|_| ProjectorError::NumericOverflow)
}

fn apply_movement_mac_costs(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    spec: &StockMovementSpec,
    policy: CostPolicy,
) -> Result<(), ProjectorError> {
    if matches!(policy, CostPolicy::ConsignmentExcluded) {
        return Ok(());
    }
    let freight_allocs = if matches!(policy, CostPolicy::InboundWithFreight) {
        let line_costs: Vec<u64> = spec.lines.iter().map(|l| l.line_cost_minor).collect();
        allocate_freight_minor(spec.freight_minor, &line_costs)?
    } else {
        vec![0; spec.lines.len()]
    };

    let loc = *spec.location_id.as_bytes();
    for (line, &freight_share) in spec.lines.iter().zip(freight_allocs.iter()) {
        let current = load_mac_state(tx, tenant, &loc, &line.item_id)?;
        let next = match policy {
            CostPolicy::InboundDirect | CostPolicy::InboundWithFreight => {
                let added_cost = line_cost_i64(line.line_cost_minor)?
                    .checked_add(freight_share)
                    .ok_or(ProjectorError::NumericOverflow)?;
                apply_mac_inbound(current, line.base_qty_scaled, added_cost)?
            }
            CostPolicy::BonusZeroCost => apply_mac_inbound(current, line.base_qty_scaled, 0)?,
            CostPolicy::OutboundLedgerMatch => {
                let out_cost = line_cost_i64(line.line_cost_minor)?;
                apply_mac_outbound(current, line.base_qty_scaled, out_cost, true)?
            }
            CostPolicy::ConsignmentExcluded => current,
        };
        save_mac_state(tx, tenant, &loc, &line.item_id, next)?;
    }
    Ok(())
}

fn project_standard_movement(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_id: &EventId,
    spec: &StockMovementSpec,
    policy: CostPolicy,
) -> Result<(), ProjectorError> {
    apply_movement_balances(tx, tenant, spec)?;
    apply_movement_mac_costs(tx, tenant, spec, policy)?;
    project_movement_serials(
        tx,
        tenant,
        &SerialMoveInput {
            event_id,
            location_id: spec.location_id.as_bytes(),
            direction: spec.direction,
            lines: &spec.lines,
        },
    )
}

fn project_transfer_line(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    from_id: &[u8; UUID_LEN],
    to_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
    batch_code: &str,
    base_qty_scaled: u64,
) -> Result<(), ProjectorError> {
    let slices = if batch_code.is_empty() {
        let slots = load_fefo_slots(tx, tenant, from_id, item_id)?;
        plan_fefo_deductions(&slots, base_qty_scaled, true)?
    } else {
        let (expiry_date, needs_review) =
            resolve_explicit_batch_expiry(tx, tenant, from_id, item_id, batch_code, true)?;
        vec![crate::cost_mac::FefoSlice {
            batch_code: batch_code.to_owned(),
            expiry_date,
            deducted_qty_scaled: i128::from(base_qty_scaled),
            needs_review,
        }]
    };

    for slice in &slices {
        apply_delta(
            tx,
            tenant,
            &BalanceDelta {
                location_id: *from_id,
                item_id: *item_id,
                batch_code: slice.batch_code.clone(),
                expiry_date: slice.expiry_date.clone(),
                delta_scaled: -slice.deducted_qty_scaled,
                needs_review: false,
            },
        )?;
        apply_delta(
            tx,
            tenant,
            &BalanceDelta {
                location_id: *to_id,
                item_id: *item_id,
                batch_code: slice.batch_code.clone(),
                expiry_date: slice.expiry_date.clone(),
                delta_scaled: slice.deducted_qty_scaled,
                needs_review: slice.needs_review,
            },
        )?;
    }

    let src_mac = load_mac_state(tx, tenant, from_id, item_id)?;
    let (transfer_cost, transfer_review) = compute_transfer_cost_minor(src_mac, base_qty_scaled)?;
    let mut next_src = apply_mac_outbound(src_mac, base_qty_scaled, transfer_cost, false)?;
    next_src.needs_review = next_src.needs_review || transfer_review;
    save_mac_state(tx, tenant, from_id, item_id, next_src)?;

    let dst_mac = load_mac_state(tx, tenant, to_id, item_id)?;
    let mut next_dst = apply_mac_inbound(dst_mac, base_qty_scaled, transfer_cost)?;
    next_dst.needs_review = next_dst.needs_review || transfer_review;
    save_mac_state(tx, tenant, to_id, item_id, next_dst)
}

fn project_transfer(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_id: &EventId,
    spec: &StockTransferSpec,
) -> Result<(), ProjectorError> {
    let from_id = *spec.from_location_id.as_bytes();
    let to_id = *spec.to_location_id.as_bytes();
    for line in &spec.lines {
        project_transfer_line(
            tx,
            tenant,
            &from_id,
            &to_id,
            &line.item_id,
            &line.batch_code,
            line.base_qty_scaled,
        )?;
    }
    project_transfer_serials(tx, tenant, event_id, spec)
}

fn check_assembly_item_eligible(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    location_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
) -> Result<bool, ProjectorError> {
    let item_b: &[u8] = item_id;
    let loc_b: &[u8] = location_id;
    let Some(row) = tx
        .query_opt(SQL_LOOKUP_ASSEMBLY_CATALOG, &[&tenant, &item_b, &loc_b])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(true);
    };
    let track_inventory: bool = row
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let is_consignment: bool = row
        .try_get(1)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let require_serial: bool = row
        .try_get(2)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    if !track_inventory || is_consignment || require_serial {
        return Err(ProjectorError::MalformedEventPayload);
    }
    Ok(false)
}

fn deduct_assembly_input_balances(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc_id: &[u8; UUID_LEN],
    line: &AssemblyInputLine,
    total_out_scaled: u64,
    catalog_missing: bool,
) -> Result<bool, ProjectorError> {
    let slices = if line.batch_code.is_empty() {
        let slots = load_fefo_slots(tx, tenant, loc_id, &line.item_id)?;
        plan_fefo_deductions(&slots, total_out_scaled, true)?
    } else {
        let (expiry_date, needs_review) = resolve_explicit_batch_expiry(
            tx,
            tenant,
            loc_id,
            &line.item_id,
            &line.batch_code,
            true,
        )?;
        vec![crate::cost_mac::FefoSlice {
            batch_code: line.batch_code.clone(),
            expiry_date,
            deducted_qty_scaled: i128::from(total_out_scaled),
            needs_review,
        }]
    };
    let mut short_review = false;
    for slice in &slices {
        short_review = short_review || slice.needs_review;
        apply_delta(
            tx,
            tenant,
            &BalanceDelta {
                location_id: *loc_id,
                item_id: line.item_id,
                batch_code: slice.batch_code.clone(),
                expiry_date: slice.expiry_date.clone(),
                delta_scaled: -slice.deducted_qty_scaled,
                needs_review: slice.needs_review || catalog_missing,
            },
        )?;
    }
    Ok(short_review)
}

fn project_assembly_input(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc_id: &[u8; UUID_LEN],
    line: &AssemblyInputLine,
) -> Result<(i64, bool), ProjectorError> {
    let catalog_missing = check_assembly_item_eligible(tx, tenant, loc_id, &line.item_id)?;
    let total_out_scaled = line
        .used_base_qty_scaled
        .checked_add(line.waste_base_qty_scaled)
        .ok_or(ProjectorError::NumericOverflow)?;
    let short_review = deduct_assembly_input_balances(
        tx,
        tenant,
        loc_id,
        line,
        total_out_scaled,
        catalog_missing,
    )?;
    let src_mac = load_mac_state(tx, tenant, loc_id, &line.item_id)?;
    let (input_cost, cost_review) = compute_transfer_cost_minor(src_mac, total_out_scaled)?;
    let mut next_src = apply_mac_outbound(src_mac, total_out_scaled, input_cost, false)?;
    next_src.needs_review = next_src.needs_review || cost_review || short_review || catalog_missing;
    save_mac_state(tx, tenant, loc_id, &line.item_id, next_src)?;
    Ok((input_cost, next_src.needs_review))
}

fn project_assembly(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    spec: &StockAssemblySpec,
) -> Result<(), ProjectorError> {
    let loc_id = *spec.location_id.as_bytes();
    let mut review_needed =
        check_assembly_item_eligible(tx, tenant, &loc_id, &spec.output_item_id)?;
    let mut total_output_cost_minor: i64 = 0;
    for line in &spec.inputs {
        let (cost, line_review) = project_assembly_input(tx, tenant, &loc_id, line)?;
        total_output_cost_minor = total_output_cost_minor
            .checked_add(cost)
            .ok_or(ProjectorError::NumericOverflow)?;
        review_needed = review_needed || line_review;
    }
    let output_expiry = if spec.output_expiry_date_utc.is_empty() {
        NO_EXPIRY_DATE.to_owned()
    } else {
        spec.output_expiry_date_utc.clone()
    };
    apply_delta(
        tx,
        tenant,
        &BalanceDelta {
            location_id: loc_id,
            item_id: spec.output_item_id,
            batch_code: spec.output_batch_code.clone(),
            expiry_date: output_expiry,
            delta_scaled: i128::from(spec.output_base_qty_scaled),
            needs_review: review_needed,
        },
    )?;
    let dst_mac = load_mac_state(tx, tenant, &loc_id, &spec.output_item_id)?;
    let mut next_dst = apply_mac_inbound(
        dst_mac,
        spec.output_base_qty_scaled,
        total_output_cost_minor,
    )?;
    next_dst.needs_review = next_dst.needs_review || review_needed;
    save_mac_state(tx, tenant, &loc_id, &spec.output_item_id, next_dst)
}

/// Projects one slice D2/D3 stock-movement event into `atago.stock_balances`,
/// `atago.stock_cost_balances`, and `atago.projected_events`.
pub fn project_stock_event(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_type: &str,
    event_id: &EventId,
    payload: &[u8],
) -> Result<(), ProjectorError> {
    match event_type {
        EVENT_TYPE_INITIAL_STOCK => {
            let doc = parse_initial_stock(payload).map_err(malformed)?;
            project_standard_movement(
                tx,
                tenant,
                event_id,
                &doc.movement,
                CostPolicy::InboundDirect,
            )?;
        }
        EVENT_TYPE_STOCK_IN => {
            let doc = parse_stock_in(payload).map_err(malformed)?;
            project_standard_movement(
                tx,
                tenant,
                event_id,
                &doc.movement,
                CostPolicy::InboundWithFreight,
            )?;
        }
        EVENT_TYPE_STOCK_ADJUSTMENT => {
            let doc = parse_stock_adjustment(payload).map_err(malformed)?;
            let policy = match doc.movement.direction {
                MovementDirection::In => CostPolicy::InboundDirect,
                MovementDirection::Out => CostPolicy::OutboundLedgerMatch,
            };
            project_standard_movement(tx, tenant, event_id, &doc.movement, policy)?;
        }
        EVENT_TYPE_PURCHASE_RETURN => {
            let doc = parse_purchase_return(payload).map_err(malformed)?;
            project_standard_movement(
                tx,
                tenant,
                event_id,
                &doc.movement,
                CostPolicy::OutboundLedgerMatch,
            )?;
        }
        EVENT_TYPE_STOCK_IN_BONUS => {
            let spec = parse_stock_in_bonus_payload(payload).map_err(malformed)?;
            project_standard_movement(tx, tenant, event_id, &spec, CostPolicy::BonusZeroCost)?;
        }
        EVENT_TYPE_CONSIGNMENT_STOCK_IN => {
            let spec = parse_consignment_stock_in_payload(payload).map_err(malformed)?;
            project_standard_movement(
                tx,
                tenant,
                event_id,
                &spec,
                CostPolicy::ConsignmentExcluded,
            )?;
        }
        EVENT_TYPE_STOCK_TRANSFER => {
            let spec = parse_stock_transfer(payload).map_err(malformed)?;
            project_transfer(tx, tenant, event_id, &spec)?;
        }
        EVENT_TYPE_STOCK_ASSEMBLY => {
            let spec = parse_stock_assembly(payload).map_err(malformed)?;
            project_assembly(tx, tenant, &spec)?;
        }
        _ => return Err(ProjectorError::MalformedEventPayload),
    }

    let event_bytes: &[u8] = event_id.as_bytes();
    tx.execute(SQL_PROJECTED, &[&tenant, &event_bytes, &event_type])
        .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{format_qty_scaled, parse_numeric_18_4_scaled};

    #[test]
    fn formats_and_parses_scaled_quantities_roundtrip() {
        for sample in [0_i128, 50_000, -30_000, 12_500, -1, 999_999_999_999_999_999] {
            let formatted = format_qty_scaled(sample);
            assert_eq!(parse_numeric_18_4_scaled(&formatted), Ok(sample));
        }
    }
}
