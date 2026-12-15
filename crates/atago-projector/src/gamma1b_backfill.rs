//! Idempotent historical backfill for Fase 12B-4 gamma 1b (`0050`: `sale_payment_legs` and
//! `sales_return_line_costs`, errata `E-260`). Safe to re-run repeatedly under `atago_projector`.

use atago_core::constants::{INVENTORY_QTY_SCALE, UUID_LEN};
use atago_core::payload_shape::decode_payload;
use atago_core::sale_v2::parse_sale_v2;
use postgres::{Client, Row, Transaction};

use crate::error::{map_pg_error, ProjectorError};
use crate::sale_payment_leg_writer::{insert_sale_payment_legs_with_status, LegInsertParams};
use crate::sale_stock_writer::is_sale_v2_event;
use crate::sales_return_writer::reconstruct_exact_return_line_cost;
use crate::worker::begin_projector_tx;

const SQL_MISSING_SALE_LEGS: &str = "SELECT \
     uuid_send(pe.event_id), pe.event_type, pe.status, uuid_send(pe.reversed_by_event_id), \
     l.occurred_at_us, l.payload \
 FROM atago.projected_events pe \
 JOIN atago.append_only_ledger l \
   ON l.tenant_id = pe.tenant_id AND l.event_id = pe.event_id \
 WHERE pe.tenant_id = encode($1::bytea, 'hex')::uuid \
   AND pe.event_type IN ('sale', 'sale_authorized') \
   AND NOT EXISTS ( \
       SELECT 1 FROM atago.sale_payment_legs spl \
       WHERE spl.tenant_id = pe.tenant_id AND spl.sale_event_id = pe.event_id \
   ) \
 ORDER BY l.seq ASC";

const SQL_MISSING_RETURN_COSTS: &str = "SELECT \
     uuid_send(srl.return_event_id), srl.return_line_no, uuid_send(srl.original_sale_event_id), \
     uuid_send(srl.item_id), uuid_send(srl.location_id), \
     (srl.base_qty_scaled * $2::bigint)::bigint, srl.restock, srl.needs_review, l.occurred_at_us \
 FROM atago.sales_return_lines srl \
 JOIN atago.append_only_ledger l \
   ON l.tenant_id = srl.tenant_id AND l.event_id = srl.return_event_id \
 WHERE srl.tenant_id = encode($1::bytea, 'hex')::uuid \
   AND NOT EXISTS ( \
       SELECT 1 FROM atago.sales_return_line_costs c \
       WHERE c.tenant_id = srl.tenant_id \
         AND c.return_event_id = srl.return_event_id \
         AND c.return_line_no = srl.return_line_no \
   ) \
 ORDER BY l.seq ASC, srl.return_line_no ASC";

const SQL_INSERT_RETURN_COST_IDEMPOTENT: &str = "INSERT INTO atago.sales_return_line_costs ( \
     tenant_id, return_event_id, return_line_no, location_id, occurred_at_us, \
     cost_minor, restocked, needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, $5, $6, $7, $8 \
 ) ON CONFLICT (tenant_id, return_event_id, return_line_no) DO NOTHING";

/// Summary counters returned by [`run_gamma1b_backfill`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Gamma1bBackfillReport {
    pub sale_legs_inserted: usize,
    pub return_costs_inserted: usize,
    pub return_costs_flagged_review: usize,
}

fn bad_db<E>(_: E) -> ProjectorError {
    ProjectorError::InvalidDatabaseValue
}

fn read_uuid(row: &Row, idx: usize) -> Result<[u8; UUID_LEN], ProjectorError> {
    let raw: Vec<u8> = row.try_get(idx).map_err(bad_db)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(bad_db)
}

fn read_opt_uuid(row: &Row, idx: usize) -> Result<Option<[u8; UUID_LEN]>, ProjectorError> {
    let raw: Option<Vec<u8>> = row.try_get(idx).map_err(bad_db)?;
    match raw {
        Some(bytes) => <[u8; UUID_LEN]>::try_from(bytes).map(Some).map_err(bad_db),
        None => Ok(None),
    }
}

fn backfill_sale_payment_legs(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<usize, ProjectorError> {
    let rows = tx
        .query(SQL_MISSING_SALE_LEGS, &[&tenant])
        .map_err(|e| map_pg_error(&e))?;
    let mut inserted: usize = 0;
    for row in &rows {
        let event_id = read_uuid(row, 0)?;
        let event_type: String = row.try_get(1).map_err(bad_db)?;
        let status: String = row.try_get(2).map_err(bad_db)?;
        let reversed_by = read_opt_uuid(row, 3)?;
        let occurred_at_us: i64 = row.try_get(4).map_err(bad_db)?;
        let payload: Vec<u8> = row.try_get(5).map_err(bad_db)?;
        let (_, view) = decode_payload(&payload).map_err(bad_db)?;
        if !is_sale_v2_event(view.event_type, view.schema) {
            continue;
        }
        let sale = parse_sale_v2(&event_type, &payload)
            .map_err(|_| ProjectorError::MalformedEventPayload)?;
        let params = LegInsertParams {
            tenant,
            sale_event_id: &event_id,
            occurred_at_us,
            status: &status,
            reversed_by: reversed_by.as_ref().map(|b| b.as_slice()),
            idempotent: true,
        };
        let added = insert_sale_payment_legs_with_status(tx, &params, &sale)?;
        inserted = inserted
            .checked_add(added)
            .ok_or(ProjectorError::NumericOverflow)?;
    }
    Ok(inserted)
}

fn backfill_sales_return_line_costs(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<(usize, usize), ProjectorError> {
    let scale = i64::try_from(INVENTORY_QTY_SCALE).map_err(|_| ProjectorError::NumericOverflow)?;
    let rows = tx
        .query(SQL_MISSING_RETURN_COSTS, &[&tenant, &scale])
        .map_err(|e| map_pg_error(&e))?;
    let mut inserted: usize = 0;
    let mut flagged: usize = 0;
    for row in &rows {
        let return_event_id = read_uuid(row, 0)?;
        let return_line_no: i32 = row.try_get(1).map_err(bad_db)?;
        let parent_sale_id = read_uuid(row, 2)?;
        let item_id = read_uuid(row, 3)?;
        let location_id = read_uuid(row, 4)?;
        let qty_i64: i64 = row.try_get(5).map_err(bad_db)?;
        let qty_scaled = u64::try_from(qty_i64).map_err(|_| ProjectorError::NumericOverflow)?;
        let restock: bool = row.try_get(6).map_err(bad_db)?;
        let line_review: bool = row.try_get(7).map_err(bad_db)?;
        let occurred_at_us: i64 = row.try_get(8).map_err(bad_db)?;

        let (cost_minor, restocked, needs_review, unreconstructible) = if !restock {
            (0i64, false, line_review, false)
        } else {
            match reconstruct_exact_return_line_cost(
                tx,
                tenant,
                &parent_sale_id,
                &item_id,
                qty_scaled,
            )? {
                Some(exact_cost) => (exact_cost, true, line_review, false),
                None => (0i64, true, true, true),
            }
        };
        let (ret_b, loc_b): (&[u8], &[u8]) = (&return_event_id, &location_id);
        let n = tx
            .execute(
                SQL_INSERT_RETURN_COST_IDEMPOTENT,
                &[
                    &tenant,
                    &ret_b,
                    &return_line_no,
                    &loc_b,
                    &occurred_at_us,
                    &cost_minor,
                    &restocked,
                    &needs_review,
                ],
            )
            .map_err(|e| map_pg_error(&e))?;
        let added = usize::try_from(n).map_err(|_| ProjectorError::NumericOverflow)?;
        inserted = inserted
            .checked_add(added)
            .ok_or(ProjectorError::NumericOverflow)?;
        if added > 0 && unreconstructible {
            flagged = flagged
                .checked_add(added)
                .ok_or(ProjectorError::NumericOverflow)?;
        }
    }
    Ok((inserted, flagged))
}

/// Runs idempotent `12B-4 gamma 1b` backfill (`E-260`) for a single tenant under `atago_projector`.
/// Re-running after completion inserts zero rows. Historical restocked return lines whose exact
/// HPP cost cannot be reconstructed from `sale_stock_allocations` are stored with `cost_minor = 0`
/// and `needs_review = true`.
pub fn run_gamma1b_backfill(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Gamma1bBackfillReport, ProjectorError> {
    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let tenant: &[u8] = tenant_id;
    let sale_legs_inserted = backfill_sale_payment_legs(&mut tx, tenant)?;
    let (return_costs_inserted, return_costs_flagged_review) =
        backfill_sales_return_line_costs(&mut tx, tenant)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(Gamma1bBackfillReport {
        sale_legs_inserted,
        return_costs_inserted,
        return_costs_flagged_review,
    })
}
