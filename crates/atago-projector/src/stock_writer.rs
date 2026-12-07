//! Per-location stock-balance projection writer (Fase 12B-1A slice D2).
//!
//! Writes `atago.stock_balances` for the seven slice A/B/C stock movement types inside the
//! caller's batch transaction. Costing (HPP MAC) and automatic FEFO selection stay in slice D3.

use atago_core::consignment_stock_in::{
    parse_consignment_stock_in_payload, EVENT_TYPE_CONSIGNMENT_STOCK_IN,
};
use atago_core::constants::{INVENTORY_QTY_SCALE, UUID_LEN};
use atago_core::ids::EventId;
use atago_core::initial_stock::{parse_initial_stock, EVENT_TYPE_INITIAL_STOCK};
use atago_core::purchase_return::{parse_purchase_return, EVENT_TYPE_PURCHASE_RETURN};
use atago_core::stock_adjustment::{parse_stock_adjustment, EVENT_TYPE_STOCK_ADJUSTMENT};
use atago_core::stock_in::{parse_stock_in, EVENT_TYPE_STOCK_IN};
use atago_core::stock_in_bonus::{parse_stock_in_bonus_payload, EVENT_TYPE_STOCK_IN_BONUS};
use atago_core::stock_movement_common::{MovementDirection, StockMovementSpec};
use atago_core::stock_transfer::{
    parse_stock_transfer, StockTransferSpec, EVENT_TYPE_STOCK_TRANSFER,
};
use postgres::Transaction;

use crate::error::{map_pg_error, ProjectorError};

const NO_EXPIRY_DATE: &str = "infinity";

const SQL_UPSERT_BALANCE: &str = "INSERT INTO atago.stock_balances ( \
     tenant_id, location_id, item_id, batch_code, expiry_date, qty, needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4, $5::text::date, $6::text::numeric(18,4), $7 \
 ) ON CONFLICT (tenant_id, location_id, item_id, batch_code, expiry_date) DO UPDATE SET \
     qty = atago.stock_balances.qty + EXCLUDED.qty, \
     needs_review = atago.stock_balances.needs_review OR EXCLUDED.needs_review";

const SQL_LOOKUP_EXPIRY: &str = "SELECT DISTINCT expiry_date::text \
 FROM atago.stock_balances \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND location_id = encode($2::bytea, 'hex')::uuid \
   AND item_id = encode($3::bytea, 'hex')::uuid \
   AND batch_code = $4";

const SQL_PROJECTED: &str = "INSERT INTO atago.projected_events ( \
     tenant_id, event_id, event_type, status, reversed_by_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
 )";

struct BalanceDelta {
    location_id: [u8; UUID_LEN],
    item_id: [u8; UUID_LEN],
    batch_code: String,
    expiry_date: String,
    delta_scaled: i128,
    needs_review: bool,
}

/// Returns `true` for the seven stock-movement types handled by slice D2.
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

fn movement_deltas(spec: &StockMovementSpec) -> Vec<BalanceDelta> {
    let location_id = *spec.location_id.as_bytes();
    spec.lines
        .iter()
        .map(|line| {
            let qty = i128::from(line.base_qty_scaled);
            let delta_scaled = match spec.direction {
                MovementDirection::In => qty,
                MovementDirection::Out => -qty,
            };
            let expiry_date = if line.expiry_date_utc.is_empty() {
                NO_EXPIRY_DATE.to_owned()
            } else {
                line.expiry_date_utc.clone()
            };
            BalanceDelta {
                location_id,
                item_id: line.item_id,
                batch_code: line.batch_code.clone(),
                expiry_date,
                delta_scaled,
                needs_review: false,
            }
        })
        .collect()
}

fn resolve_transfer_expiry(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    from_location: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
    batch_code: &str,
) -> Result<(String, bool), ProjectorError> {
    let from_bytes: &[u8] = from_location;
    let item_bytes: &[u8] = item_id;
    let rows = tx
        .query(
            SQL_LOOKUP_EXPIRY,
            &[&tenant, &from_bytes, &item_bytes, &batch_code],
        )
        .map_err(|e| map_pg_error(&e))?;
    match rows.as_slice() {
        [] => Ok((NO_EXPIRY_DATE.to_owned(), true)),
        [row] => {
            let expiry: String = row
                .try_get(0)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
            Ok((expiry, false))
        }
        _ => Err(ProjectorError::MalformedEventPayload),
    }
}

fn transfer_deltas(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    spec: &StockTransferSpec,
) -> Result<Vec<BalanceDelta>, ProjectorError> {
    let from_id = *spec.from_location_id.as_bytes();
    let to_id = *spec.to_location_id.as_bytes();
    let mut deltas = Vec::with_capacity(spec.lines.len().saturating_mul(2));
    for line in &spec.lines {
        let (expiry_date, needs_review) =
            resolve_transfer_expiry(tx, tenant, &from_id, &line.item_id, &line.batch_code)?;
        let qty = i128::from(line.base_qty_scaled);
        deltas.push(BalanceDelta {
            location_id: from_id,
            item_id: line.item_id,
            batch_code: line.batch_code.clone(),
            expiry_date: expiry_date.clone(),
            delta_scaled: -qty,
            needs_review: false,
        });
        deltas.push(BalanceDelta {
            location_id: to_id,
            item_id: line.item_id,
            batch_code: line.batch_code.clone(),
            expiry_date,
            delta_scaled: qty,
            needs_review,
        });
    }
    Ok(deltas)
}

fn apply_delta(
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

fn decode_deltas(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_type: &str,
    payload: &[u8],
) -> Result<Vec<BalanceDelta>, ProjectorError> {
    match event_type {
        EVENT_TYPE_INITIAL_STOCK => Ok(movement_deltas(
            &parse_initial_stock(payload).map_err(malformed)?.movement,
        )),
        EVENT_TYPE_STOCK_IN => Ok(movement_deltas(
            &parse_stock_in(payload).map_err(malformed)?.movement,
        )),
        EVENT_TYPE_STOCK_ADJUSTMENT => Ok(movement_deltas(
            &parse_stock_adjustment(payload).map_err(malformed)?.movement,
        )),
        EVENT_TYPE_PURCHASE_RETURN => Ok(movement_deltas(
            &parse_purchase_return(payload).map_err(malformed)?.movement,
        )),
        EVENT_TYPE_STOCK_IN_BONUS => Ok(movement_deltas(
            &parse_stock_in_bonus_payload(payload).map_err(malformed)?,
        )),
        EVENT_TYPE_CONSIGNMENT_STOCK_IN => Ok(movement_deltas(
            &parse_consignment_stock_in_payload(payload).map_err(malformed)?,
        )),
        EVENT_TYPE_STOCK_TRANSFER => {
            let spec = parse_stock_transfer(payload).map_err(malformed)?;
            transfer_deltas(tx, tenant, &spec)
        }
        _ => Err(ProjectorError::MalformedEventPayload),
    }
}

/// Projects one slice D2 stock-movement event into `atago.stock_balances` and `projected_events`.
pub fn project_stock_event(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_type: &str,
    event_id: &EventId,
    payload: &[u8],
) -> Result<(), ProjectorError> {
    let deltas = decode_deltas(tx, tenant, event_type, payload)?;
    for delta in &deltas {
        apply_delta(tx, tenant, delta)?;
    }
    let event_bytes: &[u8] = event_id.as_bytes();
    tx.execute(SQL_PROJECTED, &[&tenant, &event_bytes, &event_type])
        .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::format_qty_scaled;

    #[test]
    fn formats_positive_negative_and_fractional_scaled_quantities() {
        assert_eq!(format_qty_scaled(0), "0.0000");
        assert_eq!(format_qty_scaled(50_000), "5.0000");
        assert_eq!(format_qty_scaled(-30_000), "-3.0000");
        assert_eq!(format_qty_scaled(12_500), "1.2500");
        assert_eq!(format_qty_scaled(-1), "-0.0001");
    }
}
