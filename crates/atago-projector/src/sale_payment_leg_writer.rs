//! Projection writer for `atago.sale_payment_legs` (Fase 12B-4 gamma 1b; migration `0050`;
//! `E-246`, `E-247`). Handles schema-2 `sale`/`sale_authorized` insertion, `sale_reversal`
//! status transition, and deterministic shift attribution on `shift_open` / `shift_close`.

use atago_core::constants::UUID_LEN;
use atago_core::ids::EventId;
use atago_core::sale_pricing::PaymentLegKind;
use atago_core::sale_v2::SaleV2;
use postgres::{Row, Transaction};

use crate::error::{map_pg_error, ProjectorError};

const STATUS_ACTIVE: &str = "ACTIVE";

const SQL_RESOLVE_SHIFT: &str = "SELECT uuid_send(shift_id) \
 FROM atago.cashier_shifts \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND location_id = encode($2::bytea, 'hex')::uuid \
   AND opened_by_actor_id = encode($3::bytea, 'hex')::uuid \
   AND opened_at_us IS NOT NULL \
   AND opened_at_us <= $4 \
   AND (closed_at_us IS NULL OR $4 <= closed_at_us) \
 ORDER BY shift_id ASC \
 LIMIT 2";

const SQL_INSERT_LEG: &str = "INSERT INTO atago.sale_payment_legs ( \
     tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, \
     amount_minor, external_ref, occurred_at_us, status, reversed_by_event_id, shift_id, \
     needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, \
     $6, $7, $8, $9, $10, $11, encode($12::bytea, 'hex')::uuid, \
     encode($13::bytea, 'hex')::uuid, $14 \
 )";

const SQL_INSERT_LEG_IDEMPOTENT: &str = "INSERT INTO atago.sale_payment_legs ( \
     tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, \
     amount_minor, external_ref, occurred_at_us, status, reversed_by_event_id, shift_id, \
     needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, \
     $6, $7, $8, $9, $10, $11, encode($12::bytea, 'hex')::uuid, \
     encode($13::bytea, 'hex')::uuid, $14 \
 ) ON CONFLICT (tenant_id, sale_event_id, leg_no) DO NOTHING";

const SQL_REVERSE_LEGS: &str = "UPDATE atago.sale_payment_legs \
 SET status = 'REVERSED', reversed_by_event_id = encode($3::bytea, 'hex')::uuid \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND sale_event_id = encode($2::bytea, 'hex')::uuid \
   AND status = 'ACTIVE'";

const SQL_LOAD_ACTOR_LOC_LEGS: &str =
    "SELECT uuid_send(sale_event_id), leg_no, occurred_at_us, uuid_send(shift_id), needs_review \
 FROM atago.sale_payment_legs \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND location_id = encode($2::bytea, 'hex')::uuid \
   AND actor_id = encode($3::bytea, 'hex')::uuid \
 ORDER BY occurred_at_us ASC, sale_event_id ASC, leg_no ASC";

const SQL_UPDATE_LEG_SHIFT: &str = "UPDATE atago.sale_payment_legs \
 SET shift_id = encode($4::bytea, 'hex')::uuid, needs_review = $5 \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND sale_event_id = encode($2::bytea, 'hex')::uuid \
   AND leg_no = $3";

const SQL_SHIFT_OPENED_ACTOR: &str = "SELECT uuid_send(opened_by_actor_id) \
 FROM atago.cashier_shifts \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND shift_id = encode($2::bytea, 'hex')::uuid";

/// Closed 1:1 mapping between `PaymentLegKind` and `(method_code, account_code)` (`0050`).
pub(crate) const fn leg_codes(kind: PaymentLegKind) -> (&'static str, &'static str) {
    match kind {
        PaymentLegKind::Cash => ("CASH", "CASH_DRAWER"),
        PaymentLegKind::BankQris => ("BANK_QRIS", "BANK_QRIS"),
        PaymentLegKind::BankTransfer => ("BANK_TRANSFER", "BANK_TRANSFER"),
        PaymentLegKind::ArCredit => ("AR_CREDIT", "AR_RECEIVABLE"),
        PaymentLegKind::CustomerAdvance => ("CUSTOMER_ADVANCE", "CUSTOMER_ADVANCE_LIABILITY"),
        PaymentLegKind::DigitalClearing => ("DIGITAL_CLEARING", "CLEARING_DIGITAL_PAYMENT"),
        PaymentLegKind::EdcDebit => ("EDC_DEBIT", "CLEARING_EDC_DEBIT"),
        PaymentLegKind::EdcCredit => ("EDC_CREDIT", "CLEARING_EDC_CREDIT"),
    }
}

fn read_uuid(row: &Row, idx: usize) -> Result<[u8; UUID_LEN], ProjectorError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn read_opt_uuid(row: &Row, idx: usize) -> Result<Option<[u8; UUID_LEN]>, ProjectorError> {
    let raw: Option<Vec<u8>> = row
        .try_get(idx)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    match raw {
        Some(bytes) => <[u8; UUID_LEN]>::try_from(bytes)
            .map(Some)
            .map_err(|_| ProjectorError::InvalidDatabaseValue),
        None => Ok(None),
    }
}

/// Resolves the unique cashier shift covering `(location_id, actor_id, occurred_at_us)` (`E-247`).
/// Returns `(Some(shift_id), false)` when exactly one shift matches, or `(None, true)` when zero
/// or multiple overlapping shifts match.
pub(crate) fn resolve_unique_shift(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8],
    actor: &[u8],
    occurred_at_us: i64,
) -> Result<(Option<[u8; UUID_LEN]>, bool), ProjectorError> {
    let rows = tx
        .query(SQL_RESOLVE_SHIFT, &[&tenant, &loc, &actor, &occurred_at_us])
        .map_err(|e| map_pg_error(&e))?;
    if rows.len() == 1 {
        let Some(row) = rows.first() else {
            return Ok((None, true));
        };
        return Ok((Some(read_uuid(row, 0)?), false));
    }
    Ok((None, true))
}

pub(crate) struct LegInsertParams<'a> {
    pub(crate) tenant: &'a [u8],
    pub(crate) sale_event_id: &'a [u8],
    pub(crate) occurred_at_us: i64,
    pub(crate) status: &'a str,
    pub(crate) reversed_by: Option<&'a [u8]>,
    pub(crate) idempotent: bool,
}

pub(crate) fn insert_sale_payment_legs_with_status(
    tx: &mut Transaction<'_>,
    params: &LegInsertParams<'_>,
    sale: &SaleV2,
) -> Result<usize, ProjectorError> {
    let loc: &[u8] = sale.location_id.as_bytes();
    let actor: &[u8] = sale.actor_id.as_bytes();
    let (shift_id, needs_review) =
        resolve_unique_shift(tx, params.tenant, loc, actor, params.occurred_at_us)?;
    let shift_opt: Option<&[u8]> = shift_id.as_ref().map(|s| s.as_slice());
    let sql = if params.idempotent {
        SQL_INSERT_LEG_IDEMPOTENT
    } else {
        SQL_INSERT_LEG
    };
    let mut inserted: usize = 0;
    for (idx, leg) in sale.payment_legs.iter().enumerate() {
        let leg_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;
        let amount =
            i64::try_from(leg.amount_minor).map_err(|_| ProjectorError::NumericOverflow)?;
        let (method_code, account_code) = leg_codes(leg.kind);
        let ext_ref: &str = &leg.external_ref;
        let rows = tx
            .execute(
                sql,
                &[
                    &params.tenant,
                    &params.sale_event_id,
                    &leg_no,
                    &loc,
                    &actor,
                    &method_code,
                    &account_code,
                    &amount,
                    &ext_ref,
                    &params.occurred_at_us,
                    &params.status,
                    &params.reversed_by,
                    &shift_opt,
                    &needs_review,
                ],
            )
            .map_err(|e| map_pg_error(&e))?;
        let added = usize::try_from(rows).map_err(|_| ProjectorError::NumericOverflow)?;
        inserted = inserted
            .checked_add(added)
            .ok_or(ProjectorError::NumericOverflow)?;
    }
    Ok(inserted)
}

/// Projects all payment legs of a schema-2 `sale` / `sale_authorized` event.
pub(crate) fn project_sale_payment_legs(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    occurred_at_us: i64,
    event_id: &EventId,
    sale: &SaleV2,
) -> Result<(), ProjectorError> {
    let params = LegInsertParams {
        tenant,
        sale_event_id: event_id.as_bytes(),
        occurred_at_us,
        status: STATUS_ACTIVE,
        reversed_by: None,
        idempotent: false,
    };
    insert_sale_payment_legs_with_status(tx, &params, sale)?;
    Ok(())
}

/// Marks all active payment legs of a voided schema-2 sale as `REVERSED`.
pub(crate) fn reverse_sale_payment_legs(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent_sale_event_id: &[u8],
    reversal_event_id: &EventId,
) -> Result<(), ProjectorError> {
    let rev_bytes: &[u8] = reversal_event_id.as_bytes();
    tx.execute(
        SQL_REVERSE_LEGS,
        &[&tenant, &parent_sale_event_id, &rev_bytes],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

/// Re-evaluates shift attribution for all legs of `(location_id, actor_id)` when a shift opens
/// or closes out of order or overlaps (`E-247`).
pub(crate) fn reattribute_legs_for_actor_location(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8],
    actor: &[u8],
) -> Result<(), ProjectorError> {
    let rows = tx
        .query(SQL_LOAD_ACTOR_LOC_LEGS, &[&tenant, &loc, &actor])
        .map_err(|e| map_pg_error(&e))?;
    for row in &rows {
        let sale_id = read_uuid(row, 0)?;
        let leg_no: i32 = row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let occurred_at_us: i64 = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let cur_shift = read_opt_uuid(row, 3)?;
        let cur_review: bool = row
            .try_get(4)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let (next_shift, next_review) =
            resolve_unique_shift(tx, tenant, loc, actor, occurred_at_us)?;
        if next_shift != cur_shift || next_review != cur_review {
            let sale_b: &[u8] = &sale_id;
            let shift_opt: Option<&[u8]> = next_shift.as_ref().map(|s| s.as_slice());
            tx.execute(
                SQL_UPDATE_LEG_SHIFT,
                &[&tenant, &sale_b, &leg_no, &shift_opt, &next_review],
            )
            .map_err(|e| map_pg_error(&e))?;
        }
    }
    Ok(())
}

/// Re-evaluates shift attribution after a `shift_close` using the shift's `opened_by_actor_id`.
pub(crate) fn reattribute_legs_for_shift_close(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8],
    shift_id: &[u8],
) -> Result<(), ProjectorError> {
    let Some(row) = tx
        .query_opt(SQL_SHIFT_OPENED_ACTOR, &[&tenant, &shift_id])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(());
    };
    let Some(actor) = read_opt_uuid(&row, 0)? else {
        return Ok(());
    };
    reattribute_legs_for_actor_location(tx, tenant, loc, &actor)
}
