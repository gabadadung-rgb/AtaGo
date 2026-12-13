//! Projection writer for Fase 12B-3G / 3H returnable containers
//! (migration `0045`; ADR-0167 D1..D7; `SPEC-12B3-031` / `E-144`).
//!
//! Uses Option A projection semantics: domain anomalies (unregistered or non-returnable
//! container item, negative full/empty/loan/deposit balance, missing or exceeded
//! `max_container_loan_scaled` policy, or `sale_reversal` after prior returns) never reject
//! an admitted event; instead they latch `needs_review = true`.
//! Does not mutate `atago.stock_balances` or `atago.treasury_account_balances` (`0037`).

use std::str::FromStr;

use atago_core::constants::{INVENTORY_QTY_SCALE, UUID_LEN};
use atago_core::container_common::ACCOUNT_CONTAINER_DEPOSIT;
use atago_core::container_deposit_refund::{
    parse_and_validate_container_deposit_refund_with_journal, ContainerDepositRefund,
    EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
};
use atago_core::container_loan_return::{
    parse_container_loan_return, ContainerLoanReturn, EVENT_TYPE_CONTAINER_LOAN_RETURN,
};
use atago_core::ids::EventId;
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::pos_m1::EVENT_TYPE_SALE_REVERSAL;
use atago_core::sale_container::ContainerRow;
use atago_core::sale_v2::SaleV2;
use atago_core::sales_return::SalesReturn;
use atago_core::supplier_container_exchange::{
    parse_and_validate_supplier_container_exchange_with_journal, SupplierContainerExchange,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
};
use postgres::{Row, Transaction};

use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::verify_ledger_entries_match;

const SQL_LOOKUP_RETURNABLE: &str = "SELECT container_is_returnable \
 FROM atago.catalog_uoms \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND item_id = encode($2::bytea, 'hex')::uuid \
   AND location_id IN ( \
       encode($3::bytea, 'hex')::uuid, \
       '00000000-0000-0000-0000-000000000000'::uuid \
   ) \
 ORDER BY (location_id = encode($3::bytea, 'hex')::uuid) DESC \
 LIMIT 1";

const SQL_LOOKUP_MAX_CONTAINER_LOAN: &str = "SELECT max_container_loan_scaled \
 FROM atago.customer_credit_policies \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND customer_id = encode($2::bytea, 'hex')::uuid";

const SQL_SUM_CUSTOMER_LOANED: &str = "SELECT COALESCE(SUM(loaned_qty), 0)::text \
 FROM atago.customer_container_balances \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND customer_id = encode($2::bytea, 'hex')::uuid";

const SQL_UPSERT_LOCATION_BALANCE: &str = "INSERT INTO atago.container_location_balances ( \
     tenant_id, location_id, container_item_id, full_qty, empty_qty, needs_review, last_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4::text::numeric(18,4), $5::text::numeric(18,4), \
     ($6 OR $4::text::numeric(18,4) < 0 OR $5::text::numeric(18,4) < 0), \
     encode($7::bytea, 'hex')::uuid \
 ) ON CONFLICT (tenant_id, location_id, container_item_id) DO UPDATE SET \
     full_qty = atago.container_location_balances.full_qty + EXCLUDED.full_qty, \
     empty_qty = atago.container_location_balances.empty_qty + EXCLUDED.empty_qty, \
     needs_review = atago.container_location_balances.needs_review \
         OR $6 \
         OR (atago.container_location_balances.full_qty + EXCLUDED.full_qty) < 0 \
         OR (atago.container_location_balances.empty_qty + EXCLUDED.empty_qty) < 0, \
     last_event_id = EXCLUDED.last_event_id \
 RETURNING (full_qty < 0 OR empty_qty < 0)";

const SQL_UPSERT_CUSTOMER_BALANCE: &str = "INSERT INTO atago.customer_container_balances ( \
     tenant_id, customer_id, container_item_id, \
     loaned_qty, deposit_qty, deposit_minor, needs_review, last_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, \
     $4::text::numeric(18,4), $5::text::numeric(18,4), $6::bigint, \
     ($7 OR $4::text::numeric(18,4) < 0 OR $5::text::numeric(18,4) < 0 OR $6::bigint < 0), \
     encode($8::bytea, 'hex')::uuid \
 ) ON CONFLICT (tenant_id, customer_id, container_item_id) DO UPDATE SET \
     loaned_qty = atago.customer_container_balances.loaned_qty + EXCLUDED.loaned_qty, \
     deposit_qty = atago.customer_container_balances.deposit_qty + EXCLUDED.deposit_qty, \
     deposit_minor = atago.customer_container_balances.deposit_minor + EXCLUDED.deposit_minor, \
     needs_review = atago.customer_container_balances.needs_review \
         OR $7 \
         OR (atago.customer_container_balances.loaned_qty + EXCLUDED.loaned_qty) < 0 \
         OR (atago.customer_container_balances.deposit_qty + EXCLUDED.deposit_qty) < 0 \
         OR (atago.customer_container_balances.deposit_minor + EXCLUDED.deposit_minor) < 0, \
     last_event_id = EXCLUDED.last_event_id \
 RETURNING (loaned_qty < 0 OR deposit_qty < 0 OR deposit_minor < 0)";

const SQL_LATCH_CUSTOMER_REVIEW: &str = "UPDATE atago.customer_container_balances \
 SET needs_review = true, last_event_id = encode($4::bytea, 'hex')::uuid \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND customer_id = encode($2::bytea, 'hex')::uuid \
   AND container_item_id = encode($3::bytea, 'hex')::uuid";

const SQL_UPSERT_SUPPLIER_BALANCE: &str = "INSERT INTO atago.supplier_container_balances ( \
     tenant_id, supplier_id, container_item_id, \
     sent_empty_qty, received_full_qty, needs_review, last_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, \
     $4::text::numeric(18,4), $5::text::numeric(18,4), $6, \
     encode($7::bytea, 'hex')::uuid \
 ) ON CONFLICT (tenant_id, supplier_id, container_item_id) DO UPDATE SET \
     sent_empty_qty = atago.supplier_container_balances.sent_empty_qty + EXCLUDED.sent_empty_qty, \
     received_full_qty = atago.supplier_container_balances.received_full_qty + EXCLUDED.received_full_qty, \
     needs_review = atago.supplier_container_balances.needs_review OR EXCLUDED.needs_review, \
     last_event_id = EXCLUDED.last_event_id";

const SQL_INSERT_MOVEMENT: &str = "INSERT INTO atago.container_movements ( \
     tenant_id, event_id, line_no, event_type, location_id, customer_id, supplier_id, \
     container_item_id, full_delta, empty_delta, loan_delta, deposit_qty_delta, \
     deposit_minor_delta, sent_empty_delta, received_full_delta, line_cost_minor, \
     needs_review, occurred_at_us \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, \
     encode($5::bytea, 'hex')::uuid, \
     CASE WHEN $6::bytea IS NULL THEN NULL ELSE encode($6::bytea, 'hex')::uuid END, \
     CASE WHEN $7::bytea IS NULL THEN NULL ELSE encode($7::bytea, 'hex')::uuid END, \
     encode($8::bytea, 'hex')::uuid, \
     $9::text::numeric(18,4), $10::text::numeric(18,4), $11::text::numeric(18,4), \
     $12::text::numeric(18,4), $13, $14::text::numeric(18,4), $15::text::numeric(18,4), \
     $16, $17, $18 \
 )";

const SQL_LOAD_PARENT_MOVEMENTS: &str = "SELECT line_no, uuid_send(location_id), \
     CASE WHEN customer_id IS NULL THEN NULL ELSE uuid_send(customer_id) END, \
     uuid_send(container_item_id), \
     full_delta::text, empty_delta::text, loan_delta::text, \
     deposit_qty_delta::text, deposit_minor_delta \
 FROM atago.container_movements \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND event_id = encode($2::bytea, 'hex')::uuid \
 ORDER BY line_no ASC";

const SQL_PROJECTED: &str = "INSERT INTO atago.projected_events ( \
     tenant_id, event_id, event_type, status, reversed_by_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
 )";

/// Input envelope passed by `worker.rs` when projecting a `3H` container event.
pub struct ContainerEventInput<'a> {
    pub occurred_at_us: i64,
    pub event_id: &'a EventId,
    pub payload: &'a [u8],
    pub ledger_entries: &'a [JournalRow],
}

/// Input envelope passed by `sale_stock_writer.rs` for schema-2 `sale` / `sale_authorized`.
pub struct SaleContainerInput<'a> {
    pub occurred_at_us: i64,
    pub event_id: &'a EventId,
    pub event_type: &'a str,
    pub sale: &'a SaleV2,
    pub ledger_entries: &'a [JournalRow],
}

/// Input envelope passed by `sale_reversal_v2.rs` for schema-2 `sale_reversal`.
pub struct SaleReversalContainerInput<'a> {
    pub occurred_at_us: i64,
    pub event_id: &'a EventId,
    pub parent_sale_id: &'a EventId,
    pub prior_returns: bool,
}

struct LocationDelta<'a> {
    location_id: &'a [u8; UUID_LEN],
    item_id: &'a [u8; UUID_LEN],
    full_delta: i128,
    empty_delta: i128,
    force_review: bool,
    event_id: &'a EventId,
}

struct CustomerDelta<'a> {
    customer_id: &'a [u8; UUID_LEN],
    item_id: &'a [u8; UUID_LEN],
    loan_delta: i128,
    deposit_qty_delta: i128,
    deposit_minor_delta: i64,
    force_review: bool,
    event_id: &'a EventId,
}

struct SupplierDelta<'a> {
    supplier_id: &'a [u8; UUID_LEN],
    item_id: &'a [u8; UUID_LEN],
    sent_empty_delta: i128,
    received_full_delta: i128,
    force_review: bool,
    event_id: &'a EventId,
}

struct MovementRow<'a> {
    event_id: &'a EventId,
    line_no: i32,
    event_type: &'a str,
    location_id: &'a [u8; UUID_LEN],
    customer_id: Option<&'a [u8; UUID_LEN]>,
    supplier_id: Option<&'a [u8; UUID_LEN]>,
    item_id: &'a [u8; UUID_LEN],
    full_delta: i128,
    empty_delta: i128,
    loan_delta: i128,
    deposit_qty_delta: i128,
    deposit_minor_delta: i64,
    sent_empty_delta: i128,
    received_full_delta: i128,
    line_cost_minor: i64,
    needs_review: bool,
    occurred_at_us: i64,
}

struct ParentMovement {
    line_no: i32,
    location_id: [u8; UUID_LEN],
    customer_id: Option<[u8; UUID_LEN]>,
    item_id: [u8; UUID_LEN],
    full_delta: i128,
    empty_delta: i128,
    loan_delta: i128,
    deposit_qty_delta: i128,
    deposit_minor_delta: i64,
}

/// Returns true for all 3 Fase 12B-3H container event types.
pub fn is_container_event_type(event_type: &str) -> bool {
    matches!(
        event_type,
        EVENT_TYPE_CONTAINER_LOAN_RETURN
            | EVENT_TYPE_CONTAINER_DEPOSIT_REFUND
            | EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE
    )
}

/// Returns true when the `3H` container event type requires journal entries.
pub fn expects_journal(event_type: &str) -> bool {
    matches!(
        event_type,
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND | EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE
    )
}

/// Returns true when a `sales_return` touches any `container_item_id` listed on the parent sale.
pub fn sales_return_touches_parent_container(parent_sale: &SaleV2, ret: &SalesReturn) -> bool {
    let Some(container) = parent_sale.container.as_ref() else {
        return false;
    };
    ret.lines.iter().any(|ret_line| {
        container
            .rows
            .iter()
            .any(|c_row| c_row.container_item_id == ret_line.item_id)
    })
}

/// Deterministically allocates total `CONTAINER_DEPOSIT` minor units across eligible rows
/// (`bought_or_deposit_qty_scaled > 0`), giving the integer remainder to the last eligible row.
pub fn allocate_deposit_minor(
    rows: &[ContainerRow],
    total_deposit_minor: i64,
) -> Result<Vec<i64>, ProjectorError> {
    if total_deposit_minor < 0 {
        return Err(ProjectorError::NumericOverflow);
    }
    if total_deposit_minor == 0 {
        return Ok(vec![0; rows.len()]);
    }
    let mut total_weight = 0u128;
    let mut last_eligible: Option<usize> = None;
    for (idx, row) in rows.iter().enumerate() {
        if row.bought_or_deposit_qty_scaled > 0 {
            total_weight = total_weight
                .checked_add(u128::from(row.bought_or_deposit_qty_scaled))
                .ok_or(ProjectorError::NumericOverflow)?;
            last_eligible = Some(idx);
        }
    }
    let Some(last_idx) = last_eligible else {
        return Err(ProjectorError::MalformedEventPayload);
    };
    compute_deposit_shares(rows, total_deposit_minor, total_weight, last_idx)
}

fn compute_deposit_shares(
    rows: &[ContainerRow],
    total_deposit_minor: i64,
    total_weight: u128,
    last_idx: usize,
) -> Result<Vec<i64>, ProjectorError> {
    let total_u128 =
        u128::try_from(total_deposit_minor).map_err(|_| ProjectorError::NumericOverflow)?;
    let mut remaining = total_deposit_minor;
    let mut out = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        if row.bought_or_deposit_qty_scaled == 0 {
            out.push(0);
        } else if idx == last_idx {
            out.push(remaining);
            remaining = 0;
        } else {
            let num = total_u128
                .checked_mul(u128::from(row.bought_or_deposit_qty_scaled))
                .ok_or(ProjectorError::NumericOverflow)?;
            let share_u128 = num
                .checked_div(total_weight)
                .ok_or(ProjectorError::NumericOverflow)?;
            let share = i64::try_from(share_u128).map_err(|_| ProjectorError::NumericOverflow)?;
            remaining = remaining
                .checked_sub(share)
                .ok_or(ProjectorError::NumericOverflow)?;
            out.push(share);
        }
    }
    Ok(out)
}

fn format_scaled(delta_scaled: i128) -> String {
    let scale = u128::from(INVENTORY_QTY_SCALE);
    let sign = if delta_scaled < 0 { "-" } else { "" };
    let abs = delta_scaled.unsigned_abs();
    let whole = abs / scale;
    let frac = abs % scale;
    format!("{sign}{whole}.{frac:04}")
}

fn parse_numeric_scaled(raw: &str) -> Result<i128, ProjectorError> {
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

fn bad_db<E>(_: E) -> ProjectorError {
    ProjectorError::InvalidDatabaseValue
}

fn is_item_returnable(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8; UUID_LEN],
    item: &[u8; UUID_LEN],
) -> Result<bool, ProjectorError> {
    let (loc_b, item_b): (&[u8], &[u8]) = (loc, item);
    let Some(row) = tx
        .query_opt(SQL_LOOKUP_RETURNABLE, &[&tenant, &item_b, &loc_b])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(false);
    };
    row.try_get(0).map_err(bad_db)
}

fn customer_loan_exceeds_policy(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    customer: &[u8; UUID_LEN],
) -> Result<bool, ProjectorError> {
    let cust_b: &[u8] = customer;
    let Some(pol_row) = tx
        .query_opt(SQL_LOOKUP_MAX_CONTAINER_LOAN, &[&tenant, &cust_b])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(true);
    };
    let max_loan: i64 = pol_row.try_get(0).map_err(bad_db)?;
    let sum_row = tx
        .query_one(SQL_SUM_CUSTOMER_LOANED, &[&tenant, &cust_b])
        .map_err(|e| map_pg_error(&e))?;
    let raw_sum: String = sum_row.try_get(0).map_err(bad_db)?;
    let total_loaned = parse_numeric_scaled(&raw_sum)?;
    Ok(total_loaned > i128::from(max_loan))
}

fn latch_customer_review(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    customer: &[u8; UUID_LEN],
    item: &[u8; UUID_LEN],
    event_id: &EventId,
) -> Result<(), ProjectorError> {
    let (cust_b, item_b, ev_b): (&[u8], &[u8], &[u8]) = (customer, item, event_id.as_bytes());
    tx.execute(
        SQL_LATCH_CUSTOMER_REVIEW,
        &[&tenant, &cust_b, &item_b, &ev_b],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn upsert_location_balance(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    d: &LocationDelta<'_>,
) -> Result<bool, ProjectorError> {
    let (loc_b, item_b, ev_b): (&[u8], &[u8], &[u8]) =
        (d.location_id, d.item_id, d.event_id.as_bytes());
    let full_txt = format_scaled(d.full_delta);
    let empty_txt = format_scaled(d.empty_delta);
    let row = tx
        .query_one(
            SQL_UPSERT_LOCATION_BALANCE,
            &[
                &tenant,
                &loc_b,
                &item_b,
                &full_txt,
                &empty_txt,
                &d.force_review,
                &ev_b,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    row.try_get(0).map_err(bad_db)
}

fn upsert_customer_balance(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    d: &CustomerDelta<'_>,
) -> Result<bool, ProjectorError> {
    let (cust_b, item_b, ev_b): (&[u8], &[u8], &[u8]) =
        (d.customer_id, d.item_id, d.event_id.as_bytes());
    let loan_txt = format_scaled(d.loan_delta);
    let dep_txt = format_scaled(d.deposit_qty_delta);
    let row = tx
        .query_one(
            SQL_UPSERT_CUSTOMER_BALANCE,
            &[
                &tenant,
                &cust_b,
                &item_b,
                &loan_txt,
                &dep_txt,
                &d.deposit_minor_delta,
                &d.force_review,
                &ev_b,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    row.try_get(0).map_err(bad_db)
}

fn upsert_supplier_balance(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    d: &SupplierDelta<'_>,
) -> Result<(), ProjectorError> {
    let (sup_b, item_b, ev_b): (&[u8], &[u8], &[u8]) =
        (d.supplier_id, d.item_id, d.event_id.as_bytes());
    let sent_txt = format_scaled(d.sent_empty_delta);
    let recv_txt = format_scaled(d.received_full_delta);
    tx.execute(
        SQL_UPSERT_SUPPLIER_BALANCE,
        &[
            &tenant,
            &sup_b,
            &item_b,
            &sent_txt,
            &recv_txt,
            &d.force_review,
            &ev_b,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn insert_movement(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    m: &MovementRow<'_>,
) -> Result<(), ProjectorError> {
    let (ev_b, loc_b, item_b): (&[u8], &[u8], &[u8]) =
        (m.event_id.as_bytes(), m.location_id, m.item_id);
    let cust_b: Option<&[u8]> = m.customer_id.map(|c| &c[..]);
    let sup_b: Option<&[u8]> = m.supplier_id.map(|s| &s[..]);
    let full_t = format_scaled(m.full_delta);
    let empty_t = format_scaled(m.empty_delta);
    let loan_t = format_scaled(m.loan_delta);
    let dep_t = format_scaled(m.deposit_qty_delta);
    let sent_t = format_scaled(m.sent_empty_delta);
    let recv_t = format_scaled(m.received_full_delta);
    tx.execute(
        SQL_INSERT_MOVEMENT,
        &[
            &tenant,
            &ev_b,
            &m.line_no,
            &m.event_type,
            &loc_b,
            &cust_b,
            &sup_b,
            &item_b,
            &full_t,
            &empty_t,
            &loan_t,
            &dep_t,
            &m.deposit_minor_delta,
            &sent_t,
            &recv_t,
            &m.line_cost_minor,
            &m.needs_review,
            &m.occurred_at_us,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn record_projected(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_id: &EventId,
    event_type: &str,
) -> Result<(), ProjectorError> {
    let ev_b: &[u8] = event_id.as_bytes();
    tx.execute(SQL_PROJECTED, &[&tenant, &ev_b, &event_type])
        .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn sum_container_deposit_credit(entries: &[JournalRow]) -> Result<i64, ProjectorError> {
    let mut total = 0i64;
    for row in entries {
        if row.side == JournalSide::Credit && row.account_code == ACCOUNT_CONTAINER_DEPOSIT {
            total = total
                .checked_add(row.amount_minor)
                .ok_or(ProjectorError::NumericOverflow)?;
        }
    }
    Ok(total)
}

fn apply_sale_container_row(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SaleContainerInput<'_>,
    line_no: i32,
    row: &ContainerRow,
    dep_minor: i64,
    has_deposit_credit: bool,
) -> Result<(), ProjectorError> {
    let loc = *input.sale.location_id.as_bytes();
    let item = *row.container_item_id.as_bytes();
    let customer = input.sale.customer_id.map(|c| *c.as_bytes());
    let not_returnable = !is_item_returnable(tx, tenant, &loc, &item)?;
    let full_delta = -i128::from(row.sold_full_qty_scaled);
    let empty_delta = i128::from(row.empty_returned_qty_scaled);
    let loan_delta = i128::from(row.loan_qty_scaled);
    let deposit_qty_delta = if has_deposit_credit {
        i128::from(row.bought_or_deposit_qty_scaled)
    } else {
        0
    };
    let loc_neg = upsert_location_balance(
        tx,
        tenant,
        &LocationDelta {
            location_id: &loc,
            item_id: &item,
            full_delta,
            empty_delta,
            force_review: not_returnable,
            event_id: input.event_id,
        },
    )?;
    let mut cust_review = false;
    if let Some(ref cid) = customer {
        if loan_delta != 0 || deposit_qty_delta != 0 || dep_minor != 0 {
            let cust_neg = upsert_customer_balance(
                tx,
                tenant,
                &CustomerDelta {
                    customer_id: cid,
                    item_id: &item,
                    loan_delta,
                    deposit_qty_delta,
                    deposit_minor_delta: dep_minor,
                    force_review: not_returnable,
                    event_id: input.event_id,
                },
            )?;
            let policy_over = if loan_delta > 0 {
                customer_loan_exceeds_policy(tx, tenant, cid)?
            } else {
                false
            };
            if policy_over {
                latch_customer_review(tx, tenant, cid, &item, input.event_id)?;
            }
            cust_review = cust_neg || policy_over;
        }
    }
    insert_movement(
        tx,
        tenant,
        &MovementRow {
            event_id: input.event_id,
            line_no,
            event_type: input.event_type,
            location_id: &loc,
            customer_id: customer.as_ref(),
            supplier_id: None,
            item_id: &item,
            full_delta,
            empty_delta,
            loan_delta,
            deposit_qty_delta,
            deposit_minor_delta: dep_minor,
            sent_empty_delta: 0,
            received_full_delta: 0,
            line_cost_minor: 0,
            needs_review: not_returnable || loc_neg || cust_review,
            occurred_at_us: input.occurred_at_us,
        },
    )
}

/// Applies container projections for schema-2 `sale` / `sale_authorized` when `body.ext.container`
/// is present. Does not mutate `atago.stock_balances`.
pub fn apply_sale_container_hooks(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SaleContainerInput<'_>,
) -> Result<(), ProjectorError> {
    let Some(container) = input.sale.container.as_ref() else {
        return Ok(());
    };
    let total_deposit = sum_container_deposit_credit(input.ledger_entries)?;
    let shares = allocate_deposit_minor(&container.rows, total_deposit)?;
    let has_deposit_credit = total_deposit > 0;
    for (idx, row) in container.rows.iter().enumerate() {
        let line_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;
        let dep_minor = shares
            .get(idx)
            .copied()
            .ok_or(ProjectorError::NumericOverflow)?;
        apply_sale_container_row(
            tx,
            tenant,
            input,
            line_no,
            row,
            dep_minor,
            has_deposit_credit,
        )?;
    }
    Ok(())
}

fn read_uuid16(row: &Row, col: usize) -> Result<[u8; UUID_LEN], ProjectorError> {
    let raw: Vec<u8> = row.try_get(col).map_err(bad_db)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(bad_db)
}

fn read_opt_uuid16(row: &Row, col: usize) -> Result<Option<[u8; UUID_LEN]>, ProjectorError> {
    let raw: Option<Vec<u8>> = row.try_get(col).map_err(bad_db)?;
    raw.map(|v| <[u8; UUID_LEN]>::try_from(v).map_err(bad_db))
        .transpose()
}

fn load_parent_movements(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent_sale_id: &EventId,
) -> Result<Vec<ParentMovement>, ProjectorError> {
    let par_b: &[u8] = parent_sale_id.as_bytes();
    let rows = tx
        .query(SQL_LOAD_PARENT_MOVEMENTS, &[&tenant, &par_b])
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let full_raw: String = row.try_get(4).map_err(bad_db)?;
        let empty_raw: String = row.try_get(5).map_err(bad_db)?;
        let loan_raw: String = row.try_get(6).map_err(bad_db)?;
        let dep_raw: String = row.try_get(7).map_err(bad_db)?;
        out.push(ParentMovement {
            line_no: row.try_get(0).map_err(bad_db)?,
            location_id: read_uuid16(row, 1)?,
            customer_id: read_opt_uuid16(row, 2)?,
            item_id: read_uuid16(row, 3)?,
            full_delta: parse_numeric_scaled(&full_raw)?,
            empty_delta: parse_numeric_scaled(&empty_raw)?,
            loan_delta: parse_numeric_scaled(&loan_raw)?,
            deposit_qty_delta: parse_numeric_scaled(&dep_raw)?,
            deposit_minor_delta: row.try_get(8).map_err(bad_db)?,
        });
    }
    Ok(out)
}

fn apply_reversal_row(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SaleReversalContainerInput<'_>,
    pm: &ParentMovement,
) -> Result<(), ProjectorError> {
    let rev_full = pm
        .full_delta
        .checked_neg()
        .ok_or(ProjectorError::NumericOverflow)?;
    let rev_empty = pm
        .empty_delta
        .checked_neg()
        .ok_or(ProjectorError::NumericOverflow)?;
    let rev_loan = pm
        .loan_delta
        .checked_neg()
        .ok_or(ProjectorError::NumericOverflow)?;
    let rev_dep_qty = pm
        .deposit_qty_delta
        .checked_neg()
        .ok_or(ProjectorError::NumericOverflow)?;
    let rev_dep_minor = pm
        .deposit_minor_delta
        .checked_neg()
        .ok_or(ProjectorError::NumericOverflow)?;
    let loc_neg = upsert_location_balance(
        tx,
        tenant,
        &LocationDelta {
            location_id: &pm.location_id,
            item_id: &pm.item_id,
            full_delta: rev_full,
            empty_delta: rev_empty,
            force_review: input.prior_returns,
            event_id: input.event_id,
        },
    )?;
    let cust_neg = match pm.customer_id {
        Some(ref cid) if rev_loan != 0 || rev_dep_qty != 0 || rev_dep_minor != 0 => {
            upsert_customer_balance(
                tx,
                tenant,
                &CustomerDelta {
                    customer_id: cid,
                    item_id: &pm.item_id,
                    loan_delta: rev_loan,
                    deposit_qty_delta: rev_dep_qty,
                    deposit_minor_delta: rev_dep_minor,
                    force_review: input.prior_returns,
                    event_id: input.event_id,
                },
            )?
        }
        _ => false,
    };
    insert_movement(
        tx,
        tenant,
        &MovementRow {
            event_id: input.event_id,
            line_no: pm.line_no,
            event_type: EVENT_TYPE_SALE_REVERSAL,
            location_id: &pm.location_id,
            customer_id: pm.customer_id.as_ref(),
            supplier_id: None,
            item_id: &pm.item_id,
            full_delta: rev_full,
            empty_delta: rev_empty,
            loan_delta: rev_loan,
            deposit_qty_delta: rev_dep_qty,
            deposit_minor_delta: rev_dep_minor,
            sent_empty_delta: 0,
            received_full_delta: 0,
            line_cost_minor: 0,
            needs_review: input.prior_returns || loc_neg || cust_neg,
            occurred_at_us: input.occurred_at_us,
        },
    )
}

/// Restores container balances bit-identically from the parent sale's `container_movements` rows.
pub fn apply_sale_reversal_container_hooks(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SaleReversalContainerInput<'_>,
) -> Result<(), ProjectorError> {
    let parent_rows = load_parent_movements(tx, tenant, input.parent_sale_id)?;
    for pm in &parent_rows {
        apply_reversal_row(tx, tenant, input, pm)?;
    }
    Ok(())
}

fn project_loan_return(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &ContainerEventInput<'_>,
    spec: &ContainerLoanReturn,
) -> Result<(), ProjectorError> {
    for (idx, row) in spec.rows.iter().enumerate() {
        let line_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;
        let item = *row.container_item_id.as_bytes();
        let not_returnable = !is_item_returnable(tx, tenant, &spec.location_id, &item)?;
        let qty = i128::from(row.empty_returned_qty_scaled);
        let loc_neg = upsert_location_balance(
            tx,
            tenant,
            &LocationDelta {
                location_id: &spec.location_id,
                item_id: &item,
                full_delta: 0,
                empty_delta: qty,
                force_review: not_returnable,
                event_id: input.event_id,
            },
        )?;
        let cust_neg = upsert_customer_balance(
            tx,
            tenant,
            &CustomerDelta {
                customer_id: &spec.customer_id,
                item_id: &item,
                loan_delta: -qty,
                deposit_qty_delta: 0,
                deposit_minor_delta: 0,
                force_review: not_returnable,
                event_id: input.event_id,
            },
        )?;
        insert_movement(
            tx,
            tenant,
            &MovementRow {
                event_id: input.event_id,
                line_no,
                event_type: EVENT_TYPE_CONTAINER_LOAN_RETURN,
                location_id: &spec.location_id,
                customer_id: Some(&spec.customer_id),
                supplier_id: None,
                item_id: &item,
                full_delta: 0,
                empty_delta: qty,
                loan_delta: -qty,
                deposit_qty_delta: 0,
                deposit_minor_delta: 0,
                sent_empty_delta: 0,
                received_full_delta: 0,
                line_cost_minor: 0,
                needs_review: not_returnable || loc_neg || cust_neg,
                occurred_at_us: input.occurred_at_us,
            },
        )?;
    }
    record_projected(tx, tenant, input.event_id, EVENT_TYPE_CONTAINER_LOAN_RETURN)
}

fn project_deposit_refund(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &ContainerEventInput<'_>,
    spec: &ContainerDepositRefund,
) -> Result<(), ProjectorError> {
    for (idx, row) in spec.rows.iter().enumerate() {
        let line_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;
        let item = *row.container_item_id.as_bytes();
        let not_returnable = !is_item_returnable(tx, tenant, &spec.location_id, &item)?;
        let qty = i128::from(row.empty_returned_qty_scaled);
        let refund_i64 =
            i64::try_from(row.refund_minor).map_err(|_| ProjectorError::NumericOverflow)?;
        let neg_refund = refund_i64
            .checked_neg()
            .ok_or(ProjectorError::NumericOverflow)?;
        let loc_neg = upsert_location_balance(
            tx,
            tenant,
            &LocationDelta {
                location_id: &spec.location_id,
                item_id: &item,
                full_delta: 0,
                empty_delta: qty,
                force_review: not_returnable,
                event_id: input.event_id,
            },
        )?;
        let cust_neg = match spec.customer_id {
            Some(ref cid) => upsert_customer_balance(
                tx,
                tenant,
                &CustomerDelta {
                    customer_id: cid,
                    item_id: &item,
                    loan_delta: 0,
                    deposit_qty_delta: -qty,
                    deposit_minor_delta: neg_refund,
                    force_review: not_returnable,
                    event_id: input.event_id,
                },
            )?,
            None => false,
        };
        insert_movement(
            tx,
            tenant,
            &MovementRow {
                event_id: input.event_id,
                line_no,
                event_type: EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
                location_id: &spec.location_id,
                customer_id: spec.customer_id.as_ref(),
                supplier_id: None,
                item_id: &item,
                full_delta: 0,
                empty_delta: qty,
                loan_delta: 0,
                deposit_qty_delta: -qty,
                deposit_minor_delta: neg_refund,
                sent_empty_delta: 0,
                received_full_delta: 0,
                line_cost_minor: 0,
                needs_review: not_returnable || loc_neg || cust_neg,
                occurred_at_us: input.occurred_at_us,
            },
        )?;
    }
    record_projected(
        tx,
        tenant,
        input.event_id,
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
    )
}

fn project_supplier_exchange(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &ContainerEventInput<'_>,
    spec: &SupplierContainerExchange,
) -> Result<(), ProjectorError> {
    for (idx, row) in spec.rows.iter().enumerate() {
        let line_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;
        let item = *row.container_item_id.as_bytes();
        let not_returnable = !is_item_returnable(tx, tenant, &spec.location_id, &item)?;
        let sent = i128::from(row.sent_empty_qty_scaled);
        let recv = i128::from(row.received_full_qty_scaled);
        let cost =
            i64::try_from(row.line_cost_minor).map_err(|_| ProjectorError::NumericOverflow)?;
        let loc_neg = upsert_location_balance(
            tx,
            tenant,
            &LocationDelta {
                location_id: &spec.location_id,
                item_id: &item,
                full_delta: recv,
                empty_delta: -sent,
                force_review: not_returnable,
                event_id: input.event_id,
            },
        )?;
        let row_review = not_returnable || loc_neg;
        upsert_supplier_balance(
            tx,
            tenant,
            &SupplierDelta {
                supplier_id: &spec.supplier_id,
                item_id: &item,
                sent_empty_delta: sent,
                received_full_delta: recv,
                force_review: row_review,
                event_id: input.event_id,
            },
        )?;
        insert_movement(
            tx,
            tenant,
            &MovementRow {
                event_id: input.event_id,
                line_no,
                event_type: EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
                location_id: &spec.location_id,
                customer_id: None,
                supplier_id: Some(&spec.supplier_id),
                item_id: &item,
                full_delta: recv,
                empty_delta: -sent,
                loan_delta: 0,
                deposit_qty_delta: 0,
                deposit_minor_delta: 0,
                sent_empty_delta: sent,
                received_full_delta: recv,
                line_cost_minor: cost,
                needs_review: row_review,
                occurred_at_us: input.occurred_at_us,
            },
        )?;
    }
    record_projected(
        tx,
        tenant,
        input.event_id,
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
    )
}

/// Projects one `3H` container event (`container_loan_return`, `container_deposit_refund`,
/// or `supplier_container_exchange`).
pub fn project_container_event(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_type: &str,
    input: &ContainerEventInput<'_>,
) -> Result<(), ProjectorError> {
    if input.occurred_at_us < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    match event_type {
        EVENT_TYPE_CONTAINER_LOAN_RETURN => {
            let spec = parse_container_loan_return(input.payload)
                .map_err(|_| ProjectorError::MalformedEventPayload)?;
            project_loan_return(tx, tenant, input, &spec)
        }
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND => {
            let (spec, expected) =
                parse_and_validate_container_deposit_refund_with_journal(input.payload)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
            verify_ledger_entries_match(&expected, input.ledger_entries)?;
            project_deposit_refund(tx, tenant, input, &spec)
        }
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE => {
            let (spec, expected) =
                parse_and_validate_supplier_container_exchange_with_journal(input.payload)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
            verify_ledger_entries_match(&expected, input.ledger_entries)?;
            project_supplier_exchange(tx, tenant, input, &spec)
        }
        _ => Err(ProjectorError::MalformedEventPayload),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        allocate_deposit_minor, expects_journal, format_scaled, is_container_event_type,
        parse_numeric_scaled,
    };
    use crate::error::ProjectorError;
    use atago_core::container_deposit_refund::EVENT_TYPE_CONTAINER_DEPOSIT_REFUND;
    use atago_core::container_loan_return::EVENT_TYPE_CONTAINER_LOAN_RETURN;
    use atago_core::ids::ItemId;
    use atago_core::sale_container::ContainerRow;
    use atago_core::supplier_container_exchange::EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE;

    #[test]
    fn format_and_parse_scaled_roundtrip() {
        for v in [0i128, 1, -1, 10_000, -25_500, 123_456_789] {
            let formatted = format_scaled(v);
            assert_eq!(parse_numeric_scaled(&formatted), Ok(v));
        }
        assert_eq!(parse_numeric_scaled("42"), Ok(420_000));
        assert_eq!(parse_numeric_scaled("-1.5"), Ok(-15_000));
        assert_eq!(
            parse_numeric_scaled("1.12345"),
            Err(ProjectorError::InvalidDatabaseValue)
        );
    }

    #[test]
    fn classification_and_allocation_reject_invalid_inputs() {
        assert!(is_container_event_type(EVENT_TYPE_CONTAINER_LOAN_RETURN));
        assert!(is_container_event_type(EVENT_TYPE_CONTAINER_DEPOSIT_REFUND));
        assert!(is_container_event_type(
            EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE
        ));
        assert!(!expects_journal(EVENT_TYPE_CONTAINER_LOAN_RETURN));
        assert!(expects_journal(EVENT_TYPE_CONTAINER_DEPOSIT_REFUND));
        assert!(expects_journal(EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE));

        let zero_bought = vec![ContainerRow {
            container_item_id: ItemId::from_bytes([1u8; 16]),
            sold_full_qty_scaled: 10_000,
            empty_returned_qty_scaled: 10_000,
            bought_or_deposit_qty_scaled: 0,
            loan_qty_scaled: 0,
        }];
        assert_eq!(
            allocate_deposit_minor(&zero_bought, 50_000),
            Err(ProjectorError::MalformedEventPayload)
        );
        assert_eq!(
            allocate_deposit_minor(&zero_bought, -1),
            Err(ProjectorError::NumericOverflow)
        );
    }
}
