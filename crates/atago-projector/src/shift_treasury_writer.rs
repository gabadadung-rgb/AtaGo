//! Projection writer for Fase 12B-2 (`shift_open`, `shift_close`, `cash_payout`,
//! `treasury_expense`, `treasury_transfer`, `equity_movement`, `daily_close`).

use atago_core::cash_payout::{parse_cash_payout, EVENT_TYPE_CASH_PAYOUT};
use atago_core::daily_close::{parse_daily_close, EVENT_TYPE_DAILY_CLOSE};
use atago_core::equity_movement::{
    parse_equity_movement, EquityDirection, EVENT_TYPE_EQUITY_MOVEMENT,
};
use atago_core::ids::EventId;
use atago_core::shift_cash_common::{
    ACCOUNT_CASH_OVER_SHORT, ACCOUNT_CASH_VAULT, ACCOUNT_OPERATING_EXPENSE, ACCOUNT_OWNER_DRAW,
    ACCOUNT_OWNER_EQUITY,
};
use atago_core::shift_close::{parse_shift_close, VarianceDirection, EVENT_TYPE_SHIFT_CLOSE};
use atago_core::shift_open::{parse_shift_open, EVENT_TYPE_SHIFT_OPEN};
use atago_core::treasury_expense::{parse_treasury_expense, EVENT_TYPE_TREASURY_EXPENSE};
use atago_core::treasury_transfer::{parse_treasury_transfer, EVENT_TYPE_TREASURY_TRANSFER};
use postgres::Transaction;

use crate::error::{map_pg_error, ProjectorError};
use crate::master_writer::{make_ctx, malformed, plan, record_projected, Plan};

const SQL_UPSERT_BALANCE: &str = "INSERT INTO atago.treasury_account_balances ( \
     tenant_id, location_id, account_code, balance_minor, needs_review, last_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, ($4::bigint < 0 AND $3 IN ('CASH_VAULT', 'BANK_TRANSFER')), encode($5::bytea, 'hex')::uuid \
 ) ON CONFLICT (tenant_id, location_id, account_code) DO UPDATE SET \
     balance_minor = atago.treasury_account_balances.balance_minor + EXCLUDED.balance_minor, \
     needs_review = atago.treasury_account_balances.needs_review OR ((atago.treasury_account_balances.balance_minor + EXCLUDED.balance_minor) < 0 AND EXCLUDED.account_code IN ('CASH_VAULT', 'BANK_TRANSFER')), \
     last_event_id = EXCLUDED.last_event_id";

const SQL_INSERT_MOVEMENT: &str = "INSERT INTO atago.treasury_movements ( \
     tenant_id, event_id, event_type, location_id, ref_id, debit_account, credit_account, \
     amount_minor, expense_category, external_ref, note, occurred_at_us \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, $6, $7, $8, $9, $10, $11, $12 \
 )";

pub fn is_shift_treasury_event_type(event_type: &str) -> bool {
    matches!(
        event_type,
        EVENT_TYPE_SHIFT_OPEN
            | EVENT_TYPE_SHIFT_CLOSE
            | EVENT_TYPE_CASH_PAYOUT
            | EVENT_TYPE_TREASURY_EXPENSE
            | EVENT_TYPE_TREASURY_TRANSFER
            | EVENT_TYPE_EQUITY_MOVEMENT
            | EVENT_TYPE_DAILY_CLOSE
    )
}

pub fn expects_journal(event_type: &str) -> bool {
    event_type != EVENT_TYPE_DAILY_CLOSE
}

fn to_i64(v: u64) -> Result<i64, ProjectorError> {
    i64::try_from(v).map_err(|_| ProjectorError::NumericOverflow)
}

fn adjust_balance(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    loc: &[u8],
    account: &str,
    delta: i64,
    ev: &EventId,
) -> Result<(), ProjectorError> {
    tx.execute(
        SQL_UPSERT_BALANCE,
        &[&tenant, &loc, &account, &delta, &ev.as_bytes().as_slice()],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

struct MovementRow<'a> {
    ev_type: &'a str,
    loc: &'a [u8],
    ref_id: &'a [u8],
    debit: &'a str,
    credit: &'a str,
    amt: i64,
    cat: &'a str,
    ext_ref: &'a str,
    note: &'a str,
    at: i64,
}

fn record_movement(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    ev: &EventId,
    r: &MovementRow<'_>,
) -> Result<(), ProjectorError> {
    tx.execute(
        SQL_INSERT_MOVEMENT,
        &[
            &tenant,
            &ev.as_bytes().as_slice(),
            &r.ev_type,
            &r.loc,
            &r.ref_id,
            &r.debit,
            &r.credit,
            &r.amt,
            &r.cat,
            &r.ext_ref,
            &r.note,
            &r.at,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn hex16(b: &[u8; 16]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}

fn project_shift_open(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    at: i64,
    ev: &EventId,
    payload: &[u8],
) -> Result<(), ProjectorError> {
    let spec = parse_shift_open(payload).map_err(malformed)?;
    let amt = to_i64(spec.opening_cash_minor)?;
    let (loc, sid, act, evb) = (
        spec.location_id.as_bytes().as_slice(),
        spec.shift_id.as_slice(),
        spec.actor_id.as_bytes().as_slice(),
        ev.as_bytes().as_slice(),
    );
    tx.execute(
        "INSERT INTO atago.cashier_shifts (tenant_id, shift_id, location_id, opened_by_actor_id, opening_cash_minor, status, opened_event_id, opened_at_us) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, 'OPEN', encode($6::bytea, 'hex')::uuid, $7) \
         ON CONFLICT (tenant_id, shift_id) DO UPDATE SET \
             opened_by_actor_id = EXCLUDED.opened_by_actor_id, opening_cash_minor = EXCLUDED.opening_cash_minor, \
             opened_event_id = EXCLUDED.opened_event_id, opened_at_us = EXCLUDED.opened_at_us, \
             needs_review = atago.cashier_shifts.needs_review OR (atago.cashier_shifts.opened_event_id IS NOT NULL)",
        &[&tenant, &sid, &loc, &act, &amt, &evb, &at],
    ).map_err(|e| map_pg_error(&e))?;
    adjust_balance(tx, tenant, loc, ACCOUNT_CASH_VAULT, -amt, ev)?;
    crate::sale_payment_leg_writer::reattribute_legs_for_actor_location(tx, tenant, loc, act)
}

fn project_cash_payout(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    at: i64,
    ev: &EventId,
    payload: &[u8],
) -> Result<(), ProjectorError> {
    let spec = parse_cash_payout(payload).map_err(malformed)?;
    let amt = to_i64(spec.amount_minor)?;
    let (loc, sid) = (
        spec.location_id.as_bytes().as_slice(),
        spec.shift_id.as_slice(),
    );
    tx.execute(
        "INSERT INTO atago.cashier_shifts (tenant_id, shift_id, location_id, status, total_payout_minor, needs_review) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, 'OPEN', $4, true) \
         ON CONFLICT (tenant_id, shift_id) DO UPDATE SET \
             total_payout_minor = atago.cashier_shifts.total_payout_minor + EXCLUDED.total_payout_minor, \
             needs_review = atago.cashier_shifts.needs_review OR (atago.cashier_shifts.status <> 'OPEN')",
        &[&tenant, &sid, &loc, &amt],
    ).map_err(|e| map_pg_error(&e))?;
    adjust_balance(tx, tenant, loc, ACCOUNT_OPERATING_EXPENSE, amt, ev)?;
    record_movement(
        tx,
        tenant,
        ev,
        &MovementRow {
            ev_type: EVENT_TYPE_CASH_PAYOUT,
            loc,
            ref_id: sid,
            debit: ACCOUNT_OPERATING_EXPENSE,
            credit: "CASH_DRAWER",
            amt,
            cat: &spec.expense_category,
            ext_ref: "",
            note: &spec.note,
            at,
        },
    )
}

fn project_shift_close(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    at: i64,
    ev: &EventId,
    payload: &[u8],
) -> Result<(), ProjectorError> {
    let spec = parse_shift_close(payload).map_err(malformed)?;
    let (exp, cnt, var) = (
        to_i64(spec.expected_cash_minor)?,
        to_i64(spec.counted_cash_minor)?,
        to_i64(spec.variance_minor)?,
    );
    let (loc, sid, evb) = (
        spec.location_id.as_bytes().as_slice(),
        spec.shift_id.as_slice(),
        ev.as_bytes().as_slice(),
    );
    tx.execute(
        "INSERT INTO atago.cashier_shifts (tenant_id, shift_id, location_id, status, expected_cash_minor, counted_cash_minor, variance_direction, variance_minor, needs_review, closed_event_id, closed_at_us) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, 'CLOSED', $4, $5, $6, $7, true, encode($8::bytea, 'hex')::uuid, $9) \
         ON CONFLICT (tenant_id, shift_id) DO UPDATE SET \
             status = 'CLOSED', expected_cash_minor = EXCLUDED.expected_cash_minor, counted_cash_minor = EXCLUDED.counted_cash_minor, \
             variance_direction = EXCLUDED.variance_direction, variance_minor = EXCLUDED.variance_minor, \
             closed_event_id = EXCLUDED.closed_event_id, closed_at_us = EXCLUDED.closed_at_us, \
             needs_review = atago.cashier_shifts.needs_review OR (atago.cashier_shifts.status = 'CLOSED')",
        &[&tenant, &sid, &loc, &exp, &cnt, &spec.variance_direction.as_str(), &var, &evb, &at],
    ).map_err(|e| map_pg_error(&e))?;
    if cnt > 0 {
        adjust_balance(tx, tenant, loc, ACCOUNT_CASH_VAULT, cnt, ev)?;
    }
    if var > 0 {
        let delta = if spec.variance_direction == VarianceDirection::Over {
            -var
        } else {
            var
        };
        adjust_balance(tx, tenant, loc, ACCOUNT_CASH_OVER_SHORT, delta, ev)?;
    }
    crate::sale_payment_leg_writer::reattribute_legs_for_shift_close(tx, tenant, loc, sid)
}

fn project_treasury_only(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    ev_type: &str,
    at: i64,
    ev: &EventId,
    payload: &[u8],
) -> Result<(), ProjectorError> {
    match ev_type {
        EVENT_TYPE_TREASURY_EXPENSE => {
            let s = parse_treasury_expense(payload).map_err(malformed)?;
            let (amt, loc) = (to_i64(s.amount_minor)?, s.location_id.as_bytes().as_slice());
            adjust_balance(tx, tenant, loc, ACCOUNT_OPERATING_EXPENSE, amt, ev)?;
            adjust_balance(tx, tenant, loc, s.source_account.as_str(), -amt, ev)?;
            record_movement(
                tx,
                tenant,
                ev,
                &MovementRow {
                    ev_type,
                    loc,
                    ref_id: &s.expense_id,
                    debit: ACCOUNT_OPERATING_EXPENSE,
                    credit: s.source_account.as_str(),
                    amt,
                    cat: &s.expense_category,
                    ext_ref: &s.external_ref,
                    note: &s.note,
                    at,
                },
            )
        }
        EVENT_TYPE_TREASURY_TRANSFER => {
            let s = parse_treasury_transfer(payload).map_err(malformed)?;
            let (amt, loc) = (to_i64(s.amount_minor)?, s.location_id.as_bytes().as_slice());
            adjust_balance(tx, tenant, loc, s.to_account.as_str(), amt, ev)?;
            adjust_balance(tx, tenant, loc, s.from_account.as_str(), -amt, ev)?;
            record_movement(
                tx,
                tenant,
                ev,
                &MovementRow {
                    ev_type,
                    loc,
                    ref_id: &s.transfer_id,
                    debit: s.to_account.as_str(),
                    credit: s.from_account.as_str(),
                    amt,
                    cat: "",
                    ext_ref: &s.external_ref,
                    note: "",
                    at,
                },
            )
        }
        _ => {
            let s = parse_equity_movement(payload).map_err(malformed)?;
            let (amt, loc) = (to_i64(s.amount_minor)?, s.location_id.as_bytes().as_slice());
            let (debit, credit) = match s.direction {
                EquityDirection::Inject => {
                    adjust_balance(tx, tenant, loc, s.account_code.as_str(), amt, ev)?;
                    adjust_balance(tx, tenant, loc, ACCOUNT_OWNER_EQUITY, amt, ev)?;
                    (s.account_code.as_str(), ACCOUNT_OWNER_EQUITY)
                }
                EquityDirection::Draw => {
                    adjust_balance(tx, tenant, loc, ACCOUNT_OWNER_DRAW, amt, ev)?;
                    adjust_balance(tx, tenant, loc, s.account_code.as_str(), -amt, ev)?;
                    (ACCOUNT_OWNER_DRAW, s.account_code.as_str())
                }
            };
            record_movement(
                tx,
                tenant,
                ev,
                &MovementRow {
                    ev_type,
                    loc,
                    ref_id: &s.movement_id,
                    debit,
                    credit,
                    amt,
                    cat: "",
                    ext_ref: &s.external_ref,
                    note: &s.note,
                    at,
                },
            )
        }
    }
}

fn project_daily_close(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    at: i64,
    ev: &EventId,
    payload: &[u8],
) -> Result<(), ProjectorError> {
    if at < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let s = parse_daily_close(payload).map_err(malformed)?;
    let loc = s.location_id.as_bytes().as_slice();
    let ctx = make_ctx(tenant, at, ev, &s.actor_id);
    let key_sql =
        "location_id = encode($2::bytea, 'hex')::uuid AND business_date_utc = $3::text::date";
    if matches!(
        plan(
            tx,
            "daily_closes",
            key_sql,
            &[&tenant, &loc, &s.business_date_utc],
            &ctx.mark
        )?,
        Plan::Ignore
    ) {
        return Ok(());
    }
    let shift_strs: Vec<String> = s.closed_shift_ids.iter().map(hex16).collect();
    let closed_cnt: i64 = tx.query_one(
        "SELECT COUNT(*) FROM atago.cashier_shifts WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND shift_id = ANY($2::text[]::uuid[]) AND status = 'CLOSED'",
        &[&tenant, &shift_strs],
    ).map_err(|e| map_pg_error(&e))?.try_get(0).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let needs_review = closed_cnt
        < i64::try_from(shift_strs.len()).map_err(|_| ProjectorError::NumericOverflow)?;
    let net_sales = to_i64(s.total_net_sales_minor)?;
    tx.execute(
        "INSERT INTO atago.daily_closes (tenant_id, location_id, business_date_utc, closed_shift_ids, total_net_sales_minor, needs_review, win_occurred_at_us, win_actor_id, win_event_id) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3::text::date, $4::text[]::uuid[], $5, $6, $7, $8, $9) \
         ON CONFLICT (tenant_id, location_id, business_date_utc) DO UPDATE SET \
             closed_shift_ids = EXCLUDED.closed_shift_ids, total_net_sales_minor = EXCLUDED.total_net_sales_minor, \
             needs_review = EXCLUDED.needs_review, win_occurred_at_us = EXCLUDED.win_occurred_at_us, \
             win_actor_id = EXCLUDED.win_actor_id, win_event_id = EXCLUDED.win_event_id",
        &[&tenant, &loc, &s.business_date_utc, &shift_strs, &net_sales, &needs_review, &ctx.mark.occurred_at_us, &ctx.actor(), &ctx.event()],
    ).map_err(|e| map_pg_error(&e))?;
    Ok(())
}

pub fn project_shift_treasury_event(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_type: &str,
    occurred_at_us: i64,
    event_id: &EventId,
    payload: &[u8],
) -> Result<(), ProjectorError> {
    match event_type {
        EVENT_TYPE_SHIFT_OPEN => project_shift_open(tx, tenant, occurred_at_us, event_id, payload)?,
        EVENT_TYPE_CASH_PAYOUT => {
            project_cash_payout(tx, tenant, occurred_at_us, event_id, payload)?
        }
        EVENT_TYPE_SHIFT_CLOSE => {
            project_shift_close(tx, tenant, occurred_at_us, event_id, payload)?
        }
        EVENT_TYPE_DAILY_CLOSE => {
            project_daily_close(tx, tenant, occurred_at_us, event_id, payload)?
        }
        _ => project_treasury_only(tx, tenant, event_type, occurred_at_us, event_id, payload)?,
    }
    record_projected(tx, tenant, event_id, event_type)
}
