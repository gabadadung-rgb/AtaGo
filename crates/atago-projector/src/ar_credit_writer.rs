//! Projection writer for Fase 12B-3F customer credit policies and customer advances
//! (migration `0042`; ADR-0166 D7, D10, D12, D13).

use atago_core::ar_credit_common::open_ar_credit_ext;
use atago_core::cbor::decode_deterministic;
use atago_core::constants::UUID_LEN;
use atago_core::customer_credit_policy_upsert::{
    parse_customer_credit_policy_upsert, EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
};
use atago_core::customer_deposit_in::{
    parse_and_validate_customer_deposit_in_with_journal, EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
};
use atago_core::debt_settlement::EVENT_TYPE_DEBT_SETTLEMENT;
use atago_core::ids::EventId;
use atago_core::journal_rows::JournalRow;
use postgres::Transaction;

use crate::error::ProjectorError;
use crate::master_writer::{
    exec, make_ctx, malformed, plan, record_projected, to_i64, Param, Plan,
};
use crate::pncounter::verify_ledger_entries_match;

const KEY_CUSTOMER: &str = "customer_id = encode($2::bytea, 'hex')::uuid";

const SQL_UPSERT_POLICY: &str = "INSERT INTO atago.customer_credit_policies ( \
     tenant_id, customer_id, price_tier_code, credit_limit_minor, warning_threshold_bps, \
     max_container_loan_scaled, credit_status, win_occurred_at_us, win_actor_id, win_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, $5, $6, $7, \
     $8, $9, $10 \
 ) ON CONFLICT (tenant_id, customer_id) DO UPDATE SET \
     price_tier_code = EXCLUDED.price_tier_code, \
     credit_limit_minor = EXCLUDED.credit_limit_minor, \
     warning_threshold_bps = EXCLUDED.warning_threshold_bps, \
     max_container_loan_scaled = EXCLUDED.max_container_loan_scaled, \
     credit_status = EXCLUDED.credit_status, \
     win_occurred_at_us = EXCLUDED.win_occurred_at_us, \
     win_actor_id = EXCLUDED.win_actor_id, \
     win_event_id = EXCLUDED.win_event_id";

const SQL_UPSERT_ADVANCE_BALANCE: &str = "INSERT INTO atago.customer_advance_balances ( \
     tenant_id, customer_id, balance_minor, needs_review, last_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, ($3::bigint < 0), \
     encode($4::bytea, 'hex')::uuid \
 ) ON CONFLICT (tenant_id, customer_id) DO UPDATE SET \
     balance_minor = atago.customer_advance_balances.balance_minor + EXCLUDED.balance_minor, \
     needs_review = atago.customer_advance_balances.needs_review \
         OR ((atago.customer_advance_balances.balance_minor + EXCLUDED.balance_minor) < 0), \
     last_event_id = EXCLUDED.last_event_id";

const SQL_INSERT_ADVANCE_MOVEMENT: &str = "INSERT INTO atago.customer_advance_movements ( \
     tenant_id, event_id, event_type, customer_id, location_id, delta_minor, method_code, \
     note, occurred_at_us \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, $6, $7, $8, $9 \
 )";

/// Input envelope passed by `worker.rs` when projecting a `3F` event.
pub struct ArCreditEventInput<'a> {
    pub occurred_at_us: i64,
    pub event_id: &'a EventId,
    pub payload: &'a [u8],
    pub ledger_entries: &'a [JournalRow],
}

/// Append-only movement record for `atago.customer_advance_movements`.
pub(crate) struct CustomerAdvanceMovement<'a> {
    pub event_type: &'a str,
    pub customer_id: &'a [u8; UUID_LEN],
    pub location_id: &'a [u8; UUID_LEN],
    pub delta_minor: i64,
    pub method_code: &'a str,
    pub note: &'a str,
    pub occurred_at_us: i64,
}

/// Returns true for Fase 12B-3F event types currently wired into the projector (`3F-gamma`).
pub fn is_ar_credit_event_type(event_type: &str) -> bool {
    matches!(
        event_type,
        EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT
            | EVENT_TYPE_CUSTOMER_DEPOSIT_IN
            | EVENT_TYPE_DEBT_SETTLEMENT
    )
}

/// Returns true if the `3F` event type requires journal entries (`JournalPolicy::Required`).
pub fn expects_journal(event_type: &str) -> bool {
    event_type != EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT
}

/// Atomically adjusts `atago.customer_advance_balances` for one customer (ADR-0166 D7).
/// A resulting negative balance latches `needs_review = true` without halting the projector.
pub(crate) fn adjust_customer_advance_balance(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    customer_id: &[u8; UUID_LEN],
    delta_minor: i64,
    event_id: &EventId,
) -> Result<(), ProjectorError> {
    let cust: &[u8] = customer_id;
    let ev: &[u8] = event_id.as_bytes();
    exec(
        tx,
        SQL_UPSERT_ADVANCE_BALANCE,
        &[&tenant, &cust, &delta_minor, &ev],
    )
}

/// Inserts an immutable movement row into `atago.customer_advance_movements`.
pub(crate) fn record_customer_advance_movement(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_id: &EventId,
    movement: &CustomerAdvanceMovement<'_>,
) -> Result<(), ProjectorError> {
    let ev: &[u8] = event_id.as_bytes();
    let cust: &[u8] = movement.customer_id;
    let loc: &[u8] = movement.location_id;
    exec(
        tx,
        SQL_INSERT_ADVANCE_MOVEMENT,
        &[
            &tenant,
            &ev,
            &movement.event_type,
            &cust,
            &loc,
            &movement.delta_minor,
            &movement.method_code,
            &movement.note,
            &movement.occurred_at_us,
        ],
    )
}

fn project_customer_credit_policy_upsert(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &ArCreditEventInput<'_>,
) -> Result<(), ProjectorError> {
    let spec = parse_customer_credit_policy_upsert(input.payload).map_err(malformed)?;
    let root = decode_deterministic(input.payload).map_err(malformed)?;
    let view = open_ar_credit_ext(&root, EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT, true, false)
        .map_err(malformed)?;
    let ctx = make_ctx(tenant, input.occurred_at_us, input.event_id, &view.actor_id);
    let cust: &[u8] = &spec.customer_id;
    let key: [Param<'_>; 2] = [&tenant, &cust];
    if matches!(
        plan(
            tx,
            "customer_credit_policies",
            KEY_CUSTOMER,
            &key,
            &ctx.mark
        )?,
        Plan::Ignore
    ) {
        return Ok(());
    }
    let limit = to_i64(spec.credit_limit_minor)?;
    let warn_bps =
        i32::try_from(spec.warning_threshold_bps).map_err(|_| ProjectorError::NumericOverflow)?;
    let max_loan = to_i64(spec.max_container_loan_scaled)?;
    let status = spec.credit_status.as_code();
    exec(
        tx,
        SQL_UPSERT_POLICY,
        &[
            &tenant,
            &cust,
            &spec.price_tier_code,
            &limit,
            &warn_bps,
            &max_loan,
            &status,
            &ctx.mark.occurred_at_us,
            &ctx.actor(),
            &ctx.event(),
        ],
    )
}

fn project_customer_deposit_in(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &ArCreditEventInput<'_>,
) -> Result<(), ProjectorError> {
    let (spec, expected_rows) =
        parse_and_validate_customer_deposit_in_with_journal(input.payload).map_err(malformed)?;
    verify_ledger_entries_match(&expected_rows, input.ledger_entries)?;
    let amount = to_i64(spec.amount_minor)?;
    adjust_customer_advance_balance(tx, tenant, &spec.customer_id, amount, input.event_id)?;
    record_customer_advance_movement(
        tx,
        tenant,
        input.event_id,
        &CustomerAdvanceMovement {
            event_type: EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
            customer_id: &spec.customer_id,
            location_id: &spec.location_id,
            delta_minor: amount,
            method_code: spec.method.as_code(),
            note: &spec.note,
            occurred_at_us: input.occurred_at_us,
        },
    )
}

/// Projects one Fase 12B-3F event inside the projector's RLS-scoped transaction.
pub fn project_ar_credit_event(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_type: &str,
    input: &ArCreditEventInput<'_>,
) -> Result<(), ProjectorError> {
    if input.occurred_at_us < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    match event_type {
        EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT => {
            project_customer_credit_policy_upsert(tx, tenant, input)?;
        }
        EVENT_TYPE_CUSTOMER_DEPOSIT_IN => {
            project_customer_deposit_in(tx, tenant, input)?;
        }
        EVENT_TYPE_DEBT_SETTLEMENT => {
            crate::ar_invoice_writer::project_debt_settlement(tx, tenant, input)?;
        }
        _ => return Err(ProjectorError::MalformedEventPayload),
    }
    record_projected(tx, tenant, input.event_id, event_type)
}
