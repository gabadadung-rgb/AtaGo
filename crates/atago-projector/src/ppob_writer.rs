//! Projection writer for Fase 12B-4 delta-1 PPOB Non-Custodial events (`ppob_deposit_topup`,
//! `ppob_sale`, `ppob_settled`, `ppob_refund`; migration `0052`; RFC 12B-4 §5.3-§5.4, §6.2).
//!
//! Runs atomically with `projected_events`, `daily_account_rollups`, and `sale_payment_legs` (Q3).
//! Never touches `treasury_account_balances` (Checkpoint V5) or `ppob_intents` (server-owned).

use atago_core::cbor::CborValue;
use atago_core::constants::UUID_LEN;
use atago_core::ids::EventId;
use atago_core::journal_rows::{extract_journal_rows, JournalRow};
use atago_core::payload_shape::decode_payload;
use atago_core::ppob_common::{
    EVENT_TYPE_PPOB_DEPOSIT_TOPUP, EVENT_TYPE_PPOB_REFUND, EVENT_TYPE_PPOB_SALE,
    EVENT_TYPE_PPOB_SETTLED, EXT_NS_PPOB,
};
use atago_core::ppob_deposit_topup::parse_and_validate_ppob_deposit_topup_with_journal;
use atago_core::ppob_refund::{parse_and_validate_ppob_refund_with_journal, PpobRefund};
use atago_core::ppob_sale::{parse_and_validate_ppob_sale_with_journal, PpobSale};
use atago_core::ppob_settled::{parse_and_validate_ppob_settled_with_journal, PpobSettled};
use atago_core::reversal_check::extract_reversal_parent;
use postgres::{Row, Transaction};

use crate::daily_rollup_writer::{apply_daily_account_rollups, extract_strict_location_scope};
use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::verify_ledger_entries_match;
use crate::sale_payment_leg_writer::resolve_unique_shift;

const JOURNAL_POLICY_REQUIRED: &str = "REQUIRED";
const PPOB_STATUS_PENDING: &str = "PENDING";
const PPOB_STATUS_SUCCESS: &str = "SUCCESS";
const PPOB_STATUS_FAILED: &str = "FAILED";

const SQL_RECORD_PROJECTED: &str = "INSERT INTO atago.projected_events ( \
     tenant_id, event_id, event_type, status, reversed_by_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
 )";

const SQL_LOAD_TX: &str = "SELECT uuid_send(intent_id), uuid_send(location_id), product_code, \
     sell_price_minor, biller_cost_minor, biller_status, uuid_send(settled_event_id), \
     uuid_send(refunded_by_event_id), needs_review \
 FROM atago.ppob_transactions \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND event_id = encode($2::bytea, 'hex')::uuid \
 FOR UPDATE";

const SQL_DUPLICATE_INTENT: &str = "SELECT EXISTS ( \
     SELECT 1 FROM atago.ppob_transactions \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
       AND intent_id = encode($2::bytea, 'hex')::uuid \
       AND event_id <> encode($3::bytea, 'hex')::uuid \
 )";

const SQL_INSERT_TX: &str = "INSERT INTO atago.ppob_transactions ( \
     tenant_id, event_id, intent_id, location_id, product_code, product_kind, \
     sell_price_minor, biller_cost_minor, biller_status, settled_event_id, \
     refunded_by_event_id, occurred_at_us, needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, \
     $5, $6, $7, $8, $9, encode($10::bytea, 'hex')::uuid, \
     encode($11::bytea, 'hex')::uuid, $12, $13 \
 )";

const SQL_UPDATE_TX_FROM_SALE: &str = "UPDATE atago.ppob_transactions \
 SET product_code = $3, product_kind = $4, sell_price_minor = $5, needs_review = $6 \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND event_id = encode($2::bytea, 'hex')::uuid";

const SQL_UPDATE_TX_SETTLED: &str = "UPDATE atago.ppob_transactions \
 SET biller_cost_minor = COALESCE(biller_cost_minor, $3), \
     biller_status = CASE WHEN settled_event_id IS NULL THEN 'SUCCESS' ELSE biller_status END, \
     settled_event_id = COALESCE(settled_event_id, encode($4::bytea, 'hex')::uuid), \
     needs_review = needs_review OR $5 \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND event_id = encode($2::bytea, 'hex')::uuid";

const SQL_UPDATE_TX_REFUND: &str = "UPDATE atago.ppob_transactions \
 SET biller_status = CASE \
         WHEN refunded_by_event_id IS NULL AND settled_event_id IS NULL THEN 'FAILED' \
         ELSE biller_status \
     END, \
     refunded_by_event_id = COALESCE(refunded_by_event_id, encode($3::bytea, 'hex')::uuid), \
     needs_review = needs_review OR $4 \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND event_id = encode($2::bytea, 'hex')::uuid";

const SQL_INSERT_PPOB_PAYMENT_LEG: &str = "INSERT INTO atago.sale_payment_legs ( \
     tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, \
     amount_minor, external_ref, occurred_at_us, status, reversed_by_event_id, shift_id, \
     needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 0, \
     encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, \
     $5, $6, $7, $8, $9, 'ACTIVE', NULL, encode($10::bytea, 'hex')::uuid, $11 \
 )";

/// Inputs of one PPOB event as read from `atago.append_only_ledger`.
pub(crate) struct PpobEventInput<'a> {
    pub event_type: &'a str,
    pub occurred_at_us: i64,
    pub event_id: &'a EventId,
    pub payload: &'a [u8],
    pub ledger_entries: &'a [JournalRow],
    pub journal_policy: &'a str,
}

struct ExistingTx {
    intent_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    product_code: Option<String>,
    sell_price_minor: Option<i64>,
    biller_cost_minor: Option<i64>,
    settled_event_id: Option<[u8; UUID_LEN]>,
    refunded_by_event_id: Option<[u8; UUID_LEN]>,
    needs_review: bool,
}

/// Returns `true` for the four Fase 12B-4 delta-1 PPOB event types.
pub(crate) fn is_ppob_event_type(event_type: &str) -> bool {
    matches!(
        event_type,
        EVENT_TYPE_PPOB_DEPOSIT_TOPUP
            | EVENT_TYPE_PPOB_SALE
            | EVENT_TYPE_PPOB_SETTLED
            | EVENT_TYPE_PPOB_REFUND
    )
}

fn to_i64(value: u64) -> Result<i64, ProjectorError> {
    i64::try_from(value).map_err(|_| ProjectorError::NumericOverflow)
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

fn extract_actor_id(payload: &[u8]) -> Result<[u8; UUID_LEN], ProjectorError> {
    let (_, view) = decode_payload(payload).map_err(|_| ProjectorError::MalformedEventPayload)?;
    Ok(*view.actor_id.as_bytes())
}

fn check_journal_envelope(
    root: &CborValue<'_>,
    input: &PpobEventInput<'_>,
) -> Result<(), ProjectorError> {
    let reversal_of =
        extract_reversal_parent(root).map_err(|_| ProjectorError::MalformedEventPayload)?;
    if reversal_of.is_some() {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let payload_rows =
        extract_journal_rows(root).map_err(|_| ProjectorError::MalformedEventPayload)?;
    if input.journal_policy != JOURNAL_POLICY_REQUIRED
        || payload_rows.is_empty()
        || input.ledger_entries.is_empty()
    {
        return Err(ProjectorError::JournalEntriesMismatch);
    }
    verify_ledger_entries_match(&payload_rows, input.ledger_entries)
}

fn load_existing_tx(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    sale_event_id: &[u8],
) -> Result<Option<ExistingTx>, ProjectorError> {
    let Some(row) = tx
        .query_opt(SQL_LOAD_TX, &[&tenant, &sale_event_id])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };
    let _status: String = row
        .try_get(5)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    Ok(Some(ExistingTx {
        intent_id: read_uuid(&row, 0)?,
        location_id: read_uuid(&row, 1)?,
        product_code: row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        sell_price_minor: row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        biller_cost_minor: row
            .try_get(4)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        settled_event_id: read_opt_uuid(&row, 6)?,
        refunded_by_event_id: read_opt_uuid(&row, 7)?,
        needs_review: row
            .try_get(8)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
    }))
}

fn has_duplicate_intent(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    intent_id: &[u8],
    event_id: &[u8],
) -> Result<bool, ProjectorError> {
    let row = tx
        .query_one(SQL_DUPLICATE_INTENT, &[&tenant, &intent_id, &event_id])
        .map_err(|e| map_pg_error(&e))?;
    row.try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn record_projected(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_id: &EventId,
    event_type: &str,
) -> Result<(), ProjectorError> {
    let ev: &[u8] = event_id.as_bytes();
    tx.execute(SQL_RECORD_PROJECTED, &[&tenant, &ev, &event_type])
        .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn project_ppob_sale_leg(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    actor_id: &[u8; UUID_LEN],
    input: &PpobEventInput<'_>,
    spec: &PpobSale,
) -> Result<(), ProjectorError> {
    let ev: &[u8] = input.event_id.as_bytes();
    let loc: &[u8] = &spec.location_id;
    let actor: &[u8] = actor_id;
    let (shift_id, needs_review) =
        resolve_unique_shift(tx, tenant, loc, actor, input.occurred_at_us)?;
    let shift_opt: Option<&[u8]> = shift_id.as_ref().map(|s| s.as_slice());
    let method_code = spec.payment_method.as_code();
    let account_code = spec.payment_method.debit_account_code();
    let amount = to_i64(spec.sell_price_minor)?;
    let ext_ref: &str = &spec.payment_external_ref;
    tx.execute(
        SQL_INSERT_PPOB_PAYMENT_LEG,
        &[
            &tenant,
            &ev,
            &loc,
            &actor,
            &method_code,
            &account_code,
            &amount,
            &ext_ref,
            &input.occurred_at_us,
            &shift_opt,
            &needs_review,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn apply_ppob_sale_row(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &PpobEventInput<'_>,
    spec: &PpobSale,
) -> Result<(), ProjectorError> {
    let ev: &[u8] = input.event_id.as_bytes();
    let intent: &[u8] = &spec.intent_id;
    let loc: &[u8] = &spec.location_id;
    let sell = to_i64(spec.sell_price_minor)?;
    let dup_intent = has_duplicate_intent(tx, tenant, intent, ev)?;
    let kind = spec.product_kind.as_code();
    let code: &str = &spec.product_code;

    if let Some(existing) = load_existing_tx(tx, tenant, ev)? {
        let cost_exceeds = existing.biller_cost_minor.is_some_and(|cost| cost > sell);
        let mismatch = existing.intent_id != spec.intent_id
            || existing.location_id != spec.location_id
            || existing.product_code.as_deref().is_some_and(|c| c != code);
        let review = existing.needs_review || dup_intent || cost_exceeds || mismatch;
        tx.execute(
            SQL_UPDATE_TX_FROM_SALE,
            &[&tenant, &ev, &code, &kind, &sell, &review],
        )
        .map_err(|e| map_pg_error(&e))?;
    } else {
        let no_cost: Option<i64> = None;
        let no_id: Option<&[u8]> = None;
        tx.execute(
            SQL_INSERT_TX,
            &[
                &tenant,
                &ev,
                &intent,
                &loc,
                &Some(code),
                &Some(kind),
                &Some(sell),
                &no_cost,
                &PPOB_STATUS_PENDING,
                &no_id,
                &no_id,
                &input.occurred_at_us,
                &dup_intent,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    Ok(())
}

fn apply_ppob_settled_row(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &PpobEventInput<'_>,
    spec: &PpobSettled,
) -> Result<(), ProjectorError> {
    let sale_ev: &[u8] = &spec.sale_event_id;
    let settled_ev: &[u8] = input.event_id.as_bytes();
    let intent: &[u8] = &spec.intent_id;
    let loc: &[u8] = &spec.location_id;
    let cost = to_i64(spec.biller_cost_minor)?;
    let code: &str = &spec.product_code;

    if let Some(existing) = load_existing_tx(tx, tenant, sale_ev)? {
        let anomaly = existing.intent_id != spec.intent_id
            || existing.location_id != spec.location_id
            || existing.product_code.as_deref().is_some_and(|c| c != code)
            || existing.settled_event_id.is_some()
            || existing.refunded_by_event_id.is_some()
            || existing.sell_price_minor.is_some_and(|sell| cost > sell);
        tx.execute(
            SQL_UPDATE_TX_SETTLED,
            &[&tenant, &sale_ev, &cost, &settled_ev, &anomaly],
        )
        .map_err(|e| map_pg_error(&e))?;
    } else {
        let no_kind: Option<&str> = None;
        let no_sell: Option<i64> = None;
        let no_ref: Option<&[u8]> = None;
        tx.execute(
            SQL_INSERT_TX,
            &[
                &tenant,
                &sale_ev,
                &intent,
                &loc,
                &Some(code),
                &no_kind,
                &no_sell,
                &Some(cost),
                &PPOB_STATUS_SUCCESS,
                &Some(settled_ev),
                &no_ref,
                &input.occurred_at_us,
                &true,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    Ok(())
}

fn apply_ppob_refund_row(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &PpobEventInput<'_>,
    spec: &PpobRefund,
) -> Result<(), ProjectorError> {
    let sale_ev: &[u8] = &spec.sale_event_id;
    let refund_ev: &[u8] = input.event_id.as_bytes();
    let intent: &[u8] = &spec.intent_id;
    let loc: &[u8] = &spec.location_id;
    let refund_minor = to_i64(spec.refund_minor)?;

    if let Some(existing) = load_existing_tx(tx, tenant, sale_ev)? {
        let anomaly = existing.intent_id != spec.intent_id
            || existing.location_id != spec.location_id
            || existing.settled_event_id.is_some()
            || existing.refunded_by_event_id.is_some()
            || existing
                .sell_price_minor
                .is_some_and(|sell| sell != refund_minor);
        tx.execute(
            SQL_UPDATE_TX_REFUND,
            &[&tenant, &sale_ev, &refund_ev, &anomaly],
        )
        .map_err(|e| map_pg_error(&e))?;
    } else {
        let no_text: Option<&str> = None;
        let no_amt: Option<i64> = None;
        let no_id: Option<&[u8]> = None;
        tx.execute(
            SQL_INSERT_TX,
            &[
                &tenant,
                &sale_ev,
                &intent,
                &loc,
                &no_text,
                &no_text,
                &no_amt,
                &no_amt,
                &PPOB_STATUS_FAILED,
                &no_id,
                &Some(refund_ev),
                &input.occurred_at_us,
                &true,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    Ok(())
}

/// Projects one PPOB event atomically with `ppob_transactions`, `sale_payment_legs` (`ppob_sale`),
/// `projected_events`, and `daily_account_rollups`.
pub(crate) fn project_ppob_event(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    root: &CborValue<'_>,
    input: &PpobEventInput<'_>,
) -> Result<(), ProjectorError> {
    check_journal_envelope(root, input)?;
    let scope = extract_strict_location_scope(root, EXT_NS_PPOB)?;
    match input.event_type {
        EVENT_TYPE_PPOB_DEPOSIT_TOPUP => {
            let _ = parse_and_validate_ppob_deposit_topup_with_journal(input.payload)
                .map_err(|_| ProjectorError::MalformedEventPayload)?;
        }
        EVENT_TYPE_PPOB_SALE => {
            let (spec, _) = parse_and_validate_ppob_sale_with_journal(input.payload)
                .map_err(|_| ProjectorError::MalformedEventPayload)?;
            let actor_id = extract_actor_id(input.payload)?;
            apply_ppob_sale_row(tx, tenant, input, &spec)?;
            project_ppob_sale_leg(tx, tenant, &actor_id, input, &spec)?;
        }
        EVENT_TYPE_PPOB_SETTLED => {
            let (spec, _) = parse_and_validate_ppob_settled_with_journal(input.payload)
                .map_err(|_| ProjectorError::MalformedEventPayload)?;
            apply_ppob_settled_row(tx, tenant, input, &spec)?;
        }
        EVENT_TYPE_PPOB_REFUND => {
            let (spec, _) = parse_and_validate_ppob_refund_with_journal(input.payload)
                .map_err(|_| ProjectorError::MalformedEventPayload)?;
            apply_ppob_refund_row(tx, tenant, input, &spec)?;
        }
        _ => return Err(ProjectorError::MalformedEventPayload),
    }
    record_projected(tx, tenant, input.event_id, input.event_type)?;
    apply_daily_account_rollups(
        tx,
        tenant,
        scope,
        input.occurred_at_us,
        input.ledger_entries,
    )
}
