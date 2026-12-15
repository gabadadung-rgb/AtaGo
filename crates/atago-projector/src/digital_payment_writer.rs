//! Projection writer for `digital_payment_settled` (Fase 12B-4 beta; migration `0048`;
//! ADR-0170 D5/R5; RFC 12B-4 sections 4.2 and 6.2).
//!
//! Runs in the same transaction as `projected_events` and `daily_account_rollups`. It never
//! touches `treasury_account_balances` and never changes `digital_payment_intents` (the server
//! owns intent status).

use atago_core::cbor::CborValue;
use atago_core::digital_payment::parse_digital_payment_settled;
use atago_core::digital_payment::DigitalPaymentSettled;
use atago_core::digital_payment_common::{
    SettlementMode, CHANNEL_EDC_CREDIT, CHANNEL_EDC_DEBIT, CHANNEL_QRIS_DYNAMIC,
    CHANNEL_VIRTUAL_ACCOUNT, EVENT_TYPE_DIGITAL_PAYMENT_SETTLED, EXT_NS_DIGITAL_PAYMENT,
};
use atago_core::digital_payment_journal_match::validate_digital_payment_journal;
use atago_core::ids::EventId;
use atago_core::journal_rows::{extract_journal_rows, JournalRow};
use atago_core::reversal_check::extract_reversal_parent;
use atago_core::sale_pricing::PaymentLegKind;
use atago_core::sale_v2::SaleV2Leg;
use postgres::Transaction;

use crate::daily_rollup_writer::{apply_daily_account_rollups, extract_strict_location_scope};
use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::verify_ledger_entries_match;

const JOURNAL_POLICY_REQUIRED: &str = "REQUIRED";

const SQL_REFERENCE_SEEN: &str = "SELECT EXISTS ( \
     SELECT 1 FROM atago.digital_payment_settlements \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
       AND clearing_channel = $2 \
       AND external_ref = $3 \
 )";

const SQL_INSERT_SETTLEMENT: &str = "INSERT INTO atago.digital_payment_settlements ( \
     tenant_id, event_id, location_id, clearing_channel, settlement_bank_account, \
     settlement_mode, external_ref, gross_minor, mdr_fee_minor, net_settled_minor, \
     intent_id, note, occurred_at_us, needs_review \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $9, $10, \
     encode($11::bytea, 'hex')::uuid, $12, $13, $14 \
 )";

const SQL_RECORD_PROJECTED: &str = "INSERT INTO atago.projected_events ( \
     tenant_id, event_id, event_type, status, reversed_by_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
 )";

const SQL_FLAG_SETTLED_REFERENCE: &str = "UPDATE atago.digital_payment_settlements \
 SET needs_review = true \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND clearing_channel = $2 \
   AND external_ref = $3 \
   AND needs_review = false";

/// Inputs of one `digital_payment_settled` event as read from the ledger.
pub(crate) struct DigitalPaymentEventInput<'a> {
    pub occurred_at_us: i64,
    pub event_id: &'a EventId,
    pub payload: &'a [u8],
    pub ledger_entries: &'a [JournalRow],
    pub journal_policy: &'a str,
}

/// `true` for the only event type owned by this writer.
pub(crate) fn is_digital_payment_event_type(event_type: &str) -> bool {
    event_type == EVENT_TYPE_DIGITAL_PAYMENT_SETTLED
}

fn amount_to_i64(value: u64) -> Result<i64, ProjectorError> {
    i64::try_from(value).map_err(|_| ProjectorError::NumericOverflow)
}

fn check_journal_envelope(
    root: &CborValue<'_>,
    input: &DigitalPaymentEventInput<'_>,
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

fn reference_already_settled(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    spec: &DigitalPaymentSettled,
) -> Result<bool, ProjectorError> {
    let channel = spec.clearing_channel.as_code();
    let row = tx
        .query_one(SQL_REFERENCE_SEEN, &[&tenant, &channel, &spec.external_ref])
        .map_err(|e| map_pg_error(&e))?;
    row.try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn insert_settlement(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &DigitalPaymentEventInput<'_>,
    spec: &DigitalPaymentSettled,
    needs_review: bool,
) -> Result<(), ProjectorError> {
    let event_bytes: &[u8] = input.event_id.as_bytes();
    let location: &[u8] = &spec.location_id;
    let intent: Option<&[u8]> = spec.intent_id.as_ref().map(|id| id.as_slice());
    let channel = spec.clearing_channel.as_code();
    let bank = spec.settlement_bank_account.as_code();
    let mode = spec.settlement_mode.as_code();
    let gross = amount_to_i64(spec.gross_minor)?;
    let mdr = amount_to_i64(spec.mdr_fee_minor)?;
    let net = amount_to_i64(spec.net_settled_minor)?;
    tx.execute(
        SQL_INSERT_SETTLEMENT,
        &[
            &tenant,
            &event_bytes,
            &location,
            &channel,
            &bank,
            &mode,
            &spec.external_ref,
            &gross,
            &mdr,
            &net,
            &intent,
            &spec.note,
            &input.occurred_at_us,
            &needs_review,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn record_projected(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_id: &EventId,
) -> Result<(), ProjectorError> {
    let event_bytes: &[u8] = event_id.as_bytes();
    tx.execute(
        SQL_RECORD_PROJECTED,
        &[&tenant, &event_bytes, &EVENT_TYPE_DIGITAL_PAYMENT_SETTLED],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

/// Projects one `digital_payment_settled` event: verifies the payload and its 1:1 journal,
/// records the settlement (flagging duplicate `(clearing_channel, external_ref)` pairs and
/// orphan overpayments for review, option A), marks the event projected, and updates the
/// per-branch daily rollups, all inside the caller's transaction.
pub(crate) fn project_digital_payment_settled(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    root: &CborValue<'_>,
    input: &DigitalPaymentEventInput<'_>,
) -> Result<(), ProjectorError> {
    check_journal_envelope(root, input)?;
    let scope = extract_strict_location_scope(root, EXT_NS_DIGITAL_PAYMENT)?;
    let spec = parse_digital_payment_settled(input.payload)
        .map_err(|_| ProjectorError::MalformedEventPayload)?;
    validate_digital_payment_journal(&spec, input.ledger_entries)
        .map_err(|_| ProjectorError::JournalEntriesMismatch)?;
    let is_orphan = spec.settlement_mode == SettlementMode::OrphanOverpayment;
    let needs_review = is_orphan || reference_already_settled(tx, tenant, &spec)?;
    insert_settlement(tx, tenant, input, &spec, needs_review)?;
    record_projected(tx, tenant, input.event_id)?;
    apply_daily_account_rollups(
        tx,
        tenant,
        scope,
        input.occurred_at_us,
        input.ledger_entries,
    )
}

/// Settlement channels that a sale payment leg of `kind` can later be cleared on.
fn channels_for_leg(kind: PaymentLegKind) -> &'static [&'static str] {
    match kind {
        PaymentLegKind::DigitalClearing => &[CHANNEL_QRIS_DYNAMIC, CHANNEL_VIRTUAL_ACCOUNT],
        PaymentLegKind::EdcDebit => &[CHANNEL_EDC_DEBIT],
        PaymentLegKind::EdcCredit => &[CHANNEL_EDC_CREDIT],
        _ => &[],
    }
}

/// REVERSAL_AFTER_SETTLEMENT (RFC 12B-4 section 6.2): when a reversed sale has a digital or EDC
/// leg whose exact `external_ref` is already settled on a matching channel, flags that
/// settlement `needs_review = true` (option A, without holding the queue). Matching is exact;
/// batch references that differ from the sale reference are not detected (accepted limit).
pub(crate) fn flag_reversal_after_settlement(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    legs: &[SaleV2Leg],
) -> Result<(), ProjectorError> {
    for leg in legs {
        for channel in channels_for_leg(leg.kind) {
            tx.execute(
                SQL_FLAG_SETTLED_REFERENCE,
                &[&tenant, channel, &leg.external_ref],
            )
            .map_err(|e| map_pg_error(&e))?;
        }
    }
    Ok(())
}
