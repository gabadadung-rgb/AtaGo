//! SQLCipher storage for `fulfillment_tickets` & append-only `fulfillment_handover_events`
//! inside `vault.db` (`ADR-0174` P3/P4, `RFC 12B-5` P3/P4).
//!
//! Strictly Zero-HPP and zero PII: no price, cost, margin, or customer name/phone columns.
//! Parallel over-collection sets `over_collected = true` and inserts a non-HPP trigger row into
//! `review_inbox_triggers` (`OVERSELL`) inside the same `BEGIN IMMEDIATE` transaction.

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::fulfillment::{
    evaluate_handover_progress, over_collected_review_key, verify_fulfillment_release,
    FulfillmentReleaseExpectation, FulfillmentReleaseProof, FulfillmentStatus, PrintCopyCounter,
};
use rusqlite::{params, Connection, OptionalExtension};

pub use crate::fulfillment_types::{
    HandoverRecordOutcome, NewFulfillmentTicket, NewHandoverEvent, StoredFulfillmentTicket,
    StoredHandoverEvent, MAX_HANDOVER_EVENTS_LIST,
};
use crate::local_ids::blob_to_id;
use crate::map_statement_error;
use crate::review_inbox_triggers::{upsert_review_inbox_trigger_in_conn, NewReviewInboxTrigger};
use crate::review_resolutions::ReviewQueueKind;

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

fn validate_nonzero_id(id: &[u8; UUID_LEN]) -> Result<(), DomainError> {
    if *id == NIL_ID {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn blob_to_sig(blob: Vec<u8>) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
    <[u8; ED25519_SIG_LEN]>::try_from(blob.as_slice()).map_err(|_| DomainError::DatabaseCorrupt)
}

fn opt_blob_to_id(blob: Option<Vec<u8>>) -> Result<Option<[u8; UUID_LEN]>, DomainError> {
    blob.map(blob_to_id).transpose()
}

/// Inserts a new fulfillment ticket. Only `AwaitingPaymentCheck` or `PendingPickup` are valid
/// initial states; backwards or pre-collected initial states are rejected fail-closed.
pub fn create_fulfillment_ticket_in_conn(
    conn: &Connection,
    input: &NewFulfillmentTicket,
) -> Result<(), DomainError> {
    validate_nonzero_id(&input.tenant_id)?;
    validate_nonzero_id(&input.ticket_id)?;
    let has_ref = input.sale_id.is_some() || input.parked_cart_id.is_some();
    let initial_ok = matches!(
        input.initial_status,
        FulfillmentStatus::AwaitingPaymentCheck | FulfillmentStatus::PendingPickup
    );
    if !has_ref || !initial_ok || input.qty_ordered_scaled <= 0 || input.created_at_us < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let sale_slice = input.sale_id.as_ref().map(|v| v.as_slice());
    let cart_slice = input.parked_cart_id.as_ref().map(|v| v.as_slice());
    conn.execute(
        "INSERT INTO fulfillment_tickets (
            tenant_id, ticket_id, sale_id, parked_cart_id, status,
            qty_ordered_scaled, over_collected, print_copy_counts,
            created_at_us, updated_at_us
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, X'', ?7, ?7)",
        params![
            input.tenant_id.as_slice(),
            input.ticket_id.as_slice(),
            sale_slice,
            cart_slice,
            input.initial_status.as_db_str(),
            input.qty_ordered_scaled,
            input.created_at_us,
        ],
    )
    .map_err(map_statement_error)?;
    Ok(())
}

/// Loads one fulfillment ticket by `(tenant_id, ticket_id)`.
pub fn load_fulfillment_ticket_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    ticket_id: &[u8; UUID_LEN],
) -> Result<Option<StoredFulfillmentTicket>, DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT sale_id, parked_cart_id, status, qty_ordered_scaled, over_collected,
                    print_copy_counts, release_owner_actor_id, release_approved_at_us,
                    release_sig_ed25519, created_at_us, updated_at_us
             FROM fulfillment_tickets
             WHERE tenant_id = ?1 AND ticket_id = ?2",
        )
        .map_err(map_statement_error)?;
    let row = stmt
        .query_row(params![tenant_id.as_slice(), ticket_id.as_slice()], |row| {
            decode_ticket_row(row, 0)
        })
        .optional()
        .map_err(map_statement_error)?;
    row.map(|r| build_stored_ticket(*tenant_id, *ticket_id, r))
        .transpose()
}

pub(crate) type RawTicketRow = (
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    String,
    i64,
    i64,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<i64>,
    Option<Vec<u8>>,
    i64,
    i64,
);

pub(crate) fn decode_ticket_row(
    row: &rusqlite::Row<'_>,
    offset: usize,
) -> rusqlite::Result<RawTicketRow> {
    Ok((
        row.get(offset)?,
        row.get(offset + 1)?,
        row.get(offset + 2)?,
        row.get(offset + 3)?,
        row.get(offset + 4)?,
        row.get(offset + 5)?,
        row.get(offset + 6)?,
        row.get(offset + 7)?,
        row.get(offset + 8)?,
        row.get(offset + 9)?,
        row.get(offset + 10)?,
    ))
}

pub(crate) fn build_stored_ticket(
    tenant_id: [u8; UUID_LEN],
    ticket_id: [u8; UUID_LEN],
    raw: RawTicketRow,
) -> Result<StoredFulfillmentTicket, DomainError> {
    let (
        sale_id,
        parked_cart_id,
        status_str,
        qty_ordered_scaled,
        over_collected,
        print_bytes,
        release_owner,
        release_at,
        release_sig,
        created_at_us,
        updated_at_us,
    ) = raw;
    Ok(StoredFulfillmentTicket {
        tenant_id,
        ticket_id,
        sale_id: opt_blob_to_id(sale_id)?,
        parked_cart_id: opt_blob_to_id(parked_cart_id)?,
        status: FulfillmentStatus::from_db_str(&status_str)?,
        qty_ordered_scaled,
        over_collected: match over_collected {
            0 => false,
            1 => true,
            _ => return Err(DomainError::DatabaseCorrupt),
        },
        print_copy_counts: PrintCopyCounter::from_bytes(&print_bytes)?,
        release_owner_actor_id: opt_blob_to_id(release_owner)?,
        release_approved_at_us: release_at,
        release_sig_ed25519: release_sig.map(blob_to_sig).transpose()?,
        created_at_us,
        updated_at_us,
    })
}

/// Releases an `AwaitingPaymentCheck` ticket to `PendingPickup` only after verifying the
/// Owner Ed25519 `ATAGO_FULFILLMENT_RELEASE_V1:` proof strictly (`verify_strict`).
pub fn release_fulfillment_ticket_in_conn(
    conn: &Connection,
    proof: &FulfillmentReleaseProof,
    owner_pubkey: &[u8; ED25519_PUBKEY_LEN],
) -> Result<StoredFulfillmentTicket, DomainError> {
    let ticket = load_fulfillment_ticket_in_conn(conn, &proof.tenant_id, &proof.ticket_id)?
        .ok_or(DomainError::InvalidPosPayload)?;
    let sale_id = ticket.sale_id.ok_or(DomainError::InvalidPosPayload)?;
    verify_fulfillment_release(
        proof,
        &FulfillmentReleaseExpectation {
            tenant_id: &ticket.tenant_id,
            ticket_id: &ticket.ticket_id,
            sale_id: &sale_id,
            owner_pubkey,
        },
    )?;
    if !ticket
        .status
        .can_transition_to(FulfillmentStatus::PendingPickup, true)
    {
        return Err(DomainError::InvalidPosPayload);
    }
    let updated_at = proof.approved_at_us.max(ticket.updated_at_us);
    conn.execute(
        "UPDATE fulfillment_tickets
         SET status = ?1,
             release_owner_actor_id = ?2,
             release_approved_at_us = ?3,
             release_sig_ed25519 = ?4,
             updated_at_us = ?5
         WHERE tenant_id = ?6 AND ticket_id = ?7",
        params![
            FulfillmentStatus::PendingPickup.as_db_str(),
            proof.owner_actor_id.as_slice(),
            proof.approved_at_us,
            proof.sig_ed25519.as_slice(),
            updated_at,
            proof.tenant_id.as_slice(),
            proof.ticket_id.as_slice(),
        ],
    )
    .map_err(map_statement_error)?;
    load_fulfillment_ticket_in_conn(conn, &proof.tenant_id, &proof.ticket_id)?
        .ok_or(DomainError::DatabaseCorrupt)
}

/// Appends one handover event and recomputes `SUM(qty_delta_scaled)` inside the active tx.
///
/// If total collected exceeds `qty_ordered_scaled`, sets `over_collected = 1` and upserts a
/// non-HPP trigger row into `review_inbox_triggers` (`OVERSELL`) atomically in the same tx.
pub fn record_handover_event_in_conn(
    conn: &Connection,
    event: &NewHandoverEvent,
) -> Result<HandoverRecordOutcome, DomainError> {
    validate_nonzero_id(&event.tenant_id)?;
    validate_nonzero_id(&event.ticket_id)?;
    validate_nonzero_id(&event.handover_id)?;
    validate_nonzero_id(&event.line_item_id)?;
    validate_nonzero_id(&event.actor_id)?;
    validate_nonzero_id(&event.device_id)?;
    if event.qty_delta_scaled <= 0 || event.occurred_at_us < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let ticket = load_fulfillment_ticket_in_conn(conn, &event.tenant_id, &event.ticket_id)?
        .ok_or(DomainError::InvalidPosPayload)?;
    if ticket.status == FulfillmentStatus::AwaitingPaymentCheck {
        return Err(DomainError::InvalidPosPayload);
    }
    let inserted = conn
        .execute(
            "INSERT OR IGNORE INTO fulfillment_handover_events (
                tenant_id, ticket_id, handover_id, line_item_id, qty_delta_scaled,
                actor_id, device_id, occurred_at_us, sig_ed25519
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                event.tenant_id.as_slice(),
                event.ticket_id.as_slice(),
                event.handover_id.as_slice(),
                event.line_item_id.as_slice(),
                event.qty_delta_scaled,
                event.actor_id.as_slice(),
                event.device_id.as_slice(),
                event.occurred_at_us,
                event.sig_ed25519.as_slice(),
            ],
        )
        .map_err(map_statement_error)?;
    let deltas = read_handover_deltas_in_conn(conn, &event.tenant_id, &event.ticket_id)?;
    let progress = evaluate_handover_progress(ticket.qty_ordered_scaled, deltas)?;
    if inserted == 0 {
        return Ok(HandoverRecordOutcome::Duplicate { progress });
    }
    let next_status = progress.derived_status.max(ticket.status);
    let over_flag = ticket.over_collected || progress.over_collected;
    let updated_at = event.occurred_at_us.max(ticket.updated_at_us);
    conn.execute(
        "UPDATE fulfillment_tickets
         SET status = ?1, over_collected = ?2, updated_at_us = ?3
         WHERE tenant_id = ?4 AND ticket_id = ?5",
        params![
            next_status.as_db_str(),
            i64::from(over_flag),
            updated_at,
            event.tenant_id.as_slice(),
            event.ticket_id.as_slice(),
        ],
    )
    .map_err(map_statement_error)?;
    let mut review_trigger_written = false;
    if progress.over_collected {
        let item_key =
            over_collected_review_key(&event.tenant_id, &event.ticket_id, &event.line_item_id);
        upsert_review_inbox_trigger_in_conn(
            conn,
            &NewReviewInboxTrigger {
                tenant_id: &event.tenant_id,
                queue: ReviewQueueKind::Oversell,
                item_key: &item_key,
                source_event_id: &event.handover_id,
                trigger_at_micros: event.occurred_at_us,
            },
        )?;
        review_trigger_written = true;
    }
    Ok(HandoverRecordOutcome::Recorded {
        progress,
        review_trigger_written,
    })
}

fn read_handover_deltas_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    ticket_id: &[u8; UUID_LEN],
) -> Result<Vec<i64>, DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT qty_delta_scaled FROM fulfillment_handover_events
             WHERE tenant_id = ?1 AND ticket_id = ?2",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map(params![tenant_id.as_slice(), ticket_id.as_slice()], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        out.push(raw.map_err(map_statement_error)?);
    }
    Ok(out)
}

/// Lists append-only handover events for a ticket, oldest first.
pub fn list_handover_events_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    ticket_id: &[u8; UUID_LEN],
) -> Result<Vec<StoredHandoverEvent>, DomainError> {
    let limit =
        i64::try_from(MAX_HANDOVER_EVENTS_LIST).map_err(|_| DomainError::DatabaseCorrupt)?;
    let mut stmt = conn
        .prepare(
            "SELECT handover_id, line_item_id, qty_delta_scaled, actor_id, device_id,
                    occurred_at_us, sig_ed25519
             FROM fulfillment_handover_events
             WHERE tenant_id = ?1 AND ticket_id = ?2
             ORDER BY occurred_at_us ASC, handover_id ASC LIMIT ?3",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map(
            params![tenant_id.as_slice(), ticket_id.as_slice(), limit],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                ))
            },
        )
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        let (handover_id, line_item_id, qty_delta_scaled, actor_id, device_id, at, sig) =
            raw.map_err(map_statement_error)?;
        out.push(StoredHandoverEvent {
            handover_id: blob_to_id(handover_id)?,
            line_item_id: blob_to_id(line_item_id)?,
            qty_delta_scaled,
            actor_id: blob_to_id(actor_id)?,
            device_id: blob_to_id(device_id)?,
            occurred_at_us: at,
            sig_ed25519: blob_to_sig(sig)?,
        });
    }
    Ok(out)
}

/// Increments the local device's print copy G-Counter persistently and returns the new total.
pub fn increment_print_copy_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    ticket_id: &[u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    now_us: i64,
) -> Result<u64, DomainError> {
    let mut ticket = load_fulfillment_ticket_in_conn(conn, tenant_id, ticket_id)?
        .ok_or(DomainError::InvalidPosPayload)?;
    let total = ticket.print_copy_counts.increment(device_id)?;
    save_print_copy_counts_in_conn(
        conn,
        tenant_id,
        ticket_id,
        &ticket.print_copy_counts,
        now_us.max(ticket.updated_at_us),
    )?;
    Ok(total)
}

/// Merges a peer's per-device `print_copy_counts` G-Counter (`max` per device) persistently.
pub fn merge_print_copy_counts_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    ticket_id: &[u8; UUID_LEN],
    peer: &PrintCopyCounter,
    now_us: i64,
) -> Result<u64, DomainError> {
    let mut ticket = load_fulfillment_ticket_in_conn(conn, tenant_id, ticket_id)?
        .ok_or(DomainError::InvalidPosPayload)?;
    let total = ticket.print_copy_counts.merge_from(peer)?;
    save_print_copy_counts_in_conn(
        conn,
        tenant_id,
        ticket_id,
        &ticket.print_copy_counts,
        now_us.max(ticket.updated_at_us),
    )?;
    Ok(total)
}

fn save_print_copy_counts_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    ticket_id: &[u8; UUID_LEN],
    counter: &PrintCopyCounter,
    updated_at_us: i64,
) -> Result<(), DomainError> {
    if updated_at_us < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let encoded = counter.to_bytes();
    conn.execute(
        "UPDATE fulfillment_tickets
         SET print_copy_counts = ?1, updated_at_us = ?2
         WHERE tenant_id = ?3 AND ticket_id = ?4",
        params![
            encoded.as_slice(),
            updated_at_us,
            tenant_id.as_slice(),
            ticket_id.as_slice(),
        ],
    )
    .map_err(map_statement_error)?;
    Ok(())
}
