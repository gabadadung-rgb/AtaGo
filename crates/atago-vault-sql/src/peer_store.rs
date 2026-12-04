//! Storing verified LAN peer events in `peer_replicated_events` (ADR-0142 decision 4).
//!
//! This module only stores. Signature, chain, and device-status checks happen before this call
//! (Fase 12A Tahap B). It never touches `local_events` or this device's own chain.
//!
//! `event_id` is unique per store (SAD 7.3), so an `event_id` already used by a local event or
//! by another peer device is refused as a conflict instead of being stored twice.

use crate::record::{read_last_local_occurred_at, upsert_meta, META_KEY_LAST_LOCAL_OCCURRED_AT};
use crate::{map_statement_error, LocalDb};
use atago_core::error::DomainError;
use atago_core::ids::{DeviceId, EventId};
use rusqlite::{params, Connection, Transaction, TransactionBehavior};

/// Answer of a peer event store attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerEventStoreOutcome {
    /// The `(device_id, event_id)` pair was new and is now stored.
    Inserted,
    /// The pair was already stored; nothing changed.
    AlreadyPresent,
    /// The `event_id` already belongs to a local event or to another peer device; nothing stored.
    ConflictingEventId,
    /// The event comes from this very device and must never enter the peer table; nothing stored.
    OwnDeviceEvent,
}

/// What a stored peer event does to this device's `last_local_occurred_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerClockEffect {
    /// Leave the local clock untouched (peer clock too far ahead, or not newer).
    Hold,
    /// Raise the local clock to the event time if that is higher (RFC section 3, step 2).
    AdvanceToEventTime,
}

/// One verified peer event to keep.
#[derive(Debug, Clone)]
pub struct PeerEventInput<'a> {
    pub device_id: DeviceId,
    pub event_id: EventId,
    pub occurred_at_micros: i64,
    pub envelope_cbor: &'a [u8],
    pub received_at_micros: i64,
    pub clock_warning: bool,
}

fn validate(input: &PeerEventInput<'_>) -> Result<(), DomainError> {
    if input.occurred_at_micros < 0 || input.received_at_micros < 0 {
        return Err(DomainError::InvalidTimestamp);
    }
    if input.envelope_cbor.is_empty() {
        return Err(DomainError::MalformedCbor);
    }
    Ok(())
}

fn event_id_conflicts(conn: &Connection, input: &PeerEventInput<'_>) -> Result<bool, DomainError> {
    let found: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM local_events WHERE event_id = ?1) \
             OR EXISTS(SELECT 1 FROM peer_replicated_events \
                       WHERE event_id = ?1 AND device_id <> ?2)",
            params![
                input.event_id.as_bytes().as_slice(),
                input.device_id.as_bytes().as_slice(),
            ],
            |row| row.get(0),
        )
        .map_err(map_statement_error)?;
    Ok(found != 0)
}

fn insert_row(
    conn: &Connection,
    input: &PeerEventInput<'_>,
) -> Result<PeerEventStoreOutcome, DomainError> {
    let changed = conn
        .execute(
            "INSERT OR IGNORE INTO peer_replicated_events \
             (device_id, event_id, occurred_at, envelope_cbor, received_at, clock_warning) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                input.device_id.as_bytes().as_slice(),
                input.event_id.as_bytes().as_slice(),
                input.occurred_at_micros,
                input.envelope_cbor,
                input.received_at_micros,
                i64::from(input.clock_warning),
            ],
        )
        .map_err(map_statement_error)?;
    if changed == 1 {
        Ok(PeerEventStoreOutcome::Inserted)
    } else {
        Ok(PeerEventStoreOutcome::AlreadyPresent)
    }
}

pub(crate) fn store_peer_event(
    db: &LocalDb,
    input: &PeerEventInput<'_>,
) -> Result<PeerEventStoreOutcome, DomainError> {
    store_peer_event_with_clock(db, input, PeerClockEffect::Hold)
}

/// Stores the event and, when asked, raises `last_local_occurred_at` in the same transaction.
/// The clock moves only for a newly inserted event, only upward, and never for a warned event.
pub(crate) fn store_peer_event_with_clock(
    db: &LocalDb,
    input: &PeerEventInput<'_>,
    effect: PeerClockEffect,
) -> Result<PeerEventStoreOutcome, DomainError> {
    validate(input)?;
    if effect == PeerClockEffect::AdvanceToEventTime && input.clock_warning {
        return Err(DomainError::InvalidTimestamp);
    }
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    if event_id_conflicts(&tx, input)? {
        return Ok(PeerEventStoreOutcome::ConflictingEventId);
    }
    let outcome = insert_row(&tx, input)?;
    if outcome == PeerEventStoreOutcome::Inserted && effect == PeerClockEffect::AdvanceToEventTime {
        let raise = match read_last_local_occurred_at(&tx)? {
            Some(current) => input.occurred_at_micros > current,
            None => true,
        };
        if raise {
            upsert_meta(
                &tx,
                META_KEY_LAST_LOCAL_OCCURRED_AT,
                &input.occurred_at_micros.to_string(),
            )?;
        }
    }
    tx.commit().map_err(map_statement_error)?;
    Ok(outcome)
}
