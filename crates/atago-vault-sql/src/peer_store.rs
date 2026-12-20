//! Storing verified LAN peer events in `peer_replicated_events` (ADR-0142 decision 4, ADR-0143).
//!
//! Signature, chain, and device-status checks run before insertion (Fase 12A Tahap B3).
//! `event_id` is unique per store (`SAD 7.3`), and `(device_id, event_id)` with differing bytes is
//! refused as `EquivocatingEvent`.

use crate::record::{read_last_local_occurred_at, upsert_meta, META_KEY_LAST_LOCAL_OCCURRED_AT};
use crate::{map_statement_error, LocalDb};
use atago_core::constants::{GENESIS_DEVICE_HEAD, HASH_LEN};
use atago_core::error::DomainError;
use atago_core::ids::{DeviceId, EventId, Hash32};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

/// Answer of a peer event store attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerEventStoreOutcome {
    /// The `(device_id, event_id)` pair was new and is now stored.
    Inserted,
    /// The pair was already stored with identical bytes; nothing changed.
    AlreadyPresent,
    /// Same `(device_id, event_id)` previously seen with different `envelope_cbor`.
    EquivocatingEvent,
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

/// One verified peer event to keep (legacy B2 helper input without chain head advancement).
#[derive(Debug, Clone)]
pub struct PeerEventInput<'a> {
    pub device_id: DeviceId,
    pub event_id: EventId,
    pub occurred_at_micros: i64,
    pub envelope_cbor: &'a [u8],
    pub received_at_micros: i64,
    pub clock_warning: bool,
}

/// Verified peer event paired with its chain head transition and bounded HLC effect (`ADR-0143`).
#[derive(Debug, Clone)]
pub struct VerifiedPeerStoreInput<'a> {
    pub event: PeerEventInput<'a>,
    pub expected_prev_head: Hash32,
    pub next_head: Hash32,
    pub clock_effect: PeerClockEffect,
}

fn validate(input: &PeerEventInput<'_>) -> Result<(), DomainError> {
    if input.occurred_at_micros < 0 || input.received_at_micros < 0 {
        return Err(DomainError::InvalidTimestamp);
    }
    if input.envelope_cbor.is_empty() {
        return Err(DomainError::MalformedCbor);
    }
    crate::hpp_guard::validate_zero_hpp_envelope_bytes(input.envelope_cbor)
}

fn event_id_conflicts(
    conn: &Connection,
    device_id: &DeviceId,
    event_id: &EventId,
) -> Result<bool, DomainError> {
    let found: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM local_events WHERE event_id = ?1) \
             OR EXISTS(SELECT 1 FROM peer_replicated_events \
                       WHERE event_id = ?1 AND device_id <> ?2)",
            params![
                event_id.as_bytes().as_slice(),
                device_id.as_bytes().as_slice(),
            ],
            |row| row.get(0),
        )
        .map_err(map_statement_error)?;
    Ok(found != 0)
}

fn classify_existing_tx(
    conn: &Connection,
    device_id: &DeviceId,
    event_id: &EventId,
    envelope_cbor: &[u8],
) -> Result<Option<PeerEventStoreOutcome>, DomainError> {
    if event_id_conflicts(conn, device_id, event_id)? {
        return Ok(Some(PeerEventStoreOutcome::ConflictingEventId));
    }
    let existing: Option<Vec<u8>> = conn
        .query_row(
            "SELECT envelope_cbor FROM peer_replicated_events \
             WHERE device_id = ?1 AND event_id = ?2",
            params![
                device_id.as_bytes().as_slice(),
                event_id.as_bytes().as_slice(),
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_statement_error)?;
    match existing {
        None => Ok(None),
        Some(stored) if stored == envelope_cbor => Ok(Some(PeerEventStoreOutcome::AlreadyPresent)),
        Some(_) => Ok(Some(PeerEventStoreOutcome::EquivocatingEvent)),
    }
}

pub(crate) fn classify_existing_peer_event(
    db: &LocalDb,
    device_id: &DeviceId,
    event_id: &EventId,
    envelope_cbor: &[u8],
) -> Result<Option<PeerEventStoreOutcome>, DomainError> {
    classify_existing_tx(&db.conn, device_id, event_id, envelope_cbor)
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
        match classify_existing_tx(conn, &input.device_id, &input.event_id, input.envelope_cbor)? {
            Some(outcome) => Ok(outcome),
            None => Err(DomainError::DatabaseCorrupt),
        }
    }
}

fn apply_clock_effect(
    tx: &Transaction<'_>,
    occurred_at_micros: i64,
    effect: PeerClockEffect,
) -> Result<(), DomainError> {
    if effect != PeerClockEffect::AdvanceToEventTime {
        return Ok(());
    }
    let raise = match read_last_local_occurred_at(tx)? {
        Some(current) => occurred_at_micros > current,
        None => true,
    };
    if raise {
        upsert_meta(
            tx,
            META_KEY_LAST_LOCAL_OCCURRED_AT,
            &occurred_at_micros.to_string(),
        )?;
    }
    Ok(())
}

pub(crate) fn store_peer_event(
    db: &LocalDb,
    input: &PeerEventInput<'_>,
) -> Result<PeerEventStoreOutcome, DomainError> {
    store_peer_event_with_clock(db, input, PeerClockEffect::Hold)
}

/// Stores the event and, when asked, raises `last_local_occurred_at` in the same transaction.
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
    if event_id_conflicts(&tx, &input.device_id, &input.event_id)? {
        return Ok(PeerEventStoreOutcome::ConflictingEventId);
    }
    let outcome = insert_row(&tx, input)?;
    if outcome == PeerEventStoreOutcome::Inserted {
        apply_clock_effect(&tx, input.occurred_at_micros, effect)?;
    }
    tx.commit().map_err(map_statement_error)?;
    Ok(outcome)
}

fn verify_and_advance_peer_head(
    tx: &Transaction<'_>,
    device_id: &DeviceId,
    expected_prev_head: &Hash32,
    next_head: &Hash32,
) -> Result<(), DomainError> {
    let dev_bytes = device_id.as_bytes().as_slice();
    let existing: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT current_head, last_server_head FROM peer_device_heads WHERE device_id = ?1",
            params![dev_bytes],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_statement_error)?;
    let (current_head, last_server) = match existing {
        Some((cur, srv)) => {
            let cur_arr = <[u8; HASH_LEN]>::try_from(cur.as_slice())
                .map_err(|_| DomainError::DatabaseCorrupt)?;
            let srv_arr = <[u8; HASH_LEN]>::try_from(srv.as_slice())
                .map_err(|_| DomainError::DatabaseCorrupt)?;
            (cur_arr, srv_arr)
        }
        None => (GENESIS_DEVICE_HEAD, GENESIS_DEVICE_HEAD),
    };
    if current_head != *expected_prev_head.as_bytes() {
        return Err(DomainError::LocalDeviceHeadMismatch);
    }
    tx.execute(
        "INSERT INTO peer_device_heads(device_id, current_head, last_server_head, updated_at_seq) \
         VALUES (?1, ?2, ?3, 0) \
         ON CONFLICT(device_id) DO UPDATE SET current_head = excluded.current_head",
        params![
            dev_bytes,
            next_head.as_bytes().as_slice(),
            last_server.as_slice()
        ],
    )
    .map_err(map_statement_error)?;
    for hash in [expected_prev_head.as_bytes(), next_head.as_bytes()] {
        tx.execute(
            "INSERT OR IGNORE INTO peer_known_chain_heads(device_id, head_hash) VALUES (?1, ?2)",
            params![dev_bytes, hash.as_slice()],
        )
        .map_err(map_statement_error)?;
    }
    Ok(())
}

/// Atomically verifies absence of conflicts/equivocation, enforces `expected_prev_head`,
/// stores the verified peer envelope, advances `peer_device_heads`, and updates HLC if asked.
pub(crate) fn store_verified_peer_event(
    db: &LocalDb,
    input: &VerifiedPeerStoreInput<'_>,
) -> Result<PeerEventStoreOutcome, DomainError> {
    validate(&input.event)?;
    if input.clock_effect == PeerClockEffect::AdvanceToEventTime && input.event.clock_warning {
        return Err(DomainError::InvalidTimestamp);
    }
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    if let Some(outcome) = classify_existing_tx(
        &tx,
        &input.event.device_id,
        &input.event.event_id,
        input.event.envelope_cbor,
    )? {
        return Ok(outcome);
    }
    verify_and_advance_peer_head(
        &tx,
        &input.event.device_id,
        &input.expected_prev_head,
        &input.next_head,
    )?;
    let outcome = insert_row(&tx, &input.event)?;
    if outcome == PeerEventStoreOutcome::Inserted {
        apply_clock_effect(&tx, input.event.occurred_at_micros, input.clock_effect)?;
    }
    tx.commit().map_err(map_statement_error)?;
    Ok(outcome)
}
