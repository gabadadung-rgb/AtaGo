//! Irisan 4E-1: atomic `record_event` (SAD section 6).
//!
//! One SQL transaction writes the event, moves the device head and queues the outbox row.
//! Any failure drops the transaction, so the three tables never disagree.
//!
//! Not done in this slice (signing and the idle-lock gate are Irisan 4E-2):
//! - TODO(spec): check that `device_prev_hash` inside the preimage equals the stored head, and
//!   that the preimage `event_id` equals `RecordInput::event_id`. The caller is trusted for now.
//! - TODO(spec): `local_meta` key `device_head`, its hex-64 encoding, outbox `status` 0 = PENDING
//!   and the full envelope in `local_events.cbor` are working decisions, not yet in SAD.

use crate::{map_statement_error, push_hex_digit, LocalDb};
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use rusqlite::{params, Transaction};

/// `local_meta` key holding the head the next event of this device must carry.
const META_KEY_DEVICE_HEAD: &str = "device_head";
/// `sync_outbox.status` of an event not yet sent.
const OUTBOX_STATUS_PENDING: i64 = 0;
/// Initial retry count of a new outbox row.
const OUTBOX_INITIAL_RETRY_COUNT: i64 = 0;
/// Hex characters of a 32-byte head.
const HEAD_HEX_CHARS: usize = 64;

const SQL_INSERT_EVENT: &str =
    "INSERT INTO local_events(event_id, cbor, created_at) VALUES (?1, ?2, ?3)";
const SQL_UPSERT_HEAD: &str = "INSERT INTO local_meta(key, value) VALUES (?1, ?2) \
     ON CONFLICT(key) DO UPDATE SET value = excluded.value";
const SQL_INSERT_OUTBOX: &str =
    "INSERT INTO sync_outbox(event_id, status, retry_count) VALUES (?1, ?2, ?3)";

/// Input of one locally recorded event. Signing is out of scope for 4E-1:
/// the caller supplies the already-built preimage and envelope.
pub struct RecordInput<'a> {
    /// Raw 16-byte event id (SAD 4.1).
    pub event_id: [u8; 16],
    /// The exact device preimage that was signed (SAD 4.2). Source of the next device head.
    pub signed_preimage: &'a [u8],
    /// Full envelope CBOR, stored as-is in `local_events.cbor`.
    pub envelope_cbor: &'a [u8],
    /// Caller-supplied clock reading in Unix microseconds (no hidden clock).
    pub created_at_micros: i64,
}

/// Records one event atomically: event row, new device head, outbox row.
/// Refuses a preimage that is too short before opening the transaction.
pub fn record_event(db: &LocalDb, input: &RecordInput<'_>) -> Result<(), DomainError> {
    let head_hex = head_hex_of(input.signed_preimage)?;
    let tx = db
        .conn
        .unchecked_transaction()
        .map_err(map_statement_error)?;
    insert_event(&tx, input)?;
    upsert_head(&tx, &head_hex)?;
    insert_outbox(&tx, input)?;
    tx.commit().map_err(map_statement_error)
}

/// Head for the next event (ADR-0004), as lower-case hex.
fn head_hex_of(signed_preimage: &[u8]) -> Result<String, DomainError> {
    let head = next_device_head(signed_preimage)?;
    let mut hex = String::with_capacity(HEAD_HEX_CHARS);
    for byte in head.as_bytes().iter() {
        push_hex_digit(&mut hex, byte >> 4);
        push_hex_digit(&mut hex, byte & 0x0f);
    }
    Ok(hex)
}

fn insert_event(tx: &Transaction<'_>, input: &RecordInput<'_>) -> Result<(), DomainError> {
    tx.execute(
        SQL_INSERT_EVENT,
        params![
            input.event_id.as_slice(),
            input.envelope_cbor,
            input.created_at_micros
        ],
    )
    .map(|_| ())
    .map_err(map_statement_error)
}

fn upsert_head(tx: &Transaction<'_>, head_hex: &str) -> Result<(), DomainError> {
    tx.execute(SQL_UPSERT_HEAD, params![META_KEY_DEVICE_HEAD, head_hex])
        .map(|_| ())
        .map_err(map_statement_error)
}

fn insert_outbox(tx: &Transaction<'_>, input: &RecordInput<'_>) -> Result<(), DomainError> {
    tx.execute(
        SQL_INSERT_OUTBOX,
        params![
            input.event_id.as_slice(),
            OUTBOX_STATUS_PENDING,
            OUTBOX_INITIAL_RETRY_COUNT
        ],
    )
    .map(|_| ())
    .map_err(map_statement_error)
}
