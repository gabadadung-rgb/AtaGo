//! Irisan 4E: atomic `record_event` and the chained variant (SAD sections 4.2, 4.6 and 6).
//!
//! One SQL transaction writes the event, moves the device head and queues the outbox row.
//! Any failure drops the transaction, so the three tables never disagree.
//!
//! `record_chained` (Irisan 4E-2) first checks the preimage against the caller and against the
//! stored device head, inside a `BEGIN IMMEDIATE` transaction so read-then-write is atomic.
//!
//! Not done in this slice:
//! - Signing: device and actor keys are not available yet (TODO(spec), SAD 4.5).
//! - TODO(spec): `local_meta` key `device_head`, its hex-64 encoding, outbox `status` 0 = PENDING
//!   and the full envelope in `local_events.cbor` are working decisions, not yet in SAD.
//! - TODO(spec): `device_id` inside the preimage is not compared with `local_meta`.

use crate::{map_statement_error, push_hex_digit, LocalDb};
use atago_core::constants::{GENESIS_DEVICE_HEAD, HASH_LEN};
use atago_core::device_head::next_device_head;
use atago_core::device_preimage::parse_device_preimage_header;
use atago_core::error::DomainError;
use atago_core::ids::Hash32;
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

/// `local_meta` key holding the head the next event of this device must carry.
const META_KEY_DEVICE_HEAD: &str = "device_head";
/// `sync_outbox.status` of an event not yet sent.
const OUTBOX_STATUS_PENDING: i64 = 0;
/// Initial retry count of a new outbox row.
const OUTBOX_INITIAL_RETRY_COUNT: i64 = 0;
/// Hex characters of a 32-byte head.
const HEAD_HEX_CHARS: usize = 64;
/// Radix of the stored head text.
const HEX_RADIX: u32 = 16;
/// Bits in one hex digit.
const NIBBLE_BITS: u32 = 4;

const SQL_INSERT_EVENT: &str =
    "INSERT INTO local_events(event_id, cbor, created_at) VALUES (?1, ?2, ?3)";
const SQL_UPSERT_HEAD: &str = "INSERT INTO local_meta(key, value) VALUES (?1, ?2) \
     ON CONFLICT(key) DO UPDATE SET value = excluded.value";
const SQL_SELECT_HEAD: &str = "SELECT value FROM local_meta WHERE key = ?1";
const SQL_INSERT_OUTBOX: &str =
    "INSERT INTO sync_outbox(event_id, status, retry_count) VALUES (?1, ?2, ?3)";

/// Input of one locally recorded event. Signing is out of scope for 4E:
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
/// Does not check the chain: see `record_chained`.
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

/// Like `record_event`, but refuses the event unless the preimage `event_id` equals
/// `input.event_id` and the preimage `device_prev_hash` equals the stored head (genesis when no
/// head is stored). Order: length, event_id, stored head. Nothing is written on any refusal.
pub(crate) fn record_chained(db: &LocalDb, input: &RecordInput<'_>) -> Result<(), DomainError> {
    let header = parse_device_preimage_header(input.signed_preimage)?;
    if header.event_id.as_bytes() != &input.event_id {
        return Err(DomainError::EventIdMismatch);
    }
    let head_hex = head_hex_of(input.signed_preimage)?;
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    if header.device_prev_hash != stored_head(&tx)? {
        return Err(DomainError::LocalDeviceHeadMismatch);
    }
    insert_event(&tx, input)?;
    upsert_head(&tx, &head_hex)?;
    insert_outbox(&tx, input)?;
    tx.commit().map_err(map_statement_error)
}

/// Stored head, or the genesis head when none is stored. A damaged value fails closed.
fn stored_head(tx: &Transaction<'_>) -> Result<Hash32, DomainError> {
    let stored: Option<String> = tx
        .query_row(SQL_SELECT_HEAD, params![META_KEY_DEVICE_HEAD], |row| {
            row.get(0)
        })
        .optional()
        .map_err(map_statement_error)?;
    match stored {
        None => Ok(Hash32::from_bytes(GENESIS_DEVICE_HEAD)),
        Some(text) => decode_head_hex(&text),
    }
}

/// Lower-case hex digit to its value. Upper case is refused: the stored form is lower case.
fn nibble(byte: u8) -> Option<u8> {
    if !matches!(byte, b'0'..=b'9' | b'a'..=b'f') {
        return None;
    }
    char::from(byte)
        .to_digit(HEX_RADIX)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// Exactly 64 lower-case hex characters, otherwise `DatabaseCorrupt`.
fn decode_head_hex(text: &str) -> Result<Hash32, DomainError> {
    if text.len() != HEAD_HEX_CHARS {
        return Err(DomainError::DatabaseCorrupt);
    }
    let mut out = [0u8; HASH_LEN];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        let [high, low] = pair else {
            return Err(DomainError::DatabaseCorrupt);
        };
        match (nibble(*high), nibble(*low)) {
            (Some(h), Some(l)) => *slot = (h << NIBBLE_BITS) | l,
            _ => return Err(DomainError::DatabaseCorrupt),
        }
    }
    Ok(Hash32::from_bytes(out))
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
