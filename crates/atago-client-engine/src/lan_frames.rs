//! Typed bodies of the LAN delta-sync frames (`ADR-0144` §2.7–§2.8).
//!
//! Every body is deterministic CBOR (RFC 8949 §4.2.1) built from the restricted
//! `atago_core::cbor` subset. Lists are arrays of small maps, booleans are `0`/`1`, and optional
//! fields are absent keys. Decoders re-encode the parsed value and require byte equality, so
//! trailing bytes, non-minimal integers, and wrong key order are rejected (fail-closed).

use crate::constants::{LAN_FRAME_SCHEMA_V1, LAN_MAX_BATCH_EVENTS, LAN_MAX_ENVELOPE_BYTES};
use crate::lan_bucket_build::{LanBucketDigest, LAN_BUCKET_MAX_WINDOW_BUCKETS};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::ids::EventId;
use std::fmt;

const SUMMARY_FIELD_COUNT: usize = 2;
const REQUEST_FIELD_COUNT: usize = 2;
const BATCH_FIELD_COUNT: usize = 3;
const ACK_FIELD_COUNT: usize = 3;
const ERROR_FIELD_COUNT_WITHOUT_EVENT: usize = 2;
const ERROR_FIELD_COUNT_WITH_EVENT: usize = 3;
const SUMMARY_ROW_FIELD_COUNT: usize = 2;
const SINGLE_FIELD_ROW_COUNT: usize = 1;

/// Structured, content-free failures of the frame codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanFrameError {
    InvalidBody,
    TooManyEntries,
    NotStrictlyAscending,
    NegativeBucketId,
    EmptyBatch,
    EmptyEnvelope,
    EnvelopeTooLarge,
    CountOutOfRange,
}

impl fmt::Display for LanFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Isi frame sinkronisasi LAN tidak sesuai kontrak.")
    }
}

impl std::error::Error for LanFrameError {}

/// Fingerprints of the sender's non-empty hour buckets, ascending by bucket id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanBucketSummary {
    pub entries: Vec<LanBucketDigest>,
}

/// Bucket ids whose events the sender wants, strictly ascending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanBucketRequest {
    pub bucket_ids: Vec<i64>,
}

/// Up to `LAN_MAX_BATCH_EVENTS` raw event envelopes. Only a final batch may be empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanEnvelopeBatch {
    pub envelopes: Vec<Vec<u8>>,
    pub is_final: bool,
}

/// Receipt for one batch: accepted ids, then `rejected_count` `LanError` frames follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanAck {
    pub accepted: Vec<EventId>,
    pub rejected_count: u32,
}

/// Closed set of reasons; never carries free text or event content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanErrorCode {
    InvalidFrame,
    SummaryRequired,
    RequestOutOfWindow,
    BatchTooLarge,
    EnvelopeRejected,
    EnvelopeNotRequested,
    Internal,
}

impl LanErrorCode {
    pub const ALL: [Self; 7] = [
        Self::InvalidFrame,
        Self::SummaryRequired,
        Self::RequestOutOfWindow,
        Self::BatchTooLarge,
        Self::EnvelopeRejected,
        Self::EnvelopeNotRequested,
        Self::Internal,
    ];

    const fn wire(self) -> u64 {
        match self {
            Self::InvalidFrame => 1,
            Self::SummaryRequired => 2,
            Self::RequestOutOfWindow => 3,
            Self::BatchTooLarge => 4,
            Self::EnvelopeRejected => 5,
            Self::EnvelopeNotRequested => 6,
            Self::Internal => 7,
        }
    }

    fn from_wire(raw: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.wire() == raw)
    }
}

/// Structured rejection of one envelope or of the session; optional id of the event concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanError {
    pub code: LanErrorCode,
    pub event_id: Option<EventId>,
}

type Entry<'a> = (&'a str, CborValue<'a>);
type Row<'a> = Vec<Entry<'a>>;

fn max_window_entries() -> usize {
    usize::try_from(LAN_BUCKET_MAX_WINDOW_BUCKETS).unwrap_or(0)
}

fn finish(fields: Vec<Entry<'_>>) -> Result<Vec<u8>, LanFrameError> {
    encode(&CborValue::Map(fields)).map_err(|_| LanFrameError::InvalidBody)
}

fn parse_canonical(bytes: &[u8]) -> Result<Vec<Entry<'_>>, LanFrameError> {
    let value = decode_deterministic(bytes).map_err(|_| LanFrameError::InvalidBody)?;
    let canonical = encode(&value).map_err(|_| LanFrameError::InvalidBody)?;
    if canonical != bytes {
        return Err(LanFrameError::InvalidBody);
    }
    match value {
        CborValue::Map(entries) => Ok(entries),
        _ => Err(LanFrameError::InvalidBody),
    }
}

fn find<'e, 'a>(entries: &'e [Entry<'a>], key: &str) -> Option<&'e CborValue<'a>> {
    entries
        .iter()
        .find(|(candidate, _)| *candidate == key)
        .map(|(_, value)| value)
}

fn uint_field(entries: &[Entry<'_>], key: &str) -> Result<u64, LanFrameError> {
    match find(entries, key) {
        Some(CborValue::Uint(value)) => Ok(*value),
        _ => Err(LanFrameError::InvalidBody),
    }
}

fn bytes_field<'a>(entries: &[Entry<'a>], key: &str) -> Result<&'a [u8], LanFrameError> {
    match find(entries, key) {
        Some(CborValue::Bytes(raw)) => Ok(raw),
        _ => Err(LanFrameError::InvalidBody),
    }
}

fn rows_field<'e, 'a>(entries: &'e [Entry<'a>], key: &str) -> Result<&'e [Row<'a>], LanFrameError> {
    match find(entries, key) {
        Some(CborValue::MapList(rows)) => Ok(rows.as_slice()),
        Some(CborValue::TextList(items)) if items.is_empty() => Ok(&[]),
        _ => Err(LanFrameError::InvalidBody),
    }
}

fn check_schema(entries: &[Entry<'_>]) -> Result<(), LanFrameError> {
    if uint_field(entries, "schema")? == LAN_FRAME_SCHEMA_V1 {
        Ok(())
    } else {
        Err(LanFrameError::InvalidBody)
    }
}

fn check_header(entries: &[Entry<'_>], field_count: usize) -> Result<(), LanFrameError> {
    if entries.len() != field_count {
        return Err(LanFrameError::InvalidBody);
    }
    check_schema(entries)
}

fn check_row_len(row: &[Entry<'_>], field_count: usize) -> Result<(), LanFrameError> {
    if row.len() == field_count {
        Ok(())
    } else {
        Err(LanFrameError::InvalidBody)
    }
}

fn bucket_uint(bucket_id: i64) -> Result<u64, LanFrameError> {
    u64::try_from(bucket_id).map_err(|_| LanFrameError::NegativeBucketId)
}

fn bucket_int(raw: u64) -> Result<i64, LanFrameError> {
    i64::try_from(raw).map_err(|_| LanFrameError::InvalidBody)
}

fn validate_bucket_ids(ids: &[i64]) -> Result<(), LanFrameError> {
    if ids.len() > max_window_entries() {
        return Err(LanFrameError::TooManyEntries);
    }
    let mut previous: Option<i64> = None;
    for &id in ids {
        if id < 0 {
            return Err(LanFrameError::NegativeBucketId);
        }
        if previous.is_some_and(|last| id <= last) {
            return Err(LanFrameError::NotStrictlyAscending);
        }
        previous = Some(id);
    }
    Ok(())
}

fn event_id_from(raw: &[u8]) -> Result<EventId, LanFrameError> {
    EventId::try_from_slice(raw).map_err(|_| LanFrameError::InvalidBody)
}

fn event_id_row(id: &EventId) -> Row<'_> {
    let raw: &[u8] = id.as_bytes();
    vec![("event_id", CborValue::Bytes(raw))]
}

pub fn encode_bucket_summary(summary: &LanBucketSummary) -> Result<Vec<u8>, LanFrameError> {
    let ids: Vec<i64> = summary.entries.iter().map(|d| d.bucket_id).collect();
    validate_bucket_ids(&ids)?;
    let rows = summary
        .entries
        .iter()
        .map(|digest| {
            Ok(vec![
                ("bucket_id", CborValue::Uint(bucket_uint(digest.bucket_id)?)),
                ("hash", CborValue::Bytes(digest.hash.as_slice())),
            ])
        })
        .collect::<Result<Vec<Row<'_>>, LanFrameError>>()?;
    finish(vec![
        ("schema", CborValue::Uint(LAN_FRAME_SCHEMA_V1)),
        ("buckets", CborValue::MapList(rows)),
    ])
}

pub fn decode_bucket_summary(bytes: &[u8]) -> Result<LanBucketSummary, LanFrameError> {
    let entries = parse_canonical(bytes)?;
    check_header(&entries, SUMMARY_FIELD_COUNT)?;
    let rows = rows_field(&entries, "buckets")?;
    if rows.len() > max_window_entries() {
        return Err(LanFrameError::TooManyEntries);
    }
    let mut digests = Vec::with_capacity(rows.len());
    for row in rows {
        check_row_len(row, SUMMARY_ROW_FIELD_COUNT)?;
        let hash = bytes_field(row, "hash")?
            .try_into()
            .map_err(|_| LanFrameError::InvalidBody)?;
        digests.push(LanBucketDigest {
            bucket_id: bucket_int(uint_field(row, "bucket_id")?)?,
            hash,
        });
    }
    let ids: Vec<i64> = digests.iter().map(|d| d.bucket_id).collect();
    validate_bucket_ids(&ids)?;
    Ok(LanBucketSummary { entries: digests })
}

pub fn encode_bucket_request(request: &LanBucketRequest) -> Result<Vec<u8>, LanFrameError> {
    validate_bucket_ids(&request.bucket_ids)?;
    let rows = request
        .bucket_ids
        .iter()
        .map(|&id| Ok(vec![("bucket_id", CborValue::Uint(bucket_uint(id)?))]))
        .collect::<Result<Vec<Row<'_>>, LanFrameError>>()?;
    finish(vec![
        ("schema", CborValue::Uint(LAN_FRAME_SCHEMA_V1)),
        ("buckets", CborValue::MapList(rows)),
    ])
}

pub fn decode_bucket_request(bytes: &[u8]) -> Result<LanBucketRequest, LanFrameError> {
    let entries = parse_canonical(bytes)?;
    check_header(&entries, REQUEST_FIELD_COUNT)?;
    let rows = rows_field(&entries, "buckets")?;
    if rows.len() > max_window_entries() {
        return Err(LanFrameError::TooManyEntries);
    }
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        check_row_len(row, SINGLE_FIELD_ROW_COUNT)?;
        ids.push(bucket_int(uint_field(row, "bucket_id")?)?);
    }
    validate_bucket_ids(&ids)?;
    Ok(LanBucketRequest { bucket_ids: ids })
}

fn validate_batch(batch: &LanEnvelopeBatch) -> Result<(), LanFrameError> {
    if batch.envelopes.len() > LAN_MAX_BATCH_EVENTS {
        return Err(LanFrameError::TooManyEntries);
    }
    if batch.envelopes.is_empty() && !batch.is_final {
        return Err(LanFrameError::EmptyBatch);
    }
    if batch.envelopes.iter().any(Vec::is_empty) {
        return Err(LanFrameError::EmptyEnvelope);
    }
    if batch
        .envelopes
        .iter()
        .any(|envelope| envelope.len() > LAN_MAX_ENVELOPE_BYTES)
    {
        return Err(LanFrameError::EnvelopeTooLarge);
    }
    Ok(())
}

pub fn encode_envelope_batch(batch: &LanEnvelopeBatch) -> Result<Vec<u8>, LanFrameError> {
    validate_batch(batch)?;
    let rows: Vec<Row<'_>> = batch
        .envelopes
        .iter()
        .map(|envelope| vec![("envelope", CborValue::Bytes(envelope.as_slice()))])
        .collect();
    finish(vec![
        ("schema", CborValue::Uint(LAN_FRAME_SCHEMA_V1)),
        ("is_final", CborValue::Uint(u64::from(batch.is_final))),
        ("envelopes", CborValue::MapList(rows)),
    ])
}

pub fn decode_envelope_batch(bytes: &[u8]) -> Result<LanEnvelopeBatch, LanFrameError> {
    let entries = parse_canonical(bytes)?;
    check_header(&entries, BATCH_FIELD_COUNT)?;
    let is_final = match uint_field(&entries, "is_final")? {
        0 => false,
        1 => true,
        _ => return Err(LanFrameError::InvalidBody),
    };
    let rows = rows_field(&entries, "envelopes")?;
    if rows.len() > LAN_MAX_BATCH_EVENTS {
        return Err(LanFrameError::TooManyEntries);
    }
    let mut envelopes = Vec::with_capacity(rows.len());
    for row in rows {
        check_row_len(row, SINGLE_FIELD_ROW_COUNT)?;
        envelopes.push(bytes_field(row, "envelope")?.to_vec());
    }
    let batch = LanEnvelopeBatch {
        envelopes,
        is_final,
    };
    validate_batch(&batch)?;
    Ok(batch)
}

fn validate_ack(ack: &LanAck) -> Result<(), LanFrameError> {
    if ack.accepted.len() > LAN_MAX_BATCH_EVENTS {
        return Err(LanFrameError::TooManyEntries);
    }
    let rejected =
        usize::try_from(ack.rejected_count).map_err(|_| LanFrameError::CountOutOfRange)?;
    let total = ack
        .accepted
        .len()
        .checked_add(rejected)
        .ok_or(LanFrameError::CountOutOfRange)?;
    if total > LAN_MAX_BATCH_EVENTS {
        return Err(LanFrameError::CountOutOfRange);
    }
    Ok(())
}

pub fn encode_ack(ack: &LanAck) -> Result<Vec<u8>, LanFrameError> {
    validate_ack(ack)?;
    let rows: Vec<Row<'_>> = ack.accepted.iter().map(event_id_row).collect();
    finish(vec![
        ("schema", CborValue::Uint(LAN_FRAME_SCHEMA_V1)),
        ("accepted", CborValue::MapList(rows)),
        (
            "rejected_count",
            CborValue::Uint(u64::from(ack.rejected_count)),
        ),
    ])
}

pub fn decode_ack(bytes: &[u8]) -> Result<LanAck, LanFrameError> {
    let entries = parse_canonical(bytes)?;
    check_header(&entries, ACK_FIELD_COUNT)?;
    let rows = rows_field(&entries, "accepted")?;
    if rows.len() > LAN_MAX_BATCH_EVENTS {
        return Err(LanFrameError::TooManyEntries);
    }
    let mut accepted = Vec::with_capacity(rows.len());
    for row in rows {
        check_row_len(row, SINGLE_FIELD_ROW_COUNT)?;
        accepted.push(event_id_from(bytes_field(row, "event_id")?)?);
    }
    let rejected_count = u32::try_from(uint_field(&entries, "rejected_count")?)
        .map_err(|_| LanFrameError::CountOutOfRange)?;
    let ack = LanAck {
        accepted,
        rejected_count,
    };
    validate_ack(&ack)?;
    Ok(ack)
}

pub fn encode_error(frame: &LanError) -> Result<Vec<u8>, LanFrameError> {
    let mut fields = vec![
        ("schema", CborValue::Uint(LAN_FRAME_SCHEMA_V1)),
        ("code", CborValue::Uint(frame.code.wire())),
    ];
    if let Some(id) = &frame.event_id {
        let raw: &[u8] = id.as_bytes();
        fields.push(("event_id", CborValue::Bytes(raw)));
    }
    finish(fields)
}

pub fn decode_error(bytes: &[u8]) -> Result<LanError, LanFrameError> {
    let entries = parse_canonical(bytes)?;
    check_schema(&entries)?;
    let code =
        LanErrorCode::from_wire(uint_field(&entries, "code")?).ok_or(LanFrameError::InvalidBody)?;
    let event_id = match entries.len() {
        ERROR_FIELD_COUNT_WITHOUT_EVENT => None,
        ERROR_FIELD_COUNT_WITH_EVENT => Some(event_id_from(bytes_field(&entries, "event_id")?)?),
        _ => return Err(LanFrameError::InvalidBody),
    };
    Ok(LanError { code, event_id })
}
