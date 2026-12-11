//! Deterministic CBOR wire encoding and decoding for Jalur A HTTP endpoints (SAD 4.1, 7.1; ADR-0113).

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::UUID_LEN;
use atago_zstd_frame::{supported_dict_ids, DICT_ID_RESERVED};

use crate::api_error::{ensure_batch_bounds, ServerError};
use crate::protocol::{
    validate_raw_submission, InboxEventSubmission, RawInboxEventSubmission, ServerEventStatus,
    SyncStatusReply,
};
use crate::sync_ingest::IngestOutcome;

/// Canonical Jalur A wire schema version.
pub const WIRE_SCHEMA_V1: u64 = 1;

const KEY_SCHEMA: &str = "schema";
const KEY_EVENTS: &str = "events";
const KEY_EVENT_ID: &str = "event_id";
const KEY_EVENT_IDS: &str = "event_ids";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_DEVICE_PREV_HASH: &str = "device_prev_hash";
const KEY_OCCURRED_AT_US: &str = "occurred_at_us";
const KEY_PAYLOAD: &str = "payload";
const KEY_SIG_ED25519: &str = "sig_ed25519";
const KEY_SIG_MLDSA65: &str = "sig_mldsa65";
const KEY_SIG_ACTOR_ED25519: &str = "sig_actor_ed25519";
const KEY_APPROVER_ACTOR_ID: &str = "approver_actor_id";
const KEY_SIG_APPROVER_ED25519: &str = "sig_approver_ed25519";
const KEY_ACCEPTED_EVENT_IDS: &str = "accepted_event_ids";
const KEY_NEWLY_INSERTED_COUNT: &str = "newly_inserted_count";
const KEY_DEVICE_HEAD_HASH: &str = "device_head_hash";
const KEY_LAST_ACCEPTED_OCCURRED_AT: &str = "last_accepted_occurred_at";
const KEY_STATUSES: &str = "statuses";
const KEY_STATUS: &str = "status";
const KEY_REJECT_CODE: &str = "reject_code";
const KEY_ERROR_CODE: &str = "error_code";
const KEY_MESSAGE: &str = "message";
/// CBOR reply key carrying server Unix UTC microseconds (ADR-0121).
pub const KEY_SERVER_NOW_MICROS: &str = "server_now_micros";
/// CBOR reply key carrying packed `u32_le` zstd dictionary ids supported by the server (K2-β3).
pub const KEY_SUPPORTED_DICT_IDS: &str = "supported_dict_ids";
/// Upper bound on advertised dictionary ids per status reply (ADR-0164 §10).
pub use atago_zstd_frame::MAX_DICT_ID_LIST_LEN as MAX_SUPPORTED_DICT_IDS;

const STATUS_TEXT_ACKED: &str = "ACKED";
const STATUS_TEXT_REJECTED: &str = "REJECTED";
const STATUS_TEXT_PENDING: &str = "PENDING";
const STATUS_TEXT_MISSING: &str = "MISSING";

const ALLOWED_EVENT_KEYS: [&str; 10] = [
    KEY_EVENT_ID,
    KEY_DEVICE_ID,
    KEY_DEVICE_PREV_HASH,
    KEY_OCCURRED_AT_US,
    KEY_PAYLOAD,
    KEY_SIG_ED25519,
    KEY_SIG_MLDSA65,
    KEY_SIG_ACTOR_ED25519,
    KEY_APPROVER_ACTOR_ID,
    KEY_SIG_APPROVER_ED25519,
];

type MapEntries<'a> = &'a [(&'a str, CborValue<'a>)];

fn lookup<'a>(entries: MapEntries<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, val)| val)
}

fn expect_root_map<'a>(
    root: &'a CborValue<'a>,
    expected_keys: &[&str],
) -> Result<MapEntries<'a>, ServerError> {
    let entries = match root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(ServerError::MalformedWirePayload),
    };
    if entries.len() != expected_keys.len() {
        return Err(ServerError::MalformedWirePayload);
    }
    if !expected_keys
        .iter()
        .all(|key| lookup(entries, key).is_some())
    {
        return Err(ServerError::MalformedWirePayload);
    }
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => Ok(entries),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn require_bytes<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a [u8], ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => Ok(raw),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn optional_bytes<'a>(entries: MapEntries<'a>, key: &str) -> Result<Option<&'a [u8]>, ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => Ok(Some(raw)),
        None => Ok(None),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn require_i64_uint(entries: MapEntries<'_>, key: &str) -> Result<i64, ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(val)) => {
            i64::try_from(*val).map_err(|_| ServerError::MalformedWirePayload)
        }
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn decode_event_entry(entries: MapEntries<'_>) -> Result<InboxEventSubmission, ServerError> {
    if entries
        .iter()
        .any(|(key, _)| !ALLOWED_EVENT_KEYS.contains(key))
    {
        return Err(ServerError::MalformedWirePayload);
    }
    let raw = RawInboxEventSubmission {
        event_id: require_bytes(entries, KEY_EVENT_ID)?,
        device_id: require_bytes(entries, KEY_DEVICE_ID)?,
        device_prev_hash: require_bytes(entries, KEY_DEVICE_PREV_HASH)?,
        occurred_at_us: require_i64_uint(entries, KEY_OCCURRED_AT_US)?,
        payload: require_bytes(entries, KEY_PAYLOAD)?,
        sig_ed25519: require_bytes(entries, KEY_SIG_ED25519)?,
        sig_mldsa65: require_bytes(entries, KEY_SIG_MLDSA65)?,
        sig_actor_ed25519: require_bytes(entries, KEY_SIG_ACTOR_ED25519)?,
        approver_actor_id: optional_bytes(entries, KEY_APPROVER_ACTOR_ID)?,
        sig_approver_ed25519: optional_bytes(entries, KEY_SIG_APPROVER_ED25519)?,
    };
    validate_raw_submission(&raw)
}

/// Decodes a deterministic CBOR `POST /v1/sync/ingest` request body into validated submissions.
pub fn decode_ingest_request(bytes: &[u8]) -> Result<Vec<InboxEventSubmission>, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(&root, &[KEY_SCHEMA, KEY_EVENTS])?;
    let event_maps = match lookup(entries, KEY_EVENTS) {
        Some(CborValue::MapList(rows)) => rows.as_slice(),
        Some(CborValue::TextList(items)) if items.is_empty() => &[],
        _ => return Err(ServerError::MalformedWirePayload),
    };
    ensure_batch_bounds(event_maps.len(), false)?;
    let mut out = Vec::with_capacity(event_maps.len());
    for row in event_maps {
        out.push(decode_event_entry(row.as_slice())?);
    }
    Ok(out)
}

/// Decodes a deterministic CBOR `POST /v1/sync/status` request body into packed 16-byte `event_id`s.
pub fn decode_status_request(bytes: &[u8]) -> Result<Vec<[u8; UUID_LEN]>, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(&root, &[KEY_SCHEMA, KEY_EVENT_IDS])?;
    let packed = require_bytes(entries, KEY_EVENT_IDS)?;
    let (chunks, remainder) = packed.as_chunks::<UUID_LEN>();
    if !remainder.is_empty() {
        return Err(ServerError::InvalidFieldLength {
            field: KEY_EVENT_IDS,
        });
    }
    ensure_batch_bounds(chunks.len(), true)?;
    Ok(chunks.to_vec())
}

/// Decodes a deterministic CBOR `POST /v1/sync/roster` request body (only `{ schema: 1 }`).
pub fn decode_roster_request(bytes: &[u8]) -> Result<(), ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    expect_root_map(&root, &[KEY_SCHEMA])?;
    Ok(())
}

fn pack_uuid_list(ids: &[[u8; UUID_LEN]]) -> Vec<u8> {
    let mut packed = Vec::with_capacity(ids.len().saturating_mul(UUID_LEN));
    for id in ids {
        packed.extend_from_slice(id);
    }
    packed
}

/// Encodes an `IngestOutcome` into deterministic CBOR bytes.
pub fn encode_ingest_response(outcome: &IngestOutcome) -> Result<Vec<u8>, ServerError> {
    let packed_ids = pack_uuid_list(&outcome.accepted_ids);
    let inserted = u64::try_from(outcome.newly_inserted_count)
        .map_err(|_| ServerError::InternalServerError)?;
    let server_now =
        u64::try_from(outcome.server_now_micros).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_ACCEPTED_EVENT_IDS, CborValue::Bytes(&packed_ids)),
        (KEY_NEWLY_INSERTED_COUNT, CborValue::Uint(inserted)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(server_now)),
    ]);
    encode(&root).map_err(|_| ServerError::InternalServerError)
}

fn status_row_entries<'a>(
    event_id: &'a [u8; UUID_LEN],
    status: ServerEventStatus,
) -> Vec<(&'a str, CborValue<'a>)> {
    match status {
        ServerEventStatus::Acked => vec![
            (KEY_EVENT_ID, CborValue::Bytes(event_id)),
            (KEY_STATUS, CborValue::Text(STATUS_TEXT_ACKED)),
        ],
        ServerEventStatus::Rejected(code) => vec![
            (KEY_EVENT_ID, CborValue::Bytes(event_id)),
            (KEY_STATUS, CborValue::Text(STATUS_TEXT_REJECTED)),
            (KEY_REJECT_CODE, CborValue::Text(code.name())),
        ],
        ServerEventStatus::Pending => vec![
            (KEY_EVENT_ID, CborValue::Bytes(event_id)),
            (KEY_STATUS, CborValue::Text(STATUS_TEXT_PENDING)),
        ],
        ServerEventStatus::Missing => vec![
            (KEY_EVENT_ID, CborValue::Bytes(event_id)),
            (KEY_STATUS, CborValue::Text(STATUS_TEXT_MISSING)),
        ],
    }
}

fn pack_dict_ids(dict_ids: &[u32]) -> Result<Vec<u8>, ServerError> {
    if dict_ids.len() > MAX_SUPPORTED_DICT_IDS {
        return Err(ServerError::InternalServerError);
    }
    let mut packed = Vec::with_capacity(dict_ids.len().saturating_mul(core::mem::size_of::<u32>()));
    for &id in dict_ids {
        if id == DICT_ID_RESERVED {
            return Err(ServerError::InternalServerError);
        }
        packed.extend_from_slice(&id.to_le_bytes());
    }
    Ok(packed)
}

/// Encodes a `SyncStatusReply` into deterministic CBOR bytes advertising active server dictionaries.
pub fn encode_status_response(reply: &SyncStatusReply) -> Result<Vec<u8>, ServerError> {
    encode_status_response_with_dicts(reply, &supported_dict_ids())
}

/// Encodes a `SyncStatusReply` with an explicit `supported_dict_ids` list (packed `u32_le`).
pub fn encode_status_response_with_dicts(
    reply: &SyncStatusReply,
    dict_ids: &[u32],
) -> Result<Vec<u8>, ServerError> {
    let packed_dicts = pack_dict_ids(dict_ids)?;
    let mut rows = Vec::with_capacity(reply.statuses.len());
    for entry in &reply.statuses {
        rows.push(status_row_entries(&entry.event_id, entry.status));
    }
    let server_now =
        u64::try_from(reply.server_now_micros).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let mut root_entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (
            KEY_DEVICE_HEAD_HASH,
            CborValue::Bytes(&reply.horizon.device_head_hash),
        ),
        (KEY_STATUSES, CborValue::MapList(rows)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(server_now)),
        (KEY_SUPPORTED_DICT_IDS, CborValue::Bytes(&packed_dicts)),
    ];
    if let Some(ts) = reply.horizon.last_accepted_occurred_at {
        let ts_u64 = u64::try_from(ts).map_err(|_| ServerError::InvalidDatabaseValue)?;
        root_entries.push((KEY_LAST_ACCEPTED_OCCURRED_AT, CborValue::Uint(ts_u64)));
    }
    encode(&CborValue::Map(root_entries)).map_err(|_| ServerError::InternalServerError)
}

/// Encodes a `ServerError` into deterministic CBOR bytes for HTTP error responses.
pub fn encode_error_response(error: &ServerError) -> Vec<u8> {
    let msg = error.to_string();
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_ERROR_CODE, CborValue::Text(error.error_code())),
        (KEY_MESSAGE, CborValue::Text(&msg)),
    ]);
    encode(&root).unwrap_or_default()
}
