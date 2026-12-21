//! Deterministic CBOR wire codec for `POST /v1/pii/sync` and `POST /v1/b/pii/erase` (`H5-zeta`).
//!
//! All request/response types carrying frames, envelopes, or tombstones implement a manual,
//! redacted `Debug` so raw PII and envelope hex never reach logs.

use std::fmt;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, HASH_LEN, UUID_LEN};
use atago_core::pii_envelope::{PiiRejectCode, PiiServerKey, ServerKeyState};

use crate::api_error::ServerError;
use crate::pii_store_db::OfflineDevice;

/// Maximum upload frames accepted in a single `POST /v1/pii/sync` request.
pub const MAX_PII_UPLOAD_FRAMES: usize = 64;
/// Minimum pull page limit.
pub const MIN_PII_PULL_LIMIT: u32 = 1;
/// Maximum pull page limit.
pub const MAX_PII_PULL_LIMIT: u32 = 64;
/// Maximum raw CBOR body size accepted by `POST /v1/pii/sync`.
pub const MAX_PII_SYNC_BODY_BYTES: usize = 512 * 1024;
/// Maximum raw CBOR body size accepted by `POST /v1/b/pii/erase`.
pub const MAX_PII_ERASE_BODY_BYTES: usize = 8 * 1024;

const KEY_UPLOAD_FRAMES: &str = "upload_frames";
const KEY_AFTER_SEQ: &str = "after_seq";
const KEY_LIMIT: &str = "limit";
const KEY_UPLOAD_ONLY: &str = "upload_only";
const KEY_ERASE_FRAME: &str = "erase_envelope_frame";
const KEY_CONFIRM_OFFLINE: &str = "confirm_offline_devices";

/// Decoded `POST /v1/pii/sync` request.
pub struct PiiSyncRequest {
    pub upload_frames: Vec<Vec<u8>>,
    pub after_seq: i64,
    pub limit: u32,
    pub upload_only: bool,
}

impl fmt::Debug for PiiSyncRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiSyncRequest")
            .field("upload_count", &self.upload_frames.len())
            .field("after_seq", &self.after_seq)
            .field("limit", &self.limit)
            .field("upload_only", &self.upload_only)
            .finish()
    }
}

/// Decoded `POST /v1/b/pii/erase` request.
pub struct PiiEraseRequest {
    pub erase_envelope_frame: Vec<u8>,
    pub confirm_offline_devices: bool,
}

impl fmt::Debug for PiiEraseRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiEraseRequest")
            .field("frame_len", &self.erase_envelope_frame.len())
            .field("confirm_offline_devices", &self.confirm_offline_devices)
            .finish()
    }
}

/// Per-item upload outcome returned in `POST /v1/pii/sync`.
pub struct PiiUploadResult {
    pub envelope_hash: Option<[u8; HASH_LEN]>,
    pub outcome: &'static str,
    pub reject_code: Option<PiiRejectCode>,
    pub sync_seq: Option<i64>,
}

impl fmt::Debug for PiiUploadResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiUploadResult")
            .field("outcome", &self.outcome)
            .field("reject_code", &self.reject_code)
            .field("sync_seq", &self.sync_seq)
            .finish_non_exhaustive()
    }
}

/// Pull record returned in `POST /v1/pii/sync`.
pub enum PiiPullItem {
    Active {
        sync_seq: i64,
        party_ref: [u8; UUID_LEN],
        envelope_frame: Vec<u8>,
    },
    Tombstone {
        sync_seq: i64,
        party_ref: [u8; UUID_LEN],
        erased_at_us: i64,
        tombstone: Vec<u8>,
    },
}

impl fmt::Debug for PiiPullItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active {
                sync_seq,
                envelope_frame,
                ..
            } => f
                .debug_struct("PiiPullItem::Active")
                .field("sync_seq", sync_seq)
                .field("frame_len", &envelope_frame.len())
                .finish_non_exhaustive(),
            Self::Tombstone {
                sync_seq,
                tombstone,
                ..
            } => f
                .debug_struct("PiiPullItem::Tombstone")
                .field("sync_seq", sync_seq)
                .field("tombstone_len", &tombstone.len())
                .finish_non_exhaustive(),
        }
    }
}

/// Response body of `POST /v1/pii/sync`.
pub struct PiiSyncResponse {
    pub uploads: Vec<PiiUploadResult>,
    pub items: Vec<PiiPullItem>,
    pub next_seq: i64,
    pub has_more: bool,
    pub server_verify_keys: Vec<PiiServerKey>,
}

impl fmt::Debug for PiiSyncResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiSyncResponse")
            .field("uploads", &self.uploads.len())
            .field("items", &self.items.len())
            .field("next_seq", &self.next_seq)
            .field("has_more", &self.has_more)
            .field("server_keys", &self.server_verify_keys.len())
            .finish()
    }
}

/// Success response body of `POST /v1/b/pii/erase`.
pub struct PiiEraseResponse {
    pub outcome: &'static str,
    pub sync_seq: i64,
    pub erased_at_us: i64,
    pub tombstone: Vec<u8>,
    pub server_verify_keys: Vec<PiiServerKey>,
}

impl fmt::Debug for PiiEraseResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiEraseResponse")
            .field("outcome", &self.outcome)
            .field("sync_seq", &self.sync_seq)
            .field("tombstone_len", &self.tombstone.len())
            .field("server_keys", &self.server_verify_keys.len())
            .finish_non_exhaustive()
    }
}

/// Decodes a deterministic CBOR `POST /v1/pii/sync` request, rejecting unknown keys.
pub fn decode_pii_sync_request(bytes: &[u8]) -> Result<PiiSyncRequest, ServerError> {
    if bytes.is_empty() || bytes.len() > MAX_PII_SYNC_BODY_BYTES {
        return Err(ServerError::MalformedWirePayload);
    }
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let CborValue::Map(entries) = root else {
        return Err(ServerError::MalformedWirePayload);
    };
    ensure_exact_keys(
        &entries,
        &[KEY_UPLOAD_FRAMES, KEY_AFTER_SEQ, KEY_LIMIT, KEY_UPLOAD_ONLY],
    )?;
    let upload_frames = read_bytes_list(&entries, KEY_UPLOAD_FRAMES, MAX_PII_UPLOAD_FRAMES)?;
    let after_seq = read_nonneg_i64(&entries, KEY_AFTER_SEQ)?;
    let limit = read_limit_u32(&entries, KEY_LIMIT)?;
    let upload_only = read_bool_uint(&entries, KEY_UPLOAD_ONLY)?;
    Ok(PiiSyncRequest {
        upload_frames,
        after_seq,
        limit,
        upload_only,
    })
}

/// Decodes a deterministic CBOR `POST /v1/b/pii/erase` request, rejecting unknown keys.
pub fn decode_pii_erase_request(bytes: &[u8]) -> Result<PiiEraseRequest, ServerError> {
    if bytes.is_empty() || bytes.len() > MAX_PII_ERASE_BODY_BYTES {
        return Err(ServerError::MalformedWirePayload);
    }
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let CborValue::Map(entries) = root else {
        return Err(ServerError::MalformedWirePayload);
    };
    ensure_exact_keys(&entries, &[KEY_ERASE_FRAME, KEY_CONFIRM_OFFLINE])?;
    let frame = match find_entry(&entries, KEY_ERASE_FRAME) {
        Some(CborValue::Bytes(raw)) => raw.to_vec(),
        _ => return Err(ServerError::MalformedWirePayload),
    };
    let confirm_offline_devices = read_bool_uint(&entries, KEY_CONFIRM_OFFLINE)?;
    Ok(PiiEraseRequest {
        erase_envelope_frame: frame,
        confirm_offline_devices,
    })
}

/// Encodes `PiiSyncResponse` into canonical deterministic CBOR.
pub fn encode_pii_sync_response(resp: &PiiSyncResponse) -> Result<Vec<u8>, ServerError> {
    let uploads: Vec<Vec<(&str, CborValue<'_>)>> = resp.uploads.iter().map(upload_map).collect();
    let items: Vec<Vec<(&str, CborValue<'_>)>> = resp.items.iter().map(pull_item_map).collect();
    let keys: Vec<Vec<(&str, CborValue<'_>)>> =
        resp.server_verify_keys.iter().map(server_key_map).collect();
    let next_seq = u64::try_from(resp.next_seq).map_err(|_| ServerError::InternalServerError)?;
    let map = vec![
        ("uploads", CborValue::MapList(uploads)),
        ("items", CborValue::MapList(items)),
        ("next_seq", CborValue::Uint(next_seq)),
        ("has_more", CborValue::Uint(u64::from(resp.has_more))),
        ("server_verify_keys", CborValue::MapList(keys)),
    ];
    encode(&CborValue::Map(map)).map_err(|_| ServerError::InternalServerError)
}

/// Encodes `PiiEraseResponse` into canonical deterministic CBOR.
pub fn encode_pii_erase_response(resp: &PiiEraseResponse) -> Result<Vec<u8>, ServerError> {
    let keys: Vec<Vec<(&str, CborValue<'_>)>> =
        resp.server_verify_keys.iter().map(server_key_map).collect();
    let sync_seq = u64::try_from(resp.sync_seq).map_err(|_| ServerError::InternalServerError)?;
    let erased_at =
        u64::try_from(resp.erased_at_us).map_err(|_| ServerError::InternalServerError)?;
    let map = vec![
        ("outcome", CborValue::Text(resp.outcome)),
        ("sync_seq", CborValue::Uint(sync_seq)),
        ("erased_at_us", CborValue::Uint(erased_at)),
        ("tombstone", CborValue::Bytes(&resp.tombstone)),
        ("server_verify_keys", CborValue::MapList(keys)),
    ];
    encode(&CborValue::Map(map)).map_err(|_| ServerError::InternalServerError)
}

/// Encodes `OFFLINE_DEVICES_CONFIRM_REQUIRED` response listing offline devices.
pub fn encode_offline_devices_warning(devices: &[OfflineDevice]) -> Result<Vec<u8>, ServerError> {
    let rows: Vec<Vec<(&str, CborValue<'_>)>> = devices
        .iter()
        .map(|d| {
            let last_seen = u64::try_from(d.last_seen_at_us).unwrap_or(0);
            vec![
                ("device_id", CborValue::Bytes(&d.device_id)),
                ("last_seen_at_us", CborValue::Uint(last_seen)),
            ]
        })
        .collect();
    let map = vec![
        ("code", CborValue::Text("OFFLINE_DEVICES_CONFIRM_REQUIRED")),
        ("offline_devices", CborValue::MapList(rows)),
    ];
    encode(&CborValue::Map(map)).map_err(|_| ServerError::InternalServerError)
}

fn upload_map(u: &PiiUploadResult) -> Vec<(&'static str, CborValue<'_>)> {
    let mut m = vec![("outcome", CborValue::Text(u.outcome))];
    if let Some(hash) = u.envelope_hash.as_ref() {
        m.push(("envelope_hash", CborValue::Bytes(hash)));
    }
    if let Some(code) = u.reject_code {
        m.push(("reject_code", CborValue::Text(code.as_str())));
    }
    if let Some(seq) = u.sync_seq.and_then(|s| u64::try_from(s).ok()) {
        m.push(("sync_seq", CborValue::Uint(seq)));
    }
    m
}

fn pull_item_map(item: &PiiPullItem) -> Vec<(&'static str, CborValue<'_>)> {
    match item {
        PiiPullItem::Active {
            sync_seq,
            party_ref,
            envelope_frame,
        } => vec![
            ("kind", CborValue::Text("ACTIVE")),
            (
                "sync_seq",
                CborValue::Uint(u64::try_from(*sync_seq).unwrap_or(0)),
            ),
            ("party_ref", CborValue::Bytes(party_ref)),
            ("envelope_frame", CborValue::Bytes(envelope_frame)),
        ],
        PiiPullItem::Tombstone {
            sync_seq,
            party_ref,
            erased_at_us,
            tombstone,
        } => vec![
            ("kind", CborValue::Text("TOMBSTONE")),
            (
                "sync_seq",
                CborValue::Uint(u64::try_from(*sync_seq).unwrap_or(0)),
            ),
            ("party_ref", CborValue::Bytes(party_ref)),
            (
                "erased_at_us",
                CborValue::Uint(u64::try_from(*erased_at_us).unwrap_or(0)),
            ),
            ("tombstone", CborValue::Bytes(tombstone)),
        ],
    }
}

fn server_key_map(k: &PiiServerKey) -> Vec<(&'static str, CborValue<'_>)> {
    let state = match k.state {
        ServerKeyState::Active => "ACTIVE",
        ServerKeyState::VerifyOnly => "VERIFY_ONLY",
    };
    let pub_key: &[u8; ED25519_PUBKEY_LEN] = &k.ed25519_pub;
    vec![
        ("key_id", CborValue::Bytes(&k.key_id)),
        ("ed25519_pub", CborValue::Bytes(pub_key)),
        ("state", CborValue::Text(state)),
    ]
}

fn ensure_exact_keys(
    entries: &[(&str, CborValue<'_>)],
    allowed: &[&str],
) -> Result<(), ServerError> {
    if entries.len() != allowed.len() {
        return Err(ServerError::MalformedWirePayload);
    }
    for (key, _) in entries {
        if !allowed.contains(key) {
            return Err(ServerError::MalformedWirePayload);
        }
    }
    Ok(())
}

fn find_entry<'a, 'b>(
    entries: &'b [(&str, CborValue<'a>)],
    name: &str,
) -> Option<&'b CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == name).map(|(_, v)| v)
}

fn read_bytes_list(
    entries: &[(&str, CborValue<'_>)],
    name: &str,
    max_len: usize,
) -> Result<Vec<Vec<u8>>, ServerError> {
    let items = match find_entry(entries, name) {
        Some(CborValue::MapList(items)) => items.as_slice(),
        Some(CborValue::TextList(empty)) if empty.is_empty() => return Ok(Vec::new()),
        _ => return Err(ServerError::MalformedWirePayload),
    };
    if items.len() > max_len {
        return Err(ServerError::MalformedWirePayload);
    }
    items
        .iter()
        .map(|m| {
            ensure_exact_keys(m, &["frame"])?;
            match find_entry(m, "frame") {
                Some(CborValue::Bytes(raw)) => Ok(raw.to_vec()),
                _ => Err(ServerError::MalformedWirePayload),
            }
        })
        .collect()
}

fn read_nonneg_i64(entries: &[(&str, CborValue<'_>)], name: &str) -> Result<i64, ServerError> {
    match find_entry(entries, name) {
        Some(CborValue::Uint(v)) => {
            i64::try_from(*v).map_err(|_| ServerError::MalformedWirePayload)
        }
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn read_limit_u32(entries: &[(&str, CborValue<'_>)], name: &str) -> Result<u32, ServerError> {
    let Some(CborValue::Uint(v)) = find_entry(entries, name) else {
        return Err(ServerError::MalformedWirePayload);
    };
    let limit = u32::try_from(*v).map_err(|_| ServerError::MalformedWirePayload)?;
    if !(MIN_PII_PULL_LIMIT..=MAX_PII_PULL_LIMIT).contains(&limit) {
        return Err(ServerError::MalformedWirePayload);
    }
    Ok(limit)
}

fn read_bool_uint(entries: &[(&str, CborValue<'_>)], name: &str) -> Result<bool, ServerError> {
    match find_entry(entries, name) {
        Some(CborValue::Uint(0)) => Ok(false),
        Some(CborValue::Uint(1)) => Ok(true),
        _ => Err(ServerError::MalformedWirePayload),
    }
}
