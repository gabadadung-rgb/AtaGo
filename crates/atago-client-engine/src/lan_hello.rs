//! Typed body of the LAN `lan_hello` frame: advertised zstd dictionary ids (`ADR-0164` §13)
//! and optional PII side-channel sync version (`RFC party-pii-sidechannel-v1` Addendum `H5-beta`
//! `N-01`).
//!
//! Accepted canonical CBOR map shapes:
//! - `{}` (legacy peer, no dictionaries, no PII sync)
//! - `{supported_dict_ids}`
//! - `{pii_sync_v}`
//! - `{pii_sync_v, supported_dict_ids}`
//!
//! The decoder re-encodes the parsed value and requires byte equality (fail-closed), like the
//! other LAN frame bodies.

use crate::constants::MAX_PEER_DICT_IDS;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_zstd_frame::DICT_ID_RESERVED;
use std::fmt;

const KEY_SUPPORTED_DICT_IDS: &str = "supported_dict_ids";
const KEY_PII_SYNC_V: &str = "pii_sync_v";
const DICT_ID_WIRE_BYTES: usize = core::mem::size_of::<u32>();

/// Current supported LAN PII sync protocol version (`H5-eta1`).
pub const LAN_PII_SYNC_V1: u32 = 1;

/// Parsed canonical `lan_hello` payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LanHelloPayload {
    pub dict_ids: Vec<u32>,
    pub pii_sync_v: Option<u32>,
}

/// Content-free failure of the hello body codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanHelloError {
    InvalidBody,
}

impl fmt::Display for LanHelloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Isi sapaan sinkronisasi LAN tidak sesuai kontrak.")
    }
}

impl std::error::Error for LanHelloError {}

/// Builds the hello body. An empty list yields the legacy empty map.
pub fn encode_hello_body(dict_ids: &[u32]) -> Result<Vec<u8>, LanHelloError> {
    encode_hello_payload(&LanHelloPayload {
        dict_ids: dict_ids.to_vec(),
        pii_sync_v: None,
    })
}

/// Builds the extended canonical `lan_hello` body with optional `pii_sync_v`.
pub fn encode_hello_payload(payload: &LanHelloPayload) -> Result<Vec<u8>, LanHelloError> {
    if payload.dict_ids.len() > MAX_PEER_DICT_IDS || payload.dict_ids.contains(&DICT_ID_RESERVED) {
        return Err(LanHelloError::InvalidBody);
    }
    if payload.pii_sync_v == Some(0) {
        return Err(LanHelloError::InvalidBody);
    }
    let packed: Vec<u8> = payload
        .dict_ids
        .iter()
        .flat_map(|id| id.to_le_bytes())
        .collect();
    let mut fields = Vec::new();
    if let Some(version) = payload.pii_sync_v {
        fields.push((KEY_PII_SYNC_V, CborValue::Uint(u64::from(version))));
    }
    if !packed.is_empty() {
        fields.push((KEY_SUPPORTED_DICT_IDS, CborValue::Bytes(packed.as_slice())));
    }
    encode(&CborValue::Map(fields)).map_err(|_| LanHelloError::InvalidBody)
}

/// Parses the peer's hello body into its advertised dictionary ids (empty = legacy peer).
/// Accepts canonical combinations of `{supported_dict_ids?, pii_sync_v?}` (`N-01`).
pub fn decode_hello_body(bytes: &[u8]) -> Result<Vec<u32>, LanHelloError> {
    decode_hello_payload(bytes).map(|payload| payload.dict_ids)
}

/// Parses the peer's canonical `lan_hello` body into [`LanHelloPayload`].
pub fn decode_hello_payload(bytes: &[u8]) -> Result<LanHelloPayload, LanHelloError> {
    let value = decode_deterministic(bytes).map_err(|_| LanHelloError::InvalidBody)?;
    let canonical = encode(&value).map_err(|_| LanHelloError::InvalidBody)?;
    if canonical != bytes {
        return Err(LanHelloError::InvalidBody);
    }
    let CborValue::Map(entries) = value else {
        return Err(LanHelloError::InvalidBody);
    };
    match entries.as_slice() {
        [] => Ok(LanHelloPayload::default()),
        [(k, CborValue::Bytes(raw))] if *k == KEY_SUPPORTED_DICT_IDS => Ok(LanHelloPayload {
            dict_ids: unpack_dict_ids(raw)?,
            pii_sync_v: None,
        }),
        [(k, CborValue::Uint(v))] if *k == KEY_PII_SYNC_V => Ok(LanHelloPayload {
            dict_ids: Vec::new(),
            pii_sync_v: Some(parse_pii_sync_v(*v)?),
        }),
        [(k1, CborValue::Uint(v)), (k2, CborValue::Bytes(raw))]
            if *k1 == KEY_PII_SYNC_V && *k2 == KEY_SUPPORTED_DICT_IDS =>
        {
            Ok(LanHelloPayload {
                dict_ids: unpack_dict_ids(raw)?,
                pii_sync_v: Some(parse_pii_sync_v(*v)?),
            })
        }
        _ => Err(LanHelloError::InvalidBody),
    }
}

fn parse_pii_sync_v(raw: u64) -> Result<u32, LanHelloError> {
    let version = u32::try_from(raw).map_err(|_| LanHelloError::InvalidBody)?;
    if version == 0 {
        return Err(LanHelloError::InvalidBody);
    }
    Ok(version)
}

fn unpack_dict_ids(raw: &[u8]) -> Result<Vec<u32>, LanHelloError> {
    let max_bytes = MAX_PEER_DICT_IDS.saturating_mul(DICT_ID_WIRE_BYTES);
    if raw.is_empty() || raw.len() > max_bytes {
        return Err(LanHelloError::InvalidBody);
    }
    let (chunks, remainder) = raw.as_chunks::<DICT_ID_WIRE_BYTES>();
    if !remainder.is_empty() {
        return Err(LanHelloError::InvalidBody);
    }
    let mut ids = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let id = u32::from_le_bytes(*chunk);
        if id == DICT_ID_RESERVED {
            return Err(LanHelloError::InvalidBody);
        }
        ids.push(id);
    }
    Ok(ids)
}
