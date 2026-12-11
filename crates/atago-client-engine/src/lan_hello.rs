//! Typed body of the LAN `lan_hello` frame: advertised zstd dictionary ids (`ADR-0164` §13).
//!
//! The legacy body is the empty deterministic CBOR map `{}` and means "no dictionary support".
//! Newer builds add the single key `supported_dict_ids`, a byte string of packed `u32_le` ids.
//! Old peers only require a hello body to be canonical CBOR, so the extra key does not break them.
//! The decoder re-encodes the parsed value and requires byte equality (fail-closed), like the
//! other LAN frame bodies.

use crate::constants::MAX_PEER_DICT_IDS;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_zstd_frame::DICT_ID_RESERVED;
use std::fmt;

const KEY_SUPPORTED_DICT_IDS: &str = "supported_dict_ids";
const DICT_ID_WIRE_BYTES: usize = core::mem::size_of::<u32>();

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
    if dict_ids.len() > MAX_PEER_DICT_IDS || dict_ids.contains(&DICT_ID_RESERVED) {
        return Err(LanHelloError::InvalidBody);
    }
    if dict_ids.is_empty() {
        return encode(&CborValue::Map(Vec::new())).map_err(|_| LanHelloError::InvalidBody);
    }
    let packed: Vec<u8> = dict_ids.iter().flat_map(|id| id.to_le_bytes()).collect();
    encode(&CborValue::Map(vec![(
        KEY_SUPPORTED_DICT_IDS,
        CborValue::Bytes(packed.as_slice()),
    )]))
    .map_err(|_| LanHelloError::InvalidBody)
}

/// Parses the peer's hello body into its advertised dictionary ids (empty = legacy peer).
pub fn decode_hello_body(bytes: &[u8]) -> Result<Vec<u32>, LanHelloError> {
    let value = decode_deterministic(bytes).map_err(|_| LanHelloError::InvalidBody)?;
    let canonical = encode(&value).map_err(|_| LanHelloError::InvalidBody)?;
    if canonical != bytes {
        return Err(LanHelloError::InvalidBody);
    }
    let CborValue::Map(entries) = value else {
        return Err(LanHelloError::InvalidBody);
    };
    match entries.as_slice() {
        [] => Ok(Vec::new()),
        [(key, CborValue::Bytes(raw))] if *key == KEY_SUPPORTED_DICT_IDS => unpack_dict_ids(raw),
        _ => Err(LanHelloError::InvalidBody),
    }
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
