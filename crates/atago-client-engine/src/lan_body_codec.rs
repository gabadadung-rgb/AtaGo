//! LAN frame body wrapping with the negotiated zstd dictionary (ADR-0164 K2-β4 B-2).
//!
//! Only `LanEnvelopeBatch` bodies of at least `LAN_COMPRESS_MIN_BODY_BYTES` are wrapped, and only
//! when a dictionary was negotiated in `lan_hello`. A wrapped body is an `AGZ\x01` frame from
//! `atago-zstd-frame`; any other body is plain canonical CBOR and passes through unchanged.
//! Canonical CBOR validation of the unwrapped body stays in `lan_transport::validate_frame`.

use core::fmt;

use atago_zstd_frame::{
    compress_zstd_dict_or_plain, decompress_zstd_dict_or_plain_bounded, DICT_ID_RESERVED,
    FRAME_MAGIC, ZSTD_DICTS,
};
use zeroize::Zeroize;

use crate::constants::{
    LAN_COMPRESS_MIN_BODY_BYTES, LAN_MAX_DECOMPRESSED_BODY_BYTES, LAN_ZSTD_LEVEL,
};
use crate::lan_transport::LanFrameKind;

/// Width of the little-endian dictionary id that follows the frame magic.
const DICT_ID_FIELD_LEN: usize = core::mem::size_of::<u32>();

/// Error raised when a LAN frame body cannot be wrapped or unwrapped.
///
/// The message never contains body bytes (CLAUDE.md §5.7, §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanBodyError {
    /// The body does not satisfy the compressed body contract.
    InvalidBody,
}

impl fmt::Display for LanBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBody => f.write_str("Isi bingkai LAN tidak sesuai kontrak."),
        }
    }
}

impl std::error::Error for LanBodyError {}

/// Returns the wire form of `plain`: an `AGZ\x01` frame when compression applies and is
/// strictly smaller, otherwise `plain` unchanged. A dictionary id that is reserved or not
/// registered fails closed.
pub fn wrap_body_for_wire(
    kind: &LanFrameKind,
    plain: &[u8],
    dict_id: Option<u32>,
) -> Result<Vec<u8>, LanBodyError> {
    let Some(id) = dict_id else {
        return Ok(plain.to_vec());
    };
    if !is_registered_dict_id(id) {
        return Err(LanBodyError::InvalidBody);
    }
    if !is_compressible_kind(kind) || plain.len() < LAN_COMPRESS_MIN_BODY_BYTES {
        return Ok(plain.to_vec());
    }
    let mut wrapped = compress_zstd_dict_or_plain(plain, Some(id), LAN_ZSTD_LEVEL)
        .map_err(|_| LanBodyError::InvalidBody)?;
    if wrapped.len() < plain.len() {
        return Ok(wrapped);
    }
    wrapped.zeroize();
    Ok(plain.to_vec())
}

/// Returns the plain body carried on the wire.
///
/// An `AGZ\x01` frame fails closed when no dictionary was negotiated, on any frame kind other
/// than `LanEnvelopeBatch`, when its header dictionary id differs from the negotiated one, and
/// on any header, length, or decompression fault. The declared length is bounded by
/// `LAN_MAX_DECOMPRESSED_BODY_BYTES` before allocation.
pub fn unwrap_body_from_wire(
    kind: &LanFrameKind,
    wire: &[u8],
    dict_id: Option<u32>,
) -> Result<Vec<u8>, LanBodyError> {
    if !wire.starts_with(&FRAME_MAGIC) {
        return Ok(wire.to_vec());
    }
    let negotiated = dict_id.ok_or(LanBodyError::InvalidBody)?;
    if !is_compressible_kind(kind) || header_dict_id(wire)? != negotiated {
        return Err(LanBodyError::InvalidBody);
    }
    decompress_zstd_dict_or_plain_bounded(wire, LAN_MAX_DECOMPRESSED_BODY_BYTES)
        .map_err(|_| LanBodyError::InvalidBody)
}

fn is_compressible_kind(kind: &LanFrameKind) -> bool {
    matches!(kind, LanFrameKind::LanEnvelopeBatch)
}

fn is_registered_dict_id(dict_id: u32) -> bool {
    dict_id != DICT_ID_RESERVED && ZSTD_DICTS.iter().any(|dict| dict.id == dict_id)
}

fn header_dict_id(wire: &[u8]) -> Result<u32, LanBodyError> {
    let (dict_raw, _) = wire
        .get(FRAME_MAGIC.len()..)
        .and_then(|rest| rest.split_first_chunk::<DICT_ID_FIELD_LEN>())
        .ok_or(LanBodyError::InvalidBody)?;
    Ok(u32::from_le_bytes(*dict_raw))
}
