//! Dictionary frame encoder and bounded decoder (SAD v0.5.0 §6.1, §7.1; ADR-0164 K2-β).

use crate::dicts::dict_bytes;
use crate::error::FrameError;
use crate::header::{is_dict_frame, read_header, write_header, FrameHeader};
use crate::FRAME_HEADER_LEN;

/// Hard upper bound for any frame, independent of caller limits (= MAX_SNAPSHOT_BLOB_BYTES).
pub const FRAME_ABSOLUTE_MAX_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Compresses `raw`.
///
/// `dict_id = None` yields a plain zstd frame without header. `Some(id)` yields
/// `AGZ\x01 || dict_id u32_le || uncompressed_len u32_le || zstd frame` using the
/// registered dictionary.
pub fn compress_zstd_dict_or_plain(
    raw: &[u8],
    dict_id: Option<u32>,
    level: i32,
) -> Result<Vec<u8>, FrameError> {
    if raw.len() > FRAME_ABSOLUTE_MAX_UNCOMPRESSED_BYTES {
        return Err(FrameError::LengthExceedsLimit);
    }
    let Some(id) = dict_id else {
        return zstd::bulk::compress(raw, level).map_err(|_| FrameError::Compress);
    };
    let dictionary = dict_bytes(id)?;
    let uncompressed_len = u32::try_from(raw.len()).map_err(|_| FrameError::LengthExceedsLimit)?;
    let body = zstd::bulk::Compressor::with_dictionary(level, dictionary)
        .and_then(|mut compressor| compressor.compress(raw))
        .map_err(|_| FrameError::Compress)?;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN.saturating_add(body.len()));
    write_header(
        &mut out,
        FrameHeader {
            dict_id: id,
            uncompressed_len,
        },
    );
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decompresses a dictionary frame (`AGZ\x01`) or a plain zstd frame.
///
/// The effective limit is `min(max_uncompressed, FRAME_ABSOLUTE_MAX_UNCOMPRESSED_BYTES)`.
/// The declared length is checked before any allocation. Callers bound the
/// compressed input size.
pub fn decompress_zstd_dict_or_plain_bounded(
    input: &[u8],
    max_uncompressed: usize,
) -> Result<Vec<u8>, FrameError> {
    let limit = max_uncompressed.min(FRAME_ABSOLUTE_MAX_UNCOMPRESSED_BYTES);
    if !is_dict_frame(input) {
        return zstd::bulk::decompress(input, limit).map_err(|_| FrameError::Decompress);
    }
    let (header, body) = read_header(input)?;
    let declared =
        usize::try_from(header.uncompressed_len).map_err(|_| FrameError::LengthExceedsLimit)?;
    if declared > limit {
        return Err(FrameError::LengthExceedsLimit);
    }
    let dictionary = dict_bytes(header.dict_id)?;
    let out = zstd::bulk::Decompressor::with_dictionary(dictionary)
        .and_then(|mut decompressor| decompressor.decompress(body, declared))
        .map_err(|_| FrameError::Decompress)?;
    if out.len() != declared {
        return Err(FrameError::LengthMismatch);
    }
    Ok(out)
}
