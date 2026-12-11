//! Bounded streaming `zstd` and dictionary-frame decompression against bombs (SAD 3, 7.1; ADR-0113, ADR-0164).

use std::io::{Cursor, Read};

use atago_zstd_frame::{
    compress_zstd_dict_or_plain, decompress_zstd_dict_or_plain_bounded, FrameError, FRAME_MAGIC,
};

use crate::api_error::ServerError;

/// Maximum compressed Jalur A HTTP request body size (2 MiB, ADR-0113).
pub const MAX_ZSTD_COMPRESSED_BYTES: usize = 2 * 1024 * 1024;

/// Maximum decompressed Jalur A payload size (4 MiB, ADR-0113).
pub const MAX_ZSTD_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024;

/// Default compression level for Jalur A client helpers and tests.
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

const ZSTD_READ_CHUNK_BYTES: usize = 16 * 1024;

/// Decompresses an `AGZ\x01` dictionary frame or plain `zstd` frame with strict byte caps.
pub fn decompress_zstd_bounded(
    compressed: &[u8],
    max_compressed_bytes: usize,
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, ServerError> {
    if compressed.is_empty() {
        return Err(ServerError::InvalidCompression);
    }
    if compressed.len() > max_compressed_bytes {
        return Err(ServerError::CompressedPayloadTooLarge {
            actual: compressed.len(),
            max: max_compressed_bytes,
        });
    }
    if compressed.starts_with(&FRAME_MAGIC) {
        decompress_dict_frame_bounded(compressed, max_decompressed_bytes)
    } else {
        decompress_plain_zstd_bounded(compressed, max_decompressed_bytes)
    }
}

fn decompress_dict_frame_bounded(
    compressed: &[u8],
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, ServerError> {
    let out = decompress_zstd_dict_or_plain_bounded(compressed, max_decompressed_bytes).map_err(
        |err| match err {
            FrameError::LengthExceedsLimit => ServerError::DecompressedPayloadTooLarge {
                max: max_decompressed_bytes,
            },
            FrameError::Truncated
            | FrameError::BadMagic
            | FrameError::ReservedDictId
            | FrameError::UnknownDict(_)
            | FrameError::LengthMismatch
            | FrameError::Compress
            | FrameError::Decompress => ServerError::InvalidCompression,
        },
    )?;
    if out.is_empty() {
        return Err(ServerError::InvalidCompression);
    }
    Ok(out)
}

fn decompress_plain_zstd_bounded(
    compressed: &[u8],
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, ServerError> {
    let mut decoder = zstd::stream::read::Decoder::new(Cursor::new(compressed))
        .map_err(|_| ServerError::InvalidCompression)?;
    let initial_cap = compressed.len().min(max_decompressed_bytes);
    let mut out = Vec::with_capacity(initial_cap);
    let mut chunk = [0u8; ZSTD_READ_CHUNK_BYTES];

    loop {
        let read_len = decoder
            .read(&mut chunk)
            .map_err(|_| ServerError::InvalidCompression)?;
        if read_len == 0 {
            break;
        }
        let next_len = out.len().saturating_add(read_len);
        if next_len > max_decompressed_bytes {
            return Err(ServerError::DecompressedPayloadTooLarge {
                max: max_decompressed_bytes,
            });
        }
        let slice = chunk
            .get(..read_len)
            .ok_or(ServerError::InvalidCompression)?;
        out.extend_from_slice(slice);
    }

    if out.is_empty() {
        return Err(ServerError::InvalidCompression);
    }
    Ok(out)
}

/// Compresses raw bytes into a single plain `zstd` frame.
pub fn compress_zstd(raw: &[u8], level: i32) -> Result<Vec<u8>, ServerError> {
    zstd::bulk::compress(raw, level).map_err(|_| ServerError::InvalidCompression)
}

/// Compresses raw bytes into an `AGZ\x01` dictionary frame or plain `zstd` frame.
pub fn compress_zstd_with_dict(
    raw: &[u8],
    dict_id: Option<u32>,
    level: i32,
) -> Result<Vec<u8>, ServerError> {
    compress_zstd_dict_or_plain(raw, dict_id, level).map_err(|_| ServerError::InvalidCompression)
}
