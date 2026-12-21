//! Fixed-size bucket framing: `u16 BE len || canonical CBOR || 0x00*` (`U-03`, `K-3`).

use super::consts::{FRAME_LEN_PREFIX, MAX_FRAME_BYTES, PII_BUCKET_SIZES};
use super::reject::PiiRejectCode;

fn minimal_bucket(needed: usize) -> Option<usize> {
    PII_BUCKET_SIZES
        .iter()
        .copied()
        .find(|size| *size >= needed)
}

/// Frames canonical CBOR into the smallest bucket that holds `2 + len` bytes.
pub fn frame_envelope(cbor: &[u8]) -> Result<Vec<u8>, PiiRejectCode> {
    if cbor.is_empty() {
        return Err(PiiRejectCode::MalformedEnvelope);
    }
    let needed = cbor.len().saturating_add(FRAME_LEN_PREFIX);
    let bucket = minimal_bucket(needed).ok_or(PiiRejectCode::PayloadTooLarge)?;
    let len = u16::try_from(cbor.len()).map_err(|_| PiiRejectCode::PayloadTooLarge)?;
    let mut out = Vec::with_capacity(bucket);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(cbor);
    out.resize(bucket, 0x00);
    Ok(out)
}

fn read_len(frame: &[u8]) -> Result<usize, PiiRejectCode> {
    let head = frame
        .get(..FRAME_LEN_PREFIX)
        .and_then(|raw| <[u8; FRAME_LEN_PREFIX]>::try_from(raw).ok())
        .ok_or(PiiRejectCode::InvalidPadding)?;
    Ok(usize::from(u16::from_be_bytes(head)))
}

/// Fail-closed parse: exact bucket size, minimal bucket, zero-only padding.
pub fn unframe_envelope(frame: &[u8]) -> Result<&[u8], PiiRejectCode> {
    if frame.len() > MAX_FRAME_BYTES {
        return Err(PiiRejectCode::PayloadTooLarge);
    }
    if !PII_BUCKET_SIZES.contains(&frame.len()) {
        return Err(PiiRejectCode::InvalidPadding);
    }
    let len = read_len(frame)?;
    let end = len.saturating_add(FRAME_LEN_PREFIX);
    if len == 0 || end > frame.len() || minimal_bucket(end) != Some(frame.len()) {
        return Err(PiiRejectCode::InvalidPadding);
    }
    let cbor = frame
        .get(FRAME_LEN_PREFIX..end)
        .ok_or(PiiRejectCode::InvalidPadding)?;
    let padding = frame.get(end..).ok_or(PiiRejectCode::InvalidPadding)?;
    if padding.iter().any(|byte| *byte != 0x00) {
        return Err(PiiRejectCode::InvalidPadding);
    }
    Ok(cbor)
}
