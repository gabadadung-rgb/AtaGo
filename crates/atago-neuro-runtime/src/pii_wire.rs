//! Deterministic little-endian wire codec and domain-separated BLAKE3 digests for
//! `ConfirmedCloudVlmPayload` (ADR-0173).

use zeroize::Zeroizing;

use crate::constants::{
    CONFIRMED_VLM_WIRE_MAGIC, CONFIRMED_VLM_WIRE_VERSION, MAX_REDACT_CROPS, MAX_REDACT_FIELD_BYTES,
    MAX_REDACT_ROWS, MAX_SINGLE_CROP_BYTES, MAX_TOTAL_CROP_BYTES,
};
use crate::error::NeuroRuntimeError;
use crate::pii_redactor::{BoundedRedactedCrop, RedactedLinePayload};
use crate::sensor::NormalizedBox;

const REQUEST_HASH_DOMAIN: &[u8] = b"ATAGO_NEURO_VLM_ALLOWLIST_REQ_V1:";
const PREVIEW_DIGEST_DOMAIN: &[u8] = b"ATAGO_NEURO_VLM_PREVIEW_V1:";

pub(crate) struct DecodedConfirmedWire {
    pub(crate) lines: Vec<RedactedLinePayload>,
    pub(crate) crops: Vec<BoundedRedactedCrop>,
    pub(crate) redaction_count: u32,
    pub(crate) request_blake3: [u8; 32],
    pub(crate) preview_digest: [u8; 32],
}

pub(crate) fn validate_clean_field(text: &str) -> Result<(), NeuroRuntimeError> {
    if text.len() > MAX_REDACT_FIELD_BYTES {
        return Err(NeuroRuntimeError::TokenTextTooLong);
    }
    if text.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(NeuroRuntimeError::InvalidTranscriptControlChar);
    }
    Ok(())
}

pub(crate) fn compute_request_blake3(
    lines: &[RedactedLinePayload],
    crops: &[BoundedRedactedCrop],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(REQUEST_HASH_DOMAIN);
    h.update(&(lines.len() as u64).to_le_bytes());
    for line in lines {
        h.update(&line.row_index.to_le_bytes());
        for field in [
            line.item_text.as_bytes(),
            line.qty_text.as_bytes(),
            line.uom_text.as_bytes(),
            line.price_text.as_bytes(),
        ] {
            h.update(&(field.len() as u32).to_le_bytes());
            h.update(field);
        }
    }
    h.update(&(crops.len() as u64).to_le_bytes());
    for crop in crops {
        h.update(&crop.hole_id.to_le_bytes());
        h.update(&crop.bbox.x().to_le_bytes());
        h.update(&crop.bbox.y().to_le_bytes());
        h.update(&crop.bbox.w().to_le_bytes());
        h.update(&crop.bbox.h().to_le_bytes());
        h.update(&(crop.luma_bytes.len() as u32).to_le_bytes());
        h.update(&crop.luma_bytes);
    }
    *h.finalize().as_bytes()
}

pub(crate) fn compute_preview_digest(
    request_blake3: &[u8; 32],
    line_count: usize,
    crop_count: usize,
    redaction_count: u32,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(PREVIEW_DIGEST_DOMAIN);
    h.update(request_blake3);
    h.update(&(line_count as u64).to_le_bytes());
    h.update(&(crop_count as u64).to_le_bytes());
    h.update(&redaction_count.to_le_bytes());
    *h.finalize().as_bytes()
}

fn write_len_prefixed_str(out: &mut Vec<u8>, value: &str) -> Result<(), NeuroRuntimeError> {
    validate_clean_field(value)?;
    let len = u16::try_from(value.len()).map_err(|_| NeuroRuntimeError::TokenTextTooLong)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn read_fixed<const N: usize>(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], NeuroRuntimeError> {
    let end = cursor
        .checked_add(N)
        .ok_or(NeuroRuntimeError::InvalidConfirmedPayload)?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or(NeuroRuntimeError::InvalidConfirmedPayload)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    *cursor = end;
    Ok(out)
}

fn read_len_prefixed_str(bytes: &[u8], cursor: &mut usize) -> Result<String, NeuroRuntimeError> {
    let len = usize::from(u16::from_le_bytes(read_fixed::<2>(bytes, cursor)?));
    if len > MAX_REDACT_FIELD_BYTES {
        return Err(NeuroRuntimeError::InvalidConfirmedPayload);
    }
    let end = cursor
        .checked_add(len)
        .ok_or(NeuroRuntimeError::InvalidConfirmedPayload)?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or(NeuroRuntimeError::InvalidConfirmedPayload)?;
    *cursor = end;
    let text =
        std::str::from_utf8(slice).map_err(|_| NeuroRuntimeError::InvalidConfirmedPayload)?;
    validate_clean_field(text)?;
    Ok(text.to_owned())
}

fn decode_wire_lines(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<Vec<RedactedLinePayload>, NeuroRuntimeError> {
    let count = usize::from(u16::from_le_bytes(read_fixed::<2>(bytes, cursor)?));
    if count > MAX_REDACT_ROWS {
        return Err(NeuroRuntimeError::InvalidConfirmedPayload);
    }
    let mut lines = Vec::with_capacity(count);
    for _ in 0..count {
        let row_index = u16::from_le_bytes(read_fixed::<2>(bytes, cursor)?);
        let item_text = read_len_prefixed_str(bytes, cursor)?;
        let qty_text = read_len_prefixed_str(bytes, cursor)?;
        let uom_text = read_len_prefixed_str(bytes, cursor)?;
        let price_text = read_len_prefixed_str(bytes, cursor)?;
        lines.push(RedactedLinePayload {
            row_index,
            item_text,
            qty_text,
            uom_text,
            price_text,
        });
    }
    Ok(lines)
}

fn decode_wire_crops(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<Vec<BoundedRedactedCrop>, NeuroRuntimeError> {
    let count = usize::from(u16::from_le_bytes(read_fixed::<2>(bytes, cursor)?));
    if count > MAX_REDACT_CROPS {
        return Err(NeuroRuntimeError::InvalidConfirmedPayload);
    }
    let mut crops = Vec::with_capacity(count);
    let mut total_bytes = 0usize;
    for _ in 0..count {
        let hole_id = u32::from_le_bytes(read_fixed::<4>(bytes, cursor)?);
        let x = u16::from_le_bytes(read_fixed::<2>(bytes, cursor)?);
        let y = u16::from_le_bytes(read_fixed::<2>(bytes, cursor)?);
        let w = u16::from_le_bytes(read_fixed::<2>(bytes, cursor)?);
        let h = u16::from_le_bytes(read_fixed::<2>(bytes, cursor)?);
        let bbox = NormalizedBox::new(x, y, w, h)?;
        let len = usize::try_from(u32::from_le_bytes(read_fixed::<4>(bytes, cursor)?))
            .map_err(|_| NeuroRuntimeError::RedactedCropTooLarge)?;
        if len == 0 || len > MAX_SINGLE_CROP_BYTES {
            return Err(NeuroRuntimeError::RedactedCropTooLarge);
        }
        let end = cursor
            .checked_add(len)
            .ok_or(NeuroRuntimeError::InvalidConfirmedPayload)?;
        let slice = bytes
            .get(*cursor..end)
            .ok_or(NeuroRuntimeError::InvalidConfirmedPayload)?;
        *cursor = end;
        total_bytes = total_bytes.saturating_add(len);
        if total_bytes > MAX_TOTAL_CROP_BYTES {
            return Err(NeuroRuntimeError::RedactedCropTooLarge);
        }
        crops.push(BoundedRedactedCrop {
            hole_id,
            bbox,
            luma_bytes: slice.to_vec(),
        });
    }
    Ok(crops)
}

pub(crate) fn encode_confirmed_wire(
    lines: &[RedactedLinePayload],
    crops: &[BoundedRedactedCrop],
    redaction_count: u32,
    request_blake3: &[u8; 32],
    preview_digest: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, NeuroRuntimeError> {
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(&CONFIRMED_VLM_WIRE_MAGIC);
    out.push(CONFIRMED_VLM_WIRE_VERSION);
    out.extend_from_slice(&redaction_count.to_le_bytes());
    out.extend_from_slice(request_blake3);
    out.extend_from_slice(preview_digest);
    let line_count = u16::try_from(lines.len()).map_err(|_| NeuroRuntimeError::TooManyTokens)?;
    out.extend_from_slice(&line_count.to_le_bytes());
    for line in lines {
        out.extend_from_slice(&line.row_index.to_le_bytes());
        write_len_prefixed_str(&mut out, &line.item_text)?;
        write_len_prefixed_str(&mut out, &line.qty_text)?;
        write_len_prefixed_str(&mut out, &line.uom_text)?;
        write_len_prefixed_str(&mut out, &line.price_text)?;
    }
    let crop_count =
        u16::try_from(crops.len()).map_err(|_| NeuroRuntimeError::TooManyRedactedCrops)?;
    out.extend_from_slice(&crop_count.to_le_bytes());
    for crop in crops {
        out.extend_from_slice(&crop.hole_id.to_le_bytes());
        out.extend_from_slice(&crop.bbox.x().to_le_bytes());
        out.extend_from_slice(&crop.bbox.y().to_le_bytes());
        out.extend_from_slice(&crop.bbox.w().to_le_bytes());
        out.extend_from_slice(&crop.bbox.h().to_le_bytes());
        let clen = u32::try_from(crop.luma_bytes.len())
            .map_err(|_| NeuroRuntimeError::RedactedCropTooLarge)?;
        out.extend_from_slice(&clen.to_le_bytes());
        out.extend_from_slice(&crop.luma_bytes);
    }
    Ok(out)
}

pub(crate) fn decode_confirmed_wire(
    bytes: &[u8],
) -> Result<DecodedConfirmedWire, NeuroRuntimeError> {
    let mut cursor = 0usize;
    if read_fixed::<4>(bytes, &mut cursor)? != CONFIRMED_VLM_WIRE_MAGIC {
        return Err(NeuroRuntimeError::InvalidConfirmedPayload);
    }
    let [wire_ver] = read_fixed::<1>(bytes, &mut cursor)?;
    if wire_ver != CONFIRMED_VLM_WIRE_VERSION {
        return Err(NeuroRuntimeError::InvalidConfirmedPayload);
    }
    let redaction_count = u32::from_le_bytes(read_fixed::<4>(bytes, &mut cursor)?);
    let request_blake3 = read_fixed::<32>(bytes, &mut cursor)?;
    let preview_digest = read_fixed::<32>(bytes, &mut cursor)?;
    let lines = decode_wire_lines(bytes, &mut cursor)?;
    let crops = decode_wire_crops(bytes, &mut cursor)?;
    if lines.is_empty() && crops.is_empty() {
        return Err(NeuroRuntimeError::NoRedactedItemsRemaining);
    }
    if cursor != bytes.len() {
        return Err(NeuroRuntimeError::InvalidConfirmedPayload);
    }
    let expected_req = compute_request_blake3(&lines, &crops);
    let expected_preview =
        compute_preview_digest(&expected_req, lines.len(), crops.len(), redaction_count);
    if expected_req != request_blake3 || expected_preview != preview_digest {
        return Err(NeuroRuntimeError::PreviewDigestMismatch);
    }
    Ok(DecodedConfirmedWire {
        lines,
        crops,
        redaction_count,
        request_blake3,
        preview_digest,
    })
}
