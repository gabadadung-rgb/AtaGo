//! Low-level deterministic CBOR helpers and bit-identical `request_blake3` calculation for
//! `heavy_brain_wire` (matches `atago-neuro-runtime/src/pii_wire.rs` 1:1, ADR-0173).

use atago_core::cbor::{decode_deterministic, encode, CborValue};

use crate::api_error::ServerError;
use crate::heavy_brain_error::HeavyBrainError;
use crate::heavy_brain_types::{AiBoundedCropInput, AiRawLineInput, AI_WIRE_SCHEMA_V1};

const REQUEST_HASH_DOMAIN: &[u8] = b"ATAGO_NEURO_VLM_ALLOWLIST_REQ_V1:";
pub(crate) const KEY_SCHEMA: &str = "schema";

/// Computes the exact same `BLAKE3` digest as `atago-neuro-runtime`'s `compute_request_blake3`.
pub fn compute_ai_request_blake3(
    lines: &[AiRawLineInput],
    crops: &[AiBoundedCropInput],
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
        h.update(&crop.x.to_le_bytes());
        h.update(&crop.y.to_le_bytes());
        h.update(&crop.w.to_le_bytes());
        h.update(&crop.h.to_le_bytes());
        h.update(&(crop.luma_bytes.len() as u32).to_le_bytes());
        h.update(&crop.luma_bytes);
    }
    *h.finalize().as_bytes()
}

pub(crate) fn encode_cbor_map(
    mut entries: Vec<(&str, CborValue<'_>)>,
) -> Result<Vec<u8>, ServerError> {
    entries.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    encode(&CborValue::Map(entries)).map_err(|_| ServerError::InternalServerError)
}

pub(crate) fn sort_map_entries<'a>(
    mut entries: Vec<(&'a str, CborValue<'a>)>,
) -> Vec<(&'a str, CborValue<'a>)> {
    entries.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    entries
}

pub(crate) fn decode_map_strict<'a>(
    raw: &'a [u8],
    allowed_keys: &[&str],
) -> Result<Vec<(&'a str, CborValue<'a>)>, ServerError> {
    let val = decode_deterministic(raw).map_err(|_| ServerError::MalformedWirePayload)?;
    let CborValue::Map(entries) = val else {
        return Err(ServerError::MalformedWirePayload);
    };
    for (k, _) in &entries {
        if !allowed_keys.contains(k) {
            return Err(ServerError::HeavyBrain(
                HeavyBrainError::ForbiddenCatalogOrPiiKey,
            ));
        }
    }
    if req_u64(&entries, KEY_SCHEMA)? != AI_WIRE_SCHEMA_V1 {
        return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_SCHEMA,
        }));
    }
    Ok(entries)
}

pub(crate) fn find_key<'a, 'b>(
    entries: &'b [(&'a str, CborValue<'a>)],
    key: &str,
) -> Option<&'b CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

pub(crate) fn req_u64(
    entries: &[(&str, CborValue<'_>)],
    key: &'static str,
) -> Result<u64, ServerError> {
    match find_key(entries, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        _ => Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: key,
        })),
    }
}

pub(crate) fn req_bool_u64(
    entries: &[(&str, CborValue<'_>)],
    key: &'static str,
) -> Result<bool, ServerError> {
    match req_u64(entries, key)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: key,
        })),
    }
}

pub(crate) fn req_text<'a>(
    entries: &[(&'a str, CborValue<'a>)],
    key: &'static str,
) -> Result<&'a str, ServerError> {
    match find_key(entries, key) {
        Some(CborValue::Text(s)) => Ok(s),
        _ => Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: key,
        })),
    }
}

pub(crate) fn req_bytes32(
    entries: &[(&str, CborValue<'_>)],
    key: &'static str,
) -> Result<[u8; 32], ServerError> {
    match find_key(entries, key) {
        Some(CborValue::Bytes(b)) if b.len() == 32 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(b);
            Ok(out)
        }
        _ => Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: key,
        })),
    }
}

pub(crate) fn req_map_list<'a, 'b>(
    entries: &'b [(&'a str, CborValue<'a>)],
    key: &'static str,
) -> Result<&'b [Vec<(&'a str, CborValue<'a>)>], ServerError> {
    match find_key(entries, key) {
        Some(CborValue::MapList(rows)) => Ok(rows.as_slice()),
        Some(CborValue::TextList(empty)) if empty.is_empty() => Ok(&[]),
        _ => Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: key,
        })),
    }
}

pub(crate) fn ensure_nested_allowlist(
    entries: &[(&str, CborValue<'_>)],
    allowed: &[&str],
) -> Result<(), ServerError> {
    for (k, _) in entries {
        if !allowed.contains(k) {
            return Err(ServerError::HeavyBrain(
                HeavyBrainError::ForbiddenCatalogOrPiiKey,
            ));
        }
    }
    Ok(())
}
