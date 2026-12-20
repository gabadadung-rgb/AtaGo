//! Value-aware Zero-HPP guard for `vault.db` record, peer ingest, and LAN row streaming.

use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::constants::{KEY_PAYLOAD, KEY_TYPE};
use atago_core::error::DomainError;
use atago_core::supplier_container_exchange::EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE;

const MAX_SCAN_DEPTH: usize = 32;
const SERVER_ONLY_EVENT_PPOB_SETTLED: &str = "ppob_settled";
const KEY_UNIT_COST_MINOR: &str = "unit_cost_minor";
const KEY_LINE_COST_MINOR: &str = "line_cost_minor";

const ABSOLUTE_FORBIDDEN_KEYS: &[&str] = &[
    "cost_price_minor",
    "payout_minor",
    "biller_cost_minor",
    "margin_minor",
    "avg_unit_cost_minor",
    "cost_per_base_minor",
];

/// Validates that a deterministic CBOR payload carries no forbidden HPP/margin fields.
///
/// Reads root `KEY_TYPE` (`"type"`) first because canonical CBOR orders `"body"` before `"type"`.
pub fn validate_zero_hpp_payload_bytes(payload_cbor: &[u8]) -> Result<(), DomainError> {
    let root = decode_deterministic(payload_cbor)?;
    let CborValue::Map(entries) = &root else {
        return Err(DomainError::InvalidPosPayload);
    };
    let event_type = find_root_event_type(entries);
    if event_type == Some(SERVER_ONLY_EVENT_PPOB_SETTLED) {
        return Err(DomainError::InvalidPosPayload);
    }
    let allow_exchange_line_cost = event_type == Some(EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE);
    scan_entries(entries, 1, allow_exchange_line_cost)
}

/// Validates that a deterministic CBOR envelope carries no forbidden HPP/margin fields.
///
/// Outer envelope maps never receive the `supplier_container_exchange` exception. When
/// `"payload"` is present, it must be `Bytes` holding valid deterministic CBOR.
pub fn validate_zero_hpp_envelope_bytes(envelope_cbor: &[u8]) -> Result<(), DomainError> {
    let root = decode_deterministic(envelope_cbor)?;
    let CborValue::Map(entries) = &root else {
        return Err(DomainError::InvalidPosPayload);
    };
    scan_entries(entries, 0, false)?;
    for (key, value) in entries {
        if *key == KEY_PAYLOAD {
            let CborValue::Bytes(payload_bytes) = value else {
                return Err(DomainError::InvalidPosPayload);
            };
            validate_zero_hpp_payload_bytes(payload_bytes)?;
        }
    }
    Ok(())
}

fn find_root_event_type<'a>(entries: &'a [(&'a str, CborValue<'a>)]) -> Option<&'a str> {
    entries.iter().find_map(|(key, value)| match (*key, value) {
        (KEY_TYPE, CborValue::Text(event_type)) => Some(*event_type),
        _ => None,
    })
}

fn scan_value(
    value: &CborValue<'_>,
    depth: usize,
    allow_exchange_line_cost: bool,
) -> Result<(), DomainError> {
    if depth > MAX_SCAN_DEPTH {
        return Err(DomainError::InvalidPosPayload);
    }
    match value {
        CborValue::Map(entries) => scan_entries(entries, depth + 1, allow_exchange_line_cost),
        CborValue::MapList(maps) => {
            for entries in maps {
                scan_entries(entries, depth + 1, allow_exchange_line_cost)?;
            }
            Ok(())
        }
        CborValue::Uint(_) | CborValue::Text(_) | CborValue::Bytes(_) | CborValue::TextList(_) => {
            Ok(())
        }
    }
}

fn key_value_allowed(key: &str, value: &CborValue<'_>, allow_exchange_line_cost: bool) -> bool {
    if ABSOLUTE_FORBIDDEN_KEYS.contains(&key) {
        return false;
    }
    if key == KEY_UNIT_COST_MINOR {
        return matches!(value, CborValue::Uint(0));
    }
    if key == KEY_LINE_COST_MINOR {
        return if allow_exchange_line_cost {
            matches!(value, CborValue::Uint(_))
        } else {
            matches!(value, CborValue::Uint(0))
        };
    }
    true
}

fn scan_entries(
    entries: &[(&str, CborValue<'_>)],
    depth: usize,
    allow_exchange_line_cost: bool,
) -> Result<(), DomainError> {
    if depth > MAX_SCAN_DEPTH {
        return Err(DomainError::InvalidPosPayload);
    }
    for (key, value) in entries {
        if !key_value_allowed(key, value, allow_exchange_line_cost) {
            return Err(DomainError::InvalidPosPayload);
        }
        scan_value(value, depth, allow_exchange_line_cost)?;
    }
    Ok(())
}
