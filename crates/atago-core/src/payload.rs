//! Event payload: one deterministic CBOR map {schema, type, body{actor_id, ...}} (SAD 4.1).

use crate::cbor::{decode_deterministic, encode, CborValue};
use crate::constants::{
    FORBIDDEN_BODY_KEYS, FORBIDDEN_BODY_KEY_PREFIX, KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE,
    MAX_EVENT_PAYLOAD_BYTES, MIN_SCHEMA_VERSION, UUID_LEN,
};
use crate::error::DomainError;
use crate::ids::ActorId;

/// Build minimal payload bytes where `body` holds only `actor_id` (Vektor Emas 001, K6).
pub fn encode_payload(
    schema: u64,
    event_type: &str,
    actor_id: &ActorId,
) -> Result<Vec<u8>, DomainError> {
    if schema < MIN_SCHEMA_VERSION {
        return Err(DomainError::InvalidSchemaVersion);
    }
    let body = CborValue::Map(vec![(KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes()))]);
    encode_root(schema, event_type, body)
}

/// Validate deterministic `body_cbor`, check forbidden keys and `actor_id`, then encode root
/// `{schema, type, body}` as deterministic CBOR (SAD 4.1, ADR-0011).
pub fn encode_validated_payload(
    schema: u64,
    event_type: &str,
    body_cbor: &[u8],
    expected_actor_id: &ActorId,
) -> Result<Vec<u8>, DomainError> {
    if schema < MIN_SCHEMA_VERSION {
        return Err(DomainError::InvalidSchemaVersion);
    }
    if event_type.is_empty() {
        return Err(DomainError::EmptyEventType);
    }
    if body_cbor.len() > MAX_EVENT_PAYLOAD_BYTES {
        return Err(DomainError::CborLengthOverflow);
    }
    let body_value = decode_deterministic(body_cbor)?;
    let entries = extract_body_entries(&body_value)?;
    validate_body_entries(entries, expected_actor_id)?;
    encode_root(schema, event_type, body_value)
}

fn encode_root(schema: u64, event_type: &str, body: CborValue<'_>) -> Result<Vec<u8>, DomainError> {
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(schema)),
        (KEY_TYPE, CborValue::Text(event_type)),
        (KEY_BODY, body),
    ]);
    let encoded = encode(&root)?;
    if encoded.len() > MAX_EVENT_PAYLOAD_BYTES {
        return Err(DomainError::CborLengthOverflow);
    }
    let _ = decode_deterministic(&encoded)?;
    Ok(encoded)
}

fn extract_body_entries<'a>(
    value: &'a CborValue<'a>,
) -> Result<&'a [(&'a str, CborValue<'a>)], DomainError> {
    match value {
        CborValue::Map(entries) => Ok(entries.as_slice()),
        _ => Err(DomainError::MalformedCbor),
    }
}

fn validate_body_entries(
    entries: &[(&str, CborValue<'_>)],
    expected_actor_id: &ActorId,
) -> Result<(), DomainError> {
    let mut found_actor: Option<&[u8]> = None;
    for (key, value) in entries {
        if FORBIDDEN_BODY_KEYS.contains(key) || key.starts_with(FORBIDDEN_BODY_KEY_PREFIX) {
            return Err(DomainError::MalformedCbor);
        }
        if *key == KEY_ACTOR_ID {
            found_actor = Some(extract_actor_bytes(value)?);
        }
    }
    let actor_bytes = found_actor.ok_or(DomainError::MalformedCbor)?;
    if actor_bytes != expected_actor_id.as_bytes() {
        return Err(DomainError::ActorKeyUnavailable);
    }
    Ok(())
}

fn extract_actor_bytes<'a>(value: &'a CborValue<'a>) -> Result<&'a [u8], DomainError> {
    match value {
        CborValue::Bytes(bytes) if bytes.len() == UUID_LEN => Ok(bytes),
        _ => Err(DomainError::MalformedCbor),
    }
}
