//! Event payload: one deterministic CBOR map {schema, type, body{actor_id}} (SAD 4.1).

use crate::cbor::{encode, CborValue};
use crate::constants::{KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE, MIN_SCHEMA_VERSION};
use crate::error::DomainError;
use crate::ids::ActorId;

/// Build the payload bytes. `body` holds only `actor_id` (Vektor Emas 001, K6).
pub fn encode_payload(
    schema: u64,
    event_type: &str,
    actor_id: &ActorId,
) -> Result<Vec<u8>, DomainError> {
    if schema < MIN_SCHEMA_VERSION {
        return Err(DomainError::InvalidSchemaVersion);
    }
    let body = CborValue::Map(vec![(KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes()))]);
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(schema)),
        (KEY_TYPE, CborValue::Text(event_type)),
        (KEY_BODY, body),
    ]);
    encode(&root)
}
