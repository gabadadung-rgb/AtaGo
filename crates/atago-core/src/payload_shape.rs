use crate::cbor::CborValue;
use crate::constants::{
    KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE, MIN_SCHEMA_VERSION, REQUIRED_ROOT_KEYS,
};
use crate::decision::RejectCode;
use crate::ids::ActorId;

/// Payload shape that passed check #2 (required keys).
#[derive(Debug, PartialEq, Eq)]
pub struct PayloadView<'a> {
    pub schema: u64,
    pub event_type: &'a str,
    pub actor_id: ActorId,
}

type Entries<'v, 'a> = &'v [(&'a str, CborValue<'a>)];

fn as_map<'v, 'a>(value: &'v CborValue<'a>) -> Result<Entries<'v, 'a>, RejectCode> {
    match value {
        CborValue::Map(entries) => Ok(entries.as_slice()),
        _ => Err(RejectCode::Malformed),
    }
}

fn lookup<'v, 'a>(entries: Entries<'v, 'a>, key: &str) -> Option<&'v CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value)
}

fn has_exactly_required_keys(root: Entries<'_, '_>) -> bool {
    root.len() == REQUIRED_ROOT_KEYS.len()
        && REQUIRED_ROOT_KEYS
            .iter()
            .all(|key| lookup(root, key).is_some())
}

// TODO(spec): unsupported schema versions are decided at check #3 (ADR-0011 item 6).
fn read_schema(root: Entries<'_, '_>) -> Result<u64, RejectCode> {
    match lookup(root, KEY_SCHEMA) {
        Some(CborValue::Uint(version)) if *version >= MIN_SCHEMA_VERSION => Ok(*version),
        _ => Err(RejectCode::Malformed),
    }
}

fn read_event_type<'a>(root: Entries<'_, 'a>) -> Result<&'a str, RejectCode> {
    match lookup(root, KEY_TYPE) {
        Some(CborValue::Text(text)) => Ok(*text),
        _ => Err(RejectCode::Malformed),
    }
}

fn read_actor_id(root: Entries<'_, '_>) -> Result<ActorId, RejectCode> {
    let body = lookup(root, KEY_BODY).ok_or(RejectCode::Malformed)?;
    match lookup(as_map(body)?, KEY_ACTOR_ID) {
        Some(CborValue::Bytes(raw)) => {
            ActorId::try_from_slice(raw).map_err(|_| RejectCode::Malformed)
        }
        _ => Err(RejectCode::Malformed),
    }
}

pub fn check_required_keys<'a>(root: &CborValue<'a>) -> Result<PayloadView<'a>, RejectCode> {
    let entries = as_map(root)?;
    if !has_exactly_required_keys(entries) {
        return Err(RejectCode::Malformed);
    }
    Ok(PayloadView {
        schema: read_schema(entries)?,
        event_type: read_event_type(entries)?,
        actor_id: read_actor_id(entries)?,
    })
}
