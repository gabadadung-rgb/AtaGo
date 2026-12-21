//! Strict canonical decoder: unknown keys, `null`, non-canonical bytes and bad fields fail closed.

use crate::cbor::{decode_deterministic, CborValue};

use super::consts::{
    ENVELOPE_ROOT_KEY_COUNT, KEY_ACTOR_ID, KEY_BODY, KEY_CONTACT_PHONE, KEY_DEVICE_ID,
    KEY_DISPLAY_NAME, KEY_NONCE_128, KEY_OCCURRED_AT, KEY_OP, KEY_PARTY_KIND, KEY_PARTY_REF,
    KEY_SCHEMA, KEY_SIG_ACTOR, KEY_SIG_DEVICE, KEY_TENANT_ID, MAX_FRAME_BYTES, PARTY_KIND_CUSTOMER,
    PII_SCHEMA_V1,
};
use super::reject::PiiRejectCode;
use super::types::{PiiBody, PiiEnvelope, PiiOp};

pub(crate) type Entries<'v, 'a> = &'v [(&'a str, CborValue<'a>)];

pub(crate) fn get<'v, 'a>(entries: Entries<'v, 'a>, key: &str) -> Option<&'v CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value)
}

pub(crate) fn read_fixed<const N: usize>(
    entries: Entries<'_, '_>,
    key: &str,
) -> Result<[u8; N], PiiRejectCode> {
    match get(entries, key) {
        Some(CborValue::Bytes(raw)) => {
            <[u8; N]>::try_from(*raw).map_err(|_| PiiRejectCode::MalformedEnvelope)
        }
        _ => Err(PiiRejectCode::MalformedEnvelope),
    }
}

pub(crate) fn read_uint(entries: Entries<'_, '_>, key: &str) -> Result<u64, PiiRejectCode> {
    match get(entries, key) {
        Some(CborValue::Uint(value)) => Ok(*value),
        _ => Err(PiiRejectCode::MalformedEnvelope),
    }
}

pub(crate) fn read_time(entries: Entries<'_, '_>, key: &str) -> Result<i64, PiiRejectCode> {
    i64::try_from(read_uint(entries, key)?).map_err(|_| PiiRejectCode::MalformedEnvelope)
}

pub(crate) fn root_entries<'v, 'a>(
    root: &'v CborValue<'a>,
    expected: usize,
) -> Result<Entries<'v, 'a>, PiiRejectCode> {
    match root {
        CborValue::Map(entries) if entries.len() == expected => Ok(entries.as_slice()),
        _ => Err(PiiRejectCode::MalformedEnvelope),
    }
}

fn read_text<'a>(entries: Entries<'_, 'a>, key: &str) -> Result<&'a str, PiiRejectCode> {
    match get(entries, key) {
        Some(CborValue::Text(text)) => Ok(*text),
        _ => Err(PiiRejectCode::MalformedEnvelope),
    }
}

fn check_party_kind(entries: Entries<'_, '_>) -> Result<(), PiiRejectCode> {
    match get(entries, KEY_PARTY_KIND) {
        Some(CborValue::Uint(kind)) if *kind == PARTY_KIND_CUSTOMER => Ok(()),
        Some(CborValue::Uint(_)) => Err(PiiRejectCode::UnsupportedPartyKind),
        _ => Err(PiiRejectCode::MalformedEnvelope),
    }
}

fn decode_upsert(entries: Entries<'_, '_>) -> Result<PiiBody, PiiRejectCode> {
    check_party_kind(entries)?;
    let phone = get(entries, KEY_CONTACT_PHONE);
    if entries.len() != 2 + usize::from(phone.is_some()) {
        return Err(PiiRejectCode::MalformedEnvelope);
    }
    let contact_phone = match phone {
        None => None,
        Some(CborValue::Text(text)) => Some((*text).to_owned()),
        Some(_) => return Err(PiiRejectCode::MalformedEnvelope),
    };
    let display_name = read_text(entries, KEY_DISPLAY_NAME)?.to_owned();
    let body = PiiBody::Upsert {
        display_name,
        contact_phone,
    };
    body.validate()?;
    Ok(body)
}

fn decode_body(op: PiiOp, value: Option<&CborValue<'_>>) -> Result<PiiBody, PiiRejectCode> {
    let Some(CborValue::Map(entries)) = value else {
        return Err(PiiRejectCode::MalformedEnvelope);
    };
    match op {
        PiiOp::Erase if entries.len() == 1 => check_party_kind(entries).map(|()| PiiBody::Erase),
        PiiOp::Erase => Err(PiiRejectCode::MalformedEnvelope),
        PiiOp::Upsert => decode_upsert(entries),
    }
}

fn read_op(entries: Entries<'_, '_>) -> Result<PiiOp, PiiRejectCode> {
    PiiOp::from_code(read_uint(entries, KEY_OP)?).ok_or(PiiRejectCode::MalformedEnvelope)
}

/// Decodes canonical (unframed) envelope CBOR. Signatures are NOT verified here.
pub fn decode_envelope(bytes: &[u8]) -> Result<PiiEnvelope, PiiRejectCode> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(PiiRejectCode::PayloadTooLarge);
    }
    let root = decode_deterministic(bytes).map_err(|_| PiiRejectCode::MalformedEnvelope)?;
    let entries = root_entries(&root, ENVELOPE_ROOT_KEY_COUNT)?;
    if read_uint(entries, KEY_SCHEMA)? != u64::from(PII_SCHEMA_V1) {
        return Err(PiiRejectCode::UnsupportedSchema);
    }
    let op = read_op(entries)?;
    let nonce_128 = read_fixed(entries, KEY_NONCE_128)?;
    if nonce_128 == [0u8; 16] {
        return Err(PiiRejectCode::InvalidNonce);
    }
    Ok(PiiEnvelope {
        tenant_id: read_fixed(entries, KEY_TENANT_ID)?,
        device_id: read_fixed(entries, KEY_DEVICE_ID)?,
        actor_id: read_fixed(entries, KEY_ACTOR_ID)?,
        party_ref: read_fixed(entries, KEY_PARTY_REF)?,
        nonce_128,
        occurred_at: read_time(entries, KEY_OCCURRED_AT)?,
        body: decode_body(op, get(entries, KEY_BODY))?,
        sig_device: read_fixed(entries, KEY_SIG_DEVICE)?,
        sig_actor: read_fixed(entries, KEY_SIG_ACTOR)?,
    })
}
