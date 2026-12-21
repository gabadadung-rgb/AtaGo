//! Canonical CBOR encoding, signing preimage and `envelope_hash` (`U-02`).

use crate::cbor::{encode, CborValue};
use crate::constants::HASH_LEN;

use super::consts::{
    KEY_ACTOR_ID, KEY_BODY, KEY_CONTACT_PHONE, KEY_DEVICE_ID, KEY_DISPLAY_NAME, KEY_NONCE_128,
    KEY_OCCURRED_AT, KEY_OP, KEY_PARTY_KIND, KEY_PARTY_REF, KEY_SCHEMA, KEY_SIG_ACTOR,
    KEY_SIG_DEVICE, KEY_TENANT_ID, PARTY_KIND_CUSTOMER, PII_PREIMAGE_PREFIX, PII_SCHEMA_V1,
};
use super::reject::PiiRejectCode;
use super::types::{PiiBody, PiiEnvelope};

fn body_entries(body: &PiiBody) -> Vec<(&str, CborValue<'_>)> {
    let mut entries = vec![(KEY_PARTY_KIND, CborValue::Uint(PARTY_KIND_CUSTOMER))];
    if let PiiBody::Upsert {
        display_name,
        contact_phone,
    } = body
    {
        entries.push((KEY_DISPLAY_NAME, CborValue::Text(display_name)));
        if let Some(phone) = contact_phone {
            entries.push((KEY_CONTACT_PHONE, CborValue::Text(phone)));
        }
    }
    entries
}

fn body_cbor(body: &PiiBody) -> Result<Vec<u8>, PiiRejectCode> {
    encode(&CborValue::Map(body_entries(body))).map_err(|_| PiiRejectCode::MalformedEnvelope)
}

fn check_fields(env: &PiiEnvelope) -> Result<(), PiiRejectCode> {
    if env.nonce_128 == [0u8; 16] {
        return Err(PiiRejectCode::InvalidNonce);
    }
    if env.occurred_at < 0 {
        return Err(PiiRejectCode::MalformedEnvelope);
    }
    env.body.validate()
}

/// Signing preimage shared by the device and actor signatures.
pub fn envelope_preimage(env: &PiiEnvelope) -> Result<Vec<u8>, PiiRejectCode> {
    check_fields(env)?;
    let body = body_cbor(&env.body)?;
    let mut out = Vec::with_capacity(PII_PREIMAGE_PREFIX.len() + 82 + body.len());
    out.extend_from_slice(PII_PREIMAGE_PREFIX);
    out.push(PII_SCHEMA_V1);
    out.push(env.body.op().code());
    for part in [
        &env.tenant_id,
        &env.device_id,
        &env.actor_id,
        &env.party_ref,
    ] {
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&env.nonce_128);
    out.extend_from_slice(&env.occurred_at.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// `envelope_hash = BLAKE3(preimage)`.
pub fn envelope_hash(preimage: &[u8]) -> [u8; HASH_LEN] {
    *blake3::hash(preimage).as_bytes()
}

/// Canonical CBOR of the signed envelope (unframed).
pub fn encode_envelope(env: &PiiEnvelope) -> Result<Vec<u8>, PiiRejectCode> {
    check_fields(env)?;
    let occurred = u64::try_from(env.occurred_at).map_err(|_| PiiRejectCode::MalformedEnvelope)?;
    let entries = vec![
        (KEY_SCHEMA, CborValue::Uint(u64::from(PII_SCHEMA_V1))),
        (KEY_OP, CborValue::Uint(u64::from(env.body.op().code()))),
        (KEY_TENANT_ID, CborValue::Bytes(&env.tenant_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&env.device_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&env.actor_id)),
        (KEY_PARTY_REF, CborValue::Bytes(&env.party_ref)),
        (KEY_NONCE_128, CborValue::Bytes(&env.nonce_128)),
        (KEY_OCCURRED_AT, CborValue::Uint(occurred)),
        (KEY_BODY, CborValue::Map(body_entries(&env.body))),
        (KEY_SIG_DEVICE, CborValue::Bytes(&env.sig_device)),
        (KEY_SIG_ACTOR, CborValue::Bytes(&env.sig_actor)),
    ];
    encode(&CborValue::Map(entries)).map_err(|_| PiiRejectCode::MalformedEnvelope)
}
