//! Deterministic CBOR envelope and body codecs bridging `ClientEngineCore` to `SimWorld`.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    ED25519_SIG_LEN, KEY_APPROVER_ACTOR_ID, KEY_BODY, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH,
    KEY_EVENT_ID, KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519,
    KEY_SIG_ED25519, KEY_SIG_MLDSA65, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_sim::error::SimError;
use atago_sim::types::EnvelopeData;

fn find_bytes<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a [u8], SimError> {
    entries
        .iter()
        .find_map(|(k, v)| match v {
            CborValue::Bytes(b) if *k == key => Some(*b),
            _ => None,
        })
        .ok_or_else(|| SimError::Invariant(format!("missing envelope bytes key {key}")))
}

fn find_opt_bytes<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> Option<&'a [u8]> {
    entries.iter().find_map(|(k, v)| match v {
        CborValue::Bytes(b) if *k == key => Some(*b),
        _ => None,
    })
}

fn find_uint(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<u64, SimError> {
    entries
        .iter()
        .find_map(|(k, v)| match v {
            CborValue::Uint(val) if *k == key => Some(*val),
            _ => None,
        })
        .ok_or_else(|| SimError::Invariant(format!("missing envelope uint key {key}")))
}

fn fixed_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N], SimError> {
    bytes
        .try_into()
        .map_err(|_| SimError::Invariant("unexpected byte array length".into()))
}

fn extract_mldsa_sig(entries: &[(&str, CborValue<'_>)]) -> Result<Vec<u8>, SimError> {
    let slice = find_bytes(entries, KEY_SIG_MLDSA65)?;
    if slice.len() != MLDSA65_SIG_LEN {
        return Err(SimError::Invariant("unexpected mldsa sig length".into()));
    }
    Ok(slice.to_vec())
}

fn extract_approver(
    entries: &[(&str, CborValue<'_>)],
) -> Result<(Option<ActorId>, Option<[u8; ED25519_SIG_LEN]>), SimError> {
    let actor = find_opt_bytes(entries, KEY_APPROVER_ACTOR_ID)
        .map(ActorId::try_from_slice)
        .transpose()?;
    let sig = find_opt_bytes(entries, KEY_SIG_APPROVER_ED25519)
        .map(fixed_arr::<ED25519_SIG_LEN>)
        .transpose()?;
    Ok((actor, sig))
}

pub fn decode_client_envelope(
    tenant_id: [u8; UUID_LEN],
    cbor: &[u8],
) -> Result<EnvelopeData, SimError> {
    let CborValue::Map(entries) = decode_deterministic(cbor)? else {
        return Err(SimError::Invariant("client envelope not a CBOR map".into()));
    };
    let occurred_at_us = i64::try_from(find_uint(&entries, KEY_OCCURRED_AT)?)
        .map_err(|_| DomainError::InvalidTimestamp)?;
    let (approver_actor_id, sig_approver_ed25519) = extract_approver(&entries)?;
    Ok(EnvelopeData {
        tenant_id,
        event_id: EventId::try_from_slice(find_bytes(&entries, KEY_EVENT_ID)?)?,
        device_id: DeviceId::try_from_slice(find_bytes(&entries, KEY_DEVICE_ID)?)?,
        prev_hash: Hash32::try_from_slice(find_bytes(&entries, KEY_DEVICE_PREV_HASH)?)?,
        occurred_at_us,
        payload: find_bytes(&entries, KEY_PAYLOAD)?.to_vec(),
        sig_ed25519: fixed_arr::<ED25519_SIG_LEN>(find_bytes(&entries, KEY_SIG_ED25519)?)?,
        sig_mldsa65: extract_mldsa_sig(&entries)?,
        sig_actor_ed25519: fixed_arr::<ED25519_SIG_LEN>(find_bytes(
            &entries,
            KEY_SIG_ACTOR_ED25519,
        )?)?,
        approver_actor_id,
        sig_approver_ed25519,
    })
}

pub fn extract_body_cbor(full_payload: &[u8]) -> Result<Vec<u8>, SimError> {
    let CborValue::Map(entries) = decode_deterministic(full_payload)? else {
        return Err(SimError::Invariant("payload not a CBOR map".into()));
    };
    let body = entries
        .iter()
        .find(|(k, _)| *k == KEY_BODY)
        .map(|(_, v)| v)
        .ok_or_else(|| SimError::Invariant("missing body key".into()))?;
    Ok(encode(body)?)
}

pub fn encode_envelope_for_peer_ingest(env: &EnvelopeData) -> Result<Vec<u8>, SimError> {
    let occ = u64::try_from(env.occurred_at_us).map_err(|_| DomainError::InvalidTimestamp)?;
    let mut pairs = vec![
        (KEY_DEVICE_ID, CborValue::Bytes(env.device_id.as_bytes())),
        (
            KEY_DEVICE_PREV_HASH,
            CborValue::Bytes(env.prev_hash.as_bytes()),
        ),
        (KEY_EVENT_ID, CborValue::Bytes(env.event_id.as_bytes())),
        (KEY_OCCURRED_AT, CborValue::Uint(occ)),
        (KEY_PAYLOAD, CborValue::Bytes(&env.payload)),
        (
            KEY_SIG_ACTOR_ED25519,
            CborValue::Bytes(&env.sig_actor_ed25519),
        ),
        (KEY_SIG_ED25519, CborValue::Bytes(&env.sig_ed25519)),
        (KEY_SIG_MLDSA65, CborValue::Bytes(&env.sig_mldsa65)),
    ];
    pairs.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    Ok(encode(&CborValue::Map(pairs))?)
}
