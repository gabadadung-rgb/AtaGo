//! Server tombstone: preimage, canonical CBOR and historical (LAN) verification (`U-05`, `N-03`).

use std::fmt;

use crate::cbor::{decode_deterministic, encode, CborValue};
use crate::constants::{ED25519_SIG_LEN, HASH_LEN, UUID_LEN};
use crate::signature::verify_ed25519;

use super::consts::{
    KEY_ERASED_AT, KEY_ERASE_ENVELOPE_CBOR, KEY_ERASE_ENVELOPE_HASH, KEY_PARTY_REF, KEY_SCHEMA,
    KEY_SERVER_KEY_ID, KEY_SIG_SERVER, KEY_TENANT_ID, MAX_TOMBSTONE_BYTES, PII_SCHEMA_V1,
    PII_TOMBSTONE_PREFIX, TOMBSTONE_ROOT_KEY_COUNT,
};
use super::decode::{decode_envelope, get, read_fixed, read_time, read_uint, root_entries};
use super::encode::{envelope_hash, envelope_preimage};
use super::reject::PiiRejectCode;
use super::types::PiiOp;
use super::verify::{verify_signed, PiiTrust};

/// Server proof wrapping the Owner's original `PII_ERASE` envelope.
#[derive(Clone, PartialEq, Eq)]
pub struct PiiTombstone {
    pub tenant_id: [u8; UUID_LEN],
    pub party_ref: [u8; UUID_LEN],
    pub erase_envelope_hash: [u8; HASH_LEN],
    pub erased_at: i64,
    pub server_key_id: [u8; UUID_LEN],
    pub erase_envelope_cbor: Vec<u8>,
    pub sig_server: [u8; ED25519_SIG_LEN],
}

impl fmt::Debug for PiiTombstone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiTombstone")
            .field("erased_at", &self.erased_at)
            .field("erase_envelope_cbor_len", &self.erase_envelope_cbor.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedTombstone {
    pub tenant_id: [u8; UUID_LEN],
    pub party_ref: [u8; UUID_LEN],
    pub erase_envelope_hash: [u8; HASH_LEN],
    pub erased_at: i64,
    pub server_key_id: [u8; UUID_LEN],
}

/// Server signing preimage (does not include the signature itself).
pub fn tombstone_preimage(t: &PiiTombstone) -> Vec<u8> {
    let mut out = Vec::with_capacity(PII_TOMBSTONE_PREFIX.len() + 89);
    out.extend_from_slice(PII_TOMBSTONE_PREFIX);
    out.push(PII_SCHEMA_V1);
    out.extend_from_slice(&t.tenant_id);
    out.extend_from_slice(&t.party_ref);
    out.extend_from_slice(&t.erase_envelope_hash);
    out.extend_from_slice(&t.erased_at.to_be_bytes());
    out.extend_from_slice(&t.server_key_id);
    out
}

/// Canonical CBOR of the tombstone.
pub fn encode_tombstone(t: &PiiTombstone) -> Result<Vec<u8>, PiiRejectCode> {
    let erased = u64::try_from(t.erased_at).map_err(|_| PiiRejectCode::MalformedEnvelope)?;
    let entries = vec![
        (KEY_SCHEMA, CborValue::Uint(u64::from(PII_SCHEMA_V1))),
        (KEY_TENANT_ID, CborValue::Bytes(&t.tenant_id)),
        (KEY_PARTY_REF, CborValue::Bytes(&t.party_ref)),
        (
            KEY_ERASE_ENVELOPE_HASH,
            CborValue::Bytes(&t.erase_envelope_hash),
        ),
        (KEY_ERASED_AT, CborValue::Uint(erased)),
        (KEY_SERVER_KEY_ID, CborValue::Bytes(&t.server_key_id)),
        (
            KEY_ERASE_ENVELOPE_CBOR,
            CborValue::Bytes(&t.erase_envelope_cbor),
        ),
        (KEY_SIG_SERVER, CborValue::Bytes(&t.sig_server)),
    ];
    encode(&CborValue::Map(entries)).map_err(|_| PiiRejectCode::MalformedEnvelope)
}

fn read_cbor_blob(entries: &[(&str, CborValue<'_>)]) -> Result<Vec<u8>, PiiRejectCode> {
    match get(entries, KEY_ERASE_ENVELOPE_CBOR) {
        Some(CborValue::Bytes(raw)) => Ok(raw.to_vec()),
        _ => Err(PiiRejectCode::MalformedEnvelope),
    }
}

/// Strict canonical decoder (signatures are NOT verified here).
pub fn decode_tombstone(bytes: &[u8]) -> Result<PiiTombstone, PiiRejectCode> {
    if bytes.len() > MAX_TOMBSTONE_BYTES {
        return Err(PiiRejectCode::PayloadTooLarge);
    }
    let root = decode_deterministic(bytes).map_err(|_| PiiRejectCode::MalformedEnvelope)?;
    let entries = root_entries(&root, TOMBSTONE_ROOT_KEY_COUNT)?;
    if read_uint(entries, KEY_SCHEMA)? != u64::from(PII_SCHEMA_V1) {
        return Err(PiiRejectCode::UnsupportedSchema);
    }
    Ok(PiiTombstone {
        tenant_id: read_fixed(entries, KEY_TENANT_ID)?,
        party_ref: read_fixed(entries, KEY_PARTY_REF)?,
        erase_envelope_hash: read_fixed(entries, KEY_ERASE_ENVELOPE_HASH)?,
        erased_at: read_time(entries, KEY_ERASED_AT)?,
        server_key_id: read_fixed(entries, KEY_SERVER_KEY_ID)?,
        erase_envelope_cbor: read_cbor_blob(entries)?,
        sig_server: read_fixed(entries, KEY_SIG_SERVER)?,
    })
}

fn verify_server_sig(t: &PiiTombstone, trust: &PiiTrust<'_>) -> Result<(), PiiRejectCode> {
    let key = trust
        .server_keys
        .iter()
        .find(|k| k.key_id == t.server_key_id)
        .ok_or(PiiRejectCode::InvalidSignature)?;
    verify_ed25519(&key.ed25519_pub, &tombstone_preimage(t), &t.sig_server)
        .map_err(|_| PiiRejectCode::InvalidSignature)
}

fn verify_owner_envelope(t: &PiiTombstone, trust: &PiiTrust<'_>) -> Result<(), PiiRejectCode> {
    let env = decode_envelope(&t.erase_envelope_cbor)?;
    let preimage = envelope_preimage(&env)?;
    let bound = env.body.op() == PiiOp::Erase
        && envelope_hash(&preimage) == t.erase_envelope_hash
        && env.tenant_id == t.tenant_id
        && env.party_ref == t.party_ref;
    if !bound {
        return Err(PiiRejectCode::MalformedEnvelope);
    }
    verify_signed(&env, &preimage, trust, false)
}

/// Historical / LAN verification: no live ACTIVE status, no live clock-drift window, so a
/// years-old tombstone is still accepted after key, device or certificate rotation.
pub fn verify_tombstone(
    bytes: &[u8],
    trust: &PiiTrust<'_>,
) -> Result<VerifiedTombstone, PiiRejectCode> {
    let t = decode_tombstone(bytes)?;
    if t.tenant_id != trust.tenant_id {
        return Err(PiiRejectCode::MalformedEnvelope);
    }
    verify_server_sig(&t, trust)?;
    verify_owner_envelope(&t, trust)?;
    Ok(VerifiedTombstone {
        tenant_id: t.tenant_id,
        party_ref: t.party_ref,
        erase_envelope_hash: t.erase_envelope_hash,
        erased_at: t.erased_at,
        server_key_id: t.server_key_id,
    })
}
