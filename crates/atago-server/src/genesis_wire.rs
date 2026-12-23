//! Deterministic CBOR wire codec for all 13 tenant genesis and enrollment routes,
//! plus canonical request digest computation (`ADR-0182`, `RFC §3.2, §4.2, §6.1`).

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MAX_CAPABILITY_CERT_BYTES, MLDSA65_PUBKEY_LEN,
    MLDSA65_SIG_LEN, UUID_LEN,
};

use crate::genesis_constants::{
    DOMAIN_GENESIS_REQUEST_DIGEST, GENESIS_MAX_BODY_BYTES, GENESIS_MODE_DIRECT,
    GENESIS_MODE_PENDING, HASH32_LEN, POW_NONCE_LEN,
};
use crate::genesis_error::GenesisError;
use crate::genesis_gate::PowProof;
use crate::wire_cbor::WIRE_SCHEMA_V1;

const KEY_SCHEMA: &str = "schema";
const KEY_REGISTRATION_ID: &str = "registration_id";
const KEY_CHALLENGE_ID: &str = "challenge_id";
const KEY_NONCE: &str = "nonce";
const KEY_TARGET_BITS: &str = "target_bits";
const KEY_RESERVED_TENANT_ID: &str = "reserved_tenant_id";
const KEY_EXPIRES_AT_US: &str = "expires_at_us";
const KEY_CHALLENGE_TOKEN: &str = "challenge_token";
const KEY_SOLUTION_NONCE: &str = "solution_nonce";
const KEY_STORE_NAME: &str = "store_name";
const KEY_INDUSTRY_PRESET_ID: &str = "industry_preset_id";
const KEY_WHATSAPP_E164: &str = "whatsapp_e164";
const KEY_EMAIL: &str = "email";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_OWNER_KEY_ID: &str = "owner_key_id";
const KEY_OWNER_ED25519_PUB: &str = "owner_ed25519_pub";
const KEY_OWNER_ACTOR_ID: &str = "owner_actor_id";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_DEVICE_ED25519_PUB: &str = "device_ed25519_pub";
const KEY_DEVICE_MLDSA65_PUB: &str = "device_mldsa65_pub";
const KEY_ACTOR_ID: &str = "actor_id";
const KEY_ACTOR_ED25519_PUB: &str = "actor_ed25519_pub";
const KEY_DISPLAY_NAME: &str = "display_name";
const KEY_ROLE_NAME: &str = "role_name";
const KEY_CERT_ID: &str = "cert_id";
const KEY_CERT_CBOR: &str = "cert_cbor";
const KEY_OWNER_SIG_ED25519: &str = "owner_sig_ed25519";
const KEY_SIG_OWNER_POP: &str = "sig_owner_pop";
const KEY_SIG_DEVICE_POP: &str = "sig_device_pop";
const KEY_SIG_DEVICE_MLDSA65_POP: &str = "sig_device_mldsa65_pop";
const KEY_SIG_ACTOR_POP: &str = "sig_actor_pop";
const KEY_CLAIM_ID: &str = "claim_id";
const KEY_CLAIM_CODE: &str = "claim_code";
const KEY_JOIN_CODE_ID: &str = "join_code_id";
const KEY_JOIN_CODE: &str = "join_code";
const KEY_QR_PAYLOAD: &str = "qr_payload";
const KEY_CODE_ALREADY_ISSUED: &str = "code_already_issued";
const KEY_NOTICE: &str = "notice";
const KEY_REQUEST_ID: &str = "request_id";
const KEY_TS_MICROS: &str = "ts_micros";
const KEY_SIG_STATUS_POP: &str = "sig_status_pop";
const KEY_SIG_DEVICE_ED25519: &str = "sig_device_ed25519";
const KEY_SIG_DEVICE_MLDSA65: &str = "sig_device_mldsa65";
const KEY_SIG_ACTOR_ED25519: &str = "sig_actor_ed25519";
const KEY_STATUS: &str = "status";
const KEY_ISSUED_CERT_ID: &str = "issued_cert_id";
const KEY_REJECT_CODE: &str = "reject_code";
const KEY_KIND: &str = "kind";
const KEY_CREATED_AT_US: &str = "created_at_us";
const KEY_ITEMS: &str = "items";
const KEY_MODE: &str = "mode";
const KEY_REPLAYED: &str = "replayed";

type MapEntries<'a> = &'a [(&'a str, CborValue<'a>)];

fn lookup<'a>(entries: MapEntries<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, val)| val)
}

fn decode_checked_map(bytes: &[u8]) -> Result<CborValue<'_>, GenesisError> {
    if bytes.is_empty() || bytes.len() > GENESIS_MAX_BODY_BYTES {
        return Err(GenesisError::InvalidInputField);
    }
    decode_deterministic(bytes).map_err(|_| GenesisError::InvalidInputField)
}

fn expect_exact_keys<'a>(
    root: &'a CborValue<'a>,
    expected: &[&str],
) -> Result<MapEntries<'a>, GenesisError> {
    let entries = match root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(GenesisError::InvalidInputField),
    };
    if entries.len() != expected.len() {
        return Err(GenesisError::InvalidInputField);
    }
    if !expected.iter().all(|k| lookup(entries, k).is_some()) {
        return Err(GenesisError::InvalidInputField);
    }
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => Ok(entries),
        _ => Err(GenesisError::InvalidInputField),
    }
}

fn expect_allowed_keys<'a>(
    root: &'a CborValue<'a>,
    required: &[&str],
    optional: &[&str],
) -> Result<MapEntries<'a>, GenesisError> {
    let entries = match root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(GenesisError::InvalidInputField),
    };
    if !required.iter().all(|k| lookup(entries, k).is_some()) {
        return Err(GenesisError::InvalidInputField);
    }
    let all_allowed = entries
        .iter()
        .all(|(k, _)| required.contains(k) || optional.contains(k));
    if !all_allowed {
        return Err(GenesisError::InvalidInputField);
    }
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => Ok(entries),
        _ => Err(GenesisError::InvalidInputField),
    }
}

fn req_bytes<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a [u8], GenesisError> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => Ok(raw),
        _ => Err(GenesisError::InvalidInputField),
    }
}

fn req_fixed<const N: usize>(entries: MapEntries<'_>, key: &str) -> Result<[u8; N], GenesisError> {
    let raw = req_bytes(entries, key)?;
    <[u8; N]>::try_from(raw).map_err(|_| GenesisError::InvalidInputField)
}

fn req_text<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a str, GenesisError> {
    match lookup(entries, key) {
        Some(CborValue::Text(s)) => Ok(s),
        _ => Err(GenesisError::InvalidInputField),
    }
}

fn opt_text(entries: MapEntries<'_>, key: &str) -> Result<Option<String>, GenesisError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Text(s)) => Ok(Some((*s).to_owned())),
        _ => Err(GenesisError::InvalidInputField),
    }
}

fn req_u64(entries: MapEntries<'_>, key: &str) -> Result<u64, GenesisError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        _ => Err(GenesisError::InvalidInputField),
    }
}

fn req_i64(entries: MapEntries<'_>, key: &str) -> Result<i64, GenesisError> {
    i64::try_from(req_u64(entries, key)?).map_err(|_| GenesisError::InvalidInputField)
}

fn req_u8(entries: MapEntries<'_>, key: &str) -> Result<u8, GenesisError> {
    u8::try_from(req_u64(entries, key)?).map_err(|_| GenesisError::InvalidInputField)
}

fn to_u64(v: i64) -> Result<u64, GenesisError> {
    u64::try_from(v).map_err(|_| GenesisError::InvalidInputField)
}

fn encode_checked(root: &CborValue<'_>) -> Result<Vec<u8>, GenesisError> {
    let out = encode(root).map_err(|_| GenesisError::InvalidInputField)?;
    if out.len() > GENESIS_MAX_BODY_BYTES {
        return Err(GenesisError::InvalidInputField);
    }
    Ok(out)
}

fn decode_pow_proof(entries: MapEntries<'_>) -> Result<PowProof, GenesisError> {
    Ok(PowProof {
        challenge_id: req_fixed::<UUID_LEN>(entries, KEY_CHALLENGE_ID)?,
        nonce: req_fixed::<POW_NONCE_LEN>(entries, KEY_NONCE)?,
        target_bits: req_u8(entries, KEY_TARGET_BITS)?,
        reserved_tenant_id: req_fixed::<UUID_LEN>(entries, KEY_RESERVED_TENANT_ID)?,
        expires_at_us: req_i64(entries, KEY_EXPIRES_AT_US)?,
        challenge_token: req_fixed::<HASH32_LEN>(entries, KEY_CHALLENGE_TOKEN)?,
        solution_nonce: req_u64(entries, KEY_SOLUTION_NONCE)?,
    })
}

/// Borrowed payload fields hashed for `DirectGenesis` idempotency (excludes `PowProof`).
#[derive(Debug, Clone, Copy)]
pub struct DirectGenesisDigestInput<'a> {
    pub store_name: &'a str,
    pub industry_preset_id: &'a str,
    pub whatsapp_e164: &'a str,
    pub email: Option<&'a str>,
    pub owner_key_id: &'a [u8; UUID_LEN],
    pub owner_ed25519_pub: &'a [u8; ED25519_PUBKEY_LEN],
    pub owner_actor_id: &'a [u8; UUID_LEN],
    pub device_id: &'a [u8; UUID_LEN],
    pub device_ed25519_pub: &'a [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: &'a [u8],
    pub cert_id: &'a [u8; UUID_LEN],
    pub cert_cbor: &'a [u8],
}

/// Computes `BLAKE3("ATAGO_GENESIS_REQ_V1:" || canonical_cbor)` for `DirectGenesis`,
/// binding store metadata, owner/device keys, and initial certificate without `PowProof`.
pub fn compute_direct_request_digest(
    input: &DirectGenesisDigestInput<'_>,
) -> Result<[u8; HASH32_LEN], GenesisError> {
    let mut entries = vec![
        (KEY_MODE, CborValue::Text(GENESIS_MODE_DIRECT)),
        (KEY_STORE_NAME, CborValue::Text(input.store_name)),
        (
            KEY_INDUSTRY_PRESET_ID,
            CborValue::Text(input.industry_preset_id),
        ),
        (KEY_WHATSAPP_E164, CborValue::Text(input.whatsapp_e164)),
        (KEY_OWNER_KEY_ID, CborValue::Bytes(input.owner_key_id)),
        (
            KEY_OWNER_ED25519_PUB,
            CborValue::Bytes(input.owner_ed25519_pub),
        ),
        (KEY_OWNER_ACTOR_ID, CborValue::Bytes(input.owner_actor_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(input.device_id)),
        (
            KEY_DEVICE_ED25519_PUB,
            CborValue::Bytes(input.device_ed25519_pub),
        ),
        (
            KEY_DEVICE_MLDSA65_PUB,
            CborValue::Bytes(input.device_mldsa65_pub),
        ),
        (KEY_CERT_ID, CborValue::Bytes(input.cert_id)),
        (KEY_CERT_CBOR, CborValue::Bytes(input.cert_cbor)),
    ];
    if let Some(mail) = input.email {
        entries.push((KEY_EMAIL, CborValue::Text(mail)));
    }
    hash_request_digest(entries)
}

/// Computes `BLAKE3("ATAGO_GENESIS_REQ_V1:" || canonical_cbor)` for `PendingGenesis`
/// without `PowProof` fields.
pub fn compute_pending_request_digest(
    store_name: &str,
    industry_preset_id: &str,
    whatsapp_e164: &str,
    email: Option<&str>,
) -> Result<[u8; HASH32_LEN], GenesisError> {
    let mut entries = vec![
        (KEY_MODE, CborValue::Text(GENESIS_MODE_PENDING)),
        (KEY_STORE_NAME, CborValue::Text(store_name)),
        (KEY_INDUSTRY_PRESET_ID, CborValue::Text(industry_preset_id)),
        (KEY_WHATSAPP_E164, CborValue::Text(whatsapp_e164)),
    ];
    if let Some(mail) = email {
        entries.push((KEY_EMAIL, CborValue::Text(mail)));
    }
    hash_request_digest(entries)
}

fn hash_request_digest(
    entries: Vec<(&str, CborValue<'_>)>,
) -> Result<[u8; HASH32_LEN], GenesisError> {
    let cbor = encode(&CborValue::Map(entries)).map_err(|_| GenesisError::InvalidInputField)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_GENESIS_REQUEST_DIGEST);
    hasher.update(&cbor);
    Ok(*hasher.finalize().as_bytes())
}

fn check_cert_cbor_len(cert_cbor: &[u8]) -> Result<(), GenesisError> {
    if cert_cbor.is_empty() || cert_cbor.len() > MAX_CAPABILITY_CERT_BYTES {
        return Err(GenesisError::InvalidInputField);
    }
    Ok(())
}

// ============================================================================
// 1. POST /v1/genesis/challenge
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisChallengeRequest;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisChallengeReply {
    pub challenge_id: [u8; UUID_LEN],
    pub nonce: [u8; POW_NONCE_LEN],
    pub target_bits: u8,
    pub reserved_tenant_id: [u8; UUID_LEN],
    pub expires_at_us: i64,
    pub challenge_token: [u8; HASH32_LEN],
}

pub fn decode_genesis_challenge_request(
    bytes: &[u8],
) -> Result<GenesisChallengeRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let _ = expect_exact_keys(&root, &[KEY_SCHEMA])?;
    Ok(GenesisChallengeRequest)
}

pub fn encode_genesis_challenge_reply(
    reply: &GenesisChallengeReply,
) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_CHALLENGE_ID, CborValue::Bytes(&reply.challenge_id)),
        (KEY_NONCE, CborValue::Bytes(&reply.nonce)),
        (
            KEY_TARGET_BITS,
            CborValue::Uint(u64::from(reply.target_bits)),
        ),
        (
            KEY_RESERVED_TENANT_ID,
            CborValue::Bytes(&reply.reserved_tenant_id),
        ),
        (
            KEY_EXPIRES_AT_US,
            CborValue::Uint(to_u64(reply.expires_at_us)?),
        ),
        (
            KEY_CHALLENGE_TOKEN,
            CborValue::Bytes(&reply.challenge_token),
        ),
    ]))
}

// ============================================================================
// 2. POST /v1/genesis/direct
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectGenesisRequest {
    pub registration_id: [u8; UUID_LEN],
    pub pow: PowProof,
    pub store_name: String,
    pub industry_preset_id: String,
    pub whatsapp_e164: String,
    pub email: Option<String>,
    pub owner_key_id: [u8; UUID_LEN],
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub owner_actor_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub cert_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_owner_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_mldsa65_pop: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectGenesisReply {
    pub tenant_id: [u8; UUID_LEN],
    pub replayed: bool,
}

pub fn decode_direct_genesis_request(bytes: &[u8]) -> Result<DirectGenesisRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let required = [
        KEY_SCHEMA,
        KEY_REGISTRATION_ID,
        KEY_CHALLENGE_ID,
        KEY_NONCE,
        KEY_TARGET_BITS,
        KEY_RESERVED_TENANT_ID,
        KEY_EXPIRES_AT_US,
        KEY_CHALLENGE_TOKEN,
        KEY_SOLUTION_NONCE,
        KEY_STORE_NAME,
        KEY_INDUSTRY_PRESET_ID,
        KEY_WHATSAPP_E164,
        KEY_OWNER_KEY_ID,
        KEY_OWNER_ED25519_PUB,
        KEY_OWNER_ACTOR_ID,
        KEY_DEVICE_ID,
        KEY_DEVICE_ED25519_PUB,
        KEY_DEVICE_MLDSA65_PUB,
        KEY_CERT_ID,
        KEY_CERT_CBOR,
        KEY_OWNER_SIG_ED25519,
        KEY_SIG_OWNER_POP,
        KEY_SIG_DEVICE_POP,
        KEY_SIG_DEVICE_MLDSA65_POP,
    ];
    let entries = expect_allowed_keys(&root, &required, &[KEY_EMAIL])?;
    let mldsa_pub = req_bytes(entries, KEY_DEVICE_MLDSA65_PUB)?;
    let mldsa_sig = req_bytes(entries, KEY_SIG_DEVICE_MLDSA65_POP)?;
    if mldsa_pub.len() != MLDSA65_PUBKEY_LEN || mldsa_sig.len() != MLDSA65_SIG_LEN {
        return Err(GenesisError::DeviceKeyInvalidOrPopFailed);
    }
    let cert_cbor = req_bytes(entries, KEY_CERT_CBOR)?;
    check_cert_cbor_len(cert_cbor)?;
    Ok(DirectGenesisRequest {
        registration_id: req_fixed::<UUID_LEN>(entries, KEY_REGISTRATION_ID)?,
        pow: decode_pow_proof(entries)?,
        store_name: req_text(entries, KEY_STORE_NAME)?.to_owned(),
        industry_preset_id: req_text(entries, KEY_INDUSTRY_PRESET_ID)?.to_owned(),
        whatsapp_e164: req_text(entries, KEY_WHATSAPP_E164)?.to_owned(),
        email: opt_text(entries, KEY_EMAIL)?,
        owner_key_id: req_fixed::<UUID_LEN>(entries, KEY_OWNER_KEY_ID)?,
        owner_ed25519_pub: req_fixed::<ED25519_PUBKEY_LEN>(entries, KEY_OWNER_ED25519_PUB)?,
        owner_actor_id: req_fixed::<UUID_LEN>(entries, KEY_OWNER_ACTOR_ID)?,
        device_id: req_fixed::<UUID_LEN>(entries, KEY_DEVICE_ID)?,
        device_ed25519_pub: req_fixed::<ED25519_PUBKEY_LEN>(entries, KEY_DEVICE_ED25519_PUB)?,
        device_mldsa65_pub: mldsa_pub.to_vec(),
        cert_id: req_fixed::<UUID_LEN>(entries, KEY_CERT_ID)?,
        cert_cbor: cert_cbor.to_vec(),
        owner_sig_ed25519: req_fixed::<ED25519_SIG_LEN>(entries, KEY_OWNER_SIG_ED25519)?,
        sig_owner_pop: req_fixed::<ED25519_SIG_LEN>(entries, KEY_SIG_OWNER_POP)?,
        sig_device_pop: req_fixed::<ED25519_SIG_LEN>(entries, KEY_SIG_DEVICE_POP)?,
        sig_device_mldsa65_pop: mldsa_sig.to_vec(),
    })
}

pub fn encode_direct_genesis_reply(reply: &DirectGenesisReply) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_REPLAYED, CborValue::Uint(u64::from(reply.replayed))),
    ]))
}

// ============================================================================
// 3. POST /v1/genesis/pending
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingGenesisRequest {
    pub registration_id: [u8; UUID_LEN],
    pub pow: PowProof,
    pub store_name: String,
    pub industry_preset_id: String,
    pub whatsapp_e164: String,
    pub email: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingGenesisReply {
    pub claim_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub claim_code: Option<String>,
    pub qr_payload: Option<String>,
    pub expires_at_us: i64,
    pub code_already_issued: bool,
    pub notice: Option<String>,
}

pub fn decode_pending_genesis_request(bytes: &[u8]) -> Result<PendingGenesisRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let required = [
        KEY_SCHEMA,
        KEY_REGISTRATION_ID,
        KEY_CHALLENGE_ID,
        KEY_NONCE,
        KEY_TARGET_BITS,
        KEY_RESERVED_TENANT_ID,
        KEY_EXPIRES_AT_US,
        KEY_CHALLENGE_TOKEN,
        KEY_SOLUTION_NONCE,
        KEY_STORE_NAME,
        KEY_INDUSTRY_PRESET_ID,
        KEY_WHATSAPP_E164,
    ];
    let entries = expect_allowed_keys(&root, &required, &[KEY_EMAIL])?;
    Ok(PendingGenesisRequest {
        registration_id: req_fixed::<UUID_LEN>(entries, KEY_REGISTRATION_ID)?,
        pow: decode_pow_proof(entries)?,
        store_name: req_text(entries, KEY_STORE_NAME)?.to_owned(),
        industry_preset_id: req_text(entries, KEY_INDUSTRY_PRESET_ID)?.to_owned(),
        whatsapp_e164: req_text(entries, KEY_WHATSAPP_E164)?.to_owned(),
        email: opt_text(entries, KEY_EMAIL)?,
    })
}

pub fn encode_pending_genesis_reply(reply: &PendingGenesisReply) -> Result<Vec<u8>, GenesisError> {
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_CLAIM_ID, CborValue::Bytes(&reply.claim_id)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (
            KEY_EXPIRES_AT_US,
            CborValue::Uint(to_u64(reply.expires_at_us)?),
        ),
        (
            KEY_CODE_ALREADY_ISSUED,
            CborValue::Uint(u64::from(reply.code_already_issued)),
        ),
    ];
    if let Some(code) = reply.claim_code.as_deref() {
        entries.push((KEY_CLAIM_CODE, CborValue::Text(code)));
    }
    if let Some(qr) = reply.qr_payload.as_deref() {
        entries.push((KEY_QR_PAYLOAD, CborValue::Text(qr)));
    }
    if let Some(notice) = reply.notice.as_deref() {
        entries.push((KEY_NOTICE, CborValue::Text(notice)));
    }
    encode_checked(&CborValue::Map(entries))
}

// ============================================================================
// 4. POST /v1/genesis/claim/prepare
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimPrepareRequest {
    pub claim_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimPrepareReply {
    pub claim_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub store_name: String,
    pub industry_preset_id: String,
    pub expires_at_us: i64,
}

pub fn decode_claim_prepare_request(bytes: &[u8]) -> Result<ClaimPrepareRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_exact_keys(&root, &[KEY_SCHEMA, KEY_CLAIM_CODE])?;
    Ok(ClaimPrepareRequest {
        claim_code: req_text(entries, KEY_CLAIM_CODE)?.to_owned(),
    })
}

pub fn encode_claim_prepare_reply(reply: &ClaimPrepareReply) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_CLAIM_ID, CborValue::Bytes(&reply.claim_id)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_STORE_NAME, CborValue::Text(&reply.store_name)),
        (
            KEY_INDUSTRY_PRESET_ID,
            CborValue::Text(&reply.industry_preset_id),
        ),
        (
            KEY_EXPIRES_AT_US,
            CborValue::Uint(to_u64(reply.expires_at_us)?),
        ),
    ]))
}

// ============================================================================
// 5. POST /v1/genesis/claim/commit
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimCommitRequest {
    pub claim_code: String,
    pub owner_key_id: [u8; UUID_LEN],
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub owner_actor_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub cert_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_owner_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_mldsa65_pop: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimCommitReply {
    pub tenant_id: [u8; UUID_LEN],
    pub store_name: String,
    pub industry_preset_id: String,
}

pub fn decode_claim_commit_request(bytes: &[u8]) -> Result<ClaimCommitRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let required = [
        KEY_SCHEMA,
        KEY_CLAIM_CODE,
        KEY_OWNER_KEY_ID,
        KEY_OWNER_ED25519_PUB,
        KEY_OWNER_ACTOR_ID,
        KEY_DEVICE_ID,
        KEY_DEVICE_ED25519_PUB,
        KEY_DEVICE_MLDSA65_PUB,
        KEY_CERT_ID,
        KEY_CERT_CBOR,
        KEY_OWNER_SIG_ED25519,
        KEY_SIG_OWNER_POP,
        KEY_SIG_DEVICE_POP,
        KEY_SIG_DEVICE_MLDSA65_POP,
    ];
    let entries = expect_exact_keys(&root, &required)?;
    let mldsa_pub = req_bytes(entries, KEY_DEVICE_MLDSA65_PUB)?;
    let mldsa_sig = req_bytes(entries, KEY_SIG_DEVICE_MLDSA65_POP)?;
    if mldsa_pub.len() != MLDSA65_PUBKEY_LEN || mldsa_sig.len() != MLDSA65_SIG_LEN {
        return Err(GenesisError::DeviceKeyInvalidOrPopFailed);
    }
    let cert_cbor = req_bytes(entries, KEY_CERT_CBOR)?;
    check_cert_cbor_len(cert_cbor)?;
    Ok(ClaimCommitRequest {
        claim_code: req_text(entries, KEY_CLAIM_CODE)?.to_owned(),
        owner_key_id: req_fixed::<UUID_LEN>(entries, KEY_OWNER_KEY_ID)?,
        owner_ed25519_pub: req_fixed::<ED25519_PUBKEY_LEN>(entries, KEY_OWNER_ED25519_PUB)?,
        owner_actor_id: req_fixed::<UUID_LEN>(entries, KEY_OWNER_ACTOR_ID)?,
        device_id: req_fixed::<UUID_LEN>(entries, KEY_DEVICE_ID)?,
        device_ed25519_pub: req_fixed::<ED25519_PUBKEY_LEN>(entries, KEY_DEVICE_ED25519_PUB)?,
        device_mldsa65_pub: mldsa_pub.to_vec(),
        cert_id: req_fixed::<UUID_LEN>(entries, KEY_CERT_ID)?,
        cert_cbor: cert_cbor.to_vec(),
        owner_sig_ed25519: req_fixed::<ED25519_SIG_LEN>(entries, KEY_OWNER_SIG_ED25519)?,
        sig_owner_pop: req_fixed::<ED25519_SIG_LEN>(entries, KEY_SIG_OWNER_POP)?,
        sig_device_pop: req_fixed::<ED25519_SIG_LEN>(entries, KEY_SIG_DEVICE_POP)?,
        sig_device_mldsa65_pop: mldsa_sig.to_vec(),
    })
}

pub fn encode_claim_commit_reply(reply: &ClaimCommitReply) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_STORE_NAME, CborValue::Text(&reply.store_name)),
        (
            KEY_INDUSTRY_PRESET_ID,
            CborValue::Text(&reply.industry_preset_id),
        ),
    ]))
}

// ============================================================================
// 6-7. Join Code Create / Revoke (Owner Jalur B)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateJoinCodeReply {
    pub join_code_id: [u8; UUID_LEN],
    pub join_code: String,
    pub qr_payload: String,
    pub expires_at_us: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeJoinCodeRequest {
    pub join_code_id: [u8; UUID_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeJoinCodeReply {
    pub join_code_id: [u8; UUID_LEN],
    pub status: String,
}

pub fn decode_create_join_code_request(bytes: &[u8]) -> Result<(), GenesisError> {
    let root = decode_checked_map(bytes)?;
    let _ = expect_exact_keys(&root, &[KEY_SCHEMA])?;
    Ok(())
}

pub fn encode_create_join_code_reply(reply: &CreateJoinCodeReply) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_JOIN_CODE_ID, CborValue::Bytes(&reply.join_code_id)),
        (KEY_JOIN_CODE, CborValue::Text(&reply.join_code)),
        (KEY_QR_PAYLOAD, CborValue::Text(&reply.qr_payload)),
        (
            KEY_EXPIRES_AT_US,
            CborValue::Uint(to_u64(reply.expires_at_us)?),
        ),
    ]))
}

pub fn decode_revoke_join_code_request(
    bytes: &[u8],
) -> Result<RevokeJoinCodeRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_exact_keys(&root, &[KEY_SCHEMA, KEY_JOIN_CODE_ID])?;
    Ok(RevokeJoinCodeRequest {
        join_code_id: req_fixed::<UUID_LEN>(entries, KEY_JOIN_CODE_ID)?,
    })
}

pub fn encode_revoke_join_code_reply(reply: &RevokeJoinCodeReply) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_JOIN_CODE_ID, CborValue::Bytes(&reply.join_code_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
    ]))
}

// ============================================================================
// 7b. POST /v1/enrollment/prepare (pre-tenant, read-only, 0 PII)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinPrepareRequest {
    pub join_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinPrepareReply {
    pub tenant_id: [u8; UUID_LEN],
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub expires_at_us: i64,
}

pub fn decode_join_prepare_request(bytes: &[u8]) -> Result<JoinPrepareRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_exact_keys(&root, &[KEY_SCHEMA, KEY_JOIN_CODE])?;
    Ok(JoinPrepareRequest {
        join_code: req_text(entries, KEY_JOIN_CODE)?.to_owned(),
    })
}

pub fn encode_join_prepare_reply(reply: &JoinPrepareReply) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (
            KEY_OWNER_ED25519_PUB,
            CborValue::Bytes(&reply.owner_ed25519_pub),
        ),
        (
            KEY_EXPIRES_AT_US,
            CborValue::Uint(to_u64(reply.expires_at_us)?),
        ),
    ]))
}

// ============================================================================
// 8. POST /v1/enrollment/claim
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentClaimRequest {
    pub join_code: String,
    pub request_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub actor_id: [u8; UUID_LEN],
    pub actor_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub display_name: String,
    pub sig_device_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_mldsa65_pop: Vec<u8>,
    pub sig_actor_pop: [u8; ED25519_SIG_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentClaimReply {
    pub request_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub status: String,
    pub expires_at_us: i64,
}

pub fn decode_enrollment_claim_request(
    bytes: &[u8],
) -> Result<EnrollmentClaimRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let required = [
        KEY_SCHEMA,
        KEY_JOIN_CODE,
        KEY_REQUEST_ID,
        KEY_DEVICE_ID,
        KEY_DEVICE_ED25519_PUB,
        KEY_DEVICE_MLDSA65_PUB,
        KEY_ACTOR_ID,
        KEY_ACTOR_ED25519_PUB,
        KEY_DISPLAY_NAME,
        KEY_SIG_DEVICE_POP,
        KEY_SIG_DEVICE_MLDSA65_POP,
        KEY_SIG_ACTOR_POP,
    ];
    let entries = expect_exact_keys(&root, &required)?;
    let mldsa_pub = req_bytes(entries, KEY_DEVICE_MLDSA65_PUB)?;
    let mldsa_sig = req_bytes(entries, KEY_SIG_DEVICE_MLDSA65_POP)?;
    if mldsa_pub.len() != MLDSA65_PUBKEY_LEN || mldsa_sig.len() != MLDSA65_SIG_LEN {
        return Err(GenesisError::DeviceKeyInvalidOrPopFailed);
    }
    Ok(EnrollmentClaimRequest {
        join_code: req_text(entries, KEY_JOIN_CODE)?.to_owned(),
        request_id: req_fixed::<UUID_LEN>(entries, KEY_REQUEST_ID)?,
        device_id: req_fixed::<UUID_LEN>(entries, KEY_DEVICE_ID)?,
        device_ed25519_pub: req_fixed::<ED25519_PUBKEY_LEN>(entries, KEY_DEVICE_ED25519_PUB)?,
        device_mldsa65_pub: mldsa_pub.to_vec(),
        actor_id: req_fixed::<UUID_LEN>(entries, KEY_ACTOR_ID)?,
        actor_ed25519_pub: req_fixed::<ED25519_PUBKEY_LEN>(entries, KEY_ACTOR_ED25519_PUB)?,
        display_name: req_text(entries, KEY_DISPLAY_NAME)?.to_owned(),
        sig_device_pop: req_fixed::<ED25519_SIG_LEN>(entries, KEY_SIG_DEVICE_POP)?,
        sig_device_mldsa65_pop: mldsa_sig.to_vec(),
        sig_actor_pop: req_fixed::<ED25519_SIG_LEN>(entries, KEY_SIG_ACTOR_POP)?,
    })
}

pub fn encode_enrollment_claim_reply(
    reply: &EnrollmentClaimReply,
) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_REQUEST_ID, CborValue::Bytes(&reply.request_id)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (
            KEY_EXPIRES_AT_US,
            CborValue::Uint(to_u64(reply.expires_at_us)?),
        ),
    ]))
}

// ============================================================================
// 9. POST /v1/enrollment/claim-status
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimStatusRequest {
    pub request_id: [u8; UUID_LEN],
    pub ts_micros: i64,
    pub sig_status_pop: [u8; ED25519_SIG_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimStatusReply {
    pub request_id: [u8; UUID_LEN],
    pub status: String,
    pub issued_cert_id: Option<[u8; UUID_LEN]>,
    pub cert_cbor: Option<Vec<u8>>,
    pub owner_sig_ed25519: Option<[u8; ED25519_SIG_LEN]>,
    pub reject_code: Option<String>,
}

pub fn decode_claim_status_request(bytes: &[u8]) -> Result<ClaimStatusRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_exact_keys(
        &root,
        &[
            KEY_SCHEMA,
            KEY_REQUEST_ID,
            KEY_TS_MICROS,
            KEY_SIG_STATUS_POP,
        ],
    )?;
    Ok(ClaimStatusRequest {
        request_id: req_fixed::<UUID_LEN>(entries, KEY_REQUEST_ID)?,
        ts_micros: req_i64(entries, KEY_TS_MICROS)?,
        sig_status_pop: req_fixed::<ED25519_SIG_LEN>(entries, KEY_SIG_STATUS_POP)?,
    })
}

pub fn encode_claim_status_reply(reply: &ClaimStatusReply) -> Result<Vec<u8>, GenesisError> {
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_REQUEST_ID, CborValue::Bytes(&reply.request_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
    ];
    if let Some(id) = reply.issued_cert_id.as_ref() {
        entries.push((KEY_ISSUED_CERT_ID, CborValue::Bytes(id)));
    }
    if let Some(cbor) = reply.cert_cbor.as_deref() {
        entries.push((KEY_CERT_CBOR, CborValue::Bytes(cbor)));
    }
    if let Some(sig) = reply.owner_sig_ed25519.as_ref() {
        entries.push((KEY_OWNER_SIG_ED25519, CborValue::Bytes(sig)));
    }
    if let Some(code) = reply.reject_code.as_deref() {
        entries.push((KEY_REJECT_CODE, CborValue::Text(code)));
    }
    encode_checked(&CborValue::Map(entries))
}

// ============================================================================
// 10. POST /v1/enrollment/renew-request
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewRequest {
    pub request_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub display_name: String,
    pub ts_micros: i64,
    pub sig_device_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_device_mldsa65: Vec<u8>,
    pub sig_actor_ed25519: [u8; ED25519_SIG_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewRequestReply {
    pub request_id: [u8; UUID_LEN],
    pub status: String,
    pub expires_at_us: i64,
}

pub fn decode_renew_request(bytes: &[u8]) -> Result<RenewRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let required = [
        KEY_SCHEMA,
        KEY_REQUEST_ID,
        KEY_TENANT_ID,
        KEY_DEVICE_ID,
        KEY_ACTOR_ID,
        KEY_DISPLAY_NAME,
        KEY_TS_MICROS,
        KEY_SIG_DEVICE_ED25519,
        KEY_SIG_DEVICE_MLDSA65,
        KEY_SIG_ACTOR_ED25519,
    ];
    let entries = expect_exact_keys(&root, &required)?;
    let mldsa_sig = req_bytes(entries, KEY_SIG_DEVICE_MLDSA65)?;
    if mldsa_sig.len() != MLDSA65_SIG_LEN {
        return Err(GenesisError::DeviceKeyInvalidOrPopFailed);
    }
    Ok(RenewRequest {
        request_id: req_fixed::<UUID_LEN>(entries, KEY_REQUEST_ID)?,
        tenant_id: req_fixed::<UUID_LEN>(entries, KEY_TENANT_ID)?,
        device_id: req_fixed::<UUID_LEN>(entries, KEY_DEVICE_ID)?,
        actor_id: req_fixed::<UUID_LEN>(entries, KEY_ACTOR_ID)?,
        display_name: req_text(entries, KEY_DISPLAY_NAME)?.to_owned(),
        ts_micros: req_i64(entries, KEY_TS_MICROS)?,
        sig_device_ed25519: req_fixed::<ED25519_SIG_LEN>(entries, KEY_SIG_DEVICE_ED25519)?,
        sig_device_mldsa65: mldsa_sig.to_vec(),
        sig_actor_ed25519: req_fixed::<ED25519_SIG_LEN>(entries, KEY_SIG_ACTOR_ED25519)?,
    })
}

pub fn encode_renew_request_reply(reply: &RenewRequestReply) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_REQUEST_ID, CborValue::Bytes(&reply.request_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (
            KEY_EXPIRES_AT_US,
            CborValue::Uint(to_u64(reply.expires_at_us)?),
        ),
    ]))
}

// ============================================================================
// 11-13. Requests List / Approve / Reject (Owner Jalur B)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRequestSummary {
    pub request_id: [u8; UUID_LEN],
    pub kind: String,
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub display_name: String,
    pub role_name: String,
    pub status: String,
    pub expires_at_us: i64,
    pub created_at_us: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEnrollmentRequestsReply {
    pub items: Vec<EnrollmentRequestSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveEnrollmentRequest {
    pub request_id: [u8; UUID_LEN],
    pub cert_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
    pub role_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveEnrollmentReply {
    pub request_id: [u8; UUID_LEN],
    pub status: String,
    pub issued_cert_id: [u8; UUID_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectEnrollmentRequest {
    pub request_id: [u8; UUID_LEN],
    pub reject_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectEnrollmentReply {
    pub request_id: [u8; UUID_LEN],
    pub status: String,
    pub reject_code: String,
}

pub fn decode_list_requests_request(bytes: &[u8]) -> Result<(), GenesisError> {
    let root = decode_checked_map(bytes)?;
    let _ = expect_exact_keys(&root, &[KEY_SCHEMA])?;
    Ok(())
}

pub fn encode_list_requests_reply(
    reply: &ListEnrollmentRequestsReply,
) -> Result<Vec<u8>, GenesisError> {
    let mut maps = Vec::with_capacity(reply.items.len());
    for item in &reply.items {
        maps.push(vec![
            (KEY_REQUEST_ID, CborValue::Bytes(&item.request_id)),
            (KEY_KIND, CborValue::Text(&item.kind)),
            (KEY_DEVICE_ID, CborValue::Bytes(&item.device_id)),
            (KEY_ACTOR_ID, CborValue::Bytes(&item.actor_id)),
            (KEY_DISPLAY_NAME, CborValue::Text(&item.display_name)),
            (KEY_ROLE_NAME, CborValue::Text(&item.role_name)),
            (KEY_STATUS, CborValue::Text(&item.status)),
            (
                KEY_EXPIRES_AT_US,
                CborValue::Uint(to_u64(item.expires_at_us)?),
            ),
            (
                KEY_CREATED_AT_US,
                CborValue::Uint(to_u64(item.created_at_us)?),
            ),
        ]);
    }
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_ITEMS, CborValue::MapList(maps)),
    ]))
}

pub fn decode_approve_request(bytes: &[u8]) -> Result<ApproveEnrollmentRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_exact_keys(
        &root,
        &[
            KEY_SCHEMA,
            KEY_REQUEST_ID,
            KEY_CERT_ID,
            KEY_CERT_CBOR,
            KEY_OWNER_SIG_ED25519,
            KEY_ROLE_NAME,
        ],
    )?;
    let cert_cbor = req_bytes(entries, KEY_CERT_CBOR)?;
    check_cert_cbor_len(cert_cbor)?;
    Ok(ApproveEnrollmentRequest {
        request_id: req_fixed::<UUID_LEN>(entries, KEY_REQUEST_ID)?,
        cert_id: req_fixed::<UUID_LEN>(entries, KEY_CERT_ID)?,
        cert_cbor: cert_cbor.to_vec(),
        owner_sig_ed25519: req_fixed::<ED25519_SIG_LEN>(entries, KEY_OWNER_SIG_ED25519)?,
        role_name: req_text(entries, KEY_ROLE_NAME)?.to_owned(),
    })
}

pub fn encode_approve_reply(reply: &ApproveEnrollmentReply) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_REQUEST_ID, CborValue::Bytes(&reply.request_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (KEY_ISSUED_CERT_ID, CborValue::Bytes(&reply.issued_cert_id)),
    ]))
}

pub fn decode_reject_request(bytes: &[u8]) -> Result<RejectEnrollmentRequest, GenesisError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_exact_keys(&root, &[KEY_SCHEMA, KEY_REQUEST_ID, KEY_REJECT_CODE])?;
    Ok(RejectEnrollmentRequest {
        request_id: req_fixed::<UUID_LEN>(entries, KEY_REQUEST_ID)?,
        reject_code: req_text(entries, KEY_REJECT_CODE)?.to_owned(),
    })
}

pub fn encode_reject_reply(reply: &RejectEnrollmentReply) -> Result<Vec<u8>, GenesisError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_REQUEST_ID, CborValue::Bytes(&reply.request_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (KEY_REJECT_CODE, CborValue::Text(&reply.reject_code)),
    ]))
}
