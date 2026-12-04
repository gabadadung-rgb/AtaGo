//! Deterministic CBOR wire codec matching `atago-server` Jalur B & `WEB_VIRTUAL_TERMINAL`
//! endpoints (`ADR-0125`, `ADR-0128`, `ADR-0129`).

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, MAX_CAPABILITY_CERT_BYTES,
    MAX_EVENT_PAYLOAD_BYTES, MLDSA65_PUBKEY_LEN, UUID_LEN,
};

use crate::readonly_verify::{
    validate_deterministic_payload_readonly, validate_ed25519_pubkey_readonly,
};
use crate::types::{
    EnrollVtDeviceWireInput, IssueCapCertWireInput, TenantVtPolicyWireOutput,
    VtChallengeWireOutput, VtEventWireInput, VtEventWireOutput, WebErrorCode,
};

const WIRE_SCHEMA_V1: u64 = 1;
const MIN_WEBAUTHN_CRED_ID_LEN: usize = 16;
const MAX_WEBAUTHN_CRED_ID_LEN: usize = 1_024;
const MIN_AUTH_DATA_LEN: usize = 37;
const MAX_AUTH_DATA_LEN: usize = 1_024;
const MAX_CLIENT_DATA_JSON_LEN: usize = 2_048;
const MIN_FIDO2_SIG_LEN: usize = 64;
const MAX_FIDO2_SIG_LEN: usize = 128;

const KEY_SCHEMA: &str = "schema";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_ACTOR_ID: &str = "actor_id";
const KEY_EVENT_ID: &str = "event_id";
const KEY_PAYLOAD: &str = "payload";
const KEY_ENABLED: &str = "enabled";
const KEY_VAULT_TIER_POLICY: &str = "vault_tier_policy";
const KEY_VT_ENABLED: &str = "web_virtual_terminal_enabled";
const KEY_ED25519_PUB: &str = "ed25519_pub";
const KEY_MLDSA65_PUB: &str = "mldsa65_pub";
const KEY_LEASE_EXPIRES_AT_US: &str = "lease_expires_at_us";
const KEY_CERT_ID: &str = "cert_id";
const KEY_SUBJECT_ACTOR_ID: &str = "subject_actor_id";
const KEY_CERT_CBOR: &str = "cert_cbor";
const KEY_OWNER_SIG_ED25519: &str = "owner_sig_ed25519";
const KEY_CHALLENGE_ID: &str = "challenge_id";
const KEY_CHALLENGE: &str = "challenge";
const KEY_EXPIRES_AT_US: &str = "expires_at_us";
const KEY_SERVER_NOW_MICROS: &str = "server_now_micros";

const KEY_ACTOR_CHALLENGE_ID: &str = "actor_challenge_id";
const KEY_ACTOR_CREDENTIAL_ID: &str = "actor_credential_id";
const KEY_ACTOR_AUTH_DATA: &str = "actor_authenticator_data";
const KEY_ACTOR_CLIENT_DATA_JSON: &str = "actor_client_data_json";
const KEY_ACTOR_SIGNATURE: &str = "actor_signature";

const KEY_APPROVER_ACTOR_ID: &str = "approver_actor_id";
const KEY_APPROVER_CHALLENGE_ID: &str = "approver_challenge_id";
const KEY_APPROVER_CREDENTIAL_ID: &str = "approver_credential_id";
const KEY_APPROVER_AUTH_DATA: &str = "approver_authenticator_data";
const KEY_APPROVER_CLIENT_DATA_JSON: &str = "approver_client_data_json";
const KEY_APPROVER_SIGNATURE: &str = "approver_signature";

const KEY_DEVICE_PREV_HASH: &str = "device_prev_hash";
const KEY_DEVICE_HEAD_HASH: &str = "device_head_hash";
const KEY_OCCURRED_AT_US: &str = "occurred_at_us";
const KEY_ACTOR_WITNESS_ID: &str = "actor_witness_id";
const KEY_APPROVER_WITNESS_ID: &str = "approver_witness_id";

type MapEntries<'a> = &'a [(&'a str, CborValue<'a>)];

fn lookup<'a>(entries: MapEntries<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, val)| val)
}

fn require_uuid16(entries: MapEntries<'_>, key: &str) -> Result<[u8; UUID_LEN], WebErrorCode> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => {
            <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| WebErrorCode::MalformedWireReply)
        }
        _ => Err(WebErrorCode::MalformedWireReply),
    }
}

fn require_hash32(entries: MapEntries<'_>, key: &str) -> Result<[u8; HASH_LEN], WebErrorCode> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => {
            <[u8; HASH_LEN]>::try_from(*raw).map_err(|_| WebErrorCode::MalformedWireReply)
        }
        _ => Err(WebErrorCode::MalformedWireReply),
    }
}

fn require_i64_uint(entries: MapEntries<'_>, key: &str) -> Result<i64, WebErrorCode> {
    match lookup(entries, key) {
        Some(CborValue::Uint(v)) => i64::try_from(*v).map_err(|_| WebErrorCode::MalformedWireReply),
        _ => Err(WebErrorCode::MalformedWireReply),
    }
}

fn require_text<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a str, WebErrorCode> {
    match lookup(entries, key) {
        Some(CborValue::Text(s)) => Ok(*s),
        _ => Err(WebErrorCode::MalformedWireReply),
    }
}

fn validate_assertion_slice_bounds(
    cred_id: &[u8],
    auth_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
    user_verified: bool,
) -> Result<(), WebErrorCode> {
    if !user_verified {
        return Err(WebErrorCode::Fido2UserVerificationRequired);
    }
    if !(MIN_WEBAUTHN_CRED_ID_LEN..=MAX_WEBAUTHN_CRED_ID_LEN).contains(&cred_id.len())
        || !(MIN_AUTH_DATA_LEN..=MAX_AUTH_DATA_LEN).contains(&auth_data.len())
        || !(2..=MAX_CLIENT_DATA_JSON_LEN).contains(&client_data_json.len())
        || !(MIN_FIDO2_SIG_LEN..=MAX_FIDO2_SIG_LEN).contains(&signature.len())
    {
        return Err(WebErrorCode::InvalidPayloadShape);
    }
    Ok(())
}

/// Encodes `POST /v1/b/vt/policy` request body.
pub fn encode_set_vt_policy_request_cbor(enabled: bool) -> Result<Vec<u8>, WebErrorCode> {
    encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_ENABLED, CborValue::Uint(u64::from(enabled))),
    ]))
    .map_err(|_| WebErrorCode::InvalidPayloadShape)
}

/// Decodes `POST /v1/b/vt/policy` reply body.
pub fn decode_set_vt_policy_reply_cbor(
    bytes: &[u8],
) -> Result<TenantVtPolicyWireOutput, WebErrorCode> {
    let root = decode_deterministic(bytes).map_err(|_| WebErrorCode::MalformedWireReply)?;
    let entries = match &root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(WebErrorCode::MalformedWireReply),
    };
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => {}
        _ => return Err(WebErrorCode::MalformedWireReply),
    }
    let enabled_u64 = match lookup(entries, KEY_VT_ENABLED) {
        Some(CborValue::Uint(v)) => *v,
        _ => return Err(WebErrorCode::MalformedWireReply),
    };
    let web_virtual_terminal_enabled = match enabled_u64 {
        0 => false,
        1 => true,
        _ => return Err(WebErrorCode::MalformedWireReply),
    };
    Ok(TenantVtPolicyWireOutput {
        tenant_id: require_uuid16(entries, KEY_TENANT_ID)?,
        vault_tier_policy: String::from(require_text(entries, KEY_VAULT_TIER_POLICY)?),
        web_virtual_terminal_enabled,
        server_now_micros: require_i64_uint(entries, KEY_SERVER_NOW_MICROS)?,
    })
}

/// Encodes `POST /v1/b/vt/devices/enroll` request body (public keys only; KMS holds private keys).
pub fn encode_enroll_vt_device_request_cbor(
    input: &EnrollVtDeviceWireInput<'_>,
) -> Result<Vec<u8>, WebErrorCode> {
    let _ = validate_ed25519_pubkey_readonly(input.ed25519_pub)?;
    if input.mldsa65_pub.len() != MLDSA65_PUBKEY_LEN || input.lease_expires_at_us <= 0 {
        return Err(WebErrorCode::InvalidPublicKeyOrSignature);
    }
    let lease_u64 = u64::try_from(input.lease_expires_at_us)
        .map_err(|_| WebErrorCode::InvalidQuantityOrAmount)?;
    encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_DEVICE_ID, CborValue::Bytes(input.device_id)),
        (KEY_ED25519_PUB, CborValue::Bytes(input.ed25519_pub)),
        (KEY_MLDSA65_PUB, CborValue::Bytes(input.mldsa65_pub)),
        (KEY_LEASE_EXPIRES_AT_US, CborValue::Uint(lease_u64)),
    ]))
    .map_err(|_| WebErrorCode::InvalidPayloadShape)
}

/// Encodes `POST /v1/b/certs/issue` request body (signed offline on the Owner's Class A device).
pub fn encode_issue_cap_cert_request_cbor(
    input: &IssueCapCertWireInput<'_>,
) -> Result<Vec<u8>, WebErrorCode> {
    if input.cert_cbor.is_empty()
        || input.cert_cbor.len() > MAX_CAPABILITY_CERT_BYTES
        || input.owner_sig_ed25519.len() != ED25519_SIG_LEN
        || input.ed25519_sig_is_all_zero()
    {
        return Err(WebErrorCode::InvalidCapabilityCert);
    }
    encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_CERT_ID, CborValue::Bytes(input.cert_id)),
        (
            KEY_SUBJECT_ACTOR_ID,
            CborValue::Bytes(input.subject_actor_id),
        ),
        (KEY_CERT_CBOR, CborValue::Bytes(input.cert_cbor)),
        (
            KEY_OWNER_SIG_ED25519,
            CborValue::Bytes(input.owner_sig_ed25519),
        ),
    ]))
    .map_err(|_| WebErrorCode::InvalidPayloadShape)
}

impl IssueCapCertWireInput<'_> {
    fn ed25519_sig_is_all_zero(&self) -> bool {
        self.owner_sig_ed25519.iter().all(|b| *b == 0)
    }
}

/// Encodes `POST /v1/b/vt/challenge` request body.
pub fn encode_vt_challenge_request_cbor(
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
) -> Result<Vec<u8>, WebErrorCode> {
    encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(device_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
    ]))
    .map_err(|_| WebErrorCode::InvalidPayloadShape)
}

/// Decodes `POST /v1/b/vt/challenge` reply body.
pub fn decode_vt_challenge_reply_cbor(bytes: &[u8]) -> Result<VtChallengeWireOutput, WebErrorCode> {
    let root = decode_deterministic(bytes).map_err(|_| WebErrorCode::MalformedWireReply)?;
    let entries = match &root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(WebErrorCode::MalformedWireReply),
    };
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => {}
        _ => return Err(WebErrorCode::MalformedWireReply),
    }
    Ok(VtChallengeWireOutput {
        tenant_id: require_uuid16(entries, KEY_TENANT_ID)?,
        device_id: require_uuid16(entries, KEY_DEVICE_ID)?,
        actor_id: require_uuid16(entries, KEY_ACTOR_ID)?,
        challenge_id: require_uuid16(entries, KEY_CHALLENGE_ID)?,
        challenge: require_hash32(entries, KEY_CHALLENGE)?,
        expires_at_us: require_i64_uint(entries, KEY_EXPIRES_AT_US)?,
        server_now_micros: require_i64_uint(entries, KEY_SERVER_NOW_MICROS)?,
    })
}

/// Encodes `POST /v1/b/vt/events` request body with actor (and optional approver) FIDO2 assertions.
pub fn encode_vt_event_request_cbor(req: &VtEventWireInput<'_>) -> Result<Vec<u8>, WebErrorCode> {
    if req.payload_cbor.is_empty() || req.payload_cbor.len() > MAX_EVENT_PAYLOAD_BYTES {
        return Err(WebErrorCode::InvalidPayloadShape);
    }
    validate_deterministic_payload_readonly(req.payload_cbor)?;
    validate_assertion_slice_bounds(
        req.actor.credential_id,
        req.actor.authenticator_data,
        req.actor.client_data_json,
        req.actor.signature,
        req.actor.user_verified,
    )?;

    let mut pairs = Vec::with_capacity(17);
    pairs.push((KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)));
    pairs.push((KEY_TENANT_ID, CborValue::Bytes(req.tenant_id)));
    pairs.push((KEY_DEVICE_ID, CborValue::Bytes(req.device_id)));
    pairs.push((KEY_EVENT_ID, CborValue::Bytes(req.event_id)));
    pairs.push((KEY_ACTOR_ID, CborValue::Bytes(req.actor.actor_id)));
    pairs.push((KEY_PAYLOAD, CborValue::Bytes(req.payload_cbor)));
    pairs.push((
        KEY_ACTOR_CHALLENGE_ID,
        CborValue::Bytes(req.actor.challenge_id),
    ));
    pairs.push((
        KEY_ACTOR_CREDENTIAL_ID,
        CborValue::Bytes(req.actor.credential_id),
    ));
    pairs.push((
        KEY_ACTOR_AUTH_DATA,
        CborValue::Bytes(req.actor.authenticator_data),
    ));
    pairs.push((
        KEY_ACTOR_CLIENT_DATA_JSON,
        CborValue::Bytes(req.actor.client_data_json),
    ));
    pairs.push((KEY_ACTOR_SIGNATURE, CborValue::Bytes(req.actor.signature)));

    if let Some(app) = &req.approver {
        if app.actor_id == req.actor.actor_id || app.challenge_id == req.actor.challenge_id {
            return Err(WebErrorCode::ApproverMustDifferFromActor);
        }
        validate_assertion_slice_bounds(
            app.credential_id,
            app.authenticator_data,
            app.client_data_json,
            app.signature,
            app.user_verified,
        )?;
        pairs.push((KEY_APPROVER_ACTOR_ID, CborValue::Bytes(app.actor_id)));
        pairs.push((
            KEY_APPROVER_CHALLENGE_ID,
            CborValue::Bytes(app.challenge_id),
        ));
        pairs.push((
            KEY_APPROVER_CREDENTIAL_ID,
            CborValue::Bytes(app.credential_id),
        ));
        pairs.push((
            KEY_APPROVER_AUTH_DATA,
            CborValue::Bytes(app.authenticator_data),
        ));
        pairs.push((
            KEY_APPROVER_CLIENT_DATA_JSON,
            CborValue::Bytes(app.client_data_json),
        ));
        pairs.push((KEY_APPROVER_SIGNATURE, CborValue::Bytes(app.signature)));
    }

    encode(&CborValue::Map(pairs)).map_err(|_| WebErrorCode::InvalidPayloadShape)
}

/// Decodes `POST /v1/b/vt/events` reply body containing server-signed chain head & witness IDs.
pub fn decode_vt_event_reply_cbor(bytes: &[u8]) -> Result<VtEventWireOutput, WebErrorCode> {
    let root = decode_deterministic(bytes).map_err(|_| WebErrorCode::MalformedWireReply)?;
    let entries = match &root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(WebErrorCode::MalformedWireReply),
    };
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => {}
        _ => return Err(WebErrorCode::MalformedWireReply),
    }
    let approver_witness_id = match lookup(entries, KEY_APPROVER_WITNESS_ID) {
        Some(CborValue::Bytes(raw)) => {
            Some(<[u8; UUID_LEN]>::try_from(*raw).map_err(|_| WebErrorCode::MalformedWireReply)?)
        }
        Some(_) => return Err(WebErrorCode::MalformedWireReply),
        None => None,
    };

    Ok(VtEventWireOutput {
        tenant_id: require_uuid16(entries, KEY_TENANT_ID)?,
        device_id: require_uuid16(entries, KEY_DEVICE_ID)?,
        event_id: require_uuid16(entries, KEY_EVENT_ID)?,
        device_prev_hash: require_hash32(entries, KEY_DEVICE_PREV_HASH)?,
        device_head_hash: require_hash32(entries, KEY_DEVICE_HEAD_HASH)?,
        occurred_at_us: require_i64_uint(entries, KEY_OCCURRED_AT_US)?,
        actor_witness_id: require_uuid16(entries, KEY_ACTOR_WITNESS_ID)?,
        approver_witness_id,
        server_now_micros: require_i64_uint(entries, KEY_SERVER_NOW_MICROS)?,
    })
}

/// Helper verifying that an Ed25519 enrollment key slice has exact length (`32` bytes).
pub const fn expected_ed25519_pubkey_len() -> usize {
    ED25519_PUBKEY_LEN
}
