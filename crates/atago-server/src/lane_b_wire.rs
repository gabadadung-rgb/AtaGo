//! Deterministic CBOR wire encoding and decoding for Jalur B endpoints (ADR-0125).

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::UUID_LEN;

use crate::api_error::ServerError;
use crate::lane_b_protocol::{
    build_enroll_actor_request, build_enroll_device_request, build_issue_cert_request,
    EnrollActorReply, EnrollActorRequest, EnrollDeviceReply, EnrollDeviceRequest,
    IssueCapCertReply, IssueCapCertRequest, RevokeActorReply, RevokeActorRequest,
    RevokeCapCertReply, RevokeCapCertRequest, RevokeDeviceReply, RevokeDeviceRequest,
};
use crate::wire_cbor::{KEY_SERVER_NOW_MICROS, WIRE_SCHEMA_V1};

/// Maximum uncompressed CBOR request body allowed on Jalur B control-plane endpoints (64 KiB).
pub const MAX_LANE_B_BODY_BYTES: usize = 64 * 1024;

const KEY_SCHEMA: &str = "schema";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_ACTOR_ID: &str = "actor_id";
const KEY_SUBJECT_ACTOR_ID: &str = "subject_actor_id";
const KEY_CERT_ID: &str = "cert_id";
const KEY_ED25519_PUB: &str = "ed25519_pub";
const KEY_MLDSA65_PUB: &str = "mldsa65_pub";
const KEY_LEASE_EXPIRES_AT_US: &str = "lease_expires_at_us";
const KEY_CERT_CBOR: &str = "cert_cbor";
const KEY_OWNER_SIG_ED25519: &str = "owner_sig_ed25519";
const KEY_STATUS: &str = "status";
const KEY_REVOKED_AT_US: &str = "revoked_at_us";
const KEY_CREATED_AT_US: &str = "created_at_us";
const KEY_ISSUED_AT_US: &str = "issued_at_us";
const KEY_REVOKED_BY_ACTOR_ID: &str = "revoked_by_actor_id";

type MapEntries<'a> = &'a [(&'a str, CborValue<'a>)];

fn lookup<'a>(entries: MapEntries<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, val)| val)
}

fn expect_root_map<'a>(
    root: &'a CborValue<'a>,
    expected_keys: &[&str],
) -> Result<MapEntries<'a>, ServerError> {
    let entries = match root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(ServerError::MalformedWirePayload),
    };
    if entries.len() != expected_keys.len() {
        return Err(ServerError::MalformedWirePayload);
    }
    if !expected_keys
        .iter()
        .all(|key| lookup(entries, key).is_some())
    {
        return Err(ServerError::MalformedWirePayload);
    }
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => Ok(entries),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn require_bytes<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a [u8], ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => Ok(raw),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn require_uuid16(
    entries: MapEntries<'_>,
    key: &'static str,
) -> Result<[u8; UUID_LEN], ServerError> {
    let raw = require_bytes(entries, key)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ServerError::InvalidFieldLength { field: key })
}

fn require_i64_uint(entries: MapEntries<'_>, key: &str) -> Result<i64, ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(val)) => {
            i64::try_from(*val).map_err(|_| ServerError::MalformedWirePayload)
        }
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn u64_time(val: i64) -> Result<u64, ServerError> {
    u64::try_from(val).map_err(|_| ServerError::InvalidDatabaseValue)
}

/// Decodes `POST /v1/b/devices/enroll` CBOR body.
pub fn decode_enroll_device_request(bytes: &[u8]) -> Result<EnrollDeviceRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(
        &root,
        &[
            KEY_SCHEMA,
            KEY_DEVICE_ID,
            KEY_ED25519_PUB,
            KEY_MLDSA65_PUB,
            KEY_LEASE_EXPIRES_AT_US,
        ],
    )?;
    build_enroll_device_request(
        require_bytes(entries, KEY_DEVICE_ID)?,
        require_bytes(entries, KEY_ED25519_PUB)?,
        require_bytes(entries, KEY_MLDSA65_PUB)?,
        require_i64_uint(entries, KEY_LEASE_EXPIRES_AT_US)?,
    )
}

/// Decodes `POST /v1/b/devices/revoke` CBOR body.
pub fn decode_revoke_device_request(bytes: &[u8]) -> Result<RevokeDeviceRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(&root, &[KEY_SCHEMA, KEY_DEVICE_ID])?;
    Ok(RevokeDeviceRequest {
        device_id: require_uuid16(entries, KEY_DEVICE_ID)?,
    })
}

/// Decodes `POST /v1/b/actors/enroll` CBOR body.
pub fn decode_enroll_actor_request(bytes: &[u8]) -> Result<EnrollActorRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(&root, &[KEY_SCHEMA, KEY_ACTOR_ID, KEY_ED25519_PUB])?;
    build_enroll_actor_request(
        require_bytes(entries, KEY_ACTOR_ID)?,
        require_bytes(entries, KEY_ED25519_PUB)?,
    )
}

/// Decodes `POST /v1/b/actors/revoke` CBOR body.
pub fn decode_revoke_actor_request(bytes: &[u8]) -> Result<RevokeActorRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(&root, &[KEY_SCHEMA, KEY_ACTOR_ID])?;
    Ok(RevokeActorRequest {
        actor_id: require_uuid16(entries, KEY_ACTOR_ID)?,
    })
}

/// Decodes `POST /v1/b/certs/issue` CBOR body.
pub fn decode_issue_cert_request(bytes: &[u8]) -> Result<IssueCapCertRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(
        &root,
        &[
            KEY_SCHEMA,
            KEY_CERT_ID,
            KEY_SUBJECT_ACTOR_ID,
            KEY_CERT_CBOR,
            KEY_OWNER_SIG_ED25519,
        ],
    )?;
    build_issue_cert_request(
        require_bytes(entries, KEY_CERT_ID)?,
        require_bytes(entries, KEY_SUBJECT_ACTOR_ID)?,
        require_bytes(entries, KEY_CERT_CBOR)?,
        require_bytes(entries, KEY_OWNER_SIG_ED25519)?,
    )
}

/// Decodes `POST /v1/b/certs/revoke` CBOR body.
pub fn decode_revoke_cert_request(bytes: &[u8]) -> Result<RevokeCapCertRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(&root, &[KEY_SCHEMA, KEY_CERT_ID])?;
    Ok(RevokeCapCertRequest {
        cert_id: require_uuid16(entries, KEY_CERT_ID)?,
    })
}

/// Encodes `EnrollDeviceReply` as deterministic CBOR.
pub fn encode_enroll_device_reply(reply: &EnrollDeviceReply) -> Result<Vec<u8>, ServerError> {
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&reply.device_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (
            KEY_LEASE_EXPIRES_AT_US,
            CborValue::Uint(u64_time(reply.lease_expires_at_us)?),
        ),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(u64_time(reply.server_now_micros)?),
        ),
    ]);
    encode(&root).map_err(|_| ServerError::InternalServerError)
}

/// Encodes `RevokeDeviceReply` as deterministic CBOR.
pub fn encode_revoke_device_reply(reply: &RevokeDeviceReply) -> Result<Vec<u8>, ServerError> {
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&reply.device_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (
            KEY_REVOKED_AT_US,
            CborValue::Uint(u64_time(reply.revoked_at_us)?),
        ),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(u64_time(reply.server_now_micros)?),
        ),
    ]);
    encode(&root).map_err(|_| ServerError::InternalServerError)
}

/// Encodes `EnrollActorReply` as deterministic CBOR.
pub fn encode_enroll_actor_reply(reply: &EnrollActorReply) -> Result<Vec<u8>, ServerError> {
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&reply.actor_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (
            KEY_CREATED_AT_US,
            CborValue::Uint(u64_time(reply.created_at_us)?),
        ),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(u64_time(reply.server_now_micros)?),
        ),
    ]);
    encode(&root).map_err(|_| ServerError::InternalServerError)
}

/// Encodes `RevokeActorReply` as deterministic CBOR.
pub fn encode_revoke_actor_reply(reply: &RevokeActorReply) -> Result<Vec<u8>, ServerError> {
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&reply.actor_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(u64_time(reply.server_now_micros)?),
        ),
    ]);
    encode(&root).map_err(|_| ServerError::InternalServerError)
}

/// Encodes `IssueCapCertReply` as deterministic CBOR.
pub fn encode_issue_cert_reply(reply: &IssueCapCertReply) -> Result<Vec<u8>, ServerError> {
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_CERT_ID, CborValue::Bytes(&reply.cert_id)),
        (
            KEY_SUBJECT_ACTOR_ID,
            CborValue::Bytes(&reply.subject_actor_id),
        ),
        (
            KEY_ISSUED_AT_US,
            CborValue::Uint(u64_time(reply.issued_at_us)?),
        ),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(u64_time(reply.server_now_micros)?),
        ),
    ]);
    encode(&root).map_err(|_| ServerError::InternalServerError)
}

/// Encodes `RevokeCapCertReply` as deterministic CBOR.
pub fn encode_revoke_cert_reply(reply: &RevokeCapCertReply) -> Result<Vec<u8>, ServerError> {
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_CERT_ID, CborValue::Bytes(&reply.cert_id)),
        (
            KEY_REVOKED_BY_ACTOR_ID,
            CborValue::Bytes(&reply.revoked_by_actor_id),
        ),
        (
            KEY_REVOKED_AT_US,
            CborValue::Uint(u64_time(reply.revoked_at_us)?),
        ),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(u64_time(reply.server_now_micros)?),
        ),
    ]);
    encode(&root).map_err(|_| ServerError::InternalServerError)
}
