//! Deterministic CBOR wire encoding and decoding for Jalur B endpoints (ADR-0125).

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{ED25519_SIG_LEN, UUID_LEN};

use crate::api_error::ServerError;
use crate::lane_b_protocol::{
    build_enroll_actor_request, build_enroll_device_request, build_issue_cert_request,
    build_quarantine_dismiss_request, build_quarantine_release_request, EnrollActorReply,
    EnrollActorRequest, EnrollDeviceReply, EnrollDeviceRequest, IssueCapCertReply,
    IssueCapCertRequest, LaneBChallengeReply, LaneBChallengeRequest, LaneBLoginReply,
    LaneBLoginRequest, LaneBRevokeSessionReply, QuarantineDismissItemReply, QuarantineDismissReply,
    QuarantineDismissRequest, QuarantineReleaseItemReply, QuarantineReleaseReply,
    QuarantineReleaseRequest, RevokeActorReply, RevokeActorRequest, RevokeCapCertReply,
    RevokeCapCertRequest, RevokeDeviceReply, RevokeDeviceRequest,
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
const KEY_CHALLENGE_ID: &str = "challenge_id";
const KEY_CHALLENGE: &str = "challenge";
const KEY_EXPIRES_AT_US: &str = "expires_at_us";
const KEY_SESSION_ID: &str = "session_id";
const KEY_SIG_DEVICE_ED25519: &str = "sig_device_ed25519";
const KEY_SIG_ACTOR_ED25519: &str = "sig_actor_ed25519";
const KEY_RELEASE_ID: &str = "release_id";
const KEY_EVENT_IDS: &str = "event_ids";
const KEY_AUTH_ERROR: &str = "auth_error";
const KEY_ENQUEUED_AT_US: &str = "enqueued_at_us";
const KEY_ITEMS: &str = "items";
const KEY_ORD: &str = "ord";
const KEY_EVENT_ID: &str = "event_id";
const KEY_REJECT_CODE: &str = "reject_code";
const KEY_DISMISS_ID: &str = "dismiss_id";
const KEY_REASON: &str = "reason";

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

fn require_sig64(
    entries: MapEntries<'_>,
    key: &'static str,
) -> Result<[u8; ED25519_SIG_LEN], ServerError> {
    let raw = require_bytes(entries, key)?;
    <[u8; ED25519_SIG_LEN]>::try_from(raw)
        .map_err(|_| ServerError::InvalidFieldLength { field: key })
}

fn require_text<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a str, ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Text(raw)) => Ok(raw),
        _ => Err(ServerError::MalformedWirePayload),
    }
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

/// Decodes `POST /v1/b/session/challenge` CBOR body.
pub fn decode_lane_b_challenge_request(bytes: &[u8]) -> Result<LaneBChallengeRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(
        &root,
        &[KEY_SCHEMA, KEY_TENANT_ID, KEY_DEVICE_ID, KEY_ACTOR_ID],
    )?;
    Ok(LaneBChallengeRequest {
        tenant_id: require_uuid16(entries, KEY_TENANT_ID)?,
        device_id: require_uuid16(entries, KEY_DEVICE_ID)?,
        actor_id: require_uuid16(entries, KEY_ACTOR_ID)?,
    })
}

/// Encodes `LaneBChallengeReply` as deterministic CBOR.
pub fn encode_lane_b_challenge_reply(reply: &LaneBChallengeReply) -> Result<Vec<u8>, ServerError> {
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&reply.device_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&reply.actor_id)),
        (KEY_CHALLENGE_ID, CborValue::Bytes(&reply.challenge_id)),
        (KEY_CHALLENGE, CborValue::Bytes(&reply.challenge)),
        (
            KEY_EXPIRES_AT_US,
            CborValue::Uint(u64_time(reply.expires_at_us)?),
        ),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(u64_time(reply.server_now_micros)?),
        ),
    ]);
    encode(&root).map_err(|_| ServerError::InternalServerError)
}

/// Decodes `POST /v1/b/session/login` CBOR body.
pub fn decode_lane_b_login_request(bytes: &[u8]) -> Result<LaneBLoginRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(
        &root,
        &[
            KEY_SCHEMA,
            KEY_TENANT_ID,
            KEY_DEVICE_ID,
            KEY_ACTOR_ID,
            KEY_CHALLENGE_ID,
            KEY_SIG_DEVICE_ED25519,
            KEY_SIG_ACTOR_ED25519,
        ],
    )?;
    Ok(LaneBLoginRequest {
        tenant_id: require_uuid16(entries, KEY_TENANT_ID)?,
        device_id: require_uuid16(entries, KEY_DEVICE_ID)?,
        actor_id: require_uuid16(entries, KEY_ACTOR_ID)?,
        challenge_id: require_uuid16(entries, KEY_CHALLENGE_ID)?,
        sig_device_ed25519: require_sig64(entries, KEY_SIG_DEVICE_ED25519)?,
        sig_actor_ed25519: require_sig64(entries, KEY_SIG_ACTOR_ED25519)?,
    })
}

/// Encodes `LaneBLoginReply` as deterministic CBOR.
pub fn encode_lane_b_login_reply(reply: &LaneBLoginReply) -> Result<Vec<u8>, ServerError> {
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SESSION_ID, CborValue::Bytes(&reply.session_id)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&reply.device_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&reply.actor_id)),
        (
            KEY_EXPIRES_AT_US,
            CborValue::Uint(u64_time(reply.expires_at_us)?),
        ),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(u64_time(reply.server_now_micros)?),
        ),
    ]);
    encode(&root).map_err(|_| ServerError::InternalServerError)
}

/// Decodes `POST /v1/b/session/revoke` CBOR body.
pub fn decode_lane_b_revoke_session_request(bytes: &[u8]) -> Result<(), ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let _ = expect_root_map(&root, &[KEY_SCHEMA])?;
    Ok(())
}

/// Encodes `LaneBRevokeSessionReply` as deterministic CBOR.
pub fn encode_lane_b_revoke_session_reply(
    reply: &LaneBRevokeSessionReply,
) -> Result<Vec<u8>, ServerError> {
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SESSION_ID, CborValue::Bytes(&reply.session_id)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&reply.device_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&reply.actor_id)),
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

/// Decodes `POST /v1/b/quarantine/release` CBOR body.
pub fn decode_quarantine_release_request(
    bytes: &[u8],
) -> Result<QuarantineReleaseRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(
        &root,
        &[
            KEY_SCHEMA,
            KEY_RELEASE_ID,
            KEY_ACTOR_ID,
            KEY_ISSUED_AT_US,
            KEY_EVENT_IDS,
            KEY_OWNER_SIG_ED25519,
        ],
    )?;
    build_quarantine_release_request(
        require_bytes(entries, KEY_RELEASE_ID)?,
        require_bytes(entries, KEY_ACTOR_ID)?,
        require_i64_uint(entries, KEY_ISSUED_AT_US)?,
        require_bytes(entries, KEY_EVENT_IDS)?,
        require_bytes(entries, KEY_OWNER_SIG_ED25519)?,
    )
}

/// Encodes `QuarantineReleaseReply` as deterministic CBOR.
pub fn encode_quarantine_release_reply(
    reply: &QuarantineReleaseReply,
) -> Result<Vec<u8>, ServerError> {
    let mut item_ords: Vec<(u64, &QuarantineReleaseItemReply)> =
        Vec::with_capacity(reply.items.len());
    for item in &reply.items {
        let ord = u64::try_from(item.ord).map_err(|_| ServerError::InvalidDatabaseValue)?;
        item_ords.push((ord, item));
    }
    let mut item_maps: Vec<Vec<(&str, CborValue<'_>)>> = Vec::with_capacity(item_ords.len());
    for &(ord, item) in &item_ords {
        let mut entries = vec![
            (KEY_ORD, CborValue::Uint(ord)),
            (KEY_EVENT_ID, CborValue::Bytes(&item.event_id)),
            (KEY_STATUS, CborValue::Text(&item.status)),
        ];
        if let Some(code) = item.reject_code.as_deref() {
            entries.push((KEY_REJECT_CODE, CborValue::Text(code)));
        }
        item_maps.push(entries);
    }
    let mut root_entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_RELEASE_ID, CborValue::Bytes(&reply.release_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&reply.actor_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (
            KEY_ENQUEUED_AT_US,
            CborValue::Uint(u64_time(reply.enqueued_at_us)?),
        ),
        (KEY_ITEMS, CborValue::MapList(item_maps)),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(u64_time(reply.server_now_micros)?),
        ),
    ];
    if let Some(auth_err) = reply.auth_error.as_deref() {
        root_entries.push((KEY_AUTH_ERROR, CborValue::Text(auth_err)));
    }
    let root = CborValue::Map(root_entries);
    encode(&root).map_err(|_| ServerError::InternalServerError)
}

/// Decodes `POST /v1/b/quarantine/dismiss` CBOR body (ADR-0135).
pub fn decode_quarantine_dismiss_request(
    bytes: &[u8],
) -> Result<QuarantineDismissRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(
        &root,
        &[
            KEY_SCHEMA,
            KEY_DISMISS_ID,
            KEY_ACTOR_ID,
            KEY_ISSUED_AT_US,
            KEY_REASON,
            KEY_EVENT_IDS,
            KEY_OWNER_SIG_ED25519,
        ],
    )?;
    build_quarantine_dismiss_request(
        require_bytes(entries, KEY_DISMISS_ID)?,
        require_bytes(entries, KEY_ACTOR_ID)?,
        require_i64_uint(entries, KEY_ISSUED_AT_US)?,
        require_text(entries, KEY_REASON)?,
        require_bytes(entries, KEY_EVENT_IDS)?,
        require_bytes(entries, KEY_OWNER_SIG_ED25519)?,
    )
}

fn encode_dismiss_item_maps<'a>(
    items: &'a [QuarantineDismissItemReply],
) -> Result<Vec<Vec<(&'a str, CborValue<'a>)>>, ServerError> {
    let mut item_maps = Vec::with_capacity(items.len());
    for item in items {
        let ord = u64::try_from(item.ord).map_err(|_| ServerError::InvalidDatabaseValue)?;
        item_maps.push(vec![
            (KEY_ORD, CborValue::Uint(ord)),
            (KEY_EVENT_ID, CborValue::Bytes(&item.event_id)),
            (KEY_STATUS, CborValue::Text(&item.status)),
        ]);
    }
    Ok(item_maps)
}

/// Encodes `QuarantineDismissReply` as deterministic CBOR (ADR-0135).
pub fn encode_quarantine_dismiss_reply(
    reply: &QuarantineDismissReply,
) -> Result<Vec<u8>, ServerError> {
    let item_maps = encode_dismiss_item_maps(&reply.items)?;
    let mut root_entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_DISMISS_ID, CborValue::Bytes(&reply.dismiss_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&reply.actor_id)),
        (KEY_REASON, CborValue::Text(&reply.reason)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (
            KEY_ENQUEUED_AT_US,
            CborValue::Uint(u64_time(reply.enqueued_at_us)?),
        ),
        (KEY_ITEMS, CborValue::MapList(item_maps)),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(u64_time(reply.server_now_micros)?),
        ),
    ];
    if let Some(auth_err) = reply.auth_error.as_deref() {
        root_entries.push((KEY_AUTH_ERROR, CborValue::Text(auth_err)));
    }
    encode(&CborValue::Map(root_entries)).map_err(|_| ServerError::InternalServerError)
}
