//! Jalur B policy, WEB_VIRTUAL_TERMINAL enrollment, WebAuthn credential management,
//! and VT FIDO2 challenge issuance (Phase 9B-1, ADR-0128).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, MLDSA65_PUBKEY_LEN, UUID_LEN};
use atago_core::mldsa_signature::validate_mldsa65_enrollment_key;
use atago_core::signature::validate_ed25519_enrollment_key;
use postgres::Row;

use crate::api_error::{map_lane_b_pg_error, ServerError};
use crate::lane_b_protocol::{
    generate_challenge_bytes, generate_csprng_uuid_v4, LANE_B_CHALLENGE_LEN,
    LANE_B_CHALLENGE_TTL_SECS,
};
use crate::lane_b_session::{AuthDbConnector, VerifiedLaneBTx};
use crate::webauthn::{parse_cose_pubkey, CoseAlg};
use crate::wire_cbor::{KEY_SERVER_NOW_MICROS, WIRE_SCHEMA_V1};

pub const MIN_WEBAUTHN_CRED_ID_LEN: usize = 16;
pub const MAX_WEBAUTHN_CRED_ID_LEN: usize = 1_024;
pub const MAX_RP_ID_LEN: usize = 255;

const KEY_SCHEMA: &str = "schema";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_ACTOR_ID: &str = "actor_id";
const KEY_ENABLED: &str = "enabled";
const KEY_VAULT_TIER_POLICY: &str = "vault_tier_policy";
const KEY_VT_ENABLED: &str = "web_virtual_terminal_enabled";
const KEY_ED25519_PUB: &str = "ed25519_pub";
const KEY_MLDSA65_PUB: &str = "mldsa65_pub";
const KEY_LEASE_EXPIRES_AT_US: &str = "lease_expires_at_us";
const KEY_DEVICE_KIND: &str = "device_kind";
const KEY_STATUS: &str = "status";
const KEY_CREDENTIAL_ID: &str = "credential_id";
const KEY_RP_ID: &str = "rp_id";
const KEY_COSE_PUBKEY: &str = "cose_pubkey";
const KEY_COSE_ALG: &str = "cose_alg";
const KEY_CREATED_AT_US: &str = "created_at_us";
const KEY_REVOKED_AT_US: &str = "revoked_at_us";
const KEY_CHALLENGE_ID: &str = "challenge_id";
const KEY_CHALLENGE: &str = "challenge";
const KEY_EXPIRES_AT_US: &str = "expires_at_us";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetTenantVtPolicyRequest {
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetTenantVtPolicyReply {
    pub tenant_id: [u8; UUID_LEN],
    pub vault_tier_policy: String,
    pub web_virtual_terminal_enabled: bool,
    pub server_now_micros: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollVirtualTerminalRequest {
    pub device_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub mldsa65_pub: Vec<u8>,
    pub lease_expires_at_us: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollVirtualTerminalReply {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_kind: String,
    pub status: String,
    pub lease_expires_at_us: i64,
    pub server_now_micros: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterWebAuthnRequest {
    pub actor_id: [u8; UUID_LEN],
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub cose_pubkey: Vec<u8>,
    pub alg: CoseAlg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterWebAuthnReply {
    pub tenant_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub alg: CoseAlg,
    pub created_at_us: i64,
    pub server_now_micros: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeWebAuthnRequest {
    pub credential_id: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeWebAuthnReply {
    pub tenant_id: [u8; UUID_LEN],
    pub credential_id: Vec<u8>,
    pub revoked_at_us: i64,
    pub server_now_micros: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtChallengeRequest {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtChallengeReply {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub challenge_id: [u8; UUID_LEN],
    pub challenge: [u8; LANE_B_CHALLENGE_LEN],
    pub expires_at_us: i64,
    pub server_now_micros: i64,
}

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

fn require_text<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a str, ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Text(s)) => Ok(s),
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

fn require_uint(entries: MapEntries<'_>, key: &str) -> Result<u64, ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn require_i64_uint(entries: MapEntries<'_>, key: &str) -> Result<i64, ServerError> {
    let v = require_uint(entries, key)?;
    i64::try_from(v).map_err(|_| ServerError::MalformedWirePayload)
}

fn u64_time(val: i64) -> Result<u64, ServerError> {
    u64::try_from(val).map_err(|_| ServerError::InvalidDatabaseValue)
}

pub fn decode_set_vt_policy_request(bytes: &[u8]) -> Result<SetTenantVtPolicyRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(&root, &[KEY_SCHEMA, KEY_ENABLED])?;
    let flag = require_uint(entries, KEY_ENABLED)?;
    let enabled = match flag {
        0 => false,
        1 => true,
        _ => return Err(ServerError::MalformedWirePayload),
    };
    Ok(SetTenantVtPolicyRequest { enabled })
}

pub fn encode_set_vt_policy_reply(reply: &SetTenantVtPolicyReply) -> Result<Vec<u8>, ServerError> {
    let enabled_u64 = u64::from(reply.web_virtual_terminal_enabled);
    let now_u64 = u64_time(reply.server_now_micros)?;
    encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (
            KEY_VAULT_TIER_POLICY,
            CborValue::Text(&reply.vault_tier_policy),
        ),
        (KEY_VT_ENABLED, CborValue::Uint(enabled_u64)),
    ]))
    .map_err(|_| ServerError::MalformedWirePayload)
}

pub fn decode_enroll_vt_device_request(
    bytes: &[u8],
) -> Result<EnrollVirtualTerminalRequest, ServerError> {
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
    let device_id = require_uuid16(entries, KEY_DEVICE_ID)?;
    let ed25519_pub = validate_ed25519_enrollment_key(require_bytes(entries, KEY_ED25519_PUB)?)
        .map_err(|_| ServerError::InvalidEnrollmentPublicKey)?;
    let mldsa65_pub = validate_mldsa65_enrollment_key(require_bytes(entries, KEY_MLDSA65_PUB)?)
        .map_err(|_| ServerError::InvalidEnrollmentPublicKey)?;
    if mldsa65_pub.len() != MLDSA65_PUBKEY_LEN {
        return Err(ServerError::InvalidFieldLength {
            field: "mldsa65_pub",
        });
    }
    let lease_expires_at_us = require_i64_uint(entries, KEY_LEASE_EXPIRES_AT_US)?;
    if lease_expires_at_us <= 0 {
        return Err(ServerError::DomainRuleRejected);
    }
    Ok(EnrollVirtualTerminalRequest {
        device_id,
        ed25519_pub,
        mldsa65_pub: mldsa65_pub.to_vec(),
        lease_expires_at_us,
    })
}

pub fn encode_enroll_vt_device_reply(
    reply: &EnrollVirtualTerminalReply,
) -> Result<Vec<u8>, ServerError> {
    let lease_u64 = u64_time(reply.lease_expires_at_us)?;
    let now_u64 = u64_time(reply.server_now_micros)?;
    encode(&CborValue::Map(vec![
        (KEY_DEVICE_ID, CborValue::Bytes(&reply.device_id)),
        (KEY_DEVICE_KIND, CborValue::Text(&reply.device_kind)),
        (KEY_LEASE_EXPIRES_AT_US, CborValue::Uint(lease_u64)),
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
    ]))
    .map_err(|_| ServerError::MalformedWirePayload)
}

pub fn decode_register_webauthn_request(
    bytes: &[u8],
) -> Result<RegisterWebAuthnRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(
        &root,
        &[
            KEY_SCHEMA,
            KEY_ACTOR_ID,
            KEY_CREDENTIAL_ID,
            KEY_RP_ID,
            KEY_COSE_PUBKEY,
        ],
    )?;
    let actor_id = require_uuid16(entries, KEY_ACTOR_ID)?;
    let cred_id = require_bytes(entries, KEY_CREDENTIAL_ID)?;
    if !(MIN_WEBAUTHN_CRED_ID_LEN..=MAX_WEBAUTHN_CRED_ID_LEN).contains(&cred_id.len()) {
        return Err(ServerError::InvalidFieldLength {
            field: KEY_CREDENTIAL_ID,
        });
    }
    let rp_id = require_text(entries, KEY_RP_ID)?.trim();
    if rp_id.is_empty() || rp_id.len() > MAX_RP_ID_LEN {
        return Err(ServerError::InvalidWebAuthnCredential);
    }
    let cose_pubkey = require_bytes(entries, KEY_COSE_PUBKEY)?;
    let parsed = parse_cose_pubkey(cose_pubkey)?;
    Ok(RegisterWebAuthnRequest {
        actor_id,
        credential_id: cred_id.to_vec(),
        rp_id: rp_id.to_owned(),
        cose_pubkey: cose_pubkey.to_vec(),
        alg: parsed.alg(),
    })
}

pub fn encode_register_webauthn_reply(
    reply: &RegisterWebAuthnReply,
) -> Result<Vec<u8>, ServerError> {
    let created_u64 = u64_time(reply.created_at_us)?;
    let now_u64 = u64_time(reply.server_now_micros)?;
    let alg_abs = match reply.alg {
        CoseAlg::Es256 => 7_u64,
        CoseAlg::EdDsa => 8_u64,
    };
    encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&reply.actor_id)),
        (KEY_COSE_ALG, CborValue::Uint(alg_abs)),
        (KEY_CREATED_AT_US, CborValue::Uint(created_u64)),
        (KEY_CREDENTIAL_ID, CborValue::Bytes(&reply.credential_id)),
        (KEY_RP_ID, CborValue::Text(&reply.rp_id)),
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
    ]))
    .map_err(|_| ServerError::MalformedWirePayload)
}

pub fn decode_revoke_webauthn_request(bytes: &[u8]) -> Result<RevokeWebAuthnRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(&root, &[KEY_SCHEMA, KEY_CREDENTIAL_ID])?;
    let cred_id = require_bytes(entries, KEY_CREDENTIAL_ID)?;
    if !(MIN_WEBAUTHN_CRED_ID_LEN..=MAX_WEBAUTHN_CRED_ID_LEN).contains(&cred_id.len()) {
        return Err(ServerError::InvalidFieldLength {
            field: KEY_CREDENTIAL_ID,
        });
    }
    Ok(RevokeWebAuthnRequest {
        credential_id: cred_id.to_vec(),
    })
}

pub fn encode_revoke_webauthn_reply(reply: &RevokeWebAuthnReply) -> Result<Vec<u8>, ServerError> {
    let revoked_u64 = u64_time(reply.revoked_at_us)?;
    let now_u64 = u64_time(reply.server_now_micros)?;
    encode(&CborValue::Map(vec![
        (KEY_CREDENTIAL_ID, CborValue::Bytes(&reply.credential_id)),
        (KEY_REVOKED_AT_US, CborValue::Uint(revoked_u64)),
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
    ]))
    .map_err(|_| ServerError::MalformedWirePayload)
}

pub fn decode_vt_challenge_request(bytes: &[u8]) -> Result<VtChallengeRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_map(
        &root,
        &[KEY_SCHEMA, KEY_TENANT_ID, KEY_DEVICE_ID, KEY_ACTOR_ID],
    )?;
    Ok(VtChallengeRequest {
        tenant_id: require_uuid16(entries, KEY_TENANT_ID)?,
        device_id: require_uuid16(entries, KEY_DEVICE_ID)?,
        actor_id: require_uuid16(entries, KEY_ACTOR_ID)?,
    })
}

pub fn encode_vt_challenge_reply(reply: &VtChallengeReply) -> Result<Vec<u8>, ServerError> {
    let exp_u64 = u64_time(reply.expires_at_us)?;
    let now_u64 = u64_time(reply.server_now_micros)?;
    encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&reply.actor_id)),
        (KEY_CHALLENGE, CborValue::Bytes(&reply.challenge)),
        (KEY_CHALLENGE_ID, CborValue::Bytes(&reply.challenge_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&reply.device_id)),
        (KEY_EXPIRES_AT_US, CborValue::Uint(exp_u64)),
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
    ]))
    .map_err(|_| ServerError::MalformedWirePayload)
}

fn uuid_col(row: &Row, idx: usize) -> Result<[u8; UUID_LEN], ServerError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

fn text_col(row: &Row, idx: usize) -> Result<String, ServerError> {
    row.try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)
}

fn micros_col(row: &Row, idx: usize) -> Result<i64, ServerError> {
    let ts: SystemTime = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let elapsed = ts
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    i64::try_from(elapsed.as_micros()).map_err(|_| ServerError::InvalidDatabaseValue)
}

fn system_time_from_micros(us: i64) -> Result<SystemTime, ServerError> {
    let unsigned = u64::try_from(us).map_err(|_| ServerError::DomainRuleRejected)?;
    UNIX_EPOCH
        .checked_add(Duration::from_micros(unsigned))
        .ok_or(ServerError::DomainRuleRejected)
}

fn read_server_now_micros(tx: &mut VerifiedLaneBTx<'_>) -> Result<i64, ServerError> {
    let row = tx
        .transaction()
        .query_one("SELECT clock_timestamp()", &[])
        .map_err(|e| map_lane_b_pg_error(&e))?;
    micros_col(&row, 0)
}

pub fn set_tenant_vt_policy(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &SetTenantVtPolicyRequest,
) -> Result<SetTenantVtPolicyReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), vault_tier_policy, web_virtual_terminal_enabled \
             FROM atago.lane_b_set_tenant_vt_policy(encode($1::bytea, 'hex')::uuid, $2)",
            &[&tenant_bytes, &req.enabled],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    Ok(SetTenantVtPolicyReply {
        tenant_id: uuid_col(&row, 0)?,
        vault_tier_policy: text_col(&row, 1)?,
        web_virtual_terminal_enabled: row
            .try_get(2)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}

pub fn enroll_virtual_terminal(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &EnrollVirtualTerminalRequest,
) -> Result<EnrollVirtualTerminalReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let device_bytes: &[u8] = &req.device_id;
    let ed_bytes: &[u8] = &req.ed25519_pub;
    let mldsa_bytes: &[u8] = &req.mldsa65_pub;
    let lease_ts = system_time_from_micros(req.lease_expires_at_us)?;

    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(device_id), device_kind, status, lease_expires_at \
             FROM atago.lane_b_enroll_virtual_terminal(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 $3, $4, $5)",
            &[
                &tenant_bytes,
                &device_bytes,
                &ed_bytes,
                &mldsa_bytes,
                &lease_ts,
            ],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    Ok(EnrollVirtualTerminalReply {
        tenant_id: uuid_col(&row, 0)?,
        device_id: uuid_col(&row, 1)?,
        device_kind: text_col(&row, 2)?,
        status: text_col(&row, 3)?,
        lease_expires_at_us: micros_col(&row, 4)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}

pub fn register_webauthn_credential(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &RegisterWebAuthnRequest,
) -> Result<RegisterWebAuthnReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let actor_bytes: &[u8] = &req.actor_id;
    let cred_bytes: &[u8] = &req.credential_id;
    let cose_bytes: &[u8] = &req.cose_pubkey;
    let alg_i32 = req.alg.as_i32();

    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(actor_id), credential_id, rp_id, cose_alg, created_at \
             FROM atago.lane_b_register_webauthn_credential(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 $3, $4, $5, $6)",
            &[
                &tenant_bytes,
                &actor_bytes,
                &cred_bytes,
                &req.rp_id,
                &cose_bytes,
                &alg_i32,
            ],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    let stored_alg: i32 = row
        .try_get(4)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    Ok(RegisterWebAuthnReply {
        tenant_id: uuid_col(&row, 0)?,
        actor_id: uuid_col(&row, 1)?,
        credential_id: row
            .try_get(2)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        rp_id: text_col(&row, 3)?,
        alg: CoseAlg::from_i32(stored_alg)?,
        created_at_us: micros_col(&row, 5)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}

pub fn revoke_webauthn_credential(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &RevokeWebAuthnRequest,
) -> Result<RevokeWebAuthnReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let cred_bytes: &[u8] = &req.credential_id;

    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), credential_id, revoked_at \
             FROM atago.lane_b_revoke_webauthn_credential(\
                 encode($1::bytea, 'hex')::uuid, $2)",
            &[&tenant_bytes, &cred_bytes],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    Ok(RevokeWebAuthnReply {
        tenant_id: uuid_col(&row, 0)?,
        credential_id: row
            .try_get(1)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        revoked_at_us: micros_col(&row, 2)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}

pub fn issue_vt_fido2_challenge(
    auth: &dyn AuthDbConnector,
    req: &VtChallengeRequest,
) -> Result<VtChallengeReply, ServerError> {
    let challenge_id = generate_csprng_uuid_v4()?;
    let challenge = generate_challenge_bytes()?;
    let tenant_bytes: &[u8] = &req.tenant_id;
    let device_bytes: &[u8] = &req.device_id;
    let actor_bytes: &[u8] = &req.actor_id;
    let cid_bytes: &[u8] = &challenge_id;
    let ch_bytes: &[u8] = &challenge;

    let (expires_at_us, server_now_micros) = auth.run_lane_b_auth_tx(|tx| {
        let row = tx
            .query_one(
                "SELECT stored, expires_at \
                 FROM atago.lane_b_issue_vt_fido2_challenge(\
                     encode($1::bytea, 'hex')::uuid, \
                     encode($2::bytea, 'hex')::uuid, \
                     encode($3::bytea, 'hex')::uuid, \
                     encode($4::bytea, 'hex')::uuid, \
                     $5, $6)",
                &[
                    &tenant_bytes,
                    &device_bytes,
                    &actor_bytes,
                    &cid_bytes,
                    &ch_bytes,
                    &LANE_B_CHALLENGE_TTL_SECS,
                ],
            )
            .map_err(|e| map_lane_b_pg_error(&e))?;
        let _stored: bool = row
            .try_get(0)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        let exp = micros_col(&row, 1)?;
        let now_row = tx
            .query_one("SELECT clock_timestamp()", &[])
            .map_err(|e| map_lane_b_pg_error(&e))?;
        let now = micros_col(&now_row, 0)?;
        Ok((exp, now))
    })?;

    Ok(VtChallengeReply {
        tenant_id: req.tenant_id,
        device_id: req.device_id,
        actor_id: req.actor_id,
        challenge_id,
        challenge,
        expires_at_us,
        server_now_micros,
    })
}
