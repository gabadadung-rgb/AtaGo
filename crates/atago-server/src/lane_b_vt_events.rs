//! `WEB_VIRTUAL_TERMINAL` FIDO2 verification, KMS envelope signing, and `sync_inbox` commit
//! (Phase 9B-2, SAD v0.4.7 6.2 & 8.1, ADR-0129).

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::daily_close::{parse_daily_close, EVENT_TYPE_DAILY_CLOSE};
use atago_core::device_head::next_device_head;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::payload_shape::decode_payload;
use atago_core::preimage::{approve_preimage, device_preimage};
use postgres::Row;

use crate::api_error::{map_lane_b_pg_error, ServerError};
use crate::lane_b_protocol::generate_csprng_uuid_v4;
use crate::lane_b_session::AuthDbConnector;
use crate::lane_b_vt_policy::{MAX_WEBAUTHN_CRED_ID_LEN, MIN_WEBAUTHN_CRED_ID_LEN};
use crate::vt_signer::{VirtualTerminalSigner, VtSigningRequest};
use crate::webauthn::{
    verify_fido2_assertion, CoseAlg, VerifiedAssertion, WebAuthnCredential, MAX_AUTH_DATA_LEN,
    MAX_CLIENT_DATA_JSON_LEN, MAX_FIDO2_SIG_LEN, MIN_AUTH_DATA_LEN, MIN_FIDO2_SIG_LEN,
};
use crate::wire_cbor::{KEY_SERVER_NOW_MICROS, WIRE_SCHEMA_V1};

pub const MAX_VT_EVENT_BODY_BYTES: usize = 96 * 1024;
pub const MAX_VT_EVENT_PAYLOAD_BYTES: usize = 65_536;

const DEFAULT_LOCKOUT_MAX_ATTEMPTS: i32 = 5;
const DEFAULT_LOCKOUT_SECS: i32 = 900;

const KEY_SCHEMA: &str = "schema";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_EVENT_ID: &str = "event_id";
const KEY_ACTOR_ID: &str = "actor_id";
const KEY_PAYLOAD: &str = "payload";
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

const REQUIRED_KEYS: [&str; 11] = [
    KEY_SCHEMA,
    KEY_TENANT_ID,
    KEY_DEVICE_ID,
    KEY_EVENT_ID,
    KEY_ACTOR_ID,
    KEY_PAYLOAD,
    KEY_ACTOR_CHALLENGE_ID,
    KEY_ACTOR_CREDENTIAL_ID,
    KEY_ACTOR_AUTH_DATA,
    KEY_ACTOR_CLIENT_DATA_JSON,
    KEY_ACTOR_SIGNATURE,
];

const APPROVER_KEYS: [&str; 6] = [
    KEY_APPROVER_ACTOR_ID,
    KEY_APPROVER_CHALLENGE_ID,
    KEY_APPROVER_CREDENTIAL_ID,
    KEY_APPROVER_AUTH_DATA,
    KEY_APPROVER_CLIENT_DATA_JSON,
    KEY_APPROVER_SIGNATURE,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtFido2Submission {
    pub actor_id: [u8; UUID_LEN],
    pub challenge_id: [u8; UUID_LEN],
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtEventRequest {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub event_id: [u8; UUID_LEN],
    pub payload: Vec<u8>,
    pub actor: VtFido2Submission,
    pub approver: Option<VtFido2Submission>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtEventReply {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub event_id: [u8; UUID_LEN],
    pub device_prev_hash: [u8; HASH_LEN],
    pub device_head_hash: [u8; HASH_LEN],
    pub occurred_at_us: i64,
    pub actor_witness_id: [u8; UUID_LEN],
    pub approver_witness_id: Option<[u8; UUID_LEN]>,
    pub server_now_micros: i64,
}

type MapEntries<'a> = &'a [(&'a str, CborValue<'a>)];

fn lookup<'a>(entries: MapEntries<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, val)| val)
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

fn validate_assertion_bounds(
    cred_id: &[u8],
    cred_field: &'static str,
    auth_data: &[u8],
    client_data: &[u8],
    sig: &[u8],
) -> Result<(), ServerError> {
    if !(MIN_WEBAUTHN_CRED_ID_LEN..=MAX_WEBAUTHN_CRED_ID_LEN).contains(&cred_id.len()) {
        return Err(ServerError::InvalidFieldLength { field: cred_field });
    }
    if !(MIN_AUTH_DATA_LEN..=MAX_AUTH_DATA_LEN).contains(&auth_data.len()) {
        return Err(ServerError::InvalidFido2Assertion);
    }
    if !(2..=MAX_CLIENT_DATA_JSON_LEN).contains(&client_data.len()) {
        return Err(ServerError::InvalidFido2Assertion);
    }
    if !(MIN_FIDO2_SIG_LEN..=MAX_FIDO2_SIG_LEN).contains(&sig.len()) {
        return Err(ServerError::InvalidFido2Assertion);
    }
    Ok(())
}

fn parse_approver_submission(
    entries: MapEntries<'_>,
) -> Result<Option<VtFido2Submission>, ServerError> {
    let present = APPROVER_KEYS
        .iter()
        .filter(|k| lookup(entries, k).is_some())
        .count();
    if present == 0 {
        return Ok(None);
    }
    if present != APPROVER_KEYS.len() {
        return Err(ServerError::UnpairedApproverFields);
    }
    let actor_id = require_uuid16(entries, KEY_APPROVER_ACTOR_ID)?;
    let challenge_id = require_uuid16(entries, KEY_APPROVER_CHALLENGE_ID)?;
    let credential_id = require_bytes(entries, KEY_APPROVER_CREDENTIAL_ID)?;
    let auth_data = require_bytes(entries, KEY_APPROVER_AUTH_DATA)?;
    let client_data = require_bytes(entries, KEY_APPROVER_CLIENT_DATA_JSON)?;
    let signature = require_bytes(entries, KEY_APPROVER_SIGNATURE)?;
    validate_assertion_bounds(
        credential_id,
        KEY_APPROVER_CREDENTIAL_ID,
        auth_data,
        client_data,
        signature,
    )?;
    Ok(Some(VtFido2Submission {
        actor_id,
        challenge_id,
        credential_id: credential_id.to_vec(),
        authenticator_data: auth_data.to_vec(),
        client_data_json: client_data.to_vec(),
        signature: signature.to_vec(),
    }))
}

pub fn decode_vt_event_request(bytes: &[u8]) -> Result<VtEventRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = match &root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(ServerError::MalformedWirePayload),
    };
    let mut allowed: BTreeSet<&str> = REQUIRED_KEYS.into_iter().collect();
    allowed.extend(APPROVER_KEYS);
    for &(name, _) in entries {
        if !allowed.contains(name) {
            return Err(ServerError::MalformedWirePayload);
        }
    }
    if !REQUIRED_KEYS
        .iter()
        .all(|key| lookup(entries, key).is_some())
    {
        return Err(ServerError::MalformedWirePayload);
    }
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => {}
        _ => return Err(ServerError::MalformedWirePayload),
    }

    let payload = require_bytes(entries, KEY_PAYLOAD)?;
    if payload.is_empty() || payload.len() > MAX_VT_EVENT_PAYLOAD_BYTES {
        return Err(ServerError::InvalidFieldLength { field: KEY_PAYLOAD });
    }
    let actor_cred = require_bytes(entries, KEY_ACTOR_CREDENTIAL_ID)?;
    let actor_auth = require_bytes(entries, KEY_ACTOR_AUTH_DATA)?;
    let actor_client = require_bytes(entries, KEY_ACTOR_CLIENT_DATA_JSON)?;
    let actor_sig = require_bytes(entries, KEY_ACTOR_SIGNATURE)?;
    validate_assertion_bounds(
        actor_cred,
        KEY_ACTOR_CREDENTIAL_ID,
        actor_auth,
        actor_client,
        actor_sig,
    )?;

    let actor = VtFido2Submission {
        actor_id: require_uuid16(entries, KEY_ACTOR_ID)?,
        challenge_id: require_uuid16(entries, KEY_ACTOR_CHALLENGE_ID)?,
        credential_id: actor_cred.to_vec(),
        authenticator_data: actor_auth.to_vec(),
        client_data_json: actor_client.to_vec(),
        signature: actor_sig.to_vec(),
    };
    let approver = parse_approver_submission(entries)?;
    if let Some(app) = &approver {
        if app.actor_id == actor.actor_id || app.challenge_id == actor.challenge_id {
            return Err(ServerError::DomainRuleRejected);
        }
    }
    Ok(VtEventRequest {
        tenant_id: require_uuid16(entries, KEY_TENANT_ID)?,
        device_id: require_uuid16(entries, KEY_DEVICE_ID)?,
        event_id: require_uuid16(entries, KEY_EVENT_ID)?,
        payload: payload.to_vec(),
        actor,
        approver,
    })
}

pub fn encode_vt_event_reply(reply: &VtEventReply) -> Result<Vec<u8>, ServerError> {
    let occurred_u64 =
        u64::try_from(reply.occurred_at_us).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let now_u64 =
        u64::try_from(reply.server_now_micros).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let mut pairs = Vec::with_capacity(10);
    pairs.push((
        KEY_ACTOR_WITNESS_ID,
        CborValue::Bytes(&reply.actor_witness_id),
    ));
    if let Some(app_wid) = &reply.approver_witness_id {
        pairs.push((KEY_APPROVER_WITNESS_ID, CborValue::Bytes(app_wid)));
    }
    pairs.push((
        KEY_DEVICE_HEAD_HASH,
        CborValue::Bytes(&reply.device_head_hash),
    ));
    pairs.push((KEY_DEVICE_ID, CborValue::Bytes(&reply.device_id)));
    pairs.push((
        KEY_DEVICE_PREV_HASH,
        CborValue::Bytes(&reply.device_prev_hash),
    ));
    pairs.push((KEY_EVENT_ID, CborValue::Bytes(&reply.event_id)));
    pairs.push((KEY_OCCURRED_AT_US, CborValue::Uint(occurred_u64)));
    pairs.push((KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)));
    pairs.push((KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)));
    pairs.push((KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)));
    encode(&CborValue::Map(pairs)).map_err(|_| ServerError::MalformedWirePayload)
}

struct ConsumedCredential {
    challenge_bytes: [u8; HASH_LEN],
    rp_id: String,
    cred: WebAuthnCredential,
}

struct ConsumedVtContext {
    actor: ConsumedCredential,
    approver: Option<ConsumedCredential>,
    device_prev_hash: [u8; HASH_LEN],
    occurred_at_us: i64,
}

struct VerifiedAssertions {
    actor: VerifiedAssertion,
    approver: Option<VerifiedAssertion>,
}

pub fn execute_vt_event(
    auth: &dyn AuthDbConnector,
    signer: &dyn VirtualTerminalSigner,
    webauthn_origin: &str,
    req: &VtEventRequest,
) -> Result<VtEventReply, ServerError> {
    validate_vt_request_shape(req)?;
    validate_vt_domain_payload(req)?;
    let consumed = consume_vt_assertions(auth, req)?;
    let verified = verify_assertions_or_lockout(auth, webauthn_origin, req, &consumed)?;
    let dev_id = DeviceId::from_bytes(req.device_id);
    let ev_id = EventId::from_bytes(req.event_id);
    let prev_hash = Hash32::from_bytes(consumed.device_prev_hash);
    let dev_preimage = device_preimage(
        &dev_id,
        &ev_id,
        &prev_hash,
        consumed.occurred_at_us,
        &req.payload,
    );
    let app_preimage = req
        .approver
        .as_ref()
        .map(|_| approve_preimage(&dev_preimage));
    let sigs = signer.sign_vt_envelope(&VtSigningRequest {
        tenant_id: req.tenant_id,
        device_id: req.device_id,
        actor_id: req.actor.actor_id,
        approver_actor_id: req.approver.as_ref().map(|a| a.actor_id),
        device_preimage: &dev_preimage,
        approve_preimage: app_preimage.as_deref(),
    })?;
    let new_head =
        next_device_head(&dev_preimage).map_err(|_| ServerError::MalformedWirePayload)?;
    commit_vt_event(auth, req, &consumed, &verified, &sigs, &new_head)
}

fn validate_vt_domain_payload(req: &VtEventRequest) -> Result<(), ServerError> {
    let (_, view) = decode_payload(&req.payload).map_err(|_| ServerError::MalformedWirePayload)?;
    if view.event_type == EVENT_TYPE_DAILY_CLOSE {
        let spec = parse_daily_close(&req.payload).map_err(|_| ServerError::DomainRuleRejected)?;
        if req.actor.actor_id != *spec.actor_id.as_bytes() {
            return Err(ServerError::DomainRuleRejected);
        }
        if req.approver.is_none() {
            return Err(ServerError::DomainRuleRejected);
        }
    }
    Ok(())
}

fn validate_vt_request_shape(req: &VtEventRequest) -> Result<(), ServerError> {
    if req.payload.is_empty() || req.payload.len() > MAX_VT_EVENT_PAYLOAD_BYTES {
        return Err(ServerError::InvalidFieldLength { field: KEY_PAYLOAD });
    }
    validate_assertion_bounds(
        &req.actor.credential_id,
        KEY_ACTOR_CREDENTIAL_ID,
        &req.actor.authenticator_data,
        &req.actor.client_data_json,
        &req.actor.signature,
    )?;
    if let Some(app) = &req.approver {
        if app.actor_id == req.actor.actor_id || app.challenge_id == req.actor.challenge_id {
            return Err(ServerError::DomainRuleRejected);
        }
        validate_assertion_bounds(
            &app.credential_id,
            KEY_APPROVER_CREDENTIAL_ID,
            &app.authenticator_data,
            &app.client_data_json,
            &app.signature,
        )?;
    }
    Ok(())
}

fn consume_vt_assertions(
    auth: &dyn AuthDbConnector,
    req: &VtEventRequest,
) -> Result<ConsumedVtContext, ServerError> {
    let tenant_b: &[u8] = &req.tenant_id;
    let dev_b: &[u8] = &req.device_id;
    let ev_b: &[u8] = &req.event_id;
    let act_b: &[u8] = &req.actor.actor_id;
    let act_ch_b: &[u8] = &req.actor.challenge_id;
    let act_cred_b: &[u8] = &req.actor.credential_id;
    let app_b = req.approver.as_ref().map(|a| a.actor_id.as_slice());
    let app_ch_b = req.approver.as_ref().map(|a| a.challenge_id.as_slice());
    let app_cred_b = req.approver.as_ref().map(|a| a.credential_id.as_slice());

    auth.run_lane_b_auth_tx(|tx| {
        let row = tx
            .query_one(
                "SELECT outcome, actor_challenge_bytes, actor_rp_id, actor_cose_pubkey, \
                        actor_cose_alg, actor_sign_count, \
                        approver_challenge_bytes, approver_rp_id, approver_cose_pubkey, \
                        approver_cose_alg, approver_sign_count, \
                        device_prev_hash, server_now \
                 FROM atago.lane_b_consume_vt_fido2_assertions(\
                     encode($1::bytea, 'hex')::uuid, \
                     encode($2::bytea, 'hex')::uuid, \
                     encode($3::bytea, 'hex')::uuid, \
                     encode($4::bytea, 'hex')::uuid, \
                     encode($5::bytea, 'hex')::uuid, \
                     $6, \
                     encode($7::bytea, 'hex')::uuid, \
                     encode($8::bytea, 'hex')::uuid, \
                     $9)",
                &[
                    &tenant_b,
                    &dev_b,
                    &ev_b,
                    &act_b,
                    &act_ch_b,
                    &act_cred_b,
                    &app_b,
                    &app_ch_b,
                    &app_cred_b,
                ],
            )
            .map_err(|e| map_lane_b_pg_error(&e))?;
        parse_consumed_row(&row, req)
    })
}

fn parse_consumed_row(row: &Row, req: &VtEventRequest) -> Result<ConsumedVtContext, ServerError> {
    let outcome: String = row
        .try_get(0)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    match outcome.as_str() {
        "OK" => {}
        "NO_CHALLENGE" | "LOCKED" => return Err(ServerError::LaneBAuthFailed),
        "VT_DISABLED" => return Err(ServerError::WebVirtualTerminalDisabled),
        "CONFLICT" => return Err(ServerError::Conflict),
        "DENIED" => return Err(ServerError::DomainRuleRejected),
        _ => return Err(ServerError::InvalidDatabaseValue),
    }

    let actor = parse_consumed_cred(row, 1, &req.actor.credential_id)?;
    let approver = match &req.approver {
        Some(app) => Some(parse_consumed_cred(row, 6, &app.credential_id)?),
        None => None,
    };
    let raw_prev: Vec<u8> = row
        .try_get(11)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let device_prev_hash =
        <[u8; HASH_LEN]>::try_from(raw_prev).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let occurred_at_us = micros_col(row, 12)?;
    Ok(ConsumedVtContext {
        actor,
        approver,
        device_prev_hash,
        occurred_at_us,
    })
}

fn parse_consumed_cred(
    row: &Row,
    base_idx: usize,
    credential_id: &[u8],
) -> Result<ConsumedCredential, ServerError> {
    let ch_raw: Vec<u8> = row
        .try_get(base_idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let challenge_bytes =
        <[u8; HASH_LEN]>::try_from(ch_raw).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let rp_id: String = row
        .try_get(base_idx + 1)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let cose_pubkey: Vec<u8> = row
        .try_get(base_idx + 2)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let alg_raw: i32 = row
        .try_get(base_idx + 3)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let sc_raw: i64 = row
        .try_get(base_idx + 4)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let sign_count = u32::try_from(sc_raw).map_err(|_| ServerError::InvalidDatabaseValue)?;
    Ok(ConsumedCredential {
        challenge_bytes,
        rp_id,
        cred: WebAuthnCredential {
            credential_id: credential_id.to_vec(),
            cose_pubkey,
            alg: CoseAlg::from_i32(alg_raw)?,
            sign_count,
        },
    })
}

fn verify_assertions_or_lockout(
    auth: &dyn AuthDbConnector,
    origin: &str,
    req: &VtEventRequest,
    consumed: &ConsumedVtContext,
) -> Result<VerifiedAssertions, ServerError> {
    let actor_res = verify_fido2_assertion(
        &consumed.actor.cred,
        &consumed.actor.rp_id,
        origin,
        &consumed.actor.challenge_bytes,
        &req.actor.authenticator_data,
        &req.actor.client_data_json,
        &req.actor.signature,
    );
    let actor_verified = match actor_res {
        Ok(v) => v,
        Err(err) => {
            record_vt_fido2_failure(auth, &req.tenant_id, &req.actor.actor_id);
            return Err(err);
        }
    };
    let approver_verified = match (&req.approver, &consumed.approver) {
        (Some(app_req), Some(app_cred)) => {
            match verify_fido2_assertion(
                &app_cred.cred,
                &app_cred.rp_id,
                origin,
                &app_cred.challenge_bytes,
                &app_req.authenticator_data,
                &app_req.client_data_json,
                &app_req.signature,
            ) {
                Ok(v) => Some(v),
                Err(err) => {
                    record_vt_fido2_failure(auth, &req.tenant_id, &app_req.actor_id);
                    return Err(err);
                }
            }
        }
        (None, None) => None,
        _ => return Err(ServerError::InvalidDatabaseValue),
    };
    Ok(VerifiedAssertions {
        actor: actor_verified,
        approver: approver_verified,
    })
}

fn record_vt_fido2_failure(
    auth: &dyn AuthDbConnector,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
) {
    let tenant_b: &[u8] = tenant_id;
    let actor_b: &[u8] = actor_id;
    let _ = auth.run_lane_b_auth_tx(|tx| {
        let _ = tx.query_opt(
            "SELECT failed_attempts FROM atago.lane_b_record_login_failure(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 $3, $4)",
            &[
                &tenant_b,
                &actor_b,
                &DEFAULT_LOCKOUT_MAX_ATTEMPTS,
                &DEFAULT_LOCKOUT_SECS,
            ],
        );
        Ok(())
    });
}

fn commit_vt_event(
    auth: &dyn AuthDbConnector,
    req: &VtEventRequest,
    consumed: &ConsumedVtContext,
    verified: &VerifiedAssertions,
    sigs: &crate::vt_signer::VtSignedSignatures,
    new_head: &Hash32,
) -> Result<VtEventReply, ServerError> {
    let actor_witness_id = generate_csprng_uuid_v4()?;
    let approver_witness_id = req
        .approver
        .as_ref()
        .map(|_| generate_csprng_uuid_v4())
        .transpose()?;

    let tenant_b: &[u8] = &req.tenant_id;
    let dev_b: &[u8] = &req.device_id;
    let ev_b: &[u8] = &req.event_id;
    let prev_b: &[u8] = &consumed.device_prev_hash;
    let new_head_b: &[u8] = new_head.as_bytes();
    let payload_b: &[u8] = &req.payload;
    let sig_ed_b: &[u8] = &sigs.sig_ed25519;
    let sig_mldsa_b: &[u8] = &sigs.sig_mldsa65;
    let sig_act_b: &[u8] = &sigs.sig_actor_ed25519;
    let act_b: &[u8] = &req.actor.actor_id;
    let act_wid_b: &[u8] = &actor_witness_id;
    let act_cred_b: &[u8] = &req.actor.credential_id;
    let act_ch_id_b: &[u8] = &req.actor.challenge_id;
    let act_ch_b: &[u8] = &consumed.actor.challenge_bytes;
    let act_ad_b: &[u8] = &verified.actor.authenticator_data;
    let act_cd_b: &[u8] = &verified.actor.client_data_json;
    let act_sig_b: &[u8] = &verified.actor.signature;
    let act_sc = i64::from(verified.actor.sign_count);

    let app_b = req.approver.as_ref().map(|a| a.actor_id.as_slice());
    let app_wid_b = approver_witness_id.as_ref().map(|id| id.as_slice());
    let app_cred_b = req.approver.as_ref().map(|a| a.credential_id.as_slice());
    let app_rp = consumed.approver.as_ref().map(|c| c.rp_id.as_str());
    let app_ch_id_b = req.approver.as_ref().map(|a| a.challenge_id.as_slice());
    let app_ch_b = consumed
        .approver
        .as_ref()
        .map(|c| c.challenge_bytes.as_slice());
    let app_ad_b = verified
        .approver
        .as_ref()
        .map(|v| v.authenticator_data.as_slice());
    let app_cd_b = verified
        .approver
        .as_ref()
        .map(|v| v.client_data_json.as_slice());
    let app_sig_b = verified.approver.as_ref().map(|v| v.signature.as_slice());
    let app_sc = verified.approver.as_ref().map(|v| i64::from(v.sign_count));
    let sig_app_ed_b = sigs.sig_approver_ed25519.as_ref().map(|s| s.as_slice());

    let server_now_micros = auth.run_lane_b_auth_tx(|tx| {
        let row = tx
            .query_one(
                "SELECT atago.lane_b_commit_vt_event(\
                     encode($1::bytea, 'hex')::uuid, \
                     encode($2::bytea, 'hex')::uuid, \
                     encode($3::bytea, 'hex')::uuid, \
                     $4, $5, $6, $7, $8, $9, $10, \
                     encode($11::bytea, 'hex')::uuid, \
                     encode($12::bytea, 'hex')::uuid, \
                     $13, $14, \
                     encode($15::bytea, 'hex')::uuid, \
                     $16, $17, $18, $19, $20, \
                     encode($21::bytea, 'hex')::uuid, \
                     encode($22::bytea, 'hex')::uuid, \
                     $23, $24, \
                     encode($25::bytea, 'hex')::uuid, \
                     $26, $27, $28, $29, $30, $31)",
                &[
                    &tenant_b,
                    &dev_b,
                    &ev_b,
                    &prev_b,
                    &new_head_b,
                    &consumed.occurred_at_us,
                    &payload_b,
                    &sig_ed_b,
                    &sig_mldsa_b,
                    &sig_act_b,
                    &act_b,
                    &act_wid_b,
                    &act_cred_b,
                    &consumed.actor.rp_id,
                    &act_ch_id_b,
                    &act_ch_b,
                    &act_ad_b,
                    &act_cd_b,
                    &act_sig_b,
                    &act_sc,
                    &app_b,
                    &app_wid_b,
                    &app_cred_b,
                    &app_rp,
                    &app_ch_id_b,
                    &app_ch_b,
                    &app_ad_b,
                    &app_cd_b,
                    &app_sig_b,
                    &app_sc,
                    &sig_app_ed_b,
                ],
            )
            .map_err(|e| map_lane_b_pg_error(&e))?;
        micros_col(&row, 0)
    })?;

    Ok(VtEventReply {
        tenant_id: req.tenant_id,
        device_id: req.device_id,
        event_id: req.event_id,
        device_prev_hash: consumed.device_prev_hash,
        device_head_hash: *new_head.as_bytes(),
        occurred_at_us: consumed.occurred_at_us,
        actor_witness_id,
        approver_witness_id,
        server_now_micros,
    })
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
