//! Pure read-only cryptographic & CBOR verification helpers over `atago-core` (ADR-0141).
//!
//! No private key generation, signing, DEK wrapping, or local persistence exists here.

use atago_core::capability_check::{check_certificate, CertificateInput};
use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::chain_hash::compute_event_hash;
use atago_core::constants::{
    CAP_CERT_ROOT_KEY_COUNT, CAP_CERT_SCHEMA_VERSION, ED25519_PUBKEY_LEN, ED25519_SIG_LEN,
    FORBIDDEN_BODY_KEYS, FORBIDDEN_BODY_KEY_PREFIX, HASH_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_BODY,
    KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, KEY_TYPE, MAX_ACTION_NAME_BYTES,
    MAX_CAPABILITY_ACTIONS, MAX_CAPABILITY_CERT_BYTES, MAX_EVENT_PAYLOAD_BYTES, MIN_SCHEMA_VERSION,
    REQUIRED_ROOT_KEYS, UUID_LEN,
};
use atago_core::device_head::next_device_head;
use atago_core::ids::{EventId, Hash32};
use atago_core::preimage::chain_preimage;
use atago_core::signature::{validate_ed25519_enrollment_key, verify_ed25519};

use crate::types::{TenantVtPolicyState, WasmVerifyReport, WebErrorCode};

type MapEntries<'a> = &'a [(&'a str, CborValue<'a>)];

fn lookup<'a>(entries: MapEntries<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, val)| val)
}

/// Evaluates whether a tenant vault policy permits `WEB_VIRTUAL_TERMINAL` operations (ADR-0128).
pub fn evaluate_tenant_vt_policy(
    vault_tier_policy: &str,
    web_virtual_terminal_enabled: bool,
) -> Result<TenantVtPolicyState, WebErrorCode> {
    if vault_tier_policy == "HIGH_VALUE" {
        return Err(WebErrorCode::HighValueTenantForbidden);
    }
    if vault_tier_policy != "STANDARD" {
        return Err(WebErrorCode::WebVirtualTerminalDisabled);
    }
    if !web_virtual_terminal_enabled {
        return Err(WebErrorCode::WebVirtualTerminalDisabled);
    }
    Ok(TenantVtPolicyState::EnabledStandardOnly)
}

/// Validates an Ed25519 public key for enrollment/verification (rejecting weak small-order keys).
pub fn validate_ed25519_pubkey_readonly(
    pubkey: &[u8],
) -> Result<[u8; ED25519_PUBKEY_LEN], WebErrorCode> {
    validate_ed25519_enrollment_key(pubkey).map_err(|_| WebErrorCode::InvalidPublicKeyOrSignature)
}

/// Verifies a raw Ed25519 signature strictly (`RFC 8032`, `ADR-0008`).
pub fn verify_ed25519_signature_readonly(
    pubkey: &[u8; ED25519_PUBKEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIG_LEN],
) -> Result<(), WebErrorCode> {
    verify_ed25519(pubkey, message, signature)
        .map_err(|_| WebErrorCode::InvalidPublicKeyOrSignature)
}

/// Verifies a capability certificate in read-only mode, returning its decoded claims if valid.
pub fn verify_capability_cert_readonly(
    cert_cbor: &[u8],
    owner_sig_ed25519: &[u8; ED25519_SIG_LEN],
    owner_pub_ed25519: &[u8; ED25519_PUBKEY_LEN],
    expected_tenant_id: &[u8; UUID_LEN],
    required_action: &str,
    at_occurred_us: i64,
    is_revoked: bool,
) -> Result<WasmVerifyReport, WebErrorCode> {
    if is_revoked || cert_cbor.is_empty() || cert_cbor.len() > MAX_CAPABILITY_CERT_BYTES {
        return Err(WebErrorCode::InvalidCapabilityCert);
    }
    let input = CertificateInput {
        bytes: cert_cbor,
        owner_sig: owner_sig_ed25519,
        revoked: is_revoked,
    };
    check_certificate(
        input,
        owner_pub_ed25519,
        expected_tenant_id,
        &extract_cert_actor_id(cert_cbor)?,
        required_action,
        at_occurred_us,
    )
    .map_err(|_| WebErrorCode::InvalidCapabilityCert)?;

    parse_cert_report(cert_cbor)
}

/// Verifies a capability certificate against a server-supplied list of revoked certificate
/// BLAKE3 digests (`32` bytes each) before checking signature and validity window.
pub fn verify_capability_cert_with_revoked_digests_readonly(
    cert_cbor: &[u8],
    owner_sig_ed25519: &[u8; ED25519_SIG_LEN],
    owner_pub_ed25519: &[u8; ED25519_PUBKEY_LEN],
    expected_tenant_id: &[u8; UUID_LEN],
    required_action: &str,
    at_occurred_us: i64,
    revoked_cert_blake3_digests: &[[u8; HASH_LEN]],
) -> Result<WasmVerifyReport, WebErrorCode> {
    let cert_digest = *compute_event_hash(cert_cbor).as_bytes();
    let is_revoked = revoked_cert_blake3_digests
        .iter()
        .any(|revoked| revoked == &cert_digest);
    verify_capability_cert_readonly(
        cert_cbor,
        owner_sig_ed25519,
        owner_pub_ed25519,
        expected_tenant_id,
        required_action,
        at_occurred_us,
        is_revoked,
    )
}

fn extract_cert_actor_id(cert_cbor: &[u8]) -> Result<[u8; UUID_LEN], WebErrorCode> {
    let root = decode_deterministic(cert_cbor).map_err(|_| WebErrorCode::InvalidCapabilityCert)?;
    let entries = match &root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(WebErrorCode::InvalidCapabilityCert),
    };
    match lookup(entries, KEY_ACTOR_ID) {
        Some(CborValue::Bytes(raw)) => {
            <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| WebErrorCode::InvalidCapabilityCert)
        }
        _ => Err(WebErrorCode::InvalidCapabilityCert),
    }
}

fn parse_cert_report(cert_cbor: &[u8]) -> Result<WasmVerifyReport, WebErrorCode> {
    let root = decode_deterministic(cert_cbor).map_err(|_| WebErrorCode::InvalidCapabilityCert)?;
    let entries = match &root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(WebErrorCode::InvalidCapabilityCert),
    };
    if entries.len() != CAP_CERT_ROOT_KEY_COUNT {
        return Err(WebErrorCode::InvalidCapabilityCert);
    }
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == CAP_CERT_SCHEMA_VERSION => {}
        _ => return Err(WebErrorCode::InvalidCapabilityCert),
    }
    let tenant_id = match lookup(entries, KEY_TENANT_ID) {
        Some(CborValue::Bytes(raw)) => {
            <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| WebErrorCode::InvalidCapabilityCert)?
        }
        _ => return Err(WebErrorCode::InvalidCapabilityCert),
    };
    let actor_id = match lookup(entries, KEY_ACTOR_ID) {
        Some(CborValue::Bytes(raw)) => {
            <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| WebErrorCode::InvalidCapabilityCert)?
        }
        _ => return Err(WebErrorCode::InvalidCapabilityCert),
    };
    let not_before_us = match lookup(entries, KEY_NOT_BEFORE) {
        Some(CborValue::Uint(v)) => {
            i64::try_from(*v).map_err(|_| WebErrorCode::InvalidCapabilityCert)?
        }
        _ => return Err(WebErrorCode::InvalidCapabilityCert),
    };
    let not_after_us = match lookup(entries, KEY_NOT_AFTER) {
        Some(CborValue::Uint(v)) => {
            i64::try_from(*v).map_err(|_| WebErrorCode::InvalidCapabilityCert)?
        }
        _ => return Err(WebErrorCode::InvalidCapabilityCert),
    };
    if not_before_us > not_after_us {
        return Err(WebErrorCode::InvalidCapabilityCert);
    }
    let actions = match lookup(entries, KEY_ACTIONS) {
        Some(CborValue::TextList(list)) => {
            if list.len() > MAX_CAPABILITY_ACTIONS
                || list.iter().any(|item| item.len() > MAX_ACTION_NAME_BYTES)
            {
                return Err(WebErrorCode::InvalidCapabilityCert);
            }
            list.iter().map(|s| String::from(*s)).collect()
        }
        _ => return Err(WebErrorCode::InvalidCapabilityCert),
    };

    Ok(WasmVerifyReport {
        valid: true,
        tenant_id,
        actor_id,
        actions,
        not_before_us,
        not_after_us,
    })
}

/// Computes `BLAKE3("ATAGO_DEVICE_HEAD_V1:" || device_preimage)` in read-only mode (ADR-0004).
pub fn compute_device_head_readonly(
    device_preimage_bytes: &[u8],
) -> Result<[u8; HASH_LEN], WebErrorCode> {
    let head =
        next_device_head(device_preimage_bytes).map_err(|_| WebErrorCode::InvalidPayloadShape)?;
    Ok(*head.as_bytes())
}

/// Computes `BLAKE3(prev_event_hash || device_prev_hash || event_id || payload || occurred_at)` (SAD 4.3).
pub fn compute_chain_hash_readonly(
    prev_event_hash: &[u8; HASH_LEN],
    device_prev_hash: &[u8; HASH_LEN],
    event_id: &[u8; UUID_LEN],
    payload_cbor: &[u8],
    occurred_at_us: i64,
) -> Result<[u8; HASH_LEN], WebErrorCode> {
    validate_deterministic_payload_readonly(payload_cbor)?;
    let preimage = chain_preimage(
        &Hash32::from_bytes(*prev_event_hash),
        &Hash32::from_bytes(*device_prev_hash),
        &EventId::from_bytes(*event_id),
        payload_cbor,
        occurred_at_us,
    );
    Ok(*compute_event_hash(&preimage).as_bytes())
}

/// Validates deterministic CBOR root payload shape (`SAD 4.1`, `ADR-0011`).
pub fn validate_deterministic_payload_readonly(payload_cbor: &[u8]) -> Result<(), WebErrorCode> {
    if payload_cbor.is_empty() || payload_cbor.len() > MAX_EVENT_PAYLOAD_BYTES {
        return Err(WebErrorCode::InvalidPayloadShape);
    }
    let root = decode_deterministic(payload_cbor).map_err(|_| WebErrorCode::InvalidPayloadShape)?;
    let entries = match &root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(WebErrorCode::InvalidPayloadShape),
    };
    if entries.len() != REQUIRED_ROOT_KEYS.len()
        || !REQUIRED_ROOT_KEYS
            .iter()
            .all(|k| lookup(entries, k).is_some())
    {
        return Err(WebErrorCode::InvalidPayloadShape);
    }
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v >= MIN_SCHEMA_VERSION => {}
        _ => return Err(WebErrorCode::InvalidPayloadShape),
    }
    match lookup(entries, KEY_TYPE) {
        Some(CborValue::Text(t)) if !t.is_empty() => {}
        _ => return Err(WebErrorCode::InvalidPayloadShape),
    }
    let body_entries = match lookup(entries, KEY_BODY) {
        Some(CborValue::Map(items)) => items.as_slice(),
        _ => return Err(WebErrorCode::InvalidPayloadShape),
    };
    if body_entries.iter().any(|(name, _)| {
        FORBIDDEN_BODY_KEYS.contains(name) || name.starts_with(FORBIDDEN_BODY_KEY_PREFIX)
    }) {
        return Err(WebErrorCode::InvalidPayloadShape);
    }
    match lookup(body_entries, KEY_ACTOR_ID) {
        Some(CborValue::Bytes(raw)) if raw.len() == UUID_LEN => Ok(()),
        _ => Err(WebErrorCode::InvalidPayloadShape),
    }
}
