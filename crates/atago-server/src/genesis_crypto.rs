//! Input validation, RFC 9562 UUIDv7 generation, Proof-of-Possession verification
//! (Ed25519 strict + ML-DSA-65 pure FIPS 204), signed status/renew verification,
//! and initial Owner capability certificate verification (`ADR-0182`, `RFC §3-§4, §6`).

use atago_core::capability_check::validate_capability_cert_for_issuance;
use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MAX_CAPABILITY_CERT_BYTES, MLDSA65_PUBKEY_LEN,
    MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::mldsa_signature::{validate_mldsa65_enrollment_key, verify_mldsa65};
use atago_core::signature::{validate_ed25519_enrollment_key, verify_ed25519};

use crate::api_error::ServerError;
use crate::genesis_constants::{
    ACTION_APPROVE, BILLING_EMAIL_MAX_BYTES, BILLING_EMAIL_MAX_CHARS, CERT_MAX_VALIDITY_DAYS,
    DISPLAY_NAME_MAX_BYTES, DISPLAY_NAME_MAX_CHARS, DOMAIN_ENROLL_ACTOR_POP,
    DOMAIN_ENROLL_RENEW_REQUEST, DOMAIN_ENROLL_STATUS, DOMAIN_GENESIS_DEVICE_MLDSA_POP,
    DOMAIN_GENESIS_DEVICE_POP, DOMAIN_GENESIS_OWNER_POP, ENROLLMENT_STATUS_CLOCK_SKEW_SECS,
    HASH32_LEN, MICROS_PER_SEC, PRESET_ID_SEMBAKO_GROSIR, ROLE_CASHIER, ROLE_OWNER, SECS_PER_DAY,
    STORE_NAME_MAX_BYTES, STORE_NAME_MAX_CHARS, WHATSAPP_E164_MAX_DIGITS, WHATSAPP_E164_MIN_DIGITS,
};
use crate::genesis_error::GenesisError;

const KEY_ACTIONS: &str = "actions";
const KEY_NOT_BEFORE: &str = "not_before";
const KEY_NOT_AFTER: &str = "not_after";
const REJECT_CODE_MIN_LEN: usize = 1;
const REJECT_CODE_MAX_LEN: usize = 64;

/// Returns `true` when `ch` is a Unicode control char (including ASCII `0x00..=0x1F`, `0x7F`,
/// and C1 `0x80..=0x9F`) or a Unicode bidi override/isolate (`U+202A..=U+202E`, `U+2066..=U+2069`).
pub fn is_forbidden_text_char(ch: char) -> bool {
    let code = u32::from(ch);
    ch.is_control() || (0x202A..=0x202E).contains(&code) || (0x2066..=0x2069).contains(&code)
}

fn validate_bounded_text(
    raw: &str,
    max_chars: usize,
    max_bytes: usize,
) -> Result<String, GenesisError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GenesisError::InvalidInputField);
    }
    if trimmed.chars().any(is_forbidden_text_char) {
        return Err(GenesisError::InvalidInputField);
    }
    if trimmed.chars().count() > max_chars || trimmed.len() > max_bytes {
        return Err(GenesisError::InvalidInputField);
    }
    Ok(trimmed.to_owned())
}

/// Validates and trims `store_name` (`1..=80` chars, `<= 320` bytes, no control/bidi).
pub fn validate_store_name(raw: &str) -> Result<String, GenesisError> {
    validate_bounded_text(raw, STORE_NAME_MAX_CHARS, STORE_NAME_MAX_BYTES)
}

/// Validates and trims `display_name` (`1..=32` chars, `<= 128` bytes, no control/bidi).
pub fn validate_display_name(raw: &str) -> Result<String, GenesisError> {
    validate_bounded_text(raw, DISPLAY_NAME_MAX_CHARS, DISPLAY_NAME_MAX_BYTES)
}

/// Validates optional billing `email` (`<= 254` chars/bytes, contains `@`, no control/bidi).
pub fn validate_billing_email(raw: Option<&str>) -> Result<Option<String>, GenesisError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let validated =
        validate_bounded_text(trimmed, BILLING_EMAIL_MAX_CHARS, BILLING_EMAIL_MAX_BYTES)?;
    let Some((local, domain)) = validated.split_once('@') else {
        return Err(GenesisError::InvalidInputField);
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') || !domain.contains('.') {
        return Err(GenesisError::InvalidInputField);
    }
    if validated.chars().any(char::is_whitespace) {
        return Err(GenesisError::InvalidInputField);
    }
    Ok(Some(validated))
}

/// Validates WhatsApp E.164 format (`^\+[0-9]{8,15}$`).
pub fn validate_whatsapp_e164(raw: &str) -> Result<String, GenesisError> {
    let trimmed = raw.trim();
    let Some(digits) = trimmed.strip_prefix('+') else {
        return Err(GenesisError::InvalidInputField);
    };
    if digits.len() < WHATSAPP_E164_MIN_DIGITS || digits.len() > WHATSAPP_E164_MAX_DIGITS {
        return Err(GenesisError::InvalidInputField);
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GenesisError::InvalidInputField);
    }
    Ok(trimmed.to_owned())
}

/// Validates `industry_preset_id` against the mirrored allowlist.
pub fn validate_industry_preset_id(raw: &str) -> Result<String, GenesisError> {
    let trimmed = raw.trim();
    if trimmed == PRESET_ID_SEMBAKO_GROSIR {
        Ok(trimmed.to_owned())
    } else {
        Err(GenesisError::InvalidInputField)
    }
}

/// Validates `reject_code` (`^[A-Z0-9_]{1,64}$`).
pub fn validate_reject_code(raw: &str) -> Result<String, GenesisError> {
    if raw.len() < REJECT_CODE_MIN_LEN || raw.len() > REJECT_CODE_MAX_LEN {
        return Err(GenesisError::InvalidInputField);
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(GenesisError::InvalidInputField);
    }
    Ok(raw.to_owned())
}

/// Validates actor `role_name` (`OWNER` or `CASHIER`).
pub fn validate_role_name(raw: &str) -> Result<&'static str, GenesisError> {
    match raw {
        ROLE_OWNER => Ok(ROLE_OWNER),
        ROLE_CASHIER => Ok(ROLE_CASHIER),
        _ => Err(GenesisError::InvalidInputField),
    }
}

/// Generates an RFC 9562 UUIDv7 using `now_ms` and OpenSSL CSPRNG entropy.
pub fn generate_uuid_v7(now_ms: u64) -> Result<[u8; UUID_LEN], ServerError> {
    let mut bytes = [0u8; UUID_LEN];
    openssl::rand::rand_bytes(&mut bytes).map_err(|_| ServerError::InternalServerError)?;
    let ts_be = now_ms.to_be_bytes();
    if let (Some(dst), Some(src)) = (bytes.get_mut(0..6), ts_be.get(2..8)) {
        dst.copy_from_slice(src);
    }
    if let Some(ver) = bytes.get_mut(6) {
        *ver = (*ver & 0x0F) | 0x70;
    }
    if let Some(var) = bytes.get_mut(8) {
        *var = (*var & 0x3F) | 0x80;
    }
    Ok(bytes)
}

/// Computes `BLAKE3(bytes)` as a 32-byte array.
pub fn blake3_32(bytes: &[u8]) -> [u8; HASH32_LEN] {
    *blake3::hash(bytes).as_bytes()
}

/// Computes the enrollment ML-DSA-65 context hash: `BLAKE3(join_secret_hash || actor_id || actor_ed25519_pub)`.
pub fn compute_enroll_mldsa_ctx(
    join_secret_hash: &[u8; HASH32_LEN],
    actor_id: &[u8; UUID_LEN],
    actor_ed25519_pub: &[u8; ED25519_PUBKEY_LEN],
) -> [u8; HASH32_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(join_secret_hash);
    hasher.update(actor_id);
    hasher.update(actor_ed25519_pub);
    *hasher.finalize().as_bytes()
}

/// Verifies Owner Ed25519 Proof of Possession (`verify_strict` + enrollment key validation).
pub fn verify_owner_pop(
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    tenant_id: &[u8; UUID_LEN],
    owner_actor_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    initial_cert_blake3: &[u8; HASH32_LEN],
    sig: &[u8; ED25519_SIG_LEN],
) -> Result<(), GenesisError> {
    let checked = validate_ed25519_enrollment_key(owner_pub)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let mut msg = Vec::with_capacity(DOMAIN_GENESIS_OWNER_POP.len() + UUID_LEN * 3 + HASH32_LEN);
    msg.extend_from_slice(DOMAIN_GENESIS_OWNER_POP);
    msg.extend_from_slice(tenant_id);
    msg.extend_from_slice(owner_actor_id);
    msg.extend_from_slice(device_id);
    msg.extend_from_slice(initial_cert_blake3);
    verify_ed25519(&checked, &msg, sig).map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)
}

/// Verifies Device Ed25519 Proof of Possession (`verify_strict` + enrollment key validation).
pub fn verify_device_pop(
    device_pub: &[u8; ED25519_PUBKEY_LEN],
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    cert_or_ctx_blake3: &[u8; HASH32_LEN],
    sig: &[u8; ED25519_SIG_LEN],
) -> Result<(), GenesisError> {
    let checked = validate_ed25519_enrollment_key(device_pub)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let mut msg = Vec::with_capacity(
        DOMAIN_GENESIS_DEVICE_POP.len() + UUID_LEN * 2 + ED25519_PUBKEY_LEN + HASH32_LEN,
    );
    msg.extend_from_slice(DOMAIN_GENESIS_DEVICE_POP);
    msg.extend_from_slice(tenant_id);
    msg.extend_from_slice(device_id);
    msg.extend_from_slice(owner_pub);
    msg.extend_from_slice(cert_or_ctx_blake3);
    verify_ed25519(&checked, &msg, sig).map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)
}

/// Verifies Device ML-DSA-65 pure FIPS 204 Proof of Possession (empty context, rejects zero `t1`/sig).
pub fn verify_device_mldsa65_pop(
    device_mldsa65_pub: &[u8; MLDSA65_PUBKEY_LEN],
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    device_ed25519_pub: &[u8; ED25519_PUBKEY_LEN],
    cert_or_ctx_blake3: &[u8; HASH32_LEN],
    sig: &[u8; MLDSA65_SIG_LEN],
) -> Result<(), GenesisError> {
    let checked = validate_mldsa65_enrollment_key(device_mldsa65_pub)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let mut msg = Vec::with_capacity(
        DOMAIN_GENESIS_DEVICE_MLDSA_POP.len() + UUID_LEN * 2 + ED25519_PUBKEY_LEN + HASH32_LEN,
    );
    msg.extend_from_slice(DOMAIN_GENESIS_DEVICE_MLDSA_POP);
    msg.extend_from_slice(tenant_id);
    msg.extend_from_slice(device_id);
    msg.extend_from_slice(device_ed25519_pub);
    msg.extend_from_slice(cert_or_ctx_blake3);
    verify_mldsa65(&checked, &msg, sig).map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)
}

/// Verifies Actor Ed25519 Proof of Possession on `/v1/enrollment/claim`.
pub fn verify_actor_pop(
    actor_pub: &[u8; ED25519_PUBKEY_LEN],
    join_secret_hash: &[u8; HASH32_LEN],
    device_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    sig: &[u8; ED25519_SIG_LEN],
) -> Result<(), GenesisError> {
    let checked = validate_ed25519_enrollment_key(actor_pub)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let mut msg = Vec::with_capacity(DOMAIN_ENROLL_ACTOR_POP.len() + HASH32_LEN + UUID_LEN * 2);
    msg.extend_from_slice(DOMAIN_ENROLL_ACTOR_POP);
    msg.extend_from_slice(join_secret_hash);
    msg.extend_from_slice(device_id);
    msg.extend_from_slice(actor_id);
    verify_ed25519(&checked, &msg, sig).map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)
}

fn check_clock_skew(ts_micros: i64, now_micros: i64) -> Result<(), GenesisError> {
    let max_skew_us = ENROLLMENT_STATUS_CLOCK_SKEW_SECS
        .checked_mul(MICROS_PER_SEC)
        .ok_or(GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let diff = ts_micros.abs_diff(now_micros);
    if diff > u64::try_from(max_skew_us).map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)? {
        return Err(GenesisError::DeviceKeyInvalidOrPopFailed);
    }
    Ok(())
}

/// Verifies signed `claim-status` device request (`ATAGO_ENROLL_STATUS_V1:`, `±300s`).
pub fn verify_claim_status_sig(
    device_ed25519_pub: &[u8; ED25519_PUBKEY_LEN],
    request_id: &[u8; UUID_LEN],
    ts_micros: i64,
    now_micros: i64,
    sig: &[u8; ED25519_SIG_LEN],
) -> Result<(), GenesisError> {
    check_clock_skew(ts_micros, now_micros)?;
    let checked = validate_ed25519_enrollment_key(device_ed25519_pub)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let mut msg = Vec::with_capacity(DOMAIN_ENROLL_STATUS.len() + UUID_LEN + 8);
    msg.extend_from_slice(DOMAIN_ENROLL_STATUS);
    msg.extend_from_slice(request_id);
    msg.extend_from_slice(&ts_micros.to_be_bytes());
    verify_ed25519(&checked, &msg, sig).map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)
}

/// Borrowed parameters for verifying a 3-key signed `renew-request`.
#[derive(Debug, Clone, Copy)]
pub struct RenewRequestSigInput<'a> {
    pub device_ed25519_pub: &'a [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: &'a [u8; MLDSA65_PUBKEY_LEN],
    pub actor_ed25519_pub: &'a [u8; ED25519_PUBKEY_LEN],
    pub tenant_id: &'a [u8; UUID_LEN],
    pub device_id: &'a [u8; UUID_LEN],
    pub actor_id: &'a [u8; UUID_LEN],
    pub request_id: &'a [u8; UUID_LEN],
    pub ts_micros: i64,
    pub now_micros: i64,
    pub sig_device_ed25519: &'a [u8; ED25519_SIG_LEN],
    pub sig_device_mldsa65: &'a [u8; MLDSA65_SIG_LEN],
    pub sig_actor_ed25519: &'a [u8; ED25519_SIG_LEN],
}

/// Verifies 3-key signed `renew-request` (`ATAGO_ENROLL_RENEW_REQ_V1:`, `±300s`).
pub fn verify_renew_request_sigs(input: &RenewRequestSigInput<'_>) -> Result<(), GenesisError> {
    check_clock_skew(input.ts_micros, input.now_micros)?;
    let dev_ed = validate_ed25519_enrollment_key(input.device_ed25519_pub)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let dev_pq = validate_mldsa65_enrollment_key(input.device_mldsa65_pub)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let act_ed = validate_ed25519_enrollment_key(input.actor_ed25519_pub)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let mut msg = Vec::with_capacity(DOMAIN_ENROLL_RENEW_REQUEST.len() + UUID_LEN * 4 + 8);
    msg.extend_from_slice(DOMAIN_ENROLL_RENEW_REQUEST);
    msg.extend_from_slice(input.tenant_id);
    msg.extend_from_slice(input.device_id);
    msg.extend_from_slice(input.actor_id);
    msg.extend_from_slice(input.request_id);
    msg.extend_from_slice(&input.ts_micros.to_be_bytes());
    verify_ed25519(&dev_ed, &msg, input.sig_device_ed25519)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    verify_mldsa65(&dev_pq, &msg, input.sig_device_mldsa65)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    verify_ed25519(&act_ed, &msg, input.sig_actor_ed25519)
        .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)
}

/// Verifies the initial Owner capability certificate (`ATAGO_CAP_CERT_V1:`), ensuring:
/// - `1..=4096` bytes and valid Owner Ed25519 signature bound to `tenant_id` & `owner_actor_id`
/// - includes `"approve"` action
/// - `not_before <= now_micros <= not_after`
/// - duration between `1` and `90` days (`CERT_MAX_VALIDITY_DAYS`)
pub fn verify_initial_owner_cert(
    cert_cbor: &[u8],
    owner_sig: &[u8; ED25519_SIG_LEN],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    reserved_tenant_id: &[u8; UUID_LEN],
    owner_actor_id: &[u8; UUID_LEN],
    now_micros: i64,
) -> Result<(), GenesisError> {
    if cert_cbor.is_empty() || cert_cbor.len() > MAX_CAPABILITY_CERT_BYTES {
        return Err(GenesisError::DeviceKeyInvalidOrPopFailed);
    }
    validate_capability_cert_for_issuance(
        cert_cbor,
        owner_sig,
        owner_pub,
        reserved_tenant_id,
        owner_actor_id,
    )
    .map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let root =
        decode_deterministic(cert_cbor).map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let entries = match &root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(GenesisError::DeviceKeyInvalidOrPopFailed),
    };
    let has_approve = entries.iter().any(|(k, v)| match (*k, v) {
        (KEY_ACTIONS, CborValue::TextList(actions)) => actions.contains(&ACTION_APPROVE),
        _ => false,
    });
    if !has_approve {
        return Err(GenesisError::DeviceKeyInvalidOrPopFailed);
    }
    let not_before = read_cert_time(entries, KEY_NOT_BEFORE)?;
    let not_after = read_cert_time(entries, KEY_NOT_AFTER)?;
    if not_before > now_micros || now_micros > not_after {
        return Err(GenesisError::DeviceKeyInvalidOrPopFailed);
    }
    let min_dur_us = SECS_PER_DAY
        .checked_mul(MICROS_PER_SEC)
        .ok_or(GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let max_dur_us = CERT_MAX_VALIDITY_DAYS
        .checked_mul(min_dur_us)
        .ok_or(GenesisError::DeviceKeyInvalidOrPopFailed)?;
    let dur = not_after
        .checked_sub(not_before)
        .ok_or(GenesisError::DeviceKeyInvalidOrPopFailed)?;
    if dur < min_dur_us || dur > max_dur_us {
        return Err(GenesisError::DeviceKeyInvalidOrPopFailed);
    }
    Ok(())
}

fn read_cert_time(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<i64, GenesisError> {
    let val = entries
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
        .ok_or(GenesisError::DeviceKeyInvalidOrPopFailed)?;
    match val {
        CborValue::Uint(v) => {
            i64::try_from(*v).map_err(|_| GenesisError::DeviceKeyInvalidOrPopFailed)
        }
        _ => Err(GenesisError::DeviceKeyInvalidOrPopFailed),
    }
}
