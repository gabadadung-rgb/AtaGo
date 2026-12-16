//! Client-side deterministic CBOR wire codec for POS PPOB routes
//! (`/v1/ppob/{inquiry,execute,status}`, `E-250`, `E-267`, `E-268`).
//!
//! Locked 1:1 to `atago-server::ppob_wire` and strictly Zero-HPP.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::ppob_common::{
    validate_ppob_product_code, PpobProductKind, MAX_PPOB_SN_RAW_BYTES, MAX_PPOB_TARGET_RAW_BYTES,
};
use atago_core::shift_cash_common::MAX_EXTERNAL_REF_BYTES;

use crate::digital_payment_wire::{
    MAX_CLIENT_INTENT_TTL_US, MAX_DP_PLAIN_CBOR_BYTES, MIN_CLIENT_INTENT_TTL_US,
};
use crate::error::ClientEngineError;
use crate::ppob_types::{
    ClientPpobBillerStatus, ClientPpobIntentSnapshot, PpobExecuteInput, PpobInquiryInput,
};

const WIRE_SCHEMA_V1: u64 = 1;
const MAX_PROVIDER_CODE_BYTES: usize = 32;
const MAX_INQUIRY_REF_BYTES: usize = 64;
const MAX_HOLD_REASON_BYTES: usize = 64;

const KEY_SCHEMA: &str = "schema";
const KEY_INTENT_ID: &str = "intent_id";
const KEY_PROFILE_ID: &str = "profile_id";
const KEY_LOCATION_ID: &str = "location_id";
const KEY_BILLER_PROVIDER_CODE: &str = "biller_provider_code";
const KEY_EXTERNAL_REF: &str = "external_ref";
const KEY_PRODUCT_CODE: &str = "product_code";
const KEY_PRODUCT_KIND: &str = "product_kind";
const KEY_RAW_CUSTOMER_TARGET: &str = "raw_customer_target";
const KEY_CUSTOMER_TARGET_MASKED: &str = "customer_target_masked";
const KEY_BILL_AMOUNT_MINOR: &str = "bill_amount_minor";
const KEY_CUSTOMER_ADMIN_MINOR: &str = "customer_admin_minor";
const KEY_SELL_PRICE_MINOR: &str = "sell_price_minor";
const KEY_INQUIRY_REF: &str = "inquiry_ref";
const KEY_BILLER_STATUS: &str = "biller_status";
const KEY_SERIAL_OR_TOKEN: &str = "serial_or_token";
const KEY_EXPIRES_AT_US: &str = "expires_at_us";
const KEY_SETTLED_EVENT_ID: &str = "settled_event_id";
const KEY_NEEDS_REVIEW: &str = "needs_review";
const KEY_HOLD_REASON: &str = "hold_reason";
const KEY_TTL_US: &str = "ttl_us";
const KEY_SERVER_NOW_MICROS: &str = "server_now_micros";

const REPLY_ALLOWED_KEYS: [&str; 20] = [
    KEY_SCHEMA,
    KEY_INTENT_ID,
    KEY_PROFILE_ID,
    KEY_LOCATION_ID,
    KEY_BILLER_PROVIDER_CODE,
    KEY_EXTERNAL_REF,
    KEY_PRODUCT_CODE,
    KEY_PRODUCT_KIND,
    KEY_CUSTOMER_TARGET_MASKED,
    KEY_BILL_AMOUNT_MINOR,
    KEY_CUSTOMER_ADMIN_MINOR,
    KEY_SELL_PRICE_MINOR,
    KEY_INQUIRY_REF,
    KEY_BILLER_STATUS,
    KEY_SERIAL_OR_TOKEN,
    KEY_EXPIRES_AT_US,
    KEY_SETTLED_EVENT_ID,
    KEY_NEEDS_REVIEW,
    KEY_HOLD_REASON,
    KEY_SERVER_NOW_MICROS,
];

fn is_nil(id: &[u8; UUID_LEN]) -> bool {
    id.iter().all(|&b| b == 0)
}

fn validate_wire_text(raw: &str, max_bytes: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max_bytes
        && !raw.trim().is_empty()
        && !raw.chars().any(char::is_control)
}

fn validate_provider_code(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_PROVIDER_CODE_BYTES
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn encode_sorted_map(mut pairs: Vec<(&str, CborValue<'_>)>) -> Result<Vec<u8>, ClientEngineError> {
    pairs.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    let encoded = encode(&CborValue::Map(pairs))?;
    if encoded.len() > MAX_DP_PLAIN_CBOR_BYTES {
        return Err(ClientEngineError::PayloadTooLarge);
    }
    Ok(encoded)
}

fn push_optional_ttl<'a>(
    pairs: &mut Vec<(&'a str, CborValue<'a>)>,
    ttl_us: Option<i64>,
) -> Result<(), ClientEngineError> {
    if let Some(ttl) = ttl_us {
        if !(MIN_CLIENT_INTENT_TTL_US..=MAX_CLIENT_INTENT_TTL_US).contains(&ttl) {
            return Err(ClientEngineError::PpobInvalidRequest);
        }
        let ttl_u64 = u64::try_from(ttl).map_err(|_| ClientEngineError::PpobInvalidRequest)?;
        pairs.push((KEY_TTL_US, CborValue::Uint(ttl_u64)));
    }
    Ok(())
}

/// Encodes `POST /v1/ppob/inquiry` deterministic CBOR request.
pub fn encode_client_ppob_inquiry_request(
    input: &PpobInquiryInput,
) -> Result<Vec<u8>, ClientEngineError> {
    if is_nil(&input.intent_id)
        || is_nil(&input.profile_id)
        || is_nil(&input.location_id)
        || validate_ppob_product_code(&input.product_code).is_err()
        || !validate_wire_text(&input.raw_customer_target, MAX_PPOB_TARGET_RAW_BYTES)
    {
        return Err(ClientEngineError::PpobInvalidRequest);
    }
    let mut pairs = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_INTENT_ID, CborValue::Bytes(&input.intent_id)),
        (KEY_PROFILE_ID, CborValue::Bytes(&input.profile_id)),
        (KEY_LOCATION_ID, CborValue::Bytes(&input.location_id)),
        (KEY_PRODUCT_CODE, CborValue::Text(&input.product_code)),
        (
            KEY_RAW_CUSTOMER_TARGET,
            CborValue::Text(&input.raw_customer_target),
        ),
    ];
    push_optional_ttl(&mut pairs, input.ttl_us)?;
    encode_sorted_map(pairs)
}

fn validate_execute_fields(input: &PpobExecuteInput) -> Result<(), ClientEngineError> {
    if is_nil(&input.intent_id) {
        return Err(ClientEngineError::PpobInvalidRequest);
    }
    if input.product_kind == PpobProductKind::Prepaid
        && (input.profile_id.is_none()
            || input.location_id.is_none()
            || input.product_code.is_none()
            || input.raw_customer_target.is_none())
    {
        return Err(ClientEngineError::PpobInvalidRequest);
    }
    if input.profile_id.as_ref().is_some_and(is_nil)
        || input.location_id.as_ref().is_some_and(is_nil)
    {
        return Err(ClientEngineError::PpobInvalidRequest);
    }
    if let Some(ref code) = input.product_code {
        if validate_ppob_product_code(code).is_err() {
            return Err(ClientEngineError::PpobInvalidRequest);
        }
    }
    if let Some(ref target) = input.raw_customer_target {
        if !validate_wire_text(target, MAX_PPOB_TARGET_RAW_BYTES) {
            return Err(ClientEngineError::PpobInvalidRequest);
        }
    }
    Ok(())
}

/// Encodes `POST /v1/ppob/execute` deterministic CBOR request.
pub fn encode_client_ppob_execute_request(
    input: &PpobExecuteInput,
) -> Result<Vec<u8>, ClientEngineError> {
    validate_execute_fields(input)?;
    let mut pairs = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_INTENT_ID, CborValue::Bytes(&input.intent_id)),
        (
            KEY_PRODUCT_KIND,
            CborValue::Text(input.product_kind.as_code()),
        ),
    ];
    if let Some(ref pid) = input.profile_id {
        pairs.push((KEY_PROFILE_ID, CborValue::Bytes(pid)));
    }
    if let Some(ref lid) = input.location_id {
        pairs.push((KEY_LOCATION_ID, CborValue::Bytes(lid)));
    }
    if let Some(ref code) = input.product_code {
        pairs.push((KEY_PRODUCT_CODE, CborValue::Text(code)));
    }
    if let Some(ref target) = input.raw_customer_target {
        pairs.push((KEY_RAW_CUSTOMER_TARGET, CborValue::Text(target)));
    }
    push_optional_ttl(&mut pairs, input.ttl_us)?;
    encode_sorted_map(pairs)
}

/// Encodes `POST /v1/ppob/status` deterministic CBOR request.
pub fn encode_client_ppob_status_request(
    intent_id: &[u8; UUID_LEN],
) -> Result<Vec<u8>, ClientEngineError> {
    if is_nil(intent_id) {
        return Err(ClientEngineError::PpobInvalidRequest);
    }
    encode_sorted_map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_INTENT_ID, CborValue::Bytes(intent_id)),
    ])
}

fn lookup<'v, 'a>(entries: &'v [(&'a str, CborValue<'a>)], key: &str) -> Option<&'v CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn req_uuid(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<[u8; UUID_LEN], ClientEngineError> {
    let Some(CborValue::Bytes(raw)) = lookup(entries, key) else {
        return Err(ClientEngineError::InvalidServerResponse);
    };
    let arr =
        <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| ClientEngineError::InvalidServerResponse)?;
    if is_nil(&arr) {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    Ok(arr)
}

fn opt_uuid(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<Option<[u8; UUID_LEN]>, ClientEngineError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Bytes(raw)) => {
            let arr = <[u8; UUID_LEN]>::try_from(*raw)
                .map_err(|_| ClientEngineError::InvalidServerResponse)?;
            if is_nil(&arr) {
                return Err(ClientEngineError::InvalidServerResponse);
            }
            Ok(Some(arr))
        }
        Some(_) => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_text<'a>(
    entries: &[(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a str, ClientEngineError> {
    match lookup(entries, key) {
        Some(CborValue::Text(s)) => Ok(*s),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn opt_text<'a>(
    entries: &[(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<Option<&'a str>, ClientEngineError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Text(s)) => Ok(Some(*s)),
        Some(_) => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<u64, ClientEngineError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_i64_uint(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<i64, ClientEngineError> {
    i64::try_from(req_u64(entries, key)?).map_err(|_| ClientEngineError::InvalidServerResponse)
}

fn req_bool_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<bool, ClientEngineError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(0)) => Ok(false),
        Some(CborValue::Uint(1)) => Ok(true),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn validate_reply_optional_texts(
    biller_status: ClientPpobBillerStatus,
    inquiry_ref: Option<&str>,
    serial_or_token: Option<&str>,
    hold_reason: Option<&str>,
) -> Result<(), ClientEngineError> {
    if let Some(inq) = inquiry_ref {
        if !validate_wire_text(inq, MAX_INQUIRY_REF_BYTES) {
            return Err(ClientEngineError::InvalidServerResponse);
        }
    }
    if let Some(hr) = hold_reason {
        if !validate_wire_text(hr, MAX_HOLD_REASON_BYTES) {
            return Err(ClientEngineError::InvalidServerResponse);
        }
    }
    if let Some(sn) = serial_or_token {
        if !validate_wire_text(sn, MAX_PPOB_SN_RAW_BYTES) {
            return Err(ClientEngineError::InvalidServerResponse);
        }
    } else if biller_status == ClientPpobBillerStatus::Success {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    Ok(())
}

/// Decodes and validates a Zero-HPP `PpobIntentReply` from `atago-server` (`E-268`).
pub fn decode_client_ppob_intent_reply(
    bytes: &[u8],
) -> Result<ClientPpobIntentSnapshot, ClientEngineError> {
    let root = decode_deterministic(bytes).map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let CborValue::Map(entries) = root else {
        return Err(ClientEngineError::InvalidServerResponse);
    };
    if entries.iter().any(|(k, _)| !REPLY_ALLOWED_KEYS.contains(k))
        || lookup(&entries, KEY_SCHEMA) != Some(&CborValue::Uint(WIRE_SCHEMA_V1))
    {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    decode_ppob_reply_fields(&entries)
}

fn decode_ppob_reply_fields(
    entries: &[(&str, CborValue<'_>)],
) -> Result<ClientPpobIntentSnapshot, ClientEngineError> {
    let provider = req_text(entries, KEY_BILLER_PROVIDER_CODE)?;
    let external_ref = req_text(entries, KEY_EXTERNAL_REF)?;
    let product_code = req_text(entries, KEY_PRODUCT_CODE)?;
    let target_masked = req_text(entries, KEY_CUSTOMER_TARGET_MASKED)?;
    let bill_minor = req_u64(entries, KEY_BILL_AMOUNT_MINOR)?;
    let admin_minor = req_u64(entries, KEY_CUSTOMER_ADMIN_MINOR)?;
    let sell_minor = req_u64(entries, KEY_SELL_PRICE_MINOR)?;
    if !validate_provider_code(provider)
        || !validate_wire_text(external_ref, MAX_EXTERNAL_REF_BYTES)
        || validate_ppob_product_code(product_code).is_err()
        || !validate_wire_text(target_masked, MAX_PPOB_TARGET_RAW_BYTES)
        || bill_minor > MAX_AMOUNT_MINOR
        || admin_minor > MAX_AMOUNT_MINOR
        || sell_minor == 0
        || sell_minor > MAX_AMOUNT_MINOR
        || admin_minor >= sell_minor
    {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let product_kind = PpobProductKind::parse_code(req_text(entries, KEY_PRODUCT_KIND)?)
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let biller_status = ClientPpobBillerStatus::parse_code(req_text(entries, KEY_BILLER_STATUS)?)?;
    let inquiry_ref = opt_text(entries, KEY_INQUIRY_REF)?;
    let serial_or_token = opt_text(entries, KEY_SERIAL_OR_TOKEN)?;
    let hold_reason = opt_text(entries, KEY_HOLD_REASON)?;
    validate_reply_optional_texts(biller_status, inquiry_ref, serial_or_token, hold_reason)?;
    Ok(ClientPpobIntentSnapshot {
        intent_id: req_uuid(entries, KEY_INTENT_ID)?,
        profile_id: req_uuid(entries, KEY_PROFILE_ID)?,
        location_id: req_uuid(entries, KEY_LOCATION_ID)?,
        biller_provider_code: provider.to_owned(),
        external_ref: external_ref.to_owned(),
        product_code: product_code.to_owned(),
        product_kind,
        customer_target_masked: target_masked.to_owned(),
        bill_amount_minor: bill_minor,
        customer_admin_minor: admin_minor,
        sell_price_minor: sell_minor,
        inquiry_ref: inquiry_ref.map(str::to_owned),
        biller_status,
        serial_or_token: serial_or_token.map(str::to_owned),
        expires_at_us: req_i64_uint(entries, KEY_EXPIRES_AT_US)?,
        settled_event_id: opt_uuid(entries, KEY_SETTLED_EVENT_ID)?,
        needs_review: req_bool_u64(entries, KEY_NEEDS_REVIEW)?,
        hold_reason: hold_reason.map(str::to_owned),
        server_now_micros: req_i64_uint(entries, KEY_SERVER_NOW_MICROS)?,
    })
}
