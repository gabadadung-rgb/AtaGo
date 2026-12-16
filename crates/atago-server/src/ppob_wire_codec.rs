//! Low-level deterministic CBOR helpers for `ppob_wire`.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::ppob_common::PpobProductKind;

use crate::api_error::ServerError;
use crate::ppob_biller_error::PpobBillerError;
use crate::ppob_biller_types::{
    validate_non_nil_ppob_uuid, validate_ppob_ttl, DEFAULT_PPOB_INTENT_TTL_US,
};
use crate::ppob_wire::{PpobIntentReply, PpobWebhookAckReply};
use crate::wire_cbor::{KEY_SERVER_NOW_MICROS, WIRE_SCHEMA_V1};

const KEY_SCHEMA: &str = "schema";
const KEY_TTL_US: &str = "ttl_us";

/// Encodes Zero-HPP POS reply for `/v1/ppob/{inquiry,execute,status}`.
pub fn encode_ppob_intent_reply(reply: &PpobIntentReply) -> Result<Vec<u8>, ServerError> {
    let now_u64 =
        u64::try_from(reply.server_now_micros).map_err(|_| ServerError::InternalServerError)?;
    let exp_u64 =
        u64::try_from(reply.expires_at_us).map_err(|_| ServerError::InternalServerError)?;
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        ("intent_id", CborValue::Bytes(&reply.intent_id)),
        ("profile_id", CborValue::Bytes(&reply.profile_id)),
        ("location_id", CborValue::Bytes(&reply.location_id)),
        (
            "biller_provider_code",
            CborValue::Text(&reply.biller_provider_code),
        ),
        ("external_ref", CborValue::Text(&reply.external_ref)),
        ("product_code", CborValue::Text(&reply.product_code)),
        (
            "product_kind",
            CborValue::Text(reply.product_kind.as_code()),
        ),
        (
            "customer_target_masked",
            CborValue::Text(&reply.customer_target_masked),
        ),
        (
            "bill_amount_minor",
            CborValue::Uint(reply.bill_amount_minor),
        ),
        (
            "customer_admin_minor",
            CborValue::Uint(reply.customer_admin_minor),
        ),
        ("sell_price_minor", CborValue::Uint(reply.sell_price_minor)),
        (
            "biller_status",
            CborValue::Text(reply.biller_status.as_code()),
        ),
        ("expires_at_us", CborValue::Uint(exp_u64)),
        (
            "needs_review",
            CborValue::Uint(u64::from(reply.needs_review)),
        ),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)),
    ];
    if let Some(ref inq) = reply.inquiry_ref {
        entries.push(("inquiry_ref", CborValue::Text(inq)));
    }
    if let Some(ref sn) = reply.serial_or_token {
        entries.push(("serial_or_token", CborValue::Text(sn)));
    }
    if let Some(ref ev) = reply.settled_event_id {
        entries.push(("settled_event_id", CborValue::Bytes(ev)));
    }
    if let Some(ref hr) = reply.hold_reason {
        entries.push(("hold_reason", CborValue::Text(hr)));
    }
    encode_cbor_map(entries)
}

/// Encodes Zero-HPP reply for `POST /v1/webhooks/ppob/{provider}`.
pub fn encode_ppob_webhook_ack_reply(reply: &PpobWebhookAckReply) -> Result<Vec<u8>, ServerError> {
    let now_u64 =
        u64::try_from(reply.server_now_micros).map_err(|_| ServerError::InternalServerError)?;
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        ("delivery_status", CborValue::Text(&reply.delivery_status)),
        (
            "biller_status",
            CborValue::Text(reply.biller_status.as_code()),
        ),
        (
            "needs_review",
            CborValue::Uint(u64::from(reply.needs_review)),
        ),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)),
    ];
    if let Some(ref ev) = reply.settled_event_id {
        entries.push(("settled_event_id", CborValue::Bytes(ev)));
    }
    if let Some(ref hr) = reply.hold_reason {
        entries.push(("hold_reason", CborValue::Text(hr)));
    }
    encode_cbor_map(entries)
}

pub(crate) fn encode_cbor_map(
    mut entries: Vec<(&str, CborValue<'_>)>,
) -> Result<Vec<u8>, ServerError> {
    entries.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    encode(&CborValue::Map(entries)).map_err(|_| ServerError::InternalServerError)
}

pub(crate) fn decode_map_with_allowlist<'a>(
    raw: &'a [u8],
    allowed: &[&str],
) -> Result<Vec<(&'a str, CborValue<'a>)>, ServerError> {
    let val = decode_deterministic(raw).map_err(|_| ServerError::MalformedWirePayload)?;
    let CborValue::Map(entries) = val else {
        return Err(ServerError::MalformedWirePayload);
    };
    for (k, _) in &entries {
        if !allowed.contains(k) {
            return Err(ServerError::MalformedWirePayload);
        }
    }
    match find_key(&entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => Ok(entries),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn find_key<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Option<&'a CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

pub(crate) fn req_text<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &'static str,
) -> Result<&'a str, ServerError> {
    match find_key(entries, key) {
        Some(CborValue::Text(s)) => Ok(s),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn opt_text<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &'static str,
) -> Result<Option<&'a str>, ServerError> {
    match find_key(entries, key) {
        None => Ok(None),
        Some(CborValue::Text(s)) => Ok(Some(s)),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn req_uuid(
    entries: &[(&str, CborValue<'_>)],
    key: &'static str,
) -> Result<[u8; UUID_LEN], ServerError> {
    let Some(CborValue::Bytes(b)) = find_key(entries, key) else {
        return Err(ServerError::MalformedWirePayload);
    };
    let arr: [u8; UUID_LEN] = (*b)
        .try_into()
        .map_err(|_| ServerError::InvalidFieldLength { field: key })?;
    validate_non_nil_ppob_uuid(&arr, key).map_err(ServerError::PpobBiller)?;
    Ok(arr)
}

pub(crate) fn opt_uuid(
    entries: &[(&str, CborValue<'_>)],
    key: &'static str,
) -> Result<Option<[u8; UUID_LEN]>, ServerError> {
    match find_key(entries, key) {
        None => Ok(None),
        Some(CborValue::Bytes(b)) => {
            let arr: [u8; UUID_LEN] = (*b)
                .try_into()
                .map_err(|_| ServerError::InvalidFieldLength { field: key })?;
            validate_non_nil_ppob_uuid(&arr, key).map_err(ServerError::PpobBiller)?;
            Ok(Some(arr))
        }
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn req_pos_amount(
    entries: &[(&str, CborValue<'_>)],
    key: &'static str,
) -> Result<u64, ServerError> {
    match find_key(entries, key) {
        Some(CborValue::Uint(v)) if *v >= 1 && *v <= MAX_AMOUNT_MINOR => Ok(*v),
        Some(CborValue::Uint(_)) => Err(ServerError::PpobBiller(PpobBillerError::InvalidField {
            field: key,
        })),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn opt_pos_amount(
    entries: &[(&str, CborValue<'_>)],
    key: &'static str,
) -> Result<Option<u64>, ServerError> {
    match find_key(entries, key) {
        None => Ok(None),
        Some(CborValue::Uint(v)) if *v >= 1 && *v <= MAX_AMOUNT_MINOR => Ok(Some(*v)),
        Some(CborValue::Uint(_)) => Err(ServerError::PpobBiller(PpobBillerError::InvalidField {
            field: key,
        })),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn req_nonneg_amount(
    entries: &[(&str, CborValue<'_>)],
    key: &'static str,
) -> Result<u64, ServerError> {
    match find_key(entries, key) {
        Some(CborValue::Uint(v)) if *v <= MAX_AMOUNT_MINOR => Ok(*v),
        Some(CborValue::Uint(_)) => Err(ServerError::PpobBiller(PpobBillerError::InvalidField {
            field: key,
        })),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn req_bool_u8(
    entries: &[(&str, CborValue<'_>)],
    key: &'static str,
) -> Result<bool, ServerError> {
    match find_key(entries, key) {
        Some(CborValue::Uint(0)) => Ok(false),
        Some(CborValue::Uint(1)) => Ok(true),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn opt_ttl(entries: &[(&str, CborValue<'_>)]) -> Result<i64, ServerError> {
    match find_key(entries, KEY_TTL_US) {
        None => Ok(DEFAULT_PPOB_INTENT_TTL_US),
        Some(CborValue::Uint(v)) => {
            let ttl = i64::try_from(*v).map_err(|_| {
                ServerError::PpobBiller(PpobBillerError::InvalidField { field: "ttl_us" })
            })?;
            validate_ppob_ttl(ttl).map_err(ServerError::PpobBiller)?;
            Ok(ttl)
        }
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn parse_product_kind(raw: &str) -> Result<PpobProductKind, ServerError> {
    match raw {
        "PREPAID" => Ok(PpobProductKind::Prepaid),
        "POSTPAID" => Ok(PpobProductKind::Postpaid),
        _ => Err(ServerError::PpobBiller(PpobBillerError::InvalidField {
            field: "product_kind",
        })),
    }
}
