//! Client-side deterministic CBOR wire codec for `12B-4γ3` POS digital payment endpoints
//! (`/v1/digital-payments/intents/{create,status,cancel}`, E-250, E-252, E-264).
//!
//! Locked 1:1 to `crates/atago-server/src/digital_payment_wire.rs`:
//! booleans as `Uint(0|1)`, `payment_instruction` bounded to `1..=1024` bytes, and closed keys.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};

use crate::error::ClientEngineError;

const WIRE_SCHEMA_V1: u64 = 1;
/// Maximum persisted `payment_instruction` byte length aligned with `0048` & `E-264`.
pub const MAX_CLIENT_PAYMENT_INSTRUCTION_BYTES: usize = 1_024;
/// Maximum plain CBOR body size accepted by `atago-server` digital payment routes (64 KiB).
pub const MAX_DP_PLAIN_CBOR_BYTES: usize = 64 * 1024;
/// Minimum and maximum intent TTL aligned with `atago-server::payment_gateway_types`.
pub const MIN_CLIENT_INTENT_TTL_US: i64 = 60_000_000;
pub const MAX_CLIENT_INTENT_TTL_US: i64 = 7 * 24 * 3_600 * 1_000_000;

const KEY_SCHEMA: &str = "schema";
const KEY_INTENT_ID: &str = "intent_id";
const KEY_PROFILE_ID: &str = "profile_id";
const KEY_LOCATION_ID: &str = "location_id";
const KEY_PROVIDER_CODE: &str = "provider_code";
const KEY_EXTERNAL_REF: &str = "external_ref";
const KEY_CHANNEL: &str = "channel";
const KEY_METHOD_CODE: &str = "method_code";
const KEY_GROSS_MINOR: &str = "gross_minor";
const KEY_TTL_US: &str = "ttl_us";
const KEY_PROVIDER_SUB_ACCOUNT_ID: &str = "provider_sub_account_id";
const KEY_PAYMENT_INSTRUCTION: &str = "payment_instruction";
const KEY_STATUS: &str = "status";
const KEY_EXPIRES_AT_US: &str = "expires_at_us";
const KEY_PAID_AT_US: &str = "paid_at_us";
const KEY_SETTLED_EVENT_ID: &str = "settled_event_id";
const KEY_NEEDS_REVIEW: &str = "needs_review";
const KEY_HOLD_REASON: &str = "hold_reason";
const KEY_SERVER_NOW_MICROS: &str = "server_now_micros";

const REPLY_ALLOWED_KEYS: [&str; 18] = [
    KEY_SCHEMA,
    KEY_INTENT_ID,
    KEY_PROFILE_ID,
    KEY_LOCATION_ID,
    KEY_PROVIDER_CODE,
    KEY_EXTERNAL_REF,
    KEY_CHANNEL,
    KEY_METHOD_CODE,
    KEY_GROSS_MINOR,
    KEY_PROVIDER_SUB_ACCOUNT_ID,
    KEY_PAYMENT_INSTRUCTION,
    KEY_STATUS,
    KEY_EXPIRES_AT_US,
    KEY_PAID_AT_US,
    KEY_SETTLED_EVENT_ID,
    KEY_NEEDS_REVIEW,
    KEY_HOLD_REASON,
    KEY_SERVER_NOW_MICROS,
];

/// Online digital payment intent channel matching `PaymentIntentChannel` on `atago-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientDpChannel {
    DynamicQris,
    VirtualAccount,
}

impl ClientDpChannel {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::DynamicQris => "DYNAMIC_QRIS",
            Self::VirtualAccount => "VIRTUAL_ACCOUNT",
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, ClientEngineError> {
        match raw {
            "DYNAMIC_QRIS" => Ok(Self::DynamicQris),
            "VIRTUAL_ACCOUNT" => Ok(Self::VirtualAccount),
            _ => Err(ClientEngineError::InvalidServerResponse),
        }
    }
}

/// Authoritative intent lifecycle status matching `PaymentIntentStatus` on `atago-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientDpIntentStatus {
    Pending,
    Paid,
    Settled,
    Expired,
    Cancelled,
    OrphanOverpaid,
}

impl ClientDpIntentStatus {
    pub fn parse_code(raw: &str) -> Result<Self, ClientEngineError> {
        match raw {
            "PENDING" => Ok(Self::Pending),
            "PAID" => Ok(Self::Paid),
            "SETTLED" => Ok(Self::Settled),
            "EXPIRED" => Ok(Self::Expired),
            "CANCELLED" => Ok(Self::Cancelled),
            "ORPHAN_OVERPAID" => Ok(Self::OrphanOverpaid),
            _ => Err(ClientEngineError::InvalidServerResponse),
        }
    }

    pub const fn is_paid_or_settled(self) -> bool {
        matches!(self, Self::Paid | Self::Settled | Self::OrphanOverpaid)
    }
}

/// Validated request input for `POST /v1/digital-payments/intents/create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientCreateDpIntentInput {
    pub intent_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub channel: ClientDpChannel,
    pub gross_minor: u64,
    pub ttl_us: Option<i64>,
}

/// Decoded `DpIntentReply` returned by `intents/create`, `intents/status`, and `intents/cancel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientDpIntentSnapshot {
    pub intent_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub provider_code: String,
    pub external_ref: String,
    pub channel: ClientDpChannel,
    pub method_code: String,
    pub gross_minor: u64,
    pub provider_sub_account_id: Option<String>,
    pub payment_instruction: String,
    pub status: ClientDpIntentStatus,
    pub expires_at_us: i64,
    pub paid_at_us: Option<i64>,
    pub settled_event_id: Option<[u8; UUID_LEN]>,
    pub needs_review: bool,
    pub hold_reason: Option<String>,
    pub server_now_micros: i64,
}

fn is_nil(id: &[u8; UUID_LEN]) -> bool {
    id.iter().all(|&b| b == 0)
}

/// Encodes `POST /v1/digital-payments/intents/create` deterministic CBOR request.
pub fn encode_client_dp_create_request(
    input: &ClientCreateDpIntentInput,
) -> Result<Vec<u8>, ClientEngineError> {
    if is_nil(&input.intent_id)
        || is_nil(&input.profile_id)
        || is_nil(&input.location_id)
        || input.gross_minor == 0
        || input.gross_minor > MAX_AMOUNT_MINOR
    {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    let mut pairs = Vec::with_capacity(7);
    pairs.push((KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)));
    pairs.push((KEY_INTENT_ID, CborValue::Bytes(&input.intent_id)));
    pairs.push((KEY_PROFILE_ID, CborValue::Bytes(&input.profile_id)));
    pairs.push((KEY_LOCATION_ID, CborValue::Bytes(&input.location_id)));
    pairs.push((KEY_CHANNEL, CborValue::Text(input.channel.as_code())));
    pairs.push((KEY_GROSS_MINOR, CborValue::Uint(input.gross_minor)));
    if let Some(ttl) = input.ttl_us {
        if !(MIN_CLIENT_INTENT_TTL_US..=MAX_CLIENT_INTENT_TTL_US).contains(&ttl) {
            return Err(ClientEngineError::InvalidPaymentPlan);
        }
        let ttl_u64 = u64::try_from(ttl).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        pairs.push((KEY_TTL_US, CborValue::Uint(ttl_u64)));
    }
    let encoded = encode(&CborValue::Map(pairs))?;
    if encoded.len() > MAX_DP_PLAIN_CBOR_BYTES {
        return Err(ClientEngineError::PayloadTooLarge);
    }
    Ok(encoded)
}

/// Encodes `POST /v1/digital-payments/intents/status` or `intents/cancel` CBOR request.
pub fn encode_client_dp_lookup_request(
    intent_id: &[u8; UUID_LEN],
) -> Result<Vec<u8>, ClientEngineError> {
    if is_nil(intent_id) {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    let encoded = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_INTENT_ID, CborValue::Bytes(intent_id)),
    ]))?;
    Ok(encoded)
}

fn lookup<'v, 'a>(entries: &'v [(&'a str, CborValue<'a>)], key: &str) -> Option<&'v CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn req_uuid(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<[u8; UUID_LEN], ClientEngineError> {
    let raw = match lookup(entries, key) {
        Some(CborValue::Bytes(b)) => *b,
        _ => return Err(ClientEngineError::InvalidServerResponse),
    };
    let arr =
        <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ClientEngineError::InvalidServerResponse)?;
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
        Some(CborValue::Bytes(b)) => {
            let arr = <[u8; UUID_LEN]>::try_from(*b)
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
    let raw = req_u64(entries, key)?;
    i64::try_from(raw).map_err(|_| ClientEngineError::InvalidServerResponse)
}

fn opt_i64_uint(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<Option<i64>, ClientEngineError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Uint(v)) => i64::try_from(*v)
            .map(Some)
            .map_err(|_| ClientEngineError::InvalidServerResponse),
        Some(_) => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_bool_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<bool, ClientEngineError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(0)) => Ok(false),
        Some(CborValue::Uint(1)) => Ok(true),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

/// Decodes and validates a deterministic CBOR `DpIntentReply` from `atago-server` (`E-264`).
pub fn decode_client_dp_intent_reply(
    bytes: &[u8],
) -> Result<ClientDpIntentSnapshot, ClientEngineError> {
    let root = decode_deterministic(bytes).map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let CborValue::Map(entries) = root else {
        return Err(ClientEngineError::InvalidServerResponse);
    };
    if entries.iter().any(|(k, _)| !REPLY_ALLOWED_KEYS.contains(k)) {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    if lookup(&entries, KEY_SCHEMA) != Some(&CborValue::Uint(WIRE_SCHEMA_V1)) {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let payment_instruction = req_text(&entries, KEY_PAYMENT_INSTRUCTION)?;
    if payment_instruction.is_empty()
        || payment_instruction.len() > MAX_CLIENT_PAYMENT_INSTRUCTION_BYTES
    {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let external_ref = req_text(&entries, KEY_EXTERNAL_REF)?;
    if external_ref.is_empty()
        || external_ref.len() > atago_core::shift_cash_common::MAX_EXTERNAL_REF_BYTES
        || external_ref.chars().any(char::is_control)
    {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let gross_minor = req_u64(&entries, KEY_GROSS_MINOR)?;
    if gross_minor == 0 || gross_minor > MAX_AMOUNT_MINOR {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    Ok(ClientDpIntentSnapshot {
        intent_id: req_uuid(&entries, KEY_INTENT_ID)?,
        profile_id: req_uuid(&entries, KEY_PROFILE_ID)?,
        location_id: req_uuid(&entries, KEY_LOCATION_ID)?,
        provider_code: req_text(&entries, KEY_PROVIDER_CODE)?.to_owned(),
        external_ref: external_ref.to_owned(),
        channel: ClientDpChannel::parse_code(req_text(&entries, KEY_CHANNEL)?)?,
        method_code: req_text(&entries, KEY_METHOD_CODE)?.to_owned(),
        gross_minor,
        provider_sub_account_id: opt_text(&entries, KEY_PROVIDER_SUB_ACCOUNT_ID)?
            .map(str::to_owned),
        payment_instruction: payment_instruction.to_owned(),
        status: ClientDpIntentStatus::parse_code(req_text(&entries, KEY_STATUS)?)?,
        expires_at_us: req_i64_uint(&entries, KEY_EXPIRES_AT_US)?,
        paid_at_us: opt_i64_uint(&entries, KEY_PAID_AT_US)?,
        settled_event_id: opt_uuid(&entries, KEY_SETTLED_EVENT_ID)?,
        needs_review: req_bool_u64(&entries, KEY_NEEDS_REVIEW)?,
        hold_reason: opt_text(&entries, KEY_HOLD_REASON)?.map(str::to_owned),
        server_now_micros: req_i64_uint(&entries, KEY_SERVER_NOW_MICROS)?,
    })
}
