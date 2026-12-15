//! Deterministic CBOR wire codecs for digital payment profiles, intents, settler binding,
//! and webhook acknowledgements (RFC 12B-4 §3–§4, §8.1; errata E-250..E-257; ADR-0170).

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::digital_payment_common::SettlementBankAccount;

use crate::api_error::ServerError;
use crate::payment_gateway_error::PaymentGatewayError;
use crate::payment_gateway_types::{
    validate_non_empty_text, validate_non_nil_uuid, PaymentIntentChannel, PaymentIntentStatus,
    ProfileLifecycleStatus, ProviderRoutingMode, MAX_INTENT_TTL_US, MAX_MASKED_PAYOUT_BYTES,
    MAX_PROVIDER_CODE_BYTES, MAX_SUB_ACCOUNT_ID_BYTES, MIN_INTENT_TTL_US,
};
use crate::wire_cbor::{KEY_SERVER_NOW_MICROS, WIRE_SCHEMA_V1};

/// Default payment intent lifetime when `ttl_us` is omitted (15 minutes).
pub const DEFAULT_INTENT_TTL_US: i64 = 900_000_000;
/// Persisted payment instruction ceiling aligned with frozen migration `0048` (`D5`).
pub const MAX_PERSISTED_PAYMENT_INSTRUCTION_BYTES: usize = 1_024;
/// Active status literal for `tenant_gateway_settlers`.
pub const SETTLER_STATUS_ACTIVE: &str = "ACTIVE";
/// Disabled status literal for `tenant_gateway_settlers`.
pub const SETTLER_STATUS_DISABLED: &str = "DISABLED";

pub const DELIVERY_STATUS_APPLIED: &str = "APPLIED";
pub const DELIVERY_STATUS_ALREADY_PROCESSED: &str = "ALREADY_PROCESSED";
pub const DELIVERY_STATUS_HELD: &str = "HELD";
pub const DELIVERY_STATUS_NOOP: &str = "NOOP";

const KEY_SCHEMA: &str = "schema";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_PROFILE_ID: &str = "profile_id";
const KEY_LOCATION_ID: &str = "location_id";
const KEY_ROUTING_MODE: &str = "routing_mode";
const KEY_PROVIDER_CODE: &str = "provider_code";
const KEY_PROVIDER_SUB_ACCOUNT_ID: &str = "provider_sub_account_id";
const KEY_MASKED_PAYOUT_ACCOUNT: &str = "masked_payout_account";
const KEY_SETTLEMENT_BANK_ACCOUNT: &str = "settlement_bank_account";
const KEY_LIFECYCLE_STATUS: &str = "lifecycle_status";
const KEY_ENCRYPTED_CREDENTIALS_BLOB: &str = "encrypted_credentials_blob";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_ACTOR_ID: &str = "actor_id";
const KEY_STATUS: &str = "status";
const KEY_INTENT_ID: &str = "intent_id";
const KEY_CHANNEL: &str = "channel";
const KEY_METHOD_CODE: &str = "method_code";
const KEY_EXTERNAL_REF: &str = "external_ref";
const KEY_GROSS_MINOR: &str = "gross_minor";
const KEY_TTL_US: &str = "ttl_us";
const KEY_PAYMENT_INSTRUCTION: &str = "payment_instruction";
const KEY_EXPIRES_AT_US: &str = "expires_at_us";
const KEY_PAID_AT_US: &str = "paid_at_us";
const KEY_SETTLED_EVENT_ID: &str = "settled_event_id";
const KEY_NEEDS_REVIEW: &str = "needs_review";
const KEY_HOLD_REASON: &str = "hold_reason";
const KEY_DELIVERY_STATUS: &str = "delivery_status";
const KEY_INTENT_STATUS: &str = "intent_status";
const PROFILE_UPSERT_ALLOWED: [&str; 10] = [
    KEY_SCHEMA,
    KEY_PROFILE_ID,
    KEY_LOCATION_ID,
    KEY_ROUTING_MODE,
    KEY_PROVIDER_CODE,
    KEY_PROVIDER_SUB_ACCOUNT_ID,
    KEY_MASKED_PAYOUT_ACCOUNT,
    KEY_SETTLEMENT_BANK_ACCOUNT,
    KEY_LIFECYCLE_STATUS,
    KEY_ENCRYPTED_CREDENTIALS_BLOB,
];

const SETTLER_CONFIG_REQUIRED: [&str; 4] = [KEY_SCHEMA, KEY_DEVICE_ID, KEY_ACTOR_ID, KEY_STATUS];
const CREATE_INTENT_ALLOWED: [&str; 7] = [
    KEY_SCHEMA,
    KEY_INTENT_ID,
    KEY_PROFILE_ID,
    KEY_LOCATION_ID,
    KEY_CHANNEL,
    KEY_GROSS_MINOR,
    KEY_TTL_US,
];

const INTENT_LOOKUP_REQUIRED: [&str; 2] = [KEY_SCHEMA, KEY_INTENT_ID];

type MapEntries<'a> = &'a [(&'a str, CborValue<'a>)];

/// Validated `POST /v1/b/digital-payments/profiles/upsert` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpProfileUpsertRequest {
    pub profile_id: [u8; UUID_LEN],
    pub location_id: Option<[u8; UUID_LEN]>,
    pub routing_mode: ProviderRoutingMode,
    pub provider_code: String,
    pub provider_sub_account_id: String,
    pub masked_payout_account: String,
    pub settlement_bank_account: SettlementBankAccount,
    pub lifecycle_status: ProfileLifecycleStatus,
}

/// Reply for `POST /v1/b/digital-payments/profiles/upsert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpProfileUpsertReply {
    pub tenant_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: Option<[u8; UUID_LEN]>,
    pub routing_mode: ProviderRoutingMode,
    pub provider_code: String,
    pub provider_sub_account_id: String,
    pub masked_payout_account: String,
    pub settlement_bank_account: SettlementBankAccount,
    pub lifecycle_status: ProfileLifecycleStatus,
    pub server_now_micros: i64,
}

/// Validated `POST /v1/b/digital-payments/settler/configure` request (`D1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpSettlerConfigureRequest {
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub status: String,
}

/// Reply for `POST /v1/b/digital-payments/settler/configure`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpSettlerConfigureReply {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub status: String,
    pub server_now_micros: i64,
}

/// Validated `POST /v1/digital-payments/intents/create` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpCreateIntentRequest {
    pub intent_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub channel: PaymentIntentChannel,
    pub gross_minor: u64,
    pub ttl_us: i64,
}

/// Validated `POST /v1/digital-payments/intents/status` and `intents/cancel` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpIntentLookupRequest {
    pub intent_id: [u8; UUID_LEN],
}

/// Reply for `intents/create`, `intents/status`, and `intents/cancel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpIntentReply {
    pub intent_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub provider_code: String,
    pub external_ref: String,
    pub channel: PaymentIntentChannel,
    pub method_code: String,
    pub gross_minor: u64,
    pub provider_sub_account_id: Option<String>,
    pub payment_instruction: String,
    pub status: PaymentIntentStatus,
    pub expires_at_us: i64,
    pub paid_at_us: Option<i64>,
    pub settled_event_id: Option<[u8; UUID_LEN]>,
    pub needs_review: bool,
    pub hold_reason: Option<String>,
    pub server_now_micros: i64,
}

/// Reply for `POST /v1/webhooks/payment/{provider}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpWebhookAckReply {
    pub delivery_status: String,
    pub intent_status: PaymentIntentStatus,
    pub settled_event_id: Option<[u8; UUID_LEN]>,
    pub needs_review: bool,
    pub hold_reason: Option<String>,
    pub server_now_micros: i64,
}

fn lookup<'a>(entries: MapEntries<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, val)| val)
}

fn open_schema_map<'a>(
    root: &'a CborValue<'a>,
    allowed: &[&str],
) -> Result<MapEntries<'a>, ServerError> {
    let entries = match root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(ServerError::MalformedWirePayload),
    };
    if entries.iter().any(|(k, _)| !allowed.contains(k)) {
        return Err(ServerError::MalformedWirePayload);
    }
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => Ok(entries),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn require_uuid(entries: MapEntries<'_>, key: &'static str) -> Result<[u8; UUID_LEN], ServerError> {
    let raw = match lookup(entries, key) {
        Some(CborValue::Bytes(b)) => *b,
        _ => return Err(ServerError::MalformedWirePayload),
    };
    let id = <[u8; UUID_LEN]>::try_from(raw)
        .map_err(|_| ServerError::InvalidFieldLength { field: key })?;
    validate_non_nil_uuid(&id, key).map_err(ServerError::PaymentGateway)?;
    Ok(id)
}

fn optional_uuid(
    entries: MapEntries<'_>,
    key: &'static str,
) -> Result<Option<[u8; UUID_LEN]>, ServerError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Bytes(raw)) => {
            let id = <[u8; UUID_LEN]>::try_from(*raw)
                .map_err(|_| ServerError::InvalidFieldLength { field: key })?;
            validate_non_nil_uuid(&id, key).map_err(ServerError::PaymentGateway)?;
            Ok(Some(id))
        }
        Some(_) => Err(ServerError::MalformedWirePayload),
    }
}

fn require_text<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a str, ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Text(s)) => Ok(s),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn require_u64(entries: MapEntries<'_>, key: &str) -> Result<u64, ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn to_u64_micros(val: i64) -> Result<u64, ServerError> {
    u64::try_from(val).map_err(|_| ServerError::InvalidDatabaseValue)
}

fn validate_provider_code_syntax(code: &str) -> Result<(), ServerError> {
    validate_non_empty_text(code, MAX_PROVIDER_CODE_BYTES, KEY_PROVIDER_CODE)
        .map_err(ServerError::PaymentGateway)?;
    let valid = code
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        return Err(ServerError::PaymentGateway(
            PaymentGatewayError::InvalidField {
                field: KEY_PROVIDER_CODE,
            },
        ));
    }
    Ok(())
}

/// Decodes a deterministic CBOR `POST /v1/b/digital-payments/profiles/upsert` request.
pub fn decode_dp_profile_upsert_request(
    bytes: &[u8],
) -> Result<DpProfileUpsertRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = open_schema_map(&root, &PROFILE_UPSERT_ALLOWED)?;
    if lookup(entries, KEY_ENCRYPTED_CREDENTIALS_BLOB).is_some() {
        return Err(ServerError::PaymentGateway(
            PaymentGatewayError::UnexpectedCredentialsBlob,
        ));
    }
    let routing_mode = ProviderRoutingMode::parse_code(require_text(entries, KEY_ROUTING_MODE)?)
        .map_err(ServerError::PaymentGateway)?;
    if routing_mode == ProviderRoutingMode::TenantOwnedCredentials {
        return Err(ServerError::PaymentGateway(
            PaymentGatewayError::TenantOwnedCredentialsUnsupported,
        ));
    }
    let provider_code = require_text(entries, KEY_PROVIDER_CODE)?;
    validate_provider_code_syntax(provider_code)?;
    let sub_account = require_text(entries, KEY_PROVIDER_SUB_ACCOUNT_ID)?;
    validate_non_empty_text(
        sub_account,
        MAX_SUB_ACCOUNT_ID_BYTES,
        KEY_PROVIDER_SUB_ACCOUNT_ID,
    )
    .map_err(ServerError::PaymentGateway)?;
    let masked = require_text(entries, KEY_MASKED_PAYOUT_ACCOUNT)?;
    validate_non_empty_text(masked, MAX_MASKED_PAYOUT_BYTES, KEY_MASKED_PAYOUT_ACCOUNT)
        .map_err(ServerError::PaymentGateway)?;
    let bank =
        SettlementBankAccount::parse_code(require_text(entries, KEY_SETTLEMENT_BANK_ACCOUNT)?)
            .map_err(|_| {
                ServerError::PaymentGateway(PaymentGatewayError::InvalidField {
                    field: KEY_SETTLEMENT_BANK_ACCOUNT,
                })
            })?;
    let lifecycle =
        ProfileLifecycleStatus::parse_code(require_text(entries, KEY_LIFECYCLE_STATUS)?)
            .map_err(ServerError::PaymentGateway)?;
    Ok(DpProfileUpsertRequest {
        profile_id: require_uuid(entries, KEY_PROFILE_ID)?,
        location_id: optional_uuid(entries, KEY_LOCATION_ID)?,
        routing_mode,
        provider_code: provider_code.to_owned(),
        provider_sub_account_id: sub_account.to_owned(),
        masked_payout_account: masked.to_owned(),
        settlement_bank_account: bank,
        lifecycle_status: lifecycle,
    })
}

/// Encodes a deterministic CBOR `POST /v1/b/digital-payments/profiles/upsert` reply.
pub fn encode_dp_profile_upsert_reply(
    reply: &DpProfileUpsertReply,
) -> Result<Vec<u8>, ServerError> {
    let mut pairs = Vec::with_capacity(11);
    pairs.push((KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)));
    pairs.push((KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)));
    pairs.push((KEY_PROFILE_ID, CborValue::Bytes(&reply.profile_id)));
    if let Some(loc) = &reply.location_id {
        pairs.push((KEY_LOCATION_ID, CborValue::Bytes(loc)));
    }
    pairs.push((
        KEY_ROUTING_MODE,
        CborValue::Text(reply.routing_mode.as_code()),
    ));
    pairs.push((KEY_PROVIDER_CODE, CborValue::Text(&reply.provider_code)));
    pairs.push((
        KEY_PROVIDER_SUB_ACCOUNT_ID,
        CborValue::Text(&reply.provider_sub_account_id),
    ));
    pairs.push((
        KEY_MASKED_PAYOUT_ACCOUNT,
        CborValue::Text(&reply.masked_payout_account),
    ));
    pairs.push((
        KEY_SETTLEMENT_BANK_ACCOUNT,
        CborValue::Text(reply.settlement_bank_account.as_code()),
    ));
    pairs.push((
        KEY_LIFECYCLE_STATUS,
        CborValue::Text(reply.lifecycle_status.as_code()),
    ));
    pairs.push((
        KEY_SERVER_NOW_MICROS,
        CborValue::Uint(to_u64_micros(reply.server_now_micros)?),
    ));
    encode(&CborValue::Map(pairs)).map_err(|_| ServerError::MalformedWirePayload)
}

/// Decodes a deterministic CBOR `POST /v1/b/digital-payments/settler/configure` request.
pub fn decode_dp_settler_configure_request(
    bytes: &[u8],
) -> Result<DpSettlerConfigureRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = open_schema_map(&root, &SETTLER_CONFIG_REQUIRED)?;
    if entries.len() != SETTLER_CONFIG_REQUIRED.len() {
        return Err(ServerError::MalformedWirePayload);
    }
    let status = require_text(entries, KEY_STATUS)?;
    if status != SETTLER_STATUS_ACTIVE && status != SETTLER_STATUS_DISABLED {
        return Err(ServerError::PaymentGateway(
            PaymentGatewayError::InvalidField { field: KEY_STATUS },
        ));
    }
    Ok(DpSettlerConfigureRequest {
        device_id: require_uuid(entries, KEY_DEVICE_ID)?,
        actor_id: require_uuid(entries, KEY_ACTOR_ID)?,
        status: status.to_owned(),
    })
}

/// Encodes a deterministic CBOR `POST /v1/b/digital-payments/settler/configure` reply.
pub fn encode_dp_settler_configure_reply(
    reply: &DpSettlerConfigureReply,
) -> Result<Vec<u8>, ServerError> {
    let pairs = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&reply.device_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&reply.actor_id)),
        (KEY_STATUS, CborValue::Text(&reply.status)),
        (
            KEY_SERVER_NOW_MICROS,
            CborValue::Uint(to_u64_micros(reply.server_now_micros)?),
        ),
    ];
    encode(&CborValue::Map(pairs)).map_err(|_| ServerError::MalformedWirePayload)
}

/// Decodes a deterministic CBOR `POST /v1/digital-payments/intents/create` request.
pub fn decode_dp_create_intent_request(bytes: &[u8]) -> Result<DpCreateIntentRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = open_schema_map(&root, &CREATE_INTENT_ALLOWED)?;
    let channel = PaymentIntentChannel::parse_code(require_text(entries, KEY_CHANNEL)?)
        .map_err(ServerError::PaymentGateway)?;
    let gross_minor = require_u64(entries, KEY_GROSS_MINOR)?;
    if gross_minor == 0 || gross_minor > MAX_AMOUNT_MINOR {
        return Err(ServerError::PaymentGateway(
            PaymentGatewayError::InvalidField {
                field: KEY_GROSS_MINOR,
            },
        ));
    }
    let ttl_us = match lookup(entries, KEY_TTL_US) {
        None => DEFAULT_INTENT_TTL_US,
        Some(CborValue::Uint(raw)) => {
            let signed = i64::try_from(*raw).map_err(|_| {
                ServerError::PaymentGateway(PaymentGatewayError::InvalidField { field: KEY_TTL_US })
            })?;
            if !(MIN_INTENT_TTL_US..=MAX_INTENT_TTL_US).contains(&signed) {
                return Err(ServerError::PaymentGateway(
                    PaymentGatewayError::InvalidField { field: KEY_TTL_US },
                ));
            }
            signed
        }
        Some(_) => return Err(ServerError::MalformedWirePayload),
    };
    Ok(DpCreateIntentRequest {
        intent_id: require_uuid(entries, KEY_INTENT_ID)?,
        profile_id: require_uuid(entries, KEY_PROFILE_ID)?,
        location_id: require_uuid(entries, KEY_LOCATION_ID)?,
        channel,
        gross_minor,
        ttl_us,
    })
}

/// Decodes a deterministic CBOR `intents/status` or `intents/cancel` lookup request.
pub fn decode_dp_intent_lookup_request(bytes: &[u8]) -> Result<DpIntentLookupRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = open_schema_map(&root, &INTENT_LOOKUP_REQUIRED)?;
    if entries.len() != INTENT_LOOKUP_REQUIRED.len() {
        return Err(ServerError::MalformedWirePayload);
    }
    Ok(DpIntentLookupRequest {
        intent_id: require_uuid(entries, KEY_INTENT_ID)?,
    })
}

/// Encodes a deterministic CBOR payment intent reply.
pub fn encode_dp_intent_reply(reply: &DpIntentReply) -> Result<Vec<u8>, ServerError> {
    let mut pairs = Vec::with_capacity(18);
    pairs.push((KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)));
    pairs.push((KEY_INTENT_ID, CborValue::Bytes(&reply.intent_id)));
    pairs.push((KEY_PROFILE_ID, CborValue::Bytes(&reply.profile_id)));
    pairs.push((KEY_LOCATION_ID, CborValue::Bytes(&reply.location_id)));
    pairs.push((KEY_PROVIDER_CODE, CborValue::Text(&reply.provider_code)));
    pairs.push((KEY_EXTERNAL_REF, CborValue::Text(&reply.external_ref)));
    pairs.push((KEY_CHANNEL, CborValue::Text(reply.channel.as_code())));
    pairs.push((KEY_METHOD_CODE, CborValue::Text(&reply.method_code)));
    pairs.push((KEY_GROSS_MINOR, CborValue::Uint(reply.gross_minor)));
    if let Some(sub) = reply.provider_sub_account_id.as_deref() {
        pairs.push((KEY_PROVIDER_SUB_ACCOUNT_ID, CborValue::Text(sub)));
    }
    pairs.push((
        KEY_PAYMENT_INSTRUCTION,
        CborValue::Text(&reply.payment_instruction),
    ));
    pairs.push((KEY_STATUS, CborValue::Text(reply.status.as_code())));
    pairs.push((
        KEY_EXPIRES_AT_US,
        CborValue::Uint(to_u64_micros(reply.expires_at_us)?),
    ));
    if let Some(paid_at) = reply.paid_at_us {
        pairs.push((KEY_PAID_AT_US, CborValue::Uint(to_u64_micros(paid_at)?)));
    }
    if let Some(ev_id) = &reply.settled_event_id {
        pairs.push((KEY_SETTLED_EVENT_ID, CborValue::Bytes(ev_id)));
    }
    pairs.push((
        KEY_NEEDS_REVIEW,
        CborValue::Uint(u64::from(reply.needs_review)),
    ));
    if let Some(reason) = reply.hold_reason.as_deref() {
        pairs.push((KEY_HOLD_REASON, CborValue::Text(reason)));
    }
    pairs.push((
        KEY_SERVER_NOW_MICROS,
        CborValue::Uint(to_u64_micros(reply.server_now_micros)?),
    ));
    encode(&CborValue::Map(pairs)).map_err(|_| ServerError::MalformedWirePayload)
}

/// Encodes a deterministic CBOR webhook acknowledgement reply.
pub fn encode_dp_webhook_ack_reply(reply: &DpWebhookAckReply) -> Result<Vec<u8>, ServerError> {
    let mut pairs = Vec::with_capacity(7);
    pairs.push((KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)));
    pairs.push((KEY_DELIVERY_STATUS, CborValue::Text(&reply.delivery_status)));
    pairs.push((
        KEY_INTENT_STATUS,
        CborValue::Text(reply.intent_status.as_code()),
    ));
    if let Some(ev_id) = &reply.settled_event_id {
        pairs.push((KEY_SETTLED_EVENT_ID, CborValue::Bytes(ev_id)));
    }
    pairs.push((
        KEY_NEEDS_REVIEW,
        CborValue::Uint(u64::from(reply.needs_review)),
    ));
    if let Some(reason) = reply.hold_reason.as_deref() {
        pairs.push((KEY_HOLD_REASON, CborValue::Text(reason)));
    }
    pairs.push((
        KEY_SERVER_NOW_MICROS,
        CborValue::Uint(to_u64_micros(reply.server_now_micros)?),
    ));
    encode(&CborValue::Map(pairs)).map_err(|_| ServerError::MalformedWirePayload)
}
