//! Deterministic CBOR wire codecs for PPOB Non-Custodial Owner, POS, and Webhook routes
//! (RFC 12B-4 §5, §8.1; ADR-0170 §15; errata E-250, E-267).
//!
//! `PpobIntentReply` and `PpobWebhookAckReply` strictly omit `biller_cost_minor` / HPP.

use atago_core::cbor::CborValue;
use atago_core::constants::UUID_LEN;
use atago_core::ppob_common::PpobProductKind;

use crate::api_error::ServerError;
use crate::payment_gateway_types::{
    ProfileLifecycleStatus, ProviderRoutingMode, MAX_SUB_ACCOUNT_ID_BYTES,
};
use crate::ppob_biller_error::PpobBillerError;
use crate::ppob_biller_types::{
    validate_ppob_text, validate_product_code_field, validate_provider_code, PpobBillerStatus,
    MAX_CUSTOMER_TARGET_BYTES, MAX_TOPUP_VA_BYTES, MAX_VENDOR_SKU_BYTES,
};
use crate::ppob_wire_codec::{
    decode_map_with_allowlist, encode_cbor_map, find_key, opt_pos_amount, opt_text, opt_ttl,
    opt_uuid, parse_product_kind, req_bool_u8, req_nonneg_amount, req_pos_amount, req_text,
    req_uuid,
};
pub use crate::ppob_wire_codec::{encode_ppob_intent_reply, encode_ppob_webhook_ack_reply};
use crate::wire_cbor::WIRE_SCHEMA_V1;

const KEY_SCHEMA: &str = "schema";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_PROFILE_ID: &str = "profile_id";
const KEY_LOCATION_ID: &str = "location_id";
const KEY_ROUTING_MODE: &str = "routing_mode";
const KEY_BILLER_PROVIDER_CODE: &str = "biller_provider_code";
const KEY_PROVIDER_SUB_AGENT_ID: &str = "provider_sub_agent_id";
const KEY_TOPUP_VA_DISPLAY: &str = "topup_va_display";
const KEY_LIFECYCLE_STATUS: &str = "lifecycle_status";
const KEY_ENCRYPTED_CREDENTIALS_BLOB: &str = "encrypted_credentials_blob";
const KEY_PRODUCT_CODE: &str = "product_code";
const KEY_PRODUCT_KIND: &str = "product_kind";
const KEY_VENDOR_SKU_CODE: &str = "vendor_sku_code";
const KEY_LATEST_BILLER_COST_MINOR: &str = "latest_biller_cost_minor";
const KEY_SELL_PRICE_MINOR: &str = "sell_price_minor";
const KEY_CUSTOMER_ADMIN_MINOR: &str = "customer_admin_minor";
const KEY_IS_ACTIVE: &str = "is_active";
const KEY_INTENT_ID: &str = "intent_id";
const KEY_RAW_CUSTOMER_TARGET: &str = "raw_customer_target";
const KEY_TTL_US: &str = "ttl_us";

const PROFILE_ALLOWED: [&str; 9] = [
    KEY_SCHEMA,
    KEY_PROFILE_ID,
    KEY_LOCATION_ID,
    KEY_ROUTING_MODE,
    KEY_BILLER_PROVIDER_CODE,
    KEY_PROVIDER_SUB_AGENT_ID,
    KEY_TOPUP_VA_DISPLAY,
    KEY_LIFECYCLE_STATUS,
    KEY_ENCRYPTED_CREDENTIALS_BLOB,
];
const SKU_ALLOWED: [&str; 9] = [
    KEY_SCHEMA,
    KEY_PRODUCT_CODE,
    KEY_PRODUCT_KIND,
    KEY_BILLER_PROVIDER_CODE,
    KEY_VENDOR_SKU_CODE,
    KEY_LATEST_BILLER_COST_MINOR,
    KEY_SELL_PRICE_MINOR,
    KEY_CUSTOMER_ADMIN_MINOR,
    KEY_IS_ACTIVE,
];
const INQUIRY_ALLOWED: [&str; 7] = [
    KEY_SCHEMA,
    KEY_INTENT_ID,
    KEY_PROFILE_ID,
    KEY_LOCATION_ID,
    KEY_PRODUCT_CODE,
    KEY_RAW_CUSTOMER_TARGET,
    KEY_TTL_US,
];
const EXECUTE_ALLOWED: [&str; 8] = [
    KEY_SCHEMA,
    KEY_INTENT_ID,
    KEY_PRODUCT_KIND,
    KEY_PROFILE_ID,
    KEY_LOCATION_ID,
    KEY_PRODUCT_CODE,
    KEY_RAW_CUSTOMER_TARGET,
    KEY_TTL_US,
];
const STATUS_ALLOWED: [&str; 2] = [KEY_SCHEMA, KEY_INTENT_ID];

/// Owner request for `POST /v1/b/ppob/profiles/upsert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobProfileUpsertRequest {
    pub profile_id: [u8; UUID_LEN],
    pub location_id: Option<[u8; UUID_LEN]>,
    pub routing_mode: ProviderRoutingMode,
    pub biller_provider_code: String,
    pub provider_sub_agent_id: String,
    pub topup_va_display: String,
    pub lifecycle_status: ProfileLifecycleStatus,
}

/// Owner reply for `POST /v1/b/ppob/profiles/upsert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobProfileUpsertReply {
    pub tenant_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: Option<[u8; UUID_LEN]>,
    pub routing_mode: ProviderRoutingMode,
    pub biller_provider_code: String,
    pub provider_sub_agent_id: String,
    pub topup_va_display: String,
    pub lifecycle_status: ProfileLifecycleStatus,
}

/// Owner request for `POST /v1/b/ppob/sku-map/upsert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobSkuMapUpsertRequest {
    pub product_code: String,
    pub product_kind: PpobProductKind,
    pub biller_provider_code: String,
    pub vendor_sku_code: String,
    pub latest_biller_cost_minor: u64,
    pub sell_price_minor: Option<u64>,
    pub customer_admin_minor: u64,
    pub is_active: bool,
}

/// Owner reply for `POST /v1/b/ppob/sku-map/upsert` (Owner-only route; includes cost).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobSkuMapUpsertReply {
    pub tenant_id: [u8; UUID_LEN],
    pub product_code: String,
    pub product_kind: PpobProductKind,
    pub biller_provider_code: String,
    pub vendor_sku_code: String,
    pub latest_biller_cost_minor: u64,
    pub sell_price_minor: Option<u64>,
    pub customer_admin_minor: u64,
    pub is_active: bool,
}

/// POS device request for `POST /v1/ppob/inquiry` (POSTPAID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobInquiryWireRequest {
    pub intent_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub product_code: String,
    pub raw_customer_target: String,
    pub ttl_us: i64,
}

/// POS device request for `POST /v1/ppob/execute` (PREPAID or POSTPAID, `Q1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobExecuteWireRequest {
    pub intent_id: [u8; UUID_LEN],
    pub product_kind: PpobProductKind,
    pub profile_id: Option<[u8; UUID_LEN]>,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub product_code: Option<String>,
    pub raw_customer_target: Option<String>,
    pub ttl_us: i64,
}

/// POS device request for `POST /v1/ppob/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobStatusLookupRequest {
    pub intent_id: [u8; UUID_LEN],
}

/// Zero-HPP POS reply for `/v1/ppob/{inquiry,execute,status}` (0% biller_cost_minor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobIntentReply {
    pub intent_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub biller_provider_code: String,
    pub external_ref: String,
    pub product_code: String,
    pub product_kind: PpobProductKind,
    pub customer_target_masked: String,
    pub bill_amount_minor: u64,
    pub customer_admin_minor: u64,
    pub sell_price_minor: u64,
    pub inquiry_ref: Option<String>,
    pub biller_status: PpobBillerStatus,
    pub serial_or_token: Option<String>,
    pub expires_at_us: i64,
    pub settled_event_id: Option<[u8; UUID_LEN]>,
    pub needs_review: bool,
    pub hold_reason: Option<String>,
    pub server_now_micros: i64,
}

/// Zero-HPP reply for `POST /v1/webhooks/ppob/{provider}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobWebhookAckReply {
    pub delivery_status: String,
    pub biller_status: PpobBillerStatus,
    pub settled_event_id: Option<[u8; UUID_LEN]>,
    pub needs_review: bool,
    pub hold_reason: Option<String>,
    pub server_now_micros: i64,
}

/// Decodes `POST /v1/b/ppob/profiles/upsert` CBOR body.
pub fn decode_ppob_profile_upsert_request(
    raw: &[u8],
) -> Result<PpobProfileUpsertRequest, ServerError> {
    let entries = decode_map_with_allowlist(raw, &PROFILE_ALLOWED)?;
    if find_key(&entries, KEY_ENCRYPTED_CREDENTIALS_BLOB).is_some() {
        return Err(ServerError::PpobBiller(
            PpobBillerError::UnexpectedCredentialsBlob,
        ));
    }
    let profile_id = req_uuid(&entries, KEY_PROFILE_ID)?;
    let location_id = opt_uuid(&entries, KEY_LOCATION_ID)?;
    let routing_mode = ProviderRoutingMode::parse_code(req_text(&entries, KEY_ROUTING_MODE)?)
        .map_err(|_| {
            ServerError::PpobBiller(PpobBillerError::InvalidField {
                field: "routing_mode",
            })
        })?;
    if routing_mode != ProviderRoutingMode::PlatformSubAccount {
        return Err(ServerError::PpobBiller(
            PpobBillerError::TenantOwnedCredentialsUnsupported,
        ));
    }
    let biller_provider_code = req_text(&entries, KEY_BILLER_PROVIDER_CODE)?.to_owned();
    let provider_sub_agent_id = req_text(&entries, KEY_PROVIDER_SUB_AGENT_ID)?.to_owned();
    let topup_va_display = req_text(&entries, KEY_TOPUP_VA_DISPLAY)?.to_owned();
    let lifecycle_status =
        ProfileLifecycleStatus::parse_code(req_text(&entries, KEY_LIFECYCLE_STATUS)?).map_err(
            |_| {
                ServerError::PpobBiller(PpobBillerError::InvalidField {
                    field: "lifecycle_status",
                })
            },
        )?;
    validate_provider_code(&biller_provider_code).map_err(ServerError::PpobBiller)?;
    validate_ppob_text(
        &provider_sub_agent_id,
        MAX_SUB_ACCOUNT_ID_BYTES,
        "provider_sub_agent_id",
    )
    .map_err(ServerError::PpobBiller)?;
    validate_ppob_text(&topup_va_display, MAX_TOPUP_VA_BYTES, "topup_va_display")
        .map_err(ServerError::PpobBiller)?;
    Ok(PpobProfileUpsertRequest {
        profile_id,
        location_id,
        routing_mode,
        biller_provider_code,
        provider_sub_agent_id,
        topup_va_display,
        lifecycle_status,
    })
}

/// Decodes `POST /v1/b/ppob/sku-map/upsert` CBOR body.
pub fn decode_ppob_sku_map_upsert_request(
    raw: &[u8],
) -> Result<PpobSkuMapUpsertRequest, ServerError> {
    let entries = decode_map_with_allowlist(raw, &SKU_ALLOWED)?;
    let product_code = req_text(&entries, KEY_PRODUCT_CODE)?.to_owned();
    validate_product_code_field(&product_code).map_err(ServerError::PpobBiller)?;
    let product_kind = parse_product_kind(req_text(&entries, KEY_PRODUCT_KIND)?)?;
    let biller_provider_code = req_text(&entries, KEY_BILLER_PROVIDER_CODE)?.to_owned();
    validate_provider_code(&biller_provider_code).map_err(ServerError::PpobBiller)?;
    let vendor_sku_code = req_text(&entries, KEY_VENDOR_SKU_CODE)?.to_owned();
    validate_ppob_text(&vendor_sku_code, MAX_VENDOR_SKU_BYTES, "vendor_sku_code")
        .map_err(ServerError::PpobBiller)?;
    let latest_biller_cost_minor = req_pos_amount(&entries, KEY_LATEST_BILLER_COST_MINOR)?;
    let sell_price_minor = opt_pos_amount(&entries, KEY_SELL_PRICE_MINOR)?;
    let customer_admin_minor = req_nonneg_amount(&entries, KEY_CUSTOMER_ADMIN_MINOR)?;
    let is_active = req_bool_u8(&entries, KEY_IS_ACTIVE)?;
    if product_kind == PpobProductKind::Prepaid {
        let sell =
            sell_price_minor.ok_or(ServerError::PpobBiller(PpobBillerError::InvalidField {
                field: "sell_price_minor",
            }))?;
        if customer_admin_minor >= sell {
            return Err(ServerError::DomainRuleRejected);
        }
    }
    Ok(PpobSkuMapUpsertRequest {
        product_code,
        product_kind,
        biller_provider_code,
        vendor_sku_code,
        latest_biller_cost_minor,
        sell_price_minor,
        customer_admin_minor,
        is_active,
    })
}

/// Decodes `POST /v1/ppob/inquiry` CBOR body.
pub fn decode_ppob_inquiry_request(raw: &[u8]) -> Result<PpobInquiryWireRequest, ServerError> {
    let entries = decode_map_with_allowlist(raw, &INQUIRY_ALLOWED)?;
    let intent_id = req_uuid(&entries, KEY_INTENT_ID)?;
    let profile_id = req_uuid(&entries, KEY_PROFILE_ID)?;
    let location_id = req_uuid(&entries, KEY_LOCATION_ID)?;
    let product_code = req_text(&entries, KEY_PRODUCT_CODE)?.to_owned();
    validate_product_code_field(&product_code).map_err(ServerError::PpobBiller)?;
    let raw_customer_target = req_text(&entries, KEY_RAW_CUSTOMER_TARGET)?.to_owned();
    validate_ppob_text(
        &raw_customer_target,
        MAX_CUSTOMER_TARGET_BYTES,
        "raw_customer_target",
    )
    .map_err(ServerError::PpobBiller)?;
    let ttl_us = opt_ttl(&entries)?;
    Ok(PpobInquiryWireRequest {
        intent_id,
        profile_id,
        location_id,
        product_code,
        raw_customer_target,
        ttl_us,
    })
}

/// Decodes `POST /v1/ppob/execute` CBOR body (`Q1`: explicit `product_kind`).
pub fn decode_ppob_execute_request(raw: &[u8]) -> Result<PpobExecuteWireRequest, ServerError> {
    let entries = decode_map_with_allowlist(raw, &EXECUTE_ALLOWED)?;
    let intent_id = req_uuid(&entries, KEY_INTENT_ID)?;
    let product_kind = parse_product_kind(req_text(&entries, KEY_PRODUCT_KIND)?)?;
    let profile_id = opt_uuid(&entries, KEY_PROFILE_ID)?;
    let location_id = opt_uuid(&entries, KEY_LOCATION_ID)?;
    let product_code = match opt_text(&entries, KEY_PRODUCT_CODE)? {
        Some(code) => {
            validate_product_code_field(code).map_err(ServerError::PpobBiller)?;
            Some(code.to_owned())
        }
        None => None,
    };
    let raw_customer_target = match opt_text(&entries, KEY_RAW_CUSTOMER_TARGET)? {
        Some(target) => {
            validate_ppob_text(target, MAX_CUSTOMER_TARGET_BYTES, "raw_customer_target")
                .map_err(ServerError::PpobBiller)?;
            Some(target.to_owned())
        }
        None => None,
    };
    let ttl_us = opt_ttl(&entries)?;
    if product_kind == PpobProductKind::Prepaid
        && (profile_id.is_none()
            || location_id.is_none()
            || product_code.is_none()
            || raw_customer_target.is_none())
    {
        return Err(ServerError::PpobBiller(PpobBillerError::InvalidField {
            field: "prepaid_execute_fields",
        }));
    }
    Ok(PpobExecuteWireRequest {
        intent_id,
        product_kind,
        profile_id,
        location_id,
        product_code,
        raw_customer_target,
        ttl_us,
    })
}

/// Decodes `POST /v1/ppob/status` CBOR body.
pub fn decode_ppob_status_lookup_request(
    raw: &[u8],
) -> Result<PpobStatusLookupRequest, ServerError> {
    let entries = decode_map_with_allowlist(raw, &STATUS_ALLOWED)?;
    Ok(PpobStatusLookupRequest {
        intent_id: req_uuid(&entries, KEY_INTENT_ID)?,
    })
}

/// Encodes `POST /v1/b/ppob/profiles/upsert` reply.
pub fn encode_ppob_profile_upsert_reply(
    reply: &PpobProfileUpsertReply,
) -> Result<Vec<u8>, ServerError> {
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_PROFILE_ID, CborValue::Bytes(&reply.profile_id)),
        (
            KEY_ROUTING_MODE,
            CborValue::Text(reply.routing_mode.as_code()),
        ),
        (
            KEY_BILLER_PROVIDER_CODE,
            CborValue::Text(&reply.biller_provider_code),
        ),
        (
            KEY_PROVIDER_SUB_AGENT_ID,
            CborValue::Text(&reply.provider_sub_agent_id),
        ),
        (
            KEY_TOPUP_VA_DISPLAY,
            CborValue::Text(&reply.topup_va_display),
        ),
        (
            KEY_LIFECYCLE_STATUS,
            CborValue::Text(reply.lifecycle_status.as_code()),
        ),
    ];
    if let Some(loc) = reply.location_id.as_ref() {
        entries.push((KEY_LOCATION_ID, CborValue::Bytes(loc)));
    }
    encode_cbor_map(entries)
}

/// Encodes `POST /v1/b/ppob/sku-map/upsert` reply (Owner-only).
pub fn encode_ppob_sku_map_upsert_reply(
    reply: &PpobSkuMapUpsertReply,
) -> Result<Vec<u8>, ServerError> {
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&reply.tenant_id)),
        (KEY_PRODUCT_CODE, CborValue::Text(&reply.product_code)),
        (
            KEY_PRODUCT_KIND,
            CborValue::Text(reply.product_kind.as_code()),
        ),
        (
            KEY_BILLER_PROVIDER_CODE,
            CborValue::Text(&reply.biller_provider_code),
        ),
        (KEY_VENDOR_SKU_CODE, CborValue::Text(&reply.vendor_sku_code)),
        (
            KEY_LATEST_BILLER_COST_MINOR,
            CborValue::Uint(reply.latest_biller_cost_minor),
        ),
        (
            KEY_CUSTOMER_ADMIN_MINOR,
            CborValue::Uint(reply.customer_admin_minor),
        ),
        (KEY_IS_ACTIVE, CborValue::Uint(u64::from(reply.is_active))),
    ];
    if let Some(sell) = reply.sell_price_minor {
        entries.push((KEY_SELL_PRICE_MINOR, CborValue::Uint(sell)));
    }
    encode_cbor_map(entries)
}
