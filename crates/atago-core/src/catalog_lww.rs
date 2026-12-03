//! Catalog & price `StrictLww` contract (`catalog_item_upsert`, `catalog_price_update`)
//! and exact integer HPP/margin math (SAD 3.1, 8.2; ADR-0123, ADR-0135).

use crate::cbor::{decode_deterministic, encode, CborValue};
use crate::constants::{KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE, MAX_AMOUNT_MINOR, UUID_LEN};
use crate::error::DomainError;
use crate::ids::{ActorId, EventId, ItemId};
use crate::payload::encode_validated_payload;
use crate::payload_shape::{as_map, lookup};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Supported payload schema version for catalog & price LWW events.
pub const CATALOG_SCHEMA_VERSION: u64 = 1;
/// Event type for catalog metadata upsert and optional initial cost/price attributes.
pub const EVENT_TYPE_CATALOG_ITEM_UPSERT: &str = "catalog_item_upsert";
/// Event type for price/cost/payout updates requiring step-up approver authorization.
pub const EVENT_TYPE_CATALOG_PRICE_UPDATE: &str = "catalog_price_update";

/// Maximum UTF-8 byte length of a catalog SKU (ADR-0123).
pub const MAX_CATALOG_SKU_BYTES: usize = 64;
/// Maximum UTF-8 byte length of a catalog item display name (ADR-0123).
pub const MAX_CATALOG_ITEM_NAME_BYTES: usize = 256;

/// CBOR body keys for catalog & price LWW payloads.
pub const KEY_ITEM_ID: &str = "item_id";
pub const KEY_SKU: &str = "sku";
pub const KEY_ITEM_NAME: &str = "item_name";
pub const KEY_SELLING_PRICE_MINOR: &str = "selling_price_minor";
pub const KEY_COST_PRICE_MINOR: &str = "cost_price_minor";
pub const KEY_PAYOUT_MINOR: &str = "payout_minor";
pub const KEY_IS_ACTIVE: &str = "is_active";

const ALLOWED_UPSERT_KEYS: [&str; 8] = [
    KEY_ACTOR_ID,
    KEY_ITEM_ID,
    KEY_SKU,
    KEY_ITEM_NAME,
    KEY_SELLING_PRICE_MINOR,
    KEY_COST_PRICE_MINOR,
    KEY_PAYOUT_MINOR,
    KEY_IS_ACTIVE,
];

const ALLOWED_PRICE_KEYS: [&str; 6] = [
    KEY_ACTOR_ID,
    KEY_ITEM_ID,
    KEY_SELLING_PRICE_MINOR,
    KEY_COST_PRICE_MINOR,
    KEY_PAYOUT_MINOR,
    KEY_IS_ACTIVE,
];

/// Registers `"catalog_item_upsert"` and `"catalog_price_update"` with `StrictLww` + `Forbidden` journal.
pub fn register_catalog_lww_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_CATALOG_ITEM_UPSERT,
        &[CATALOG_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )?;
    registry.register_with_all_policies(
        EVENT_TYPE_CATALOG_PRICE_UPDATE,
        &[CATALOG_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )
}

/// Specification and decoded shape for `"catalog_item_upsert"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogItemUpsertSpec {
    pub actor_id: ActorId,
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub cost_price_minor: Option<i64>,
    pub payout_minor: Option<i64>,
    pub is_active: Option<bool>,
}

/// Specification and decoded shape for `"catalog_price_update"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogPriceUpdateSpec {
    pub actor_id: ActorId,
    pub item_id: ItemId,
    pub selling_price_minor: Option<i64>,
    pub cost_price_minor: Option<i64>,
    pub payout_minor: Option<i64>,
    pub is_active: Option<bool>,
}

/// Unified partial catalog/cost attribute patch produced by either LWW event type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCatalogPatch {
    pub event_type: String,
    pub actor_id: ActorId,
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub cost_price_minor: Option<i64>,
    pub payout_minor: Option<i64>,
    pub is_active: Option<bool>,
}

/// Per-attribute LWW watermark `(hlc_us, event_id)` (SAD 3.1, migration `0019`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LwwWatermark {
    pub hlc_us: i64,
    pub event_id: EventId,
}

impl Default for LwwWatermark {
    fn default() -> Self {
        Self {
            hlc_us: 0,
            event_id: EventId::from_bytes([0u8; 16]),
        }
    }
}

/// Returns `true` iff candidate `(occurred_at_us, event_id)` strictly wins over `current`.
pub fn is_newer_lww(occurred_at_us: i64, event_id: &EventId, current: &LwwWatermark) -> bool {
    if occurred_at_us < 0 || current.hlc_us < 0 {
        return false;
    }
    (occurred_at_us, event_id.as_bytes()) > (current.hlc_us, current.event_id.as_bytes())
}

/// Computes exact integer margin `selling_price_minor - cost_price_minor` (loss margins allowed).
pub fn compute_margin_minor(
    selling_price_minor: i64,
    cost_price_minor: i64,
) -> Result<i64, DomainError> {
    if selling_price_minor < 0 || cost_price_minor < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    selling_price_minor
        .checked_sub(cost_price_minor)
        .ok_or(DomainError::InvalidPosPayload)
}

fn validate_text_field(raw: &str, max_bytes: usize) -> Result<&str, DomainError> {
    if raw.trim().is_empty() || raw.len() > max_bytes || raw.chars().any(char::is_control) {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(raw)
}

fn validate_non_negative_minor(val: i64) -> Result<u64, DomainError> {
    if val < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let u = u64::try_from(val).map_err(|_| DomainError::InvalidPosPayload)?;
    if u > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(u)
}

fn push_optional_fields<'a>(
    entries: &mut Vec<(&'a str, CborValue<'a>)>,
    sku: Option<&'a str>,
    item_name: Option<&'a str>,
    selling_price_minor: Option<i64>,
    cost_price_minor: Option<i64>,
    payout_minor: Option<i64>,
    is_active: Option<bool>,
) -> Result<(), DomainError> {
    if sku.is_none()
        && item_name.is_none()
        && selling_price_minor.is_none()
        && cost_price_minor.is_none()
        && payout_minor.is_none()
        && is_active.is_none()
    {
        return Err(DomainError::InvalidPosPayload);
    }
    if let Some(s) = sku {
        entries.push((
            KEY_SKU,
            CborValue::Text(validate_text_field(s, MAX_CATALOG_SKU_BYTES)?),
        ));
    }
    if let Some(n) = item_name {
        entries.push((
            KEY_ITEM_NAME,
            CborValue::Text(validate_text_field(n, MAX_CATALOG_ITEM_NAME_BYTES)?),
        ));
    }
    if let Some(p) = selling_price_minor {
        entries.push((
            KEY_SELLING_PRICE_MINOR,
            CborValue::Uint(validate_non_negative_minor(p)?),
        ));
    }
    if let Some(c) = cost_price_minor {
        entries.push((
            KEY_COST_PRICE_MINOR,
            CborValue::Uint(validate_non_negative_minor(c)?),
        ));
    }
    if let Some(pay) = payout_minor {
        entries.push((
            KEY_PAYOUT_MINOR,
            CborValue::Uint(validate_non_negative_minor(pay)?),
        ));
    }
    if let Some(act) = is_active {
        entries.push((KEY_IS_ACTIVE, CborValue::Uint(u64::from(act))));
    }
    Ok(())
}

/// Encodes a deterministic CBOR payload for `"catalog_item_upsert"`.
pub fn encode_catalog_item_upsert_payload(
    spec: &CatalogItemUpsertSpec,
) -> Result<Vec<u8>, DomainError> {
    let mut entries = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(spec.actor_id.as_bytes())),
        (KEY_ITEM_ID, CborValue::Bytes(spec.item_id.as_bytes())),
    ];
    push_optional_fields(
        &mut entries,
        spec.sku.as_deref(),
        spec.item_name.as_deref(),
        spec.selling_price_minor,
        spec.cost_price_minor,
        spec.payout_minor,
        spec.is_active,
    )?;
    let body_cbor = encode(&CborValue::Map(entries))?;
    encode_validated_payload(
        CATALOG_SCHEMA_VERSION,
        EVENT_TYPE_CATALOG_ITEM_UPSERT,
        &body_cbor,
        &spec.actor_id,
    )
}

/// Encodes a deterministic CBOR payload for `"catalog_price_update"`.
pub fn encode_catalog_price_update_payload(
    spec: &CatalogPriceUpdateSpec,
) -> Result<Vec<u8>, DomainError> {
    let mut entries = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(spec.actor_id.as_bytes())),
        (KEY_ITEM_ID, CborValue::Bytes(spec.item_id.as_bytes())),
    ];
    push_optional_fields(
        &mut entries,
        None,
        None,
        spec.selling_price_minor,
        spec.cost_price_minor,
        spec.payout_minor,
        spec.is_active,
    )?;
    let body_cbor = encode(&CborValue::Map(entries))?;
    encode_validated_payload(
        CATALOG_SCHEMA_VERSION,
        EVENT_TYPE_CATALOG_PRICE_UPDATE,
        &body_cbor,
        &spec.actor_id,
    )
}

fn read_opt_text(
    body: &[(&str, CborValue<'_>)],
    key: &str,
    max_bytes: usize,
) -> Result<Option<String>, DomainError> {
    match lookup(body, key) {
        None => Ok(None),
        Some(CborValue::Text(s)) => Ok(Some(validate_text_field(s, max_bytes)?.to_owned())),
        Some(_) => Err(DomainError::InvalidPosPayload),
    }
}

fn read_opt_minor(body: &[(&str, CborValue<'_>)], key: &str) -> Result<Option<i64>, DomainError> {
    match lookup(body, key) {
        None => Ok(None),
        Some(CborValue::Uint(v)) if *v <= MAX_AMOUNT_MINOR => i64::try_from(*v)
            .map(Some)
            .map_err(|_| DomainError::InvalidPosPayload),
        Some(_) => Err(DomainError::InvalidPosPayload),
    }
}

fn read_opt_bool(body: &[(&str, CborValue<'_>)], key: &str) -> Result<Option<bool>, DomainError> {
    match lookup(body, key) {
        None => Ok(None),
        Some(CborValue::Uint(0)) => Ok(Some(false)),
        Some(CborValue::Uint(1)) => Ok(Some(true)),
        Some(_) => Err(DomainError::InvalidPosPayload),
    }
}

fn decode_body_common(
    payload_bytes: &[u8],
    expected_type: &str,
    allowed_keys: &[&str],
) -> Result<DecodedCatalogPatch, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let root_map = as_map(&root).map_err(|_| DomainError::MalformedCbor)?;
    if root_map.len() != 3 {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root_map, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == CATALOG_SCHEMA_VERSION => {}
        _ => return Err(DomainError::InvalidPosPayload),
    }
    match lookup(root_map, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == expected_type => {}
        _ => return Err(DomainError::InvalidPosPayload),
    }
    let body_val = lookup(root_map, KEY_BODY).ok_or(DomainError::MalformedCbor)?;
    let body = as_map(body_val).map_err(|_| DomainError::MalformedCbor)?;
    if body.iter().any(|(k, _)| !allowed_keys.contains(k)) {
        return Err(DomainError::InvalidPosPayload);
    }
    let actor_raw = match lookup(body, KEY_ACTOR_ID) {
        Some(CborValue::Bytes(raw)) if raw.len() == UUID_LEN => raw,
        _ => return Err(DomainError::InvalidPosPayload),
    };
    let item_raw = match lookup(body, KEY_ITEM_ID) {
        Some(CborValue::Bytes(raw)) if raw.len() == UUID_LEN => raw,
        _ => return Err(DomainError::InvalidPosPayload),
    };
    let actor_id =
        ActorId::try_from_slice(actor_raw).map_err(|_| DomainError::InvalidPosPayload)?;
    let item_id = ItemId::try_from_slice(item_raw).map_err(|_| DomainError::InvalidPosPayload)?;
    let sku = read_opt_text(body, KEY_SKU, MAX_CATALOG_SKU_BYTES)?;
    let item_name = read_opt_text(body, KEY_ITEM_NAME, MAX_CATALOG_ITEM_NAME_BYTES)?;
    let selling_price_minor = read_opt_minor(body, KEY_SELLING_PRICE_MINOR)?;
    let cost_price_minor = read_opt_minor(body, KEY_COST_PRICE_MINOR)?;
    let payout_minor = read_opt_minor(body, KEY_PAYOUT_MINOR)?;
    let is_active = read_opt_bool(body, KEY_IS_ACTIVE)?;
    if sku.is_none()
        && item_name.is_none()
        && selling_price_minor.is_none()
        && cost_price_minor.is_none()
        && payout_minor.is_none()
        && is_active.is_none()
    {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(DecodedCatalogPatch {
        event_type: expected_type.to_owned(),
        actor_id,
        item_id,
        sku,
        item_name,
        selling_price_minor,
        cost_price_minor,
        payout_minor,
        is_active,
    })
}

/// Decodes and validates a `"catalog_item_upsert"` CBOR payload.
pub fn parse_catalog_item_upsert_payload(
    payload_bytes: &[u8],
) -> Result<CatalogItemUpsertSpec, DomainError> {
    let p = decode_body_common(
        payload_bytes,
        EVENT_TYPE_CATALOG_ITEM_UPSERT,
        &ALLOWED_UPSERT_KEYS,
    )?;
    Ok(CatalogItemUpsertSpec {
        actor_id: p.actor_id,
        item_id: p.item_id,
        sku: p.sku,
        item_name: p.item_name,
        selling_price_minor: p.selling_price_minor,
        cost_price_minor: p.cost_price_minor,
        payout_minor: p.payout_minor,
        is_active: p.is_active,
    })
}

/// Decodes and validates a `"catalog_price_update"` CBOR payload.
pub fn parse_catalog_price_update_payload(
    payload_bytes: &[u8],
) -> Result<CatalogPriceUpdateSpec, DomainError> {
    let p = decode_body_common(
        payload_bytes,
        EVENT_TYPE_CATALOG_PRICE_UPDATE,
        &ALLOWED_PRICE_KEYS,
    )?;
    Ok(CatalogPriceUpdateSpec {
        actor_id: p.actor_id,
        item_id: p.item_id,
        selling_price_minor: p.selling_price_minor,
        cost_price_minor: p.cost_price_minor,
        payout_minor: p.payout_minor,
        is_active: p.is_active,
    })
}

/// Decodes either `"catalog_item_upsert"` or `"catalog_price_update"` into a unified attribute patch.
pub fn parse_any_catalog_lww_payload(
    payload_bytes: &[u8],
) -> Result<DecodedCatalogPatch, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let root_map = as_map(&root).map_err(|_| DomainError::MalformedCbor)?;
    match lookup(root_map, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == EVENT_TYPE_CATALOG_ITEM_UPSERT => decode_body_common(
            payload_bytes,
            EVENT_TYPE_CATALOG_ITEM_UPSERT,
            &ALLOWED_UPSERT_KEYS,
        ),
        Some(CborValue::Text(t)) if *t == EVENT_TYPE_CATALOG_PRICE_UPDATE => decode_body_common(
            payload_bytes,
            EVENT_TYPE_CATALOG_PRICE_UPDATE,
            &ALLOWED_PRICE_KEYS,
        ),
        _ => Err(DomainError::InvalidPosPayload),
    }
}
