//! Create-only offline POS contract for `quick_sku_create` (`ADR-0176` Rev. 3 D3d,
//! `ADR-0178` D-2 = (a), decisions D1-D2 & D12).
//!
//! Uses `TimePolicy::OfflinePos`, `JournalPolicy::Forbidden`, `StepUpPolicy::NotRequired`,
//! and strictly forbids HPP/cost attributes (`cost_price_minor`, `payout_minor`, `is_active`).

use crate::catalog_lww::{
    KEY_ITEM_ID, KEY_ITEM_NAME, KEY_SELLING_PRICE_MINOR, KEY_SKU, MAX_CATALOG_ITEM_NAME_BYTES,
};
use crate::cbor::{decode_deterministic, encode, CborValue};
use crate::constants::{KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE, MAX_AMOUNT_MINOR, UUID_LEN};
use crate::error::DomainError;
use crate::ids::{ActorId, ItemId};
use crate::payload::encode_validated_payload;
use crate::payload_shape::{as_map, lookup};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Supported payload schema version for `quick_sku_create`.
pub const QUICK_SKU_CREATE_SCHEMA_VERSION: u64 = 1;
/// Canonical event type name for create-only offline quick SKU creation.
pub const EVENT_TYPE_QUICK_SKU_CREATE: &str = "quick_sku_create";
/// Canonical prefix for generated quick SKU codes (`QSKU-XXXXXXXX`).
pub const QUICK_SKU_PREFIX: &str = "QSKU-";
/// Exact byte length of a canonical quick SKU code (`"QSKU-"` + 8 uppercase hex chars).
pub const QUICK_SKU_CODE_LEN: usize = 13;

const QUICK_SKU_SUFFIX_HEX_LEN: usize = 8;
const QUICK_SKU_RANDOM_TAIL_BYTES: usize = 4;
const HEX_UPPER_DIGITS: [u8; 16] = *b"0123456789ABCDEF";
const ROOT_KEY_COUNT: usize = 3;

const ALLOWED_BODY_KEYS: [&str; 5] = [
    KEY_ACTOR_ID,
    KEY_ITEM_ID,
    KEY_SKU,
    KEY_ITEM_NAME,
    KEY_SELLING_PRICE_MINOR,
];

/// Registers `"quick_sku_create"` with `OfflinePos` + `Forbidden` journal + no step-up.
pub fn register_quick_sku_create_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_QUICK_SKU_CREATE,
        &[QUICK_SKU_CREATE_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Forbidden,
    )
}

/// Formats the canonical SKU code `QSKU-XXXXXXXX` from the last 4 random bytes of `item_id`.
///
/// Uses the trailing 4 bytes so UUIDv7 timestamps in the prefix do not collide.
pub fn format_quick_sku_code(item_id: &ItemId) -> String {
    let mut out = String::with_capacity(QUICK_SKU_CODE_LEN);
    out.push_str(QUICK_SKU_PREFIX);
    let start = UUID_LEN.saturating_sub(QUICK_SKU_RANDOM_TAIL_BYTES);
    if let Some(tail) = item_id.as_bytes().get(start..UUID_LEN) {
        for byte in tail {
            let hi = usize::from(byte >> 4);
            let lo = usize::from(byte & 0x0f);
            if let Some(&ch) = HEX_UPPER_DIGITS.get(hi) {
                out.push(char::from(ch));
            }
            if let Some(&ch) = HEX_UPPER_DIGITS.get(lo) {
                out.push(char::from(ch));
            }
        }
    }
    out
}

/// Returns `true` only when `sku` is exactly `"QSKU-"` followed by 8 uppercase ASCII hex bytes.
pub fn is_valid_quick_sku_code(sku: &str) -> bool {
    if sku.len() != QUICK_SKU_CODE_LEN {
        return false;
    }
    let Some(suffix) = sku.strip_prefix(QUICK_SKU_PREFIX) else {
        return false;
    };
    suffix.len() == QUICK_SKU_SUFFIX_HEX_LEN
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// Specification and decoded shape for `"quick_sku_create"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickSkuCreateSpec {
    pub actor_id: ActorId,
    pub item_id: ItemId,
    pub sku: String,
    pub item_name: String,
    pub selling_price_minor: i64,
}

fn validate_sku_for_item<'a>(raw: &'a str, item_id: &ItemId) -> Result<&'a str, DomainError> {
    if !is_valid_quick_sku_code(raw) || raw != format_quick_sku_code(item_id) {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(raw)
}

fn validate_item_name(raw: &str) -> Result<&str, DomainError> {
    if raw.trim().is_empty()
        || raw.len() > MAX_CATALOG_ITEM_NAME_BYTES
        || raw.chars().any(char::is_control)
    {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(raw)
}

fn validate_positive_minor(val: i64) -> Result<u64, DomainError> {
    if val <= 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let u = u64::try_from(val).map_err(|_| DomainError::InvalidPosPayload)?;
    if u > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(u)
}

/// Encodes the deterministic CBOR `body` map for `"quick_sku_create"`.
pub fn encode_quick_sku_create_body(spec: &QuickSkuCreateSpec) -> Result<Vec<u8>, DomainError> {
    let sku = validate_sku_for_item(&spec.sku, &spec.item_id)?;
    let item_name = validate_item_name(&spec.item_name)?;
    let selling_price = validate_positive_minor(spec.selling_price_minor)?;
    let entries = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(spec.actor_id.as_bytes())),
        (KEY_ITEM_ID, CborValue::Bytes(spec.item_id.as_bytes())),
        (KEY_SKU, CborValue::Text(sku)),
        (KEY_ITEM_NAME, CborValue::Text(item_name)),
        (KEY_SELLING_PRICE_MINOR, CborValue::Uint(selling_price)),
    ];
    encode(&CborValue::Map(entries))
}

/// Encodes a deterministic CBOR payload for `"quick_sku_create"`.
pub fn encode_quick_sku_create_payload(spec: &QuickSkuCreateSpec) -> Result<Vec<u8>, DomainError> {
    let body_cbor = encode_quick_sku_create_body(spec)?;
    encode_validated_payload(
        QUICK_SKU_CREATE_SCHEMA_VERSION,
        EVENT_TYPE_QUICK_SKU_CREATE,
        &body_cbor,
        &spec.actor_id,
    )
}

fn read_uuid16(body: &[(&str, CborValue<'_>)], key: &str) -> Result<[u8; UUID_LEN], DomainError> {
    match lookup(body, key) {
        Some(CborValue::Bytes(raw)) if raw.len() == UUID_LEN => {
            <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| DomainError::InvalidPosPayload)
        }
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn read_required_text<'a>(
    body: &[(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a str, DomainError> {
    match lookup(body, key) {
        Some(CborValue::Text(text)) => Ok(*text),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn read_positive_minor(body: &[(&str, CborValue<'_>)], key: &str) -> Result<i64, DomainError> {
    match lookup(body, key) {
        Some(CborValue::Uint(v)) if (1..=MAX_AMOUNT_MINOR).contains(v) => {
            i64::try_from(*v).map_err(|_| DomainError::InvalidPosPayload)
        }
        _ => Err(DomainError::InvalidPosPayload),
    }
}

/// Decodes and validates a `"quick_sku_create"` CBOR payload.
pub fn parse_quick_sku_create_payload(
    payload_bytes: &[u8],
) -> Result<QuickSkuCreateSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let root_map = as_map(&root).map_err(|_| DomainError::MalformedCbor)?;
    if root_map.len() != ROOT_KEY_COUNT {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root_map, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == QUICK_SKU_CREATE_SCHEMA_VERSION => {}
        _ => return Err(DomainError::InvalidPosPayload),
    }
    match lookup(root_map, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == EVENT_TYPE_QUICK_SKU_CREATE => {}
        _ => return Err(DomainError::InvalidPosPayload),
    }
    let body_val = lookup(root_map, KEY_BODY).ok_or(DomainError::MalformedCbor)?;
    let body = as_map(body_val).map_err(|_| DomainError::MalformedCbor)?;
    if body.len() != ALLOWED_BODY_KEYS.len()
        || body.iter().any(|(k, _)| !ALLOWED_BODY_KEYS.contains(k))
    {
        return Err(DomainError::InvalidPosPayload);
    }
    let actor_id = ActorId::from_bytes(read_uuid16(body, KEY_ACTOR_ID)?);
    let item_id = ItemId::from_bytes(read_uuid16(body, KEY_ITEM_ID)?);
    let sku = validate_sku_for_item(read_required_text(body, KEY_SKU)?, &item_id)?.to_owned();
    let item_name = validate_item_name(read_required_text(body, KEY_ITEM_NAME)?)?.to_owned();
    let selling_price_minor = read_positive_minor(body, KEY_SELLING_PRICE_MINOR)?;
    Ok(QuickSkuCreateSpec {
        actor_id,
        item_id,
        sku,
        item_name,
        selling_price_minor,
    })
}
