//! Multi-UoM, variant, pricing, and container-policy master `StrictLww` contract
//! (`catalog_uom_upsert`, RFC 12B-0 v5, chapters 8, 9, 10.3).
//!
//! Validates item UoM conversions, wholesale price tiers, open-price bounds, tax mode,
//! consignment/serial flags, and returnable container policy under `JournalPolicy::Forbidden`
//! and `StepUpPolicy::NotRequired` without touching `admit()`.

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, MAX_AMOUNT_MINOR, MAX_RATE_BPS, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    encode_inventory_payload, open_ext, read_bytes16, read_choice, read_flag, read_opt_bytes16,
    read_opt_map, read_rows, read_text, read_text_or_empty, read_u63, require_closed_keys, MapView,
};
use crate::ids::{ActorId, LocationId};
use crate::location_upsert::TaxMode;
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Event type for multi-UoM & variant catalog master upsert (`StrictLww`, `Forbidden` journal).
pub const EVENT_TYPE_CATALOG_UOM_UPSERT: &str = "catalog_uom_upsert";

/// Fixed-point quantity scale (`1.0000` = `10_000`, SAD v0.4.7 §5.1).
pub const QTY_SCALE: u64 = 10_000;

/// Maximum UTF-8 byte length of `base_uom_code` and `uom_code`.
pub const MAX_UOM_CODE_BYTES: usize = 32;
/// Maximum UTF-8 byte length of `barcode`.
pub const MAX_BARCODE_BYTES: usize = 64;
/// Maximum UTF-8 byte length of `customer_tier_code`.
pub const MAX_TIER_CODE_BYTES: usize = 32;
/// Maximum UTF-8 byte length of each key inside `variant_attributes`.
pub const MAX_VARIANT_ATTR_KEY_BYTES: usize = 64;
/// Maximum UTF-8 byte length of each value inside `variant_attributes`.
pub const MAX_VARIANT_ATTR_VAL_BYTES: usize = 128;
/// Maximum attribute pairs inside `variant_attributes`.
pub const MAX_VARIANT_ATTRIBUTES: usize = 16;
/// Maximum UoM options per item.
pub const MAX_UOM_OPTIONS: usize = 32;
/// Maximum wholesale price tiers per UoM option.
pub const MAX_PRICE_TIERS_PER_UOM: usize = 16;

/// CBOR keys inside `body.ext.inventory` for `catalog_uom_upsert`.
pub const KEY_ITEM_ID: &str = "item_id";
pub const KEY_BASE_UOM_CODE: &str = "base_uom_code";
pub const KEY_LOCATION_ID: &str = "location_id";
pub const KEY_PARENT_PRODUCT_ID: &str = "parent_product_id";
pub const KEY_VARIANT_ATTRIBUTES: &str = "variant_attributes";
pub const KEY_ALLOW_OPEN_PRICE: &str = "allow_open_price";
pub const KEY_MIN_UNIT_PRICE_MINOR: &str = "min_unit_price_minor";
pub const KEY_TRACK_INVENTORY: &str = "track_inventory";
pub const KEY_IS_CONSIGNMENT: &str = "is_consignment";
pub const KEY_REQUIRE_SERIAL: &str = "require_serial";
pub const KEY_TAX_MODE: &str = "tax_mode";
pub const KEY_TAX_BPS: &str = "tax_bps";
pub const KEY_UOM_OPTIONS: &str = "uom_options";
pub const KEY_CONTAINER_POLICY: &str = "container_policy";

/// CBOR keys inside each `uom_options` element.
pub const KEY_UOM_CODE: &str = "uom_code";
pub const KEY_BARCODE: &str = "barcode";
pub const KEY_BASE_UNITS_PER_UNIT_SCALED: &str = "base_units_per_unit_scaled";
pub const KEY_IS_FRACTIONAL: &str = "is_fractional";
pub const KEY_MIN_STEP_SCALED: &str = "min_step_scaled";
pub const KEY_UNIT_PRICE_MINOR: &str = "unit_price_minor";
pub const KEY_AUTO_UNPACK: &str = "auto_unpack";
pub const KEY_PRICE_TIERS: &str = "price_tiers";

/// CBOR keys inside each `price_tiers` element.
pub const KEY_CUSTOMER_TIER_CODE: &str = "customer_tier_code";
pub const KEY_MIN_QTY_SCALED: &str = "min_qty_scaled";

/// CBOR keys inside `container_policy`.
pub const KEY_IS_RETURNABLE: &str = "is_returnable";
pub const KEY_DEPOSIT_MINOR: &str = "deposit_minor";
pub const KEY_SALE_PRICE_MINOR: &str = "sale_price_minor";

const ALLOWED_INVENTORY_KEYS: [&str; 14] = [
    KEY_ITEM_ID,
    KEY_BASE_UOM_CODE,
    KEY_LOCATION_ID,
    KEY_PARENT_PRODUCT_ID,
    KEY_VARIANT_ATTRIBUTES,
    KEY_ALLOW_OPEN_PRICE,
    KEY_MIN_UNIT_PRICE_MINOR,
    KEY_TRACK_INVENTORY,
    KEY_IS_CONSIGNMENT,
    KEY_REQUIRE_SERIAL,
    KEY_TAX_MODE,
    KEY_TAX_BPS,
    KEY_UOM_OPTIONS,
    KEY_CONTAINER_POLICY,
];

const ALLOWED_UOM_OPTION_KEYS: [&str; 8] = [
    KEY_UOM_CODE,
    KEY_BARCODE,
    KEY_BASE_UNITS_PER_UNIT_SCALED,
    KEY_IS_FRACTIONAL,
    KEY_MIN_STEP_SCALED,
    KEY_UNIT_PRICE_MINOR,
    KEY_AUTO_UNPACK,
    KEY_PRICE_TIERS,
];

const ALLOWED_PRICE_TIER_KEYS: [&str; 3] = [
    KEY_CUSTOMER_TIER_CODE,
    KEY_MIN_QTY_SCALED,
    KEY_UNIT_PRICE_MINOR,
];

const ALLOWED_CONTAINER_POLICY_KEYS: [&str; 3] =
    [KEY_IS_RETURNABLE, KEY_DEPOSIT_MINOR, KEY_SALE_PRICE_MINOR];

const ALLOWED_TAX_MODES: [&str; 3] = ["NONE", "EXCLUSIVE", "INCLUSIVE"];

/// Registers `"catalog_uom_upsert"` in [`TypeRegistry`].
pub fn register_catalog_uom_upsert_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_CATALOG_UOM_UPSERT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )
}

/// Wholesale price ladder entry for a `(customer_tier_code, min_qty_scaled)` threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceTierSpec {
    pub customer_tier_code: String,
    pub min_qty_scaled: u64,
    pub unit_price_minor: u64,
}

/// Sellable unit-of-measure definition attached to an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UomOptionSpec {
    pub uom_code: String,
    pub barcode: String,
    pub base_units_per_unit_scaled: u64,
    pub is_fractional: bool,
    pub min_step_scaled: u64,
    pub unit_price_minor: u64,
    pub auto_unpack: bool,
    pub price_tiers: Vec<PriceTierSpec>,
}

/// Returnable container pricing and deposit policy (e.g., LPG cylinders or water gallons).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerPolicySpec {
    pub is_returnable: bool,
    pub deposit_minor: u64,
    pub sale_price_minor: u64,
}

/// Specification and decoded shape for `"catalog_uom_upsert"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogUomUpsertSpec {
    pub actor_id: ActorId,
    pub item_id: [u8; UUID_LEN],
    pub base_uom_code: String,
    pub location_id: Option<LocationId>,
    pub parent_product_id: Option<[u8; UUID_LEN]>,
    pub variant_attributes: Vec<(String, String)>,
    pub allow_open_price: bool,
    pub min_unit_price_minor: u64,
    pub track_inventory: bool,
    pub is_consignment: bool,
    pub require_serial: bool,
    pub tax_mode: TaxMode,
    pub tax_bps: u64,
    pub uom_options: Vec<UomOptionSpec>,
    pub container_policy: Option<ContainerPolicySpec>,
}

fn validate_non_empty_text(raw: &str, max_bytes: usize) -> Result<&str, DomainError> {
    if raw.trim().is_empty() || raw.len() > max_bytes || raw.chars().any(char::is_control) {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(raw)
}

fn validate_barcode_text(raw: &str) -> Result<&str, DomainError> {
    if raw.len() > MAX_BARCODE_BYTES || raw.chars().any(char::is_control) {
        return Err(DomainError::InvalidPosPayload);
    }
    if !raw.is_empty() && raw.trim().is_empty() {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(raw)
}

fn validate_tax_config(mode: TaxMode, bps: u64) -> Result<(), DomainError> {
    if bps > MAX_RATE_BPS {
        return Err(DomainError::InvalidPosPayload);
    }
    if mode == TaxMode::None && bps != 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn validate_variant_attributes(attrs: &[(String, String)]) -> Result<(), DomainError> {
    // TODO(spec): SPEC-12B1A-011 variant attribute count/length limits not stated in contract.
    if attrs.len() > MAX_VARIANT_ATTRIBUTES {
        return Err(DomainError::InvalidPosPayload);
    }
    for (idx, (key, val)) in attrs.iter().enumerate() {
        validate_non_empty_text(key, MAX_VARIANT_ATTR_KEY_BYTES)?;
        validate_non_empty_text(val, MAX_VARIANT_ATTR_VAL_BYTES)?;
        if attrs
            .iter()
            .skip(idx.saturating_add(1))
            .any(|(other_k, _)| other_k == key)
        {
            return Err(DomainError::InvalidPosPayload);
        }
    }
    Ok(())
}

fn validate_price_tiers(tiers: &[PriceTierSpec]) -> Result<(), DomainError> {
    if tiers.len() > MAX_PRICE_TIERS_PER_UOM {
        return Err(DomainError::InvalidPosPayload);
    }
    for (idx, tier) in tiers.iter().enumerate() {
        validate_non_empty_text(&tier.customer_tier_code, MAX_TIER_CODE_BYTES)?;
        // TODO(spec): SPEC-12B1A-009 tier threshold `0` rejected (base price already applies below first tier); not stated in contract.
        if tier.min_qty_scaled == 0 || tier.unit_price_minor > MAX_AMOUNT_MINOR {
            return Err(DomainError::InvalidPosPayload);
        }
        let has_dup = tiers.iter().skip(idx.saturating_add(1)).any(|other| {
            other.customer_tier_code == tier.customer_tier_code
                && other.min_qty_scaled == tier.min_qty_scaled
        });
        if has_dup {
            return Err(DomainError::InvalidPosPayload);
        }
    }
    Ok(())
}

fn validate_single_uom_option(opt: &UomOptionSpec) -> Result<(), DomainError> {
    validate_non_empty_text(&opt.uom_code, MAX_UOM_CODE_BYTES)?;
    validate_barcode_text(&opt.barcode)?;
    if opt.base_units_per_unit_scaled == 0 || opt.unit_price_minor > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    // TODO(spec): SPEC-12B1A-010 fractional step bounds (`1..=QTY_SCALE`; whole units `0` or `QTY_SCALE`) not stated in contract.
    if opt.is_fractional {
        if opt.min_step_scaled == 0 || opt.min_step_scaled > QTY_SCALE {
            return Err(DomainError::InvalidPosPayload);
        }
    } else if opt.min_step_scaled != 0 && opt.min_step_scaled != QTY_SCALE {
        return Err(DomainError::InvalidPosPayload);
    }
    validate_price_tiers(&opt.price_tiers)
}

fn validate_uom_options(base_uom_code: &str, options: &[UomOptionSpec]) -> Result<(), DomainError> {
    if options.is_empty() || options.len() > MAX_UOM_OPTIONS {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut found_base = false;
    for (idx, opt) in options.iter().enumerate() {
        validate_single_uom_option(opt)?;
        if opt.uom_code == base_uom_code {
            if opt.base_units_per_unit_scaled != QTY_SCALE {
                return Err(DomainError::InvalidPosPayload);
            }
            found_base = true;
        }
        for other in options.iter().skip(idx.saturating_add(1)) {
            if other.uom_code == opt.uom_code {
                return Err(DomainError::InvalidPosPayload);
            }
            if !opt.barcode.is_empty() && other.barcode == opt.barcode {
                return Err(DomainError::InvalidPosPayload);
            }
        }
    }
    if !found_base {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn validate_container_policy(policy: &ContainerPolicySpec) -> Result<(), DomainError> {
    if policy.deposit_minor > MAX_AMOUNT_MINOR || policy.sale_price_minor > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    // TODO(spec): SPEC-12B1A-008 non-returnable container requires zero deposit and sale price; not stated in contract.
    if !policy.is_returnable && (policy.deposit_minor != 0 || policy.sale_price_minor != 0) {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn validate_catalog_spec(spec: &CatalogUomUpsertSpec) -> Result<(), DomainError> {
    let base_uom = validate_non_empty_text(&spec.base_uom_code, MAX_UOM_CODE_BYTES)?;
    if spec.min_unit_price_minor > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    // TODO(spec): SPEC-12B1A-007 locked price requires `min_unit_price_minor == 0`; not stated in contract (owner-approved default).
    if !spec.allow_open_price && spec.min_unit_price_minor != 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    // TODO(spec): SPEC-12B1A-006 consignment requires a stocked item; not stated in contract (owner-approved default).
    if spec.is_consignment && !spec.track_inventory {
        return Err(DomainError::InvalidPosPayload);
    }
    validate_tax_config(spec.tax_mode, spec.tax_bps)?;
    validate_variant_attributes(&spec.variant_attributes)?;
    validate_uom_options(base_uom, &spec.uom_options)?;
    if let Some(policy) = &spec.container_policy {
        validate_container_policy(policy)?;
    }
    Ok(())
}

fn encode_price_tier(tier: &PriceTierSpec) -> Vec<(&'static str, CborValue<'_>)> {
    vec![
        (
            KEY_CUSTOMER_TIER_CODE,
            CborValue::Text(&tier.customer_tier_code),
        ),
        (KEY_MIN_QTY_SCALED, CborValue::Uint(tier.min_qty_scaled)),
        (KEY_UNIT_PRICE_MINOR, CborValue::Uint(tier.unit_price_minor)),
    ]
}

fn encode_uom_option(opt: &UomOptionSpec) -> Vec<(&'static str, CborValue<'_>)> {
    let tiers = opt.price_tiers.iter().map(encode_price_tier).collect();
    vec![
        (KEY_AUTO_UNPACK, CborValue::Uint(u64::from(opt.auto_unpack))),
        (KEY_BARCODE, CborValue::Text(&opt.barcode)),
        (
            KEY_BASE_UNITS_PER_UNIT_SCALED,
            CborValue::Uint(opt.base_units_per_unit_scaled),
        ),
        (
            KEY_IS_FRACTIONAL,
            CborValue::Uint(u64::from(opt.is_fractional)),
        ),
        (KEY_MIN_STEP_SCALED, CborValue::Uint(opt.min_step_scaled)),
        (KEY_PRICE_TIERS, CborValue::MapList(tiers)),
        (KEY_UNIT_PRICE_MINOR, CborValue::Uint(opt.unit_price_minor)),
        (KEY_UOM_CODE, CborValue::Text(&opt.uom_code)),
    ]
}

fn encode_container_policy(policy: &ContainerPolicySpec) -> CborValue<'static> {
    CborValue::Map(vec![
        (KEY_DEPOSIT_MINOR, CborValue::Uint(policy.deposit_minor)),
        (
            KEY_IS_RETURNABLE,
            CborValue::Uint(u64::from(policy.is_returnable)),
        ),
        (
            KEY_SALE_PRICE_MINOR,
            CborValue::Uint(policy.sale_price_minor),
        ),
    ])
}

fn encode_variant_attributes(attrs: &[(String, String)]) -> CborValue<'_> {
    let entries = attrs
        .iter()
        .map(|(k, v)| (k.as_str(), CborValue::Text(v.as_str())))
        .collect();
    CborValue::Map(entries)
}

fn append_optional_fields<'a>(
    spec: &'a CatalogUomUpsertSpec,
    fields: &mut Vec<(&'a str, CborValue<'a>)>,
) {
    if let Some(loc_id) = &spec.location_id {
        fields.push((KEY_LOCATION_ID, CborValue::Bytes(loc_id.as_bytes())));
    }
    if let Some(parent_id) = &spec.parent_product_id {
        fields.push((KEY_PARENT_PRODUCT_ID, CborValue::Bytes(parent_id)));
    }
    if !spec.variant_attributes.is_empty() {
        fields.push((
            KEY_VARIANT_ATTRIBUTES,
            encode_variant_attributes(&spec.variant_attributes),
        ));
    }
    if let Some(policy) = &spec.container_policy {
        fields.push((KEY_CONTAINER_POLICY, encode_container_policy(policy)));
    }
}

fn build_inventory_fields(spec: &CatalogUomUpsertSpec) -> Vec<(&str, CborValue<'_>)> {
    let uom_list = spec.uom_options.iter().map(encode_uom_option).collect();
    let mut fields: Vec<(&str, CborValue<'_>)> = vec![
        (
            KEY_ALLOW_OPEN_PRICE,
            CborValue::Uint(u64::from(spec.allow_open_price)),
        ),
        (KEY_BASE_UOM_CODE, CborValue::Text(&spec.base_uom_code)),
        (
            KEY_IS_CONSIGNMENT,
            CborValue::Uint(u64::from(spec.is_consignment)),
        ),
        (KEY_ITEM_ID, CborValue::Bytes(&spec.item_id)),
        (
            KEY_MIN_UNIT_PRICE_MINOR,
            CborValue::Uint(spec.min_unit_price_minor),
        ),
        (
            KEY_REQUIRE_SERIAL,
            CborValue::Uint(u64::from(spec.require_serial)),
        ),
        (KEY_TAX_BPS, CborValue::Uint(spec.tax_bps)),
        (KEY_TAX_MODE, CborValue::Text(spec.tax_mode.as_str())),
        (
            KEY_TRACK_INVENTORY,
            CborValue::Uint(u64::from(spec.track_inventory)),
        ),
        (KEY_UOM_OPTIONS, CborValue::MapList(uom_list)),
    ];
    append_optional_fields(spec, &mut fields);
    fields
}

/// Encodes a deterministic CBOR payload for `"catalog_uom_upsert"`.
pub fn encode_catalog_uom_upsert_payload(
    spec: &CatalogUomUpsertSpec,
) -> Result<Vec<u8>, DomainError> {
    validate_catalog_spec(spec)?;
    let fields = build_inventory_fields(spec);
    encode_inventory_payload(
        EVENT_TYPE_CATALOG_UOM_UPSERT,
        &spec.actor_id,
        CborValue::Map(fields),
        None,
    )
}

fn parse_variant_attributes(map: MapView<'_, '_>) -> Result<Vec<(String, String)>, DomainError> {
    let Some(attr_map) = read_opt_map(map, KEY_VARIANT_ATTRIBUTES)? else {
        return Ok(Vec::new());
    };
    if attr_map.len() > MAX_VARIANT_ATTRIBUTES {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut attrs = Vec::with_capacity(attr_map.len());
    for (k, v) in attr_map {
        let valid_k = validate_non_empty_text(k, MAX_VARIANT_ATTR_KEY_BYTES)?;
        let CborValue::Text(raw_v) = v else {
            return Err(DomainError::InvalidPosPayload);
        };
        let valid_v = validate_non_empty_text(raw_v, MAX_VARIANT_ATTR_VAL_BYTES)?;
        attrs.push((valid_k.to_owned(), valid_v.to_owned()));
    }
    Ok(attrs)
}

fn parse_price_tier(tier_map: MapView<'_, '_>) -> Result<PriceTierSpec, DomainError> {
    require_closed_keys(tier_map, &ALLOWED_PRICE_TIER_KEYS)?;
    let customer_tier_code =
        read_text(tier_map, KEY_CUSTOMER_TIER_CODE, MAX_TIER_CODE_BYTES)?.to_owned();
    let min_qty_scaled = read_u63(tier_map, KEY_MIN_QTY_SCALED)?;
    let unit_price_minor = read_u63(tier_map, KEY_UNIT_PRICE_MINOR)?;
    Ok(PriceTierSpec {
        customer_tier_code,
        min_qty_scaled,
        unit_price_minor,
    })
}

fn parse_uom_option(opt_map: MapView<'_, '_>) -> Result<UomOptionSpec, DomainError> {
    require_closed_keys(opt_map, &ALLOWED_UOM_OPTION_KEYS)?;
    let uom_code = read_text(opt_map, KEY_UOM_CODE, MAX_UOM_CODE_BYTES)?.to_owned();
    let raw_barcode = read_text_or_empty(opt_map, KEY_BARCODE, MAX_BARCODE_BYTES)?;
    let barcode = validate_barcode_text(raw_barcode)?.to_owned();
    let base_units_per_unit_scaled = read_u63(opt_map, KEY_BASE_UNITS_PER_UNIT_SCALED)?;
    let is_fractional = read_flag(opt_map, KEY_IS_FRACTIONAL)?;
    let min_step_scaled = read_u63(opt_map, KEY_MIN_STEP_SCALED)?;
    let unit_price_minor = read_u63(opt_map, KEY_UNIT_PRICE_MINOR)?;
    let auto_unpack = read_flag(opt_map, KEY_AUTO_UNPACK)?;
    let raw_tiers = read_rows(opt_map, KEY_PRICE_TIERS, 0, MAX_PRICE_TIERS_PER_UOM)?;
    let mut price_tiers = Vec::with_capacity(raw_tiers.len());
    for tier_entries in raw_tiers {
        price_tiers.push(parse_price_tier(tier_entries.as_slice())?);
    }
    Ok(UomOptionSpec {
        uom_code,
        barcode,
        base_units_per_unit_scaled,
        is_fractional,
        min_step_scaled,
        unit_price_minor,
        auto_unpack,
        price_tiers,
    })
}

fn parse_uom_options(map: MapView<'_, '_>) -> Result<Vec<UomOptionSpec>, DomainError> {
    let raw_options = read_rows(map, KEY_UOM_OPTIONS, 1, MAX_UOM_OPTIONS)?;
    let mut uom_options = Vec::with_capacity(raw_options.len());
    for opt_entries in raw_options {
        uom_options.push(parse_uom_option(opt_entries.as_slice())?);
    }
    Ok(uom_options)
}

fn parse_container_policy(
    map: MapView<'_, '_>,
) -> Result<Option<ContainerPolicySpec>, DomainError> {
    let Some(policy_map) = read_opt_map(map, KEY_CONTAINER_POLICY)? else {
        return Ok(None);
    };
    require_closed_keys(policy_map, &ALLOWED_CONTAINER_POLICY_KEYS)?;
    let is_returnable = read_flag(policy_map, KEY_IS_RETURNABLE)?;
    let deposit_minor = read_u63(policy_map, KEY_DEPOSIT_MINOR)?;
    let sale_price_minor = read_u63(policy_map, KEY_SALE_PRICE_MINOR)?;
    Ok(Some(ContainerPolicySpec {
        is_returnable,
        deposit_minor,
        sale_price_minor,
    }))
}

/// Decodes and validates a `"catalog_uom_upsert"` CBOR payload.
pub fn parse_catalog_uom_upsert_payload(
    payload_bytes: &[u8],
) -> Result<CatalogUomUpsertSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ext(&root, EVENT_TYPE_CATALOG_UOM_UPSERT, false)?;
    require_closed_keys(view.inventory, &ALLOWED_INVENTORY_KEYS)?;

    let spec = CatalogUomUpsertSpec {
        actor_id: view.actor_id,
        item_id: read_bytes16(view.inventory, KEY_ITEM_ID)?,
        base_uom_code: read_text(view.inventory, KEY_BASE_UOM_CODE, MAX_UOM_CODE_BYTES)?.to_owned(),
        location_id: read_opt_bytes16(view.inventory, KEY_LOCATION_ID)?.map(LocationId::from_bytes),
        parent_product_id: read_opt_bytes16(view.inventory, KEY_PARENT_PRODUCT_ID)?,
        variant_attributes: parse_variant_attributes(view.inventory)?,
        allow_open_price: read_flag(view.inventory, KEY_ALLOW_OPEN_PRICE)?,
        min_unit_price_minor: read_u63(view.inventory, KEY_MIN_UNIT_PRICE_MINOR)?,
        track_inventory: read_flag(view.inventory, KEY_TRACK_INVENTORY)?,
        is_consignment: read_flag(view.inventory, KEY_IS_CONSIGNMENT)?,
        require_serial: read_flag(view.inventory, KEY_REQUIRE_SERIAL)?,
        tax_mode: TaxMode::parse(read_choice(
            view.inventory,
            KEY_TAX_MODE,
            &ALLOWED_TAX_MODES,
        )?)?,
        tax_bps: read_u63(view.inventory, KEY_TAX_BPS)?,
        uom_options: parse_uom_options(view.inventory)?,
        container_policy: parse_container_policy(view.inventory)?,
    };
    validate_catalog_spec(&spec)?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};

    const ACTOR: [u8; UUID_LEN] = [0x11; UUID_LEN];
    const ITEM_LPG: [u8; UUID_LEN] = [0x21; UUID_LEN];
    const ITEM_SHIRT: [u8; UUID_LEN] = [0x22; UUID_LEN];
    const PARENT_SHIRT: [u8; UUID_LEN] = [0x23; UUID_LEN];
    const LOC_MDO: [u8; UUID_LEN] = [0x31; UUID_LEN];

    fn sample_lpg_spec() -> CatalogUomUpsertSpec {
        CatalogUomUpsertSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            item_id: ITEM_LPG,
            base_uom_code: "TABUNG".to_owned(),
            location_id: Some(LocationId::from_bytes(LOC_MDO)),
            parent_product_id: None,
            variant_attributes: Vec::new(),
            allow_open_price: false,
            min_unit_price_minor: 0,
            track_inventory: true,
            is_consignment: false,
            require_serial: false,
            tax_mode: TaxMode::None,
            tax_bps: 0,
            uom_options: vec![
                UomOptionSpec {
                    uom_code: "TABUNG".to_owned(),
                    barcode: "8991001001001".to_owned(),
                    base_units_per_unit_scaled: QTY_SCALE,
                    is_fractional: false,
                    min_step_scaled: QTY_SCALE,
                    unit_price_minor: 22_000,
                    auto_unpack: false,
                    price_tiers: vec![PriceTierSpec {
                        customer_tier_code: "WARUNG".to_owned(),
                        min_qty_scaled: 5 * QTY_SCALE,
                        unit_price_minor: 20_500,
                    }],
                },
                UomOptionSpec {
                    uom_code: "KRAT".to_owned(),
                    barcode: "8991001001002".to_owned(),
                    base_units_per_unit_scaled: 10 * QTY_SCALE,
                    is_fractional: false,
                    min_step_scaled: 0,
                    unit_price_minor: 200_000,
                    auto_unpack: true,
                    price_tiers: Vec::new(),
                },
            ],
            container_policy: Some(ContainerPolicySpec {
                is_returnable: true,
                deposit_minor: 150_000,
                sale_price_minor: 185_000,
            }),
        }
    }

    #[test]
    fn roundtrip_lpg_and_variant_item() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_catalog_uom_upsert_type(&mut registry)?;
        assert!(!registry.requires_step_up(EVENT_TYPE_CATALOG_UOM_UPSERT));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_CATALOG_UOM_UPSERT),
            TimePolicy::StrictLww
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_CATALOG_UOM_UPSERT),
            JournalPolicy::Forbidden
        );

        let lpg = sample_lpg_spec();
        let encoded_lpg = encode_catalog_uom_upsert_payload(&lpg)?;
        assert_eq!(parse_catalog_uom_upsert_payload(&encoded_lpg)?, lpg);

        let variant_item = CatalogUomUpsertSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            item_id: ITEM_SHIRT,
            base_uom_code: "KG".to_owned(),
            location_id: None,
            parent_product_id: Some(PARENT_SHIRT),
            variant_attributes: vec![
                ("size".to_owned(), "L".to_owned()),
                ("color".to_owned(), "HITAM".to_owned()),
            ],
            allow_open_price: true,
            min_unit_price_minor: 15_000,
            track_inventory: true,
            is_consignment: true,
            require_serial: true,
            tax_mode: TaxMode::Inclusive,
            tax_bps: 1100,
            uom_options: vec![UomOptionSpec {
                uom_code: "KG".to_owned(),
                barcode: String::new(),
                base_units_per_unit_scaled: QTY_SCALE,
                is_fractional: true,
                min_step_scaled: 2_500,
                unit_price_minor: 25_000,
                auto_unpack: false,
                price_tiers: Vec::new(),
            }],
            container_policy: None,
        };
        let encoded_var = encode_catalog_uom_upsert_payload(&variant_item)?;
        assert_eq!(
            parse_catalog_uom_upsert_payload(&encoded_var)?,
            variant_item
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_uom_scaling_and_domain_invariants() {
        let mut missing_base = sample_lpg_spec();
        missing_base.base_uom_code = "PCS".to_owned();
        assert_eq!(
            encode_catalog_uom_upsert_payload(&missing_base),
            Err(DomainError::InvalidPosPayload)
        );

        let mut wrong_base_scale = sample_lpg_spec();
        if let Some(first) = wrong_base_scale.uom_options.first_mut() {
            first.base_units_per_unit_scaled = 2 * QTY_SCALE;
        }
        assert_eq!(
            encode_catalog_uom_upsert_payload(&wrong_base_scale),
            Err(DomainError::InvalidPosPayload)
        );

        let mut dup_barcode = sample_lpg_spec();
        if let Some(second) = dup_barcode.uom_options.get_mut(1) {
            second.barcode = "8991001001001".to_owned();
        }
        assert_eq!(
            encode_catalog_uom_upsert_payload(&dup_barcode),
            Err(DomainError::InvalidPosPayload)
        );

        let mut min_price_without_open = sample_lpg_spec();
        min_price_without_open.min_unit_price_minor = 10_000;
        assert_eq!(
            encode_catalog_uom_upsert_payload(&min_price_without_open),
            Err(DomainError::InvalidPosPayload)
        );

        let mut consignment_non_stock = sample_lpg_spec();
        consignment_non_stock.track_inventory = false;
        consignment_non_stock.is_consignment = true;
        assert_eq!(
            encode_catalog_uom_upsert_payload(&consignment_non_stock),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn rejects_unexpected_step_up_and_pii_extra_keys() -> Result<(), DomainError> {
        let valid_bytes = encode_catalog_uom_upsert_payload(&sample_lpg_spec())?;
        let root = decode_deterministic(&valid_bytes)?;
        let view = open_ext(&root, EVENT_TYPE_CATALOG_UOM_UPSERT, false)?;

        let mut inv_with_pii: Vec<(&str, CborValue<'_>)> = view.inventory.to_vec();
        inv_with_pii.push(("supplier_phone_pii", CborValue::Text("08123456789")));
        let pii_bytes = encode_inventory_payload(
            EVENT_TYPE_CATALOG_UOM_UPSERT,
            &ActorId::from_bytes(ACTOR),
            CborValue::Map(inv_with_pii),
            None,
        )?;
        assert_eq!(
            parse_catalog_uom_upsert_payload(&pii_bytes),
            Err(DomainError::InvalidPosPayload)
        );

        let step_up = StepUpEvidence {
            reason_code: StepUpReasonCode::LocationPolicy,
            threshold_value: 0,
            observed_value: 1,
        };
        let with_step_up = encode_inventory_payload(
            EVENT_TYPE_CATALOG_UOM_UPSERT,
            &ActorId::from_bytes(ACTOR),
            CborValue::Map(view.inventory.to_vec()),
            Some(to_step_up_cbor(&step_up)?),
        )?;
        assert_eq!(
            parse_catalog_uom_upsert_payload(&with_step_up),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }
}
