//! Time-bounded promotion `StrictLww` contract (`promo_upsert`, RFC 12B-0 v5, chapters 8, 9, 10.3).
//!
//! Validates the promo schedule (`start_at_utc` < `end_at_utc`, epoch ms), discount bounds
//! (`PERCENT_BPS` | `FIXED_MINOR`), and unique `(item_id, uom_code)` target rows under
//! `JournalPolicy::Forbidden` and `StepUpPolicy::NotRequired` without touching `admit()`.
//! Open specification questions are tracked in `docs/spec-todo.md` (`SPEC-12B1A-*`).

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, MAX_AMOUNT_MINOR, MAX_RATE_BPS, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    encode_inventory_payload, open_ext, read_bytes16, read_choice, read_flag, read_opt_bytes16,
    read_rows, read_text, read_u63, require_closed_keys, MapView,
};
use crate::ids::{ActorId, LocationId};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Event type for time-bounded promotion upsert (`StrictLww`, `Forbidden` journal).
pub const EVENT_TYPE_PROMO_UPSERT: &str = "promo_upsert";

// TODO(spec): SPEC-12B1A-005 contract gives no length/charset bound for `promo_code`;
// 32 bytes + no blank/control characters mirrors `price_book_code` (strictest default).
/// Maximum UTF-8 byte length of `promo_code`.
pub const MAX_PROMO_CODE_BYTES: usize = 32;
/// Maximum UTF-8 byte length of `uom_code` inside each promo target row.
pub const MAX_PROMO_UOM_CODE_BYTES: usize = 32;
/// Maximum number of `target_items` rows (collection element limit, `ADR-0118`).
pub const MAX_PROMO_TARGET_ITEMS: usize = 256;
/// Largest value representable on the wire for `u63` fields (`i64::MAX`).
const MAX_WIRE_UINT: u64 = i64::MAX.unsigned_abs();

/// CBOR keys inside `body.ext.inventory` for `promo_upsert`.
pub const KEY_PROMO_ID: &str = "promo_id";
pub const KEY_PROMO_CODE: &str = "promo_code";
pub const KEY_LOCATION_ID: &str = "location_id";
pub const KEY_START_AT_UTC: &str = "start_at_utc";
pub const KEY_END_AT_UTC: &str = "end_at_utc";
pub const KEY_DISCOUNT_TYPE: &str = "discount_type";
pub const KEY_DISCOUNT_VALUE: &str = "discount_value";
pub const KEY_STACKABLE: &str = "stackable";
pub const KEY_IS_ACTIVE: &str = "is_active";
pub const KEY_TARGET_ITEMS: &str = "target_items";

/// CBOR keys inside each `target_items` row.
pub const KEY_ITEM_ID: &str = "item_id";
pub const KEY_UOM_CODE: &str = "uom_code";
pub const KEY_MIN_QTY_SCALED: &str = "min_qty_scaled";

const ALLOWED_INVENTORY_KEYS: [&str; 10] = [
    KEY_PROMO_ID,
    KEY_PROMO_CODE,
    KEY_LOCATION_ID,
    KEY_START_AT_UTC,
    KEY_END_AT_UTC,
    KEY_DISCOUNT_TYPE,
    KEY_DISCOUNT_VALUE,
    KEY_STACKABLE,
    KEY_IS_ACTIVE,
    KEY_TARGET_ITEMS,
];

const ALLOWED_TARGET_KEYS: [&str; 3] = [KEY_ITEM_ID, KEY_UOM_CODE, KEY_MIN_QTY_SCALED];

const ALLOWED_DISCOUNT_TYPES: [&str; 2] = ["PERCENT_BPS", "FIXED_MINOR"];

/// Registers `"promo_upsert"` in [`TypeRegistry`].
pub fn register_promo_upsert_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_PROMO_UPSERT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )
}

/// Promo discount kind (RFC 12B-0 v5 §10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscountType {
    PercentBps,
    FixedMinor,
}

impl DiscountType {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PercentBps => "PERCENT_BPS",
            Self::FixedMinor => "FIXED_MINOR",
        }
    }

    /// Parses one of the 2 allowed wire discount types.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "PERCENT_BPS" => Ok(Self::PercentBps),
            "FIXED_MINOR" => Ok(Self::FixedMinor),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Single `(item_id, uom_code)` promo target with its minimum quantity threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromoTargetSpec {
    pub item_id: [u8; UUID_LEN],
    pub uom_code: String,
    pub min_qty_scaled: u64,
}

/// Specification and decoded shape for `"promo_upsert"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromoUpsertSpec {
    pub actor_id: ActorId,
    pub promo_id: [u8; UUID_LEN],
    pub promo_code: String,
    pub location_id: Option<LocationId>,
    pub start_at_utc: u64,
    pub end_at_utc: u64,
    pub discount_type: DiscountType,
    pub discount_value: u64,
    pub stackable: bool,
    pub is_active: bool,
    pub target_items: Vec<PromoTargetSpec>,
}

fn validate_clean_text(raw: &str, max_bytes: usize) -> Result<(), DomainError> {
    if raw.trim().is_empty() || raw.len() > max_bytes || raw.chars().any(char::is_control) {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn validate_schedule(start_at_utc: u64, end_at_utc: u64) -> Result<(), DomainError> {
    // TODO(spec): SPEC-12B1A-004 contract does not say whether `start == end` is allowed;
    // strictest default requires `end_at_utc > start_at_utc`.
    if start_at_utc >= end_at_utc || end_at_utc > MAX_WIRE_UINT {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn validate_discount(kind: DiscountType, value: u64) -> Result<(), DomainError> {
    // TODO(spec): SPEC-12B1A-001 contract gives no upper bound for `PERCENT_BPS`;
    // strictest default caps at `MAX_RATE_BPS` (10_000 bps = 100%).
    // TODO(spec): SPEC-12B1A-002 contract does not say whether `discount_value == 0`
    // is allowed; strictest default rejects zero.
    let max_value = match kind {
        DiscountType::PercentBps => MAX_RATE_BPS,
        DiscountType::FixedMinor => MAX_AMOUNT_MINOR,
    };
    if !(1..=max_value).contains(&value) {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn validate_targets(targets: &[PromoTargetSpec]) -> Result<(), DomainError> {
    if targets.is_empty() || targets.len() > MAX_PROMO_TARGET_ITEMS {
        return Err(DomainError::InvalidPosPayload);
    }
    for (idx, target) in targets.iter().enumerate() {
        validate_clean_text(&target.uom_code, MAX_PROMO_UOM_CODE_BYTES)?;
        // TODO(spec): SPEC-12B1A-003 owner-approved default (2026-12-06): `min_qty_scaled == 0`
        // means \"no minimum quantity\"; pending contract erratum.
        if target.min_qty_scaled > MAX_WIRE_UINT {
            return Err(DomainError::InvalidPosPayload);
        }
        let has_dup = targets
            .iter()
            .skip(idx.saturating_add(1))
            .any(|other| other.item_id == target.item_id && other.uom_code == target.uom_code);
        if has_dup {
            return Err(DomainError::InvalidPosPayload);
        }
    }
    Ok(())
}

fn validate_promo_spec(spec: &PromoUpsertSpec) -> Result<(), DomainError> {
    validate_clean_text(&spec.promo_code, MAX_PROMO_CODE_BYTES)?;
    validate_schedule(spec.start_at_utc, spec.end_at_utc)?;
    validate_discount(spec.discount_type, spec.discount_value)?;
    validate_targets(&spec.target_items)
}

fn encode_target(target: &PromoTargetSpec) -> Vec<(&'static str, CborValue<'_>)> {
    vec![
        (KEY_ITEM_ID, CborValue::Bytes(&target.item_id)),
        (KEY_MIN_QTY_SCALED, CborValue::Uint(target.min_qty_scaled)),
        (KEY_UOM_CODE, CborValue::Text(&target.uom_code)),
    ]
}

fn build_inventory_fields(spec: &PromoUpsertSpec) -> Vec<(&str, CborValue<'_>)> {
    let rows = spec.target_items.iter().map(encode_target).collect();
    let mut fields: Vec<(&str, CborValue<'_>)> = vec![
        (
            KEY_DISCOUNT_TYPE,
            CborValue::Text(spec.discount_type.as_str()),
        ),
        (KEY_DISCOUNT_VALUE, CborValue::Uint(spec.discount_value)),
        (KEY_END_AT_UTC, CborValue::Uint(spec.end_at_utc)),
        (KEY_IS_ACTIVE, CborValue::Uint(u64::from(spec.is_active))),
        (KEY_PROMO_CODE, CborValue::Text(&spec.promo_code)),
        (KEY_PROMO_ID, CborValue::Bytes(&spec.promo_id)),
        (KEY_STACKABLE, CborValue::Uint(u64::from(spec.stackable))),
        (KEY_START_AT_UTC, CborValue::Uint(spec.start_at_utc)),
        (KEY_TARGET_ITEMS, CborValue::MapList(rows)),
    ];
    if let Some(loc_id) = &spec.location_id {
        fields.push((KEY_LOCATION_ID, CborValue::Bytes(loc_id.as_bytes())));
    }
    fields
}

/// Encodes a deterministic CBOR payload for `"promo_upsert"`.
pub fn encode_promo_upsert_payload(spec: &PromoUpsertSpec) -> Result<Vec<u8>, DomainError> {
    validate_promo_spec(spec)?;
    let fields = build_inventory_fields(spec);
    encode_inventory_payload(
        EVENT_TYPE_PROMO_UPSERT,
        &spec.actor_id,
        CborValue::Map(fields),
        None,
    )
}

fn parse_target(target_map: MapView<'_, '_>) -> Result<PromoTargetSpec, DomainError> {
    require_closed_keys(target_map, &ALLOWED_TARGET_KEYS)?;
    let item_id = read_bytes16(target_map, KEY_ITEM_ID)?;
    let uom_code = read_text(target_map, KEY_UOM_CODE, MAX_PROMO_UOM_CODE_BYTES)?.to_owned();
    let min_qty_scaled = read_u63(target_map, KEY_MIN_QTY_SCALED)?;
    Ok(PromoTargetSpec {
        item_id,
        uom_code,
        min_qty_scaled,
    })
}

fn parse_targets(map: MapView<'_, '_>) -> Result<Vec<PromoTargetSpec>, DomainError> {
    let raw_rows = read_rows(map, KEY_TARGET_ITEMS, 1, MAX_PROMO_TARGET_ITEMS)?;
    let mut targets = Vec::with_capacity(raw_rows.len());
    for row in raw_rows {
        targets.push(parse_target(row.as_slice())?);
    }
    Ok(targets)
}

/// Decodes and validates a `"promo_upsert"` CBOR payload.
pub fn parse_promo_upsert_payload(payload_bytes: &[u8]) -> Result<PromoUpsertSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ext(&root, EVENT_TYPE_PROMO_UPSERT, false)?;
    let inv = view.inventory;
    require_closed_keys(inv, &ALLOWED_INVENTORY_KEYS)?;

    let discount_type = DiscountType::parse(read_choice(
        inv,
        KEY_DISCOUNT_TYPE,
        &ALLOWED_DISCOUNT_TYPES,
    )?)?;
    let spec = PromoUpsertSpec {
        actor_id: view.actor_id,
        promo_id: read_bytes16(inv, KEY_PROMO_ID)?,
        promo_code: read_text(inv, KEY_PROMO_CODE, MAX_PROMO_CODE_BYTES)?.to_owned(),
        location_id: read_opt_bytes16(inv, KEY_LOCATION_ID)?.map(LocationId::from_bytes),
        start_at_utc: read_u63(inv, KEY_START_AT_UTC)?,
        end_at_utc: read_u63(inv, KEY_END_AT_UTC)?,
        discount_type,
        discount_value: read_u63(inv, KEY_DISCOUNT_VALUE)?,
        stackable: read_flag(inv, KEY_STACKABLE)?,
        is_active: read_flag(inv, KEY_IS_ACTIVE)?,
        target_items: parse_targets(inv)?,
    };
    validate_promo_spec(&spec)?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::INVENTORY_QTY_SCALE;
    use crate::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};

    const ACTOR: [u8; UUID_LEN] = [0x12; UUID_LEN];
    const PROMO_ID: [u8; UUID_LEN] = [0x61; UUID_LEN];
    const LOC_MDO: [u8; UUID_LEN] = [0x31; UUID_LEN];
    const ITEM_BERAS: [u8; UUID_LEN] = [0x51; UUID_LEN];
    const ITEM_MINYAK: [u8; UUID_LEN] = [0x52; UUID_LEN];
    const START_MS: u64 = 1_765_000_000_000;
    const WINDOW_MS: u64 = 604_800_000;
    const PERCENT_10_BPS: u64 = 1_000;
    const FIXED_DISCOUNT_MINOR: u64 = 2_500;

    fn target(item_id: [u8; UUID_LEN], uom: &str, min_qty_scaled: u64) -> PromoTargetSpec {
        PromoTargetSpec {
            item_id,
            uom_code: uom.to_owned(),
            min_qty_scaled,
        }
    }

    fn sample_percent_promo() -> PromoUpsertSpec {
        PromoUpsertSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            promo_id: PROMO_ID,
            promo_code: "AKHIR-PEKAN".to_owned(),
            location_id: Some(LocationId::from_bytes(LOC_MDO)),
            start_at_utc: START_MS,
            end_at_utc: START_MS + WINDOW_MS,
            discount_type: DiscountType::PercentBps,
            discount_value: PERCENT_10_BPS,
            stackable: true,
            is_active: true,
            target_items: vec![
                target(ITEM_BERAS, "KARUNG", INVENTORY_QTY_SCALE),
                target(ITEM_MINYAK, "LITER", 2 * INVENTORY_QTY_SCALE),
            ],
        }
    }

    fn rejected_after(mutate: impl FnOnce(&mut PromoUpsertSpec)) -> bool {
        let mut spec = sample_percent_promo();
        mutate(&mut spec);
        encode_promo_upsert_payload(&spec) == Err(DomainError::InvalidPosPayload)
    }

    fn tamper(key: &str, replacement: u64) -> Result<Vec<u8>, DomainError> {
        let valid = encode_promo_upsert_payload(&sample_percent_promo())?;
        let root = decode_deterministic(&valid)?;
        let view = open_ext(&root, EVENT_TYPE_PROMO_UPSERT, false)?;
        let mut fields: Vec<(&str, CborValue<'_>)> = view.inventory.to_vec();
        for (name, value) in &mut fields {
            if *name == key {
                *value = CborValue::Uint(replacement);
            }
        }
        encode_inventory_payload(
            EVENT_TYPE_PROMO_UPSERT,
            &ActorId::from_bytes(ACTOR),
            CborValue::Map(fields),
            None,
        )
    }

    #[test]
    fn roundtrip_percent_and_fixed_promos() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_promo_upsert_type(&mut registry)?;
        assert!(!registry.requires_step_up(EVENT_TYPE_PROMO_UPSERT));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_PROMO_UPSERT),
            TimePolicy::StrictLww
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_PROMO_UPSERT),
            JournalPolicy::Forbidden
        );

        let percent = sample_percent_promo();
        let encoded = encode_promo_upsert_payload(&percent)?;
        assert_eq!(parse_promo_upsert_payload(&encoded)?, percent);

        let mut fixed = sample_percent_promo();
        fixed.location_id = None;
        fixed.stackable = false;
        fixed.discount_type = DiscountType::FixedMinor;
        fixed.discount_value = FIXED_DISCOUNT_MINOR;
        let encoded_fixed = encode_promo_upsert_payload(&fixed)?;
        assert_eq!(parse_promo_upsert_payload(&encoded_fixed)?, fixed);
        Ok(())
    }

    #[test]
    fn rejects_invalid_schedule_and_discount() {
        assert!(rejected_after(|s| s.end_at_utc = s.start_at_utc));
        assert!(rejected_after(|s| s.end_at_utc = s.start_at_utc - 1));
        assert!(rejected_after(|s| s.end_at_utc = u64::MAX));
        assert!(rejected_after(|s| s.discount_value = 0));
        assert!(rejected_after(|s| s.discount_value = MAX_RATE_BPS + 1));
        assert!(rejected_after(|s| {
            s.discount_type = DiscountType::FixedMinor;
            s.discount_value = 0;
        }));
        assert!(rejected_after(|s| {
            s.discount_type = DiscountType::FixedMinor;
            s.discount_value = MAX_AMOUNT_MINOR + 1;
        }));
    }

    #[test]
    fn rejects_invalid_promo_code() {
        assert!(rejected_after(|s| s.promo_code.clear()));
        assert!(rejected_after(|s| s.promo_code = "   ".to_owned()));
        assert!(rejected_after(|s| s.promo_code = "A\nB".to_owned()));
        assert!(rejected_after(|s| {
            s.promo_code = "X".repeat(MAX_PROMO_CODE_BYTES + 1);
        }));
    }

    #[test]
    fn rejects_empty_duplicate_and_invalid_targets() {
        assert!(rejected_after(|s| s.target_items.clear()));
        assert!(rejected_after(|s| {
            s.target_items
                .push(target(ITEM_BERAS, "KARUNG", INVENTORY_QTY_SCALE));
        }));
        assert!(rejected_after(|s| {
            s.target_items = vec![target(ITEM_BERAS, "  ", INVENTORY_QTY_SCALE)];
        }));
        assert!(rejected_after(|s| {
            s.target_items = (0..=MAX_PROMO_TARGET_ITEMS)
                .map(|n| target(ITEM_BERAS, &format!("U{n}"), INVENTORY_QTY_SCALE))
                .collect();
        }));
    }

    #[test]
    fn accepts_promo_target_without_minimum_quantity() -> Result<(), DomainError> {
        let mut spec = sample_percent_promo();
        spec.target_items = vec![target(ITEM_BERAS, "KG", 0)];
        let encoded = encode_promo_upsert_payload(&spec)?;
        assert_eq!(parse_promo_upsert_payload(&encoded)?, spec);
        Ok(())
    }

    #[test]
    fn parser_revalidates_wire_valid_but_out_of_range_values() -> Result<(), DomainError> {
        let bad_percent = tamper(KEY_DISCOUNT_VALUE, MAX_RATE_BPS + 1)?;
        assert_eq!(
            parse_promo_upsert_payload(&bad_percent),
            Err(DomainError::InvalidPosPayload)
        );
        let zero_discount = tamper(KEY_DISCOUNT_VALUE, 0)?;
        assert_eq!(
            parse_promo_upsert_payload(&zero_discount),
            Err(DomainError::InvalidPosPayload)
        );
        let inverted = tamper(KEY_END_AT_UTC, START_MS)?;
        assert_eq!(
            parse_promo_upsert_payload(&inverted),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }

    #[test]
    fn rejects_unexpected_step_up_and_pii_extra_keys() -> Result<(), DomainError> {
        let valid_bytes = encode_promo_upsert_payload(&sample_percent_promo())?;
        let root = decode_deterministic(&valid_bytes)?;
        let view = open_ext(&root, EVENT_TYPE_PROMO_UPSERT, false)?;

        let mut inv_with_pii: Vec<(&str, CborValue<'_>)> = view.inventory.to_vec();
        inv_with_pii.push(("customer_name_pii", CborValue::Text("Budi Santoso")));
        let pii_bytes = encode_inventory_payload(
            EVENT_TYPE_PROMO_UPSERT,
            &ActorId::from_bytes(ACTOR),
            CborValue::Map(inv_with_pii),
            None,
        )?;
        assert_eq!(
            parse_promo_upsert_payload(&pii_bytes),
            Err(DomainError::InvalidPosPayload)
        );

        let step_up = StepUpEvidence {
            reason_code: StepUpReasonCode::CustomerPolicy,
            threshold_value: 0,
            observed_value: 1,
        };
        let with_step_up = encode_inventory_payload(
            EVENT_TYPE_PROMO_UPSERT,
            &ActorId::from_bytes(ACTOR),
            CborValue::Map(view.inventory.to_vec()),
            Some(to_step_up_cbor(&step_up)?),
        )?;
        assert_eq!(
            parse_promo_upsert_payload(&with_step_up),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }
}
