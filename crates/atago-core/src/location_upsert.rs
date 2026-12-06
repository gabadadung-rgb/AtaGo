//! Master branch & warehouse `StrictLww` contract (`location_upsert`, RFC 12B-0 v5, chapters 9, 10.3).
//!
//! Validates store/warehouse registration and default tax policy under `StepUpPolicy::Required`
//! (`LOCATION_POLICY`) and `JournalPolicy::Forbidden`.

use crate::cbor::CborValue;
use crate::constants::{INVENTORY_SCHEMA_VERSION, MAX_RATE_BPS};
use crate::error::DomainError;
use crate::ext_common::{
    encode_inventory_payload, open_ext, read_bytes16, read_choice, read_flag, read_text, read_u63,
    require_closed_keys,
};
use crate::ext_step_up::{
    parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence, StepUpReasonCode,
};
use crate::ids::{ActorId, LocationId};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Event type for branch/warehouse master upsert (`StrictLww`, `Forbidden` journal, `StepUp::Required`).
pub const EVENT_TYPE_LOCATION_UPSERT: &str = "location_upsert";

/// Maximum UTF-8 byte length of `location_code`.
pub const MAX_LOCATION_CODE_BYTES: usize = 64;
/// Maximum UTF-8 byte length of `location_name`.
pub const MAX_LOCATION_NAME_BYTES: usize = 256;

/// CBOR keys inside `body.ext.inventory` for `location_upsert`.
pub const KEY_LOCATION_ID: &str = "location_id";
pub const KEY_LOCATION_CODE: &str = "location_code";
pub const KEY_LOCATION_NAME: &str = "location_name";
pub const KEY_LOCATION_TYPE: &str = "location_type";
pub const KEY_IS_ACTIVE: &str = "is_active";
pub const KEY_DEFAULT_TAX_MODE: &str = "default_tax_mode";
pub const KEY_DEFAULT_TAX_BPS: &str = "default_tax_bps";

const ALLOWED_LOCATION_UPSERT_KEYS: [&str; 7] = [
    KEY_LOCATION_ID,
    KEY_LOCATION_CODE,
    KEY_LOCATION_NAME,
    KEY_LOCATION_TYPE,
    KEY_IS_ACTIVE,
    KEY_DEFAULT_TAX_MODE,
    KEY_DEFAULT_TAX_BPS,
];

const ALLOWED_LOCATION_TYPES: [&str; 2] = ["STORE", "WAREHOUSE"];
const ALLOWED_TAX_MODES: [&str; 3] = ["NONE", "EXCLUSIVE", "INCLUSIVE"];

/// Registers `"location_upsert"` in [`TypeRegistry`] with `StrictLww`, `Forbidden` journal, and `StepUpPolicy::Required`.
pub fn register_location_upsert_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_LOCATION_UPSERT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )
}

/// Kind of business location (`STORE` or `WAREHOUSE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationType {
    Store,
    Warehouse,
}

impl LocationType {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Store => "STORE",
            Self::Warehouse => "WAREHOUSE",
        }
    }

    /// Parses `"STORE"` or `"WAREHOUSE"`.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "STORE" => Ok(Self::Store),
            "WAREHOUSE" => Ok(Self::Warehouse),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Tax calculation mode (`NONE`, `EXCLUSIVE`, or `INCLUSIVE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaxMode {
    None,
    Exclusive,
    Inclusive,
}

impl TaxMode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Exclusive => "EXCLUSIVE",
            Self::Inclusive => "INCLUSIVE",
        }
    }

    /// Parses `"NONE"`, `"EXCLUSIVE"`, or `"INCLUSIVE"`.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "NONE" => Ok(Self::None),
            "EXCLUSIVE" => Ok(Self::Exclusive),
            "INCLUSIVE" => Ok(Self::Inclusive),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Specification and decoded shape for `"location_upsert"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationUpsertSpec {
    pub actor_id: ActorId,
    pub location_id: LocationId,
    pub location_code: String,
    pub location_name: String,
    pub location_type: LocationType,
    pub is_active: bool,
    pub default_tax_mode: TaxMode,
    pub default_tax_bps: u64,
    pub step_up: StepUpEvidence,
}

fn validate_clean_text(raw: &str, max_bytes: usize) -> Result<&str, DomainError> {
    if raw.trim().is_empty() || raw.len() > max_bytes || raw.chars().any(char::is_control) {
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

/// Encodes a deterministic CBOR payload for `"location_upsert"`.
pub fn encode_location_upsert_payload(spec: &LocationUpsertSpec) -> Result<Vec<u8>, DomainError> {
    if spec.step_up.reason_code != StepUpReasonCode::LocationPolicy {
        return Err(DomainError::InvalidPosPayload);
    }
    let code = validate_clean_text(&spec.location_code, MAX_LOCATION_CODE_BYTES)?;
    let name = validate_clean_text(&spec.location_name, MAX_LOCATION_NAME_BYTES)?;
    validate_tax_config(spec.default_tax_mode, spec.default_tax_bps)?;

    let inventory = CborValue::Map(vec![
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (KEY_LOCATION_CODE, CborValue::Text(code)),
        (KEY_LOCATION_NAME, CborValue::Text(name)),
        (
            KEY_LOCATION_TYPE,
            CborValue::Text(spec.location_type.as_str()),
        ),
        (KEY_IS_ACTIVE, CborValue::Uint(u64::from(spec.is_active))),
        (
            KEY_DEFAULT_TAX_MODE,
            CborValue::Text(spec.default_tax_mode.as_str()),
        ),
        (KEY_DEFAULT_TAX_BPS, CborValue::Uint(spec.default_tax_bps)),
    ]);

    let step_up = to_step_up_cbor(&spec.step_up)?;
    encode_inventory_payload(
        EVENT_TYPE_LOCATION_UPSERT,
        &spec.actor_id,
        inventory,
        Some(step_up),
    )
}

/// Decodes and validates a `"location_upsert"` CBOR payload.
pub fn parse_location_upsert_payload(
    payload_bytes: &[u8],
) -> Result<LocationUpsertSpec, DomainError> {
    let root = crate::cbor::decode_deterministic(payload_bytes)?;
    let view = open_ext(&root, EVENT_TYPE_LOCATION_UPSERT, true)?;
    let step_up = parse_required_step_up_with_reason(view.ext, StepUpReasonCode::LocationPolicy)?;

    require_closed_keys(view.inventory, &ALLOWED_LOCATION_UPSERT_KEYS)?;

    let location_id = LocationId::from_bytes(read_bytes16(view.inventory, KEY_LOCATION_ID)?);
    let location_code =
        read_text(view.inventory, KEY_LOCATION_CODE, MAX_LOCATION_CODE_BYTES)?.to_owned();
    let location_name =
        read_text(view.inventory, KEY_LOCATION_NAME, MAX_LOCATION_NAME_BYTES)?.to_owned();
    let location_type = LocationType::parse(read_choice(
        view.inventory,
        KEY_LOCATION_TYPE,
        &ALLOWED_LOCATION_TYPES,
    )?)?;
    let is_active = read_flag(view.inventory, KEY_IS_ACTIVE)?;
    let default_tax_mode = TaxMode::parse(read_choice(
        view.inventory,
        KEY_DEFAULT_TAX_MODE,
        &ALLOWED_TAX_MODES,
    )?)?;
    let default_tax_bps = read_u63(view.inventory, KEY_DEFAULT_TAX_BPS)?;
    validate_tax_config(default_tax_mode, default_tax_bps)?;

    Ok(LocationUpsertSpec {
        actor_id: view.actor_id,
        location_id,
        location_code,
        location_name,
        location_type,
        is_active,
        default_tax_mode,
        default_tax_bps,
        step_up,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::UUID_LEN;

    const ACTOR: [u8; UUID_LEN] = [0x31; UUID_LEN];
    const LOC_A: [u8; UUID_LEN] = [0x41; UUID_LEN];
    const LOC_B: [u8; UUID_LEN] = [0x42; UUID_LEN];

    fn sample_step_up() -> StepUpEvidence {
        StepUpEvidence {
            reason_code: StepUpReasonCode::LocationPolicy,
            threshold_value: 1,
            observed_value: 2,
        }
    }

    #[test]
    fn roundtrip_store_and_warehouse_locations() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_location_upsert_type(&mut registry)?;
        assert!(registry.requires_step_up(EVENT_TYPE_LOCATION_UPSERT));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_LOCATION_UPSERT),
            TimePolicy::StrictLww
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_LOCATION_UPSERT),
            JournalPolicy::Forbidden
        );

        let store = LocationUpsertSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            location_id: LocationId::from_bytes(LOC_A),
            location_code: "TKO-MDO-01".to_owned(),
            location_name: "Warung Utama Manado".to_owned(),
            location_type: LocationType::Store,
            is_active: true,
            default_tax_mode: TaxMode::Exclusive,
            default_tax_bps: 1100,
            step_up: sample_step_up(),
        };
        let encoded_store = encode_location_upsert_payload(&store)?;
        assert_eq!(parse_location_upsert_payload(&encoded_store)?, store);

        let warehouse = LocationUpsertSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            location_id: LocationId::from_bytes(LOC_B),
            location_code: "GDG-01".to_owned(),
            location_name: "Gudang Transit Utara".to_owned(),
            location_type: LocationType::Warehouse,
            is_active: false,
            default_tax_mode: TaxMode::None,
            default_tax_bps: 0,
            step_up: sample_step_up(),
        };
        let encoded_wh = encode_location_upsert_payload(&warehouse)?;
        assert_eq!(parse_location_upsert_payload(&encoded_wh)?, warehouse);
        Ok(())
    }

    #[test]
    fn rejects_invalid_tax_combinations_and_step_up_mismatch() {
        let bad_tax_none = LocationUpsertSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            location_id: LocationId::from_bytes(LOC_A),
            location_code: "TKO-01".to_owned(),
            location_name: "Cabang 1".to_owned(),
            location_type: LocationType::Store,
            is_active: true,
            default_tax_mode: TaxMode::None,
            default_tax_bps: 1100,
            step_up: sample_step_up(),
        };
        assert_eq!(
            encode_location_upsert_payload(&bad_tax_none),
            Err(DomainError::InvalidPosPayload)
        );

        let over_100_percent = LocationUpsertSpec {
            default_tax_mode: TaxMode::Inclusive,
            default_tax_bps: MAX_RATE_BPS + 1,
            ..bad_tax_none.clone()
        };
        assert_eq!(
            encode_location_upsert_payload(&over_100_percent),
            Err(DomainError::InvalidPosPayload)
        );

        let wrong_reason = LocationUpsertSpec {
            default_tax_mode: TaxMode::None,
            default_tax_bps: 0,
            step_up: StepUpEvidence {
                reason_code: StepUpReasonCode::DailyClose,
                threshold_value: 0,
                observed_value: 1,
            },
            ..bad_tax_none
        };
        assert_eq!(
            encode_location_upsert_payload(&wrong_reason),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn rejects_missing_step_up_unknown_enum_and_extra_keys() -> Result<(), DomainError> {
        let missing_step_up_inv = CborValue::Map(vec![
            (KEY_LOCATION_ID, CborValue::Bytes(&LOC_A)),
            (KEY_LOCATION_CODE, CborValue::Text("TKO-01")),
            (KEY_LOCATION_NAME, CborValue::Text("Cabang 1")),
            (KEY_LOCATION_TYPE, CborValue::Text("STORE")),
            (KEY_IS_ACTIVE, CborValue::Uint(1)),
            (KEY_DEFAULT_TAX_MODE, CborValue::Text("NONE")),
            (KEY_DEFAULT_TAX_BPS, CborValue::Uint(0)),
        ]);
        let missing_bytes = encode_inventory_payload(
            EVENT_TYPE_LOCATION_UPSERT,
            &ActorId::from_bytes(ACTOR),
            missing_step_up_inv,
            None,
        )?;
        assert_eq!(
            parse_location_upsert_payload(&missing_bytes),
            Err(DomainError::InvalidPosPayload)
        );

        let extra_key_inv = CborValue::Map(vec![
            (KEY_LOCATION_ID, CborValue::Bytes(&LOC_A)),
            (KEY_LOCATION_CODE, CborValue::Text("TKO-01")),
            (KEY_LOCATION_NAME, CborValue::Text("Cabang 1")),
            (KEY_LOCATION_TYPE, CborValue::Text("STORE")),
            (KEY_IS_ACTIVE, CborValue::Uint(1)),
            (KEY_DEFAULT_TAX_MODE, CborValue::Text("NONE")),
            (KEY_DEFAULT_TAX_BPS, CborValue::Uint(0)),
            ("address_pii", CborValue::Text("Jl. Sam Ratulangi")),
        ]);
        let extra_bytes = encode_inventory_payload(
            EVENT_TYPE_LOCATION_UPSERT,
            &ActorId::from_bytes(ACTOR),
            extra_key_inv,
            Some(to_step_up_cbor(&sample_step_up())?),
        )?;
        assert_eq!(
            parse_location_upsert_payload(&extra_bytes),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }
}
