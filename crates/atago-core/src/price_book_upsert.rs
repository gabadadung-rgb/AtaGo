//! Sales-channel and customer-contract price book `StrictLww` contract
//! (`price_book_upsert`, RFC 12B-0 v5, chapters 8, 9, 10.3).
//!
//! Validates channel price books (`WALK_IN`, `GOFOOD`, `GRABFOOD`, `RESELLER`, `CONTRACT`),
//! customer binding for contracts, and unique `(item_id, uom_code)` pricing rows under
//! `JournalPolicy::Forbidden` and `StepUpPolicy::NotRequired` without touching `admit()`.

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, MAX_AMOUNT_MINOR, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    encode_inventory_payload, open_ext, read_bytes16, read_choice, read_flag, read_opt_bytes16,
    read_rows, read_text, read_u63, require_closed_keys, MapView,
};
use crate::ids::{ActorId, LocationId};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Event type for channel & customer-contract price book upsert (`StrictLww`, `Forbidden` journal).
pub const EVENT_TYPE_PRICE_BOOK_UPSERT: &str = "price_book_upsert";

/// Maximum UTF-8 byte length of `price_book_code`.
pub const MAX_PRICE_BOOK_CODE_BYTES: usize = 32;
/// Maximum UTF-8 byte length of `uom_code` inside each price book entry.
pub const MAX_UOM_CODE_BYTES: usize = 32;
/// Maximum number of `(item_id, uom_code)` entries inside a single `price_book_upsert` payload.
pub const MAX_PRICE_BOOK_ENTRIES: usize = 256;

/// CBOR keys inside `body.ext.inventory` for `price_book_upsert`.
pub const KEY_PRICE_BOOK_ID: &str = "price_book_id";
pub const KEY_PRICE_BOOK_CODE: &str = "price_book_code";
pub const KEY_LOCATION_ID: &str = "location_id";
pub const KEY_CUSTOMER_ID: &str = "customer_id";
pub const KEY_IS_ACTIVE: &str = "is_active";
pub const KEY_ENTRIES: &str = "entries";

/// CBOR keys inside each `entries` row.
pub const KEY_ITEM_ID: &str = "item_id";
pub const KEY_UOM_CODE: &str = "uom_code";
pub const KEY_UNIT_PRICE_MINOR: &str = "unit_price_minor";

const ALLOWED_INVENTORY_KEYS: [&str; 6] = [
    KEY_PRICE_BOOK_ID,
    KEY_PRICE_BOOK_CODE,
    KEY_LOCATION_ID,
    KEY_CUSTOMER_ID,
    KEY_IS_ACTIVE,
    KEY_ENTRIES,
];

const ALLOWED_ENTRY_KEYS: [&str; 3] = [KEY_ITEM_ID, KEY_UOM_CODE, KEY_UNIT_PRICE_MINOR];

const ALLOWED_PRICE_BOOK_CODES: [&str; 5] =
    ["WALK_IN", "GOFOOD", "GRABFOOD", "RESELLER", "CONTRACT"];

/// Registers `"price_book_upsert"` in [`TypeRegistry`].
pub fn register_price_book_upsert_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_PRICE_BOOK_UPSERT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )
}

/// Supported sales channel or customer contract price book code (RFC 12B-0 v5 §10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceBookCode {
    WalkIn,
    GoFood,
    GrabFood,
    Reseller,
    Contract,
}

impl PriceBookCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WalkIn => "WALK_IN",
            Self::GoFood => "GOFOOD",
            Self::GrabFood => "GRABFOOD",
            Self::Reseller => "RESELLER",
            Self::Contract => "CONTRACT",
        }
    }

    /// Parses one of the 5 allowed wire price book codes.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "WALK_IN" => Ok(Self::WalkIn),
            "GOFOOD" => Ok(Self::GoFood),
            "GRABFOOD" => Ok(Self::GrabFood),
            "RESELLER" => Ok(Self::Reseller),
            "CONTRACT" => Ok(Self::Contract),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Single `(item_id, uom_code)` unit price override inside a price book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceBookEntrySpec {
    pub item_id: [u8; UUID_LEN],
    pub uom_code: String,
    pub unit_price_minor: u64,
}

/// Specification and decoded shape for `"price_book_upsert"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceBookUpsertSpec {
    pub actor_id: ActorId,
    pub price_book_id: [u8; UUID_LEN],
    pub price_book_code: PriceBookCode,
    pub location_id: Option<LocationId>,
    pub customer_id: Option<[u8; UUID_LEN]>,
    pub is_active: bool,
    pub entries: Vec<PriceBookEntrySpec>,
}

fn validate_clean_uom_code(raw: &str) -> Result<&str, DomainError> {
    if raw.trim().is_empty() || raw.len() > MAX_UOM_CODE_BYTES || raw.chars().any(char::is_control)
    {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(raw)
}

fn validate_entries(entries: &[PriceBookEntrySpec]) -> Result<(), DomainError> {
    if entries.is_empty() || entries.len() > MAX_PRICE_BOOK_ENTRIES {
        return Err(DomainError::InvalidPosPayload);
    }
    for (idx, entry) in entries.iter().enumerate() {
        validate_clean_uom_code(&entry.uom_code)?;
        if entry.unit_price_minor > MAX_AMOUNT_MINOR {
            return Err(DomainError::InvalidPosPayload);
        }
        let has_dup = entries
            .iter()
            .skip(idx.saturating_add(1))
            .any(|other| other.item_id == entry.item_id && other.uom_code == entry.uom_code);
        if has_dup {
            return Err(DomainError::InvalidPosPayload);
        }
    }
    Ok(())
}

fn validate_customer_binding(spec: &PriceBookUpsertSpec) -> Result<(), DomainError> {
    let is_contract = spec.price_book_code == PriceBookCode::Contract;
    if is_contract != spec.customer_id.is_some() {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn validate_price_book_spec(spec: &PriceBookUpsertSpec) -> Result<(), DomainError> {
    validate_customer_binding(spec)?;
    validate_entries(&spec.entries)
}

fn encode_entry(entry: &PriceBookEntrySpec) -> Vec<(&'static str, CborValue<'_>)> {
    vec![
        (KEY_ITEM_ID, CborValue::Bytes(&entry.item_id)),
        (
            KEY_UNIT_PRICE_MINOR,
            CborValue::Uint(entry.unit_price_minor),
        ),
        (KEY_UOM_CODE, CborValue::Text(&entry.uom_code)),
    ]
}

fn build_inventory_fields(spec: &PriceBookUpsertSpec) -> Vec<(&str, CborValue<'_>)> {
    let rows = spec.entries.iter().map(encode_entry).collect();
    let mut fields: Vec<(&str, CborValue<'_>)> = vec![
        (KEY_ENTRIES, CborValue::MapList(rows)),
        (KEY_IS_ACTIVE, CborValue::Uint(u64::from(spec.is_active))),
        (
            KEY_PRICE_BOOK_CODE,
            CborValue::Text(spec.price_book_code.as_str()),
        ),
        (KEY_PRICE_BOOK_ID, CborValue::Bytes(&spec.price_book_id)),
    ];
    if let Some(loc_id) = &spec.location_id {
        fields.push((KEY_LOCATION_ID, CborValue::Bytes(loc_id.as_bytes())));
    }
    if let Some(cust_id) = &spec.customer_id {
        fields.push((KEY_CUSTOMER_ID, CborValue::Bytes(cust_id)));
    }
    fields
}

/// Encodes a deterministic CBOR payload for `"price_book_upsert"`.
pub fn encode_price_book_upsert_payload(
    spec: &PriceBookUpsertSpec,
) -> Result<Vec<u8>, DomainError> {
    validate_price_book_spec(spec)?;
    let fields = build_inventory_fields(spec);
    encode_inventory_payload(
        EVENT_TYPE_PRICE_BOOK_UPSERT,
        &spec.actor_id,
        CborValue::Map(fields),
        None,
    )
}

fn parse_entry(entry_map: MapView<'_, '_>) -> Result<PriceBookEntrySpec, DomainError> {
    require_closed_keys(entry_map, &ALLOWED_ENTRY_KEYS)?;
    let item_id = read_bytes16(entry_map, KEY_ITEM_ID)?;
    let uom_code = read_text(entry_map, KEY_UOM_CODE, MAX_UOM_CODE_BYTES)?.to_owned();
    let unit_price_minor = read_u63(entry_map, KEY_UNIT_PRICE_MINOR)?;
    Ok(PriceBookEntrySpec {
        item_id,
        uom_code,
        unit_price_minor,
    })
}

fn parse_entries(map: MapView<'_, '_>) -> Result<Vec<PriceBookEntrySpec>, DomainError> {
    let raw_rows = read_rows(map, KEY_ENTRIES, 1, MAX_PRICE_BOOK_ENTRIES)?;
    let mut entries = Vec::with_capacity(raw_rows.len());
    for row in raw_rows {
        entries.push(parse_entry(row.as_slice())?);
    }
    Ok(entries)
}

/// Decodes and validates a `"price_book_upsert"` CBOR payload.
pub fn parse_price_book_upsert_payload(
    payload_bytes: &[u8],
) -> Result<PriceBookUpsertSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ext(&root, EVENT_TYPE_PRICE_BOOK_UPSERT, false)?;
    require_closed_keys(view.inventory, &ALLOWED_INVENTORY_KEYS)?;

    let price_book_code = PriceBookCode::parse(read_choice(
        view.inventory,
        KEY_PRICE_BOOK_CODE,
        &ALLOWED_PRICE_BOOK_CODES,
    )?)?;
    let spec = PriceBookUpsertSpec {
        actor_id: view.actor_id,
        price_book_id: read_bytes16(view.inventory, KEY_PRICE_BOOK_ID)?,
        price_book_code,
        location_id: read_opt_bytes16(view.inventory, KEY_LOCATION_ID)?.map(LocationId::from_bytes),
        customer_id: read_opt_bytes16(view.inventory, KEY_CUSTOMER_ID)?,
        is_active: read_flag(view.inventory, KEY_IS_ACTIVE)?,
        entries: parse_entries(view.inventory)?,
    };
    validate_price_book_spec(&spec)?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};

    const ACTOR: [u8; UUID_LEN] = [0x12; UUID_LEN];
    const PB_GOFOOD: [u8; UUID_LEN] = [0x21; UUID_LEN];
    const PB_CONTRACT: [u8; UUID_LEN] = [0x22; UUID_LEN];
    const LOC_MDO: [u8; UUID_LEN] = [0x31; UUID_LEN];
    const CUST_WARUNG_A: [u8; UUID_LEN] = [0x41; UUID_LEN];
    const ITEM_BERAS: [u8; UUID_LEN] = [0x51; UUID_LEN];

    fn sample_gofood_book() -> PriceBookUpsertSpec {
        PriceBookUpsertSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            price_book_id: PB_GOFOOD,
            price_book_code: PriceBookCode::GoFood,
            location_id: Some(LocationId::from_bytes(LOC_MDO)),
            customer_id: None,
            is_active: true,
            entries: vec![
                PriceBookEntrySpec {
                    item_id: ITEM_BERAS,
                    uom_code: "KG".to_owned(),
                    unit_price_minor: 16_500,
                },
                PriceBookEntrySpec {
                    item_id: ITEM_BERAS,
                    uom_code: "KARUNG".to_owned(),
                    unit_price_minor: 390_000,
                },
            ],
        }
    }

    #[test]
    fn roundtrip_channel_and_customer_contract_books() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_price_book_upsert_type(&mut registry)?;
        assert!(!registry.requires_step_up(EVENT_TYPE_PRICE_BOOK_UPSERT));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_PRICE_BOOK_UPSERT),
            TimePolicy::StrictLww
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_PRICE_BOOK_UPSERT),
            JournalPolicy::Forbidden
        );

        let gofood = sample_gofood_book();
        let encoded_gf = encode_price_book_upsert_payload(&gofood)?;
        assert_eq!(parse_price_book_upsert_payload(&encoded_gf)?, gofood);

        let contract = PriceBookUpsertSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            price_book_id: PB_CONTRACT,
            price_book_code: PriceBookCode::Contract,
            location_id: None,
            customer_id: Some(CUST_WARUNG_A),
            is_active: true,
            entries: vec![PriceBookEntrySpec {
                item_id: ITEM_BERAS,
                uom_code: "KARUNG".to_owned(),
                unit_price_minor: 365_000,
            }],
        };
        let encoded_ct = encode_price_book_upsert_payload(&contract)?;
        assert_eq!(parse_price_book_upsert_payload(&encoded_ct)?, contract);
        Ok(())
    }

    #[test]
    fn rejects_contract_customer_mismatch_and_duplicate_entries() {
        let mut contract_without_customer = sample_gofood_book();
        contract_without_customer.price_book_code = PriceBookCode::Contract;
        contract_without_customer.customer_id = None;
        assert_eq!(
            encode_price_book_upsert_payload(&contract_without_customer),
            Err(DomainError::InvalidPosPayload)
        );

        let mut channel_with_customer = sample_gofood_book();
        channel_with_customer.customer_id = Some(CUST_WARUNG_A);
        assert_eq!(
            encode_price_book_upsert_payload(&channel_with_customer),
            Err(DomainError::InvalidPosPayload)
        );

        let mut dup_item_uom = sample_gofood_book();
        if let Some(second) = dup_item_uom.entries.get_mut(1) {
            second.uom_code = "KG".to_owned();
        }
        assert_eq!(
            encode_price_book_upsert_payload(&dup_item_uom),
            Err(DomainError::InvalidPosPayload)
        );

        let mut empty_entries = sample_gofood_book();
        empty_entries.entries.clear();
        assert_eq!(
            encode_price_book_upsert_payload(&empty_entries),
            Err(DomainError::InvalidPosPayload)
        );
    }

    #[test]
    fn rejects_unexpected_step_up_and_pii_extra_keys() -> Result<(), DomainError> {
        let valid_bytes = encode_price_book_upsert_payload(&sample_gofood_book())?;
        let root = decode_deterministic(&valid_bytes)?;
        let view = open_ext(&root, EVENT_TYPE_PRICE_BOOK_UPSERT, false)?;

        let mut inv_with_pii: Vec<(&str, CborValue<'_>)> = view.inventory.to_vec();
        inv_with_pii.push(("customer_name_pii", CborValue::Text("Budi Santoso")));
        let pii_bytes = encode_inventory_payload(
            EVENT_TYPE_PRICE_BOOK_UPSERT,
            &ActorId::from_bytes(ACTOR),
            CborValue::Map(inv_with_pii),
            None,
        )?;
        assert_eq!(
            parse_price_book_upsert_payload(&pii_bytes),
            Err(DomainError::InvalidPosPayload)
        );

        let step_up = StepUpEvidence {
            reason_code: StepUpReasonCode::CustomerPolicy,
            threshold_value: 0,
            observed_value: 1,
        };
        let with_step_up = encode_inventory_payload(
            EVENT_TYPE_PRICE_BOOK_UPSERT,
            &ActorId::from_bytes(ACTOR),
            CborValue::Map(view.inventory.to_vec()),
            Some(to_step_up_cbor(&step_up)?),
        )?;
        assert_eq!(
            parse_price_book_upsert_payload(&with_step_up),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }
}
