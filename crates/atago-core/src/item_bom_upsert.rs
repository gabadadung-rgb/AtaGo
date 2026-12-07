//! Item bill-of-materials master contract (`item_bom_upsert`, RFC 12B-0 v5, chapters 9 and 10.3).
//!
//! `StrictLww`, `JournalPolicy::Forbidden`, `StepUpPolicy::NotRequired`. One record per parent
//! item, tenant-wide (the payload carries no `location_id`). Stock deduction at sale time is
//! out of scope (`SPEC-12B1B-002`); nested BOMs are not supported (`SPEC-12B1B-003`).

use std::collections::BTreeSet;

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    encode_inventory_payload, open_ext, read_bytes16, read_rows, read_u63, require_closed_keys,
    MapView,
};
use crate::ids::ActorId;
use crate::stock_movement_common::MAX_BASE_QTY_SCALED;
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Event type name of this module.
pub const EVENT_TYPE_ITEM_BOM_UPSERT: &str = "item_bom_upsert";

pub const KEY_PARENT_ITEM_ID: &str = "parent_item_id";
pub const KEY_COMPONENTS: &str = "components";
pub const KEY_COMPONENT_ITEM_ID: &str = "component_item_id";
pub const KEY_COMPONENT_BASE_QTY_SCALED: &str = "component_base_qty_scaled";

/// Upper bound of components in one BOM (`SPEC-12B1B-007`, provisional).
pub const MAX_BOM_COMPONENTS: usize = 64;

/// All-zero identifier: never a real item (also means "tenant-wide" elsewhere, E-049).
const NIL_ITEM_ID: [u8; UUID_LEN] = [0; UUID_LEN];

const ALLOWED_BOM_KEYS: [&str; 2] = [KEY_PARENT_ITEM_ID, KEY_COMPONENTS];
const ALLOWED_COMPONENT_KEYS: [&str; 2] = [KEY_COMPONENT_ITEM_ID, KEY_COMPONENT_BASE_QTY_SCALED];

/// One component line of a BOM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BomComponent {
    pub component_item_id: [u8; UUID_LEN],
    pub component_base_qty_scaled: u64,
}

/// Decoded and validated shape of an `item_bom_upsert` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemBomUpsertSpec {
    pub actor_id: ActorId,
    pub parent_item_id: [u8; UUID_LEN],
    pub components: Vec<BomComponent>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn validate_component(
    parent_item_id: &[u8; UUID_LEN],
    component: &BomComponent,
) -> Result<(), DomainError> {
    let qty_ok = (1..=MAX_BASE_QTY_SCALED).contains(&component.component_base_qty_scaled);
    let not_self = component.component_item_id != *parent_item_id;
    let not_nil = component.component_item_id != NIL_ITEM_ID;
    if qty_ok && not_self && not_nil {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Validates domain rules for `item_bom_upsert`: 1..=`MAX_BOM_COMPONENTS` components, quantity
/// in `1..=MAX_BASE_QTY_SCALED`, no component equal to the parent, no repeated component,
/// and no all-zero (nil) item id for the parent or any component (`SPEC-12B1B-009`).
pub fn validate_item_bom_upsert(spec: &ItemBomUpsertSpec) -> Result<(), DomainError> {
    let size_ok = (1..=MAX_BOM_COMPONENTS).contains(&spec.components.len());
    if spec.parent_item_id == NIL_ITEM_ID || !size_ok {
        return Err(invalid());
    }
    spec.components
        .iter()
        .try_for_each(|component| validate_component(&spec.parent_item_id, component))?;
    let mut seen = BTreeSet::new();
    let all_distinct = spec
        .components
        .iter()
        .all(|component| seen.insert(component.component_item_id));
    if all_distinct {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Registers `item_bom_upsert` (`StrictLww`, `JournalPolicy::Forbidden`, no step-up).
pub fn register_item_bom_upsert_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_ITEM_BOM_UPSERT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )
}

fn encode_component(component: &BomComponent) -> Vec<(&'static str, CborValue<'_>)> {
    vec![
        (
            KEY_COMPONENT_BASE_QTY_SCALED,
            CborValue::Uint(component.component_base_qty_scaled),
        ),
        (
            KEY_COMPONENT_ITEM_ID,
            CborValue::Bytes(&component.component_item_id),
        ),
    ]
}

fn build_bom_fields(spec: &ItemBomUpsertSpec) -> Vec<(&'static str, CborValue<'_>)> {
    let rows = spec.components.iter().map(encode_component).collect();
    vec![
        (KEY_COMPONENTS, CborValue::MapList(rows)),
        (KEY_PARENT_ITEM_ID, CborValue::Bytes(&spec.parent_item_id)),
    ]
}

/// Encodes a deterministic CBOR payload after validating `spec`.
pub fn encode_item_bom_upsert(spec: &ItemBomUpsertSpec) -> Result<Vec<u8>, DomainError> {
    validate_item_bom_upsert(spec)?;
    encode_inventory_payload(
        EVENT_TYPE_ITEM_BOM_UPSERT,
        &spec.actor_id,
        CborValue::Map(build_bom_fields(spec)),
        None,
    )
}

fn parse_component(row: MapView<'_, '_>) -> Result<BomComponent, DomainError> {
    require_closed_keys(row, &ALLOWED_COMPONENT_KEYS)?;
    Ok(BomComponent {
        component_item_id: read_bytes16(row, KEY_COMPONENT_ITEM_ID)?,
        component_base_qty_scaled: read_u63(row, KEY_COMPONENT_BASE_QTY_SCALED)?,
    })
}

/// Decodes and validates an `item_bom_upsert` CBOR payload.
pub fn parse_item_bom_upsert(payload_bytes: &[u8]) -> Result<ItemBomUpsertSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ext(&root, EVENT_TYPE_ITEM_BOM_UPSERT, false)?;
    require_closed_keys(view.inventory, &ALLOWED_BOM_KEYS)?;
    let raw_rows = read_rows(view.inventory, KEY_COMPONENTS, 1, MAX_BOM_COMPONENTS)?;
    let components = raw_rows
        .iter()
        .map(|row| parse_component(row.as_slice()))
        .collect::<Result<Vec<_>, _>>()?;
    let spec = ItemBomUpsertSpec {
        actor_id: view.actor_id,
        parent_item_id: read_bytes16(view.inventory, KEY_PARENT_ITEM_ID)?,
        components,
    };
    validate_item_bom_upsert(&spec)?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};

    const PARENT: u8 = 1;

    fn id(n: u8) -> [u8; UUID_LEN] {
        [n; UUID_LEN]
    }

    fn actor() -> ActorId {
        ActorId::from_bytes(id(9))
    }

    fn comp(item: u8, qty: u64) -> BomComponent {
        BomComponent {
            component_item_id: id(item),
            component_base_qty_scaled: qty,
        }
    }

    fn spec_with(components: Vec<BomComponent>) -> ItemBomUpsertSpec {
        ItemBomUpsertSpec {
            actor_id: actor(),
            parent_item_id: id(PARENT),
            components,
        }
    }

    fn good_spec() -> ItemBomUpsertSpec {
        spec_with(vec![comp(10, 10_000), comp(11, 5_000)])
    }

    fn many(count: usize) -> Vec<BomComponent> {
        let count = u8::try_from(count).unwrap_or(u8::MAX);
        (0..count)
            .map(|i| comp(i.saturating_add(10), 10_000))
            .collect()
    }

    fn raw_payload(
        event_type: &str,
        fields: Vec<(&'static str, CborValue<'_>)>,
    ) -> Result<Vec<u8>, DomainError> {
        encode_inventory_payload(event_type, &actor(), CborValue::Map(fields), None)
    }

    fn good_row<'a>(item: &'a [u8; UUID_LEN]) -> Vec<(&'static str, CborValue<'a>)> {
        vec![
            (KEY_COMPONENT_BASE_QTY_SCALED, CborValue::Uint(10_000)),
            (KEY_COMPONENT_ITEM_ID, CborValue::Bytes(item)),
        ]
    }

    #[test]
    fn round_trip_keeps_every_field() -> Result<(), DomainError> {
        let spec = good_spec();
        let bytes = encode_item_bom_upsert(&spec)?;
        assert_eq!(parse_item_bom_upsert(&bytes)?, spec);
        Ok(())
    }

    #[test]
    fn same_spec_always_gives_identical_bytes() -> Result<(), DomainError> {
        let first = encode_item_bom_upsert(&good_spec())?;
        let second = encode_item_bom_upsert(&good_spec())?;
        assert_eq!(first, second);
        Ok(())
    }

    #[test]
    fn empty_component_list_is_rejected() {
        assert!(validate_item_bom_upsert(&spec_with(vec![])).is_err());
    }

    #[test]
    fn exactly_max_components_is_accepted_and_one_more_is_rejected() {
        assert!(validate_item_bom_upsert(&spec_with(many(MAX_BOM_COMPONENTS))).is_ok());
        assert!(validate_item_bom_upsert(&spec_with(many(MAX_BOM_COMPONENTS + 1))).is_err());
    }

    #[test]
    fn zero_quantity_is_rejected() {
        assert!(validate_item_bom_upsert(&spec_with(vec![comp(10, 0)])).is_err());
    }

    #[test]
    fn quantity_above_the_stock_limit_is_rejected_and_the_limit_itself_is_accepted() {
        let over = MAX_BASE_QTY_SCALED.saturating_add(1);
        assert!(validate_item_bom_upsert(&spec_with(vec![comp(10, over)])).is_err());
        assert!(validate_item_bom_upsert(&spec_with(vec![comp(10, MAX_BASE_QTY_SCALED)])).is_ok());
    }

    #[test]
    fn repeated_component_is_rejected() {
        let spec = spec_with(vec![comp(10, 10_000), comp(11, 1), comp(10, 2)]);
        assert!(validate_item_bom_upsert(&spec).is_err());
    }

    #[test]
    fn parent_inside_its_own_components_is_rejected() {
        let spec = spec_with(vec![comp(10, 10_000), comp(PARENT, 1)]);
        assert!(validate_item_bom_upsert(&spec).is_err());
    }

    #[test]
    fn nil_parent_item_id_is_rejected() {
        let spec = ItemBomUpsertSpec {
            actor_id: actor(),
            parent_item_id: id(0),
            components: vec![comp(10, 10_000)],
        };
        assert!(validate_item_bom_upsert(&spec).is_err());
    }

    #[test]
    fn nil_component_item_id_is_rejected() {
        let spec = spec_with(vec![comp(10, 10_000), comp(0, 1)]);
        assert!(validate_item_bom_upsert(&spec).is_err());
    }

    #[test]
    fn nil_ids_in_a_raw_payload_are_rejected_by_the_parser() -> Result<(), DomainError> {
        let item = id(10);
        let nil = id(0);
        let parent = id(PARENT);
        let nil_parent = raw_payload(
            EVENT_TYPE_ITEM_BOM_UPSERT,
            vec![
                (KEY_COMPONENTS, CborValue::MapList(vec![good_row(&item)])),
                (KEY_PARENT_ITEM_ID, CborValue::Bytes(&nil)),
            ],
        )?;
        let nil_component = raw_payload(
            EVENT_TYPE_ITEM_BOM_UPSERT,
            vec![
                (KEY_COMPONENTS, CborValue::MapList(vec![good_row(&nil)])),
                (KEY_PARENT_ITEM_ID, CborValue::Bytes(&parent)),
            ],
        )?;
        assert!(parse_item_bom_upsert(&nil_parent).is_err());
        assert!(parse_item_bom_upsert(&nil_component).is_err());
        Ok(())
    }

    #[test]
    fn empty_and_garbage_payloads_are_rejected() {
        assert!(parse_item_bom_upsert(&[]).is_err());
        assert!(parse_item_bom_upsert(&[0xFF; 64]).is_err());
        assert!(parse_item_bom_upsert(b"item_bom_upsert").is_err());
    }

    #[test]
    fn every_truncated_payload_is_rejected() -> Result<(), DomainError> {
        let bytes = encode_item_bom_upsert(&good_spec())?;
        for cut in 0..bytes.len() {
            let prefix = bytes.get(..cut).ok_or_else(invalid)?;
            assert!(parse_item_bom_upsert(prefix).is_err(), "cut at {cut}");
        }
        Ok(())
    }

    #[test]
    fn trailing_junk_after_a_valid_payload_is_rejected() -> Result<(), DomainError> {
        let mut bytes = encode_item_bom_upsert(&good_spec())?;
        bytes.extend_from_slice(&[0x00, 0x01]);
        assert!(parse_item_bom_upsert(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn a_flipped_byte_never_crashes_and_never_yields_an_invalid_spec() -> Result<(), DomainError> {
        let bytes = encode_item_bom_upsert(&good_spec())?;
        for index in 0..bytes.len() {
            let mut damaged = bytes.clone();
            if let Some(byte) = damaged.get_mut(index) {
                *byte ^= 0xFF;
            }
            if let Ok(spec) = parse_item_bom_upsert(&damaged) {
                assert!(validate_item_bom_upsert(&spec).is_ok(), "flip at {index}");
            }
        }
        Ok(())
    }

    #[test]
    fn payload_of_another_event_type_is_rejected() -> Result<(), DomainError> {
        let item = id(10);
        let parent = id(PARENT);
        let bytes = raw_payload(
            "stock_assembly",
            vec![
                (KEY_COMPONENTS, CborValue::MapList(vec![good_row(&item)])),
                (KEY_PARENT_ITEM_ID, CborValue::Bytes(&parent)),
            ],
        )?;
        assert!(parse_item_bom_upsert(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn extra_key_in_the_document_is_rejected() -> Result<(), DomainError> {
        let item = id(10);
        let parent = id(PARENT);
        let bytes = raw_payload(
            EVENT_TYPE_ITEM_BOM_UPSERT,
            vec![
                (KEY_COMPONENTS, CborValue::MapList(vec![good_row(&item)])),
                (KEY_PARENT_ITEM_ID, CborValue::Bytes(&parent)),
                ("zzz_extra", CborValue::Uint(1)),
            ],
        )?;
        assert!(parse_item_bom_upsert(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn extra_key_inside_a_component_row_is_rejected() -> Result<(), DomainError> {
        let item = id(10);
        let parent = id(PARENT);
        let mut row = good_row(&item);
        row.push(("zzz_extra", CborValue::Uint(1)));
        let bytes = raw_payload(
            EVENT_TYPE_ITEM_BOM_UPSERT,
            vec![
                (KEY_COMPONENTS, CborValue::MapList(vec![row])),
                (KEY_PARENT_ITEM_ID, CborValue::Bytes(&parent)),
            ],
        )?;
        assert!(parse_item_bom_upsert(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn missing_parent_key_is_rejected() -> Result<(), DomainError> {
        let item = id(10);
        let bytes = raw_payload(
            EVENT_TYPE_ITEM_BOM_UPSERT,
            vec![(KEY_COMPONENTS, CborValue::MapList(vec![good_row(&item)]))],
        )?;
        assert!(parse_item_bom_upsert(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn quantity_sent_as_text_instead_of_number_is_rejected() -> Result<(), DomainError> {
        let item = id(10);
        let parent = id(PARENT);
        let row = vec![
            (KEY_COMPONENT_BASE_QTY_SCALED, CborValue::Text("10000")),
            (KEY_COMPONENT_ITEM_ID, CborValue::Bytes(&item)),
        ];
        let bytes = raw_payload(
            EVENT_TYPE_ITEM_BOM_UPSERT,
            vec![
                (KEY_COMPONENTS, CborValue::MapList(vec![row])),
                (KEY_PARENT_ITEM_ID, CborValue::Bytes(&parent)),
            ],
        )?;
        assert!(parse_item_bom_upsert(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn item_id_with_wrong_length_is_rejected() -> Result<(), DomainError> {
        let parent = id(PARENT);
        let short = [7u8; 15];
        let row = vec![
            (KEY_COMPONENT_BASE_QTY_SCALED, CborValue::Uint(10_000)),
            (KEY_COMPONENT_ITEM_ID, CborValue::Bytes(&short)),
        ];
        let bytes = raw_payload(
            EVENT_TYPE_ITEM_BOM_UPSERT,
            vec![
                (KEY_COMPONENTS, CborValue::MapList(vec![row])),
                (KEY_PARENT_ITEM_ID, CborValue::Bytes(&parent)),
            ],
        )?;
        assert!(parse_item_bom_upsert(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn step_up_evidence_is_not_allowed_on_a_bom() -> Result<(), DomainError> {
        let item = id(10);
        let parent = id(PARENT);
        let evidence = StepUpEvidence {
            reason_code: StepUpReasonCode::StockTransfer,
            threshold_value: 1,
            observed_value: 1,
        };
        let step_up = to_step_up_cbor(&evidence)?;
        let bytes = encode_inventory_payload(
            EVENT_TYPE_ITEM_BOM_UPSERT,
            &actor(),
            CborValue::Map(vec![
                (KEY_COMPONENTS, CborValue::MapList(vec![good_row(&item)])),
                (KEY_PARENT_ITEM_ID, CborValue::Bytes(&parent)),
            ]),
            Some(step_up),
        )?;
        assert!(parse_item_bom_upsert(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn registers_with_lww_no_journal_and_no_step_up() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_item_bom_upsert_type(&mut registry)?;
        assert!(!registry.requires_step_up(EVENT_TYPE_ITEM_BOM_UPSERT));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_ITEM_BOM_UPSERT),
            TimePolicy::StrictLww
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_ITEM_BOM_UPSERT),
            JournalPolicy::Forbidden
        );
        Ok(())
    }
}
