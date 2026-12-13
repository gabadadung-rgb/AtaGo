//! Customer container loan return contract (`container_loan_return`,
//! RFC 12B-0 v5, chapters 6, 9, and 10.7; Fase 12B-3, irisan 3H-alpha; ADR-0167 D3).

use crate::ar_credit_common::{read_opt_text_or_empty, validate_optional_note};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::container_common::{
    checked_positive_u63, checked_sum_u63, encode_container_payload, open_container_ext,
    validate_unique_non_nil_items, KEY_CONTAINERS, KEY_CONTAINER_ITEM_ID, KEY_CUSTOMER_ID,
    KEY_EMPTY_RETURNED_QTY_SCALED, KEY_LOCATION_ID, KEY_NOTE, MAX_CONTAINER_NOTE_BYTES,
};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_rows, read_u63, require_closed_keys, MapView};
use crate::ids::{ActorId, ItemId};
use crate::sale_container::{MAX_CONTAINER_ROWS, MIN_CONTAINER_ROWS};
use crate::shift_cash_common::validate_non_nil_id;
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_CONTAINER_LOAN_RETURN: &str = "container_loan_return";

pub const KEY_RETURN_ID: &str = "return_id";

const ALLOWED_KEYS: [&str; 5] = [
    KEY_CONTAINERS,
    KEY_CUSTOMER_ID,
    KEY_LOCATION_ID,
    KEY_NOTE,
    KEY_RETURN_ID,
];

const ALLOWED_ROW_KEYS: [&str; 2] = [KEY_CONTAINER_ITEM_ID, KEY_EMPTY_RETURNED_QTY_SCALED];

/// One returned container line inside `container_loan_return`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerLoanReturnRow {
    pub container_item_id: ItemId,
    pub empty_returned_qty_scaled: u64,
}

/// Domain payload of `container_loan_return`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerLoanReturn {
    pub return_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub customer_id: [u8; UUID_LEN],
    pub note: String,
    pub rows: Vec<ContainerLoanReturnRow>,
}

/// Registers `container_loan_return` (`OfflinePos`, `Forbidden` journal, `NotRequired` step-up).
pub fn register_container_loan_return_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_CONTAINER_LOAN_RETURN,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Forbidden,
    )
}

/// Validates domain invariants of `container_loan_return`.
pub fn validate_container_loan_return(spec: &ContainerLoanReturn) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.return_id)?;
    validate_non_nil_id(&spec.location_id)?;
    validate_non_nil_id(&spec.customer_id)?;
    validate_optional_note(&spec.note)?;
    let item_ids: Vec<ItemId> = spec.rows.iter().map(|r| r.container_item_id).collect();
    validate_unique_non_nil_items(&item_ids)?;
    for row in &spec.rows {
        checked_positive_u63(row.empty_returned_qty_scaled)?;
    }
    checked_sum_u63(spec.rows.iter().map(|r| r.empty_returned_qty_scaled))?;
    Ok(())
}

/// Encodes a deterministic CBOR payload for `container_loan_return`.
pub fn encode_container_loan_return(
    actor_id: [u8; UUID_LEN],
    spec: &ContainerLoanReturn,
) -> Result<Vec<u8>, DomainError> {
    validate_container_loan_return(spec)?;
    let rows: Vec<Vec<(&'static str, CborValue<'_>)>> = spec
        .rows
        .iter()
        .map(|row| {
            vec![
                (
                    KEY_CONTAINER_ITEM_ID,
                    CborValue::Bytes(row.container_item_id.as_bytes()),
                ),
                (
                    KEY_EMPTY_RETURNED_QTY_SCALED,
                    CborValue::Uint(row.empty_returned_qty_scaled),
                ),
            ]
        })
        .collect();
    let container = CborValue::Map(vec![
        (KEY_CONTAINERS, CborValue::MapList(rows)),
        (KEY_CUSTOMER_ID, CborValue::Bytes(&spec.customer_id)),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (KEY_NOTE, CborValue::Text(&spec.note)),
        (KEY_RETURN_ID, CborValue::Bytes(&spec.return_id)),
    ]);
    encode_container_payload(
        EVENT_TYPE_CONTAINER_LOAN_RETURN,
        &ActorId::from_bytes(actor_id),
        container,
        None,
        None,
    )
}

fn parse_row(row: MapView<'_, '_>) -> Result<ContainerLoanReturnRow, DomainError> {
    require_closed_keys(row, &ALLOWED_ROW_KEYS)?;
    Ok(ContainerLoanReturnRow {
        container_item_id: ItemId::from_bytes(read_bytes16(row, KEY_CONTAINER_ITEM_ID)?),
        empty_returned_qty_scaled: read_u63(row, KEY_EMPTY_RETURNED_QTY_SCALED)?,
    })
}

/// Decodes and validates a deterministic CBOR `container_loan_return` payload.
pub fn parse_container_loan_return(
    payload_bytes: &[u8],
) -> Result<ContainerLoanReturn, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_container_ext(&root, EVENT_TYPE_CONTAINER_LOAN_RETURN, false, false)?;
    require_closed_keys(view.container, &ALLOWED_KEYS)?;
    let raw_rows = read_rows(
        view.container,
        KEY_CONTAINERS,
        MIN_CONTAINER_ROWS,
        MAX_CONTAINER_ROWS,
    )?;
    let mut rows = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        rows.push(parse_row(raw.as_slice())?);
    }
    let spec = ContainerLoanReturn {
        return_id: read_bytes16(view.container, KEY_RETURN_ID)?,
        location_id: read_bytes16(view.container, KEY_LOCATION_ID)?,
        customer_id: read_bytes16(view.container, KEY_CUSTOMER_ID)?,
        note: read_opt_text_or_empty(view.container, KEY_NOTE, MAX_CONTAINER_NOTE_BYTES)?
            .to_owned(),
        rows,
    };
    validate_container_loan_return(&spec)?;
    Ok(spec)
}
