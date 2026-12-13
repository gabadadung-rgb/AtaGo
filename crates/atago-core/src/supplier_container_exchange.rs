//! Supplier container exchange contract (`supplier_container_exchange`,
//! RFC 12B-0 v5, chapters 6, 9, and 10.7; Fase 12B-3, irisan 3H-alpha; ADR-0167 D3, D4).

use crate::ar_credit_common::{
    read_opt_text_or_empty, validate_optional_note, validate_optional_text_bounded, validate_u63,
};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::container_common::{
    checked_positive_u63, checked_sum_u63, encode_container_payload, open_container_ext,
    validate_distinct_entry_id_list, validate_unique_non_nil_items, KEY_CONTAINERS,
    KEY_CONTAINER_ITEM_ID, KEY_LOCATION_ID, KEY_NOTE, KEY_SUPPLIER_ID, KEY_SUPPLIER_REF,
    MAX_CONTAINER_NOTE_BYTES, MAX_SUPPLIER_REF_BYTES,
};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_rows, read_u63, require_closed_keys, MapView};
use crate::ids::{ActorId, ItemId};
use crate::journal_rows::{JournalRow, JournalSide};
use crate::sale_container::{MAX_CONTAINER_ROWS, MIN_CONTAINER_ROWS};
use crate::sale_journal_match::ACCOUNT_CASH_DRAWER;
use crate::shift_cash_common::validate_non_nil_id;
use crate::stock_journal_match::{
    validate_journal_matches, JournalTemplate, ACCOUNT_AP_SUPPLIER, ACCOUNT_CASH_VAULT,
};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE: &str = "supplier_container_exchange";

pub const KEY_EXCHANGE_ID: &str = "exchange_id";
pub const KEY_SENT_EMPTY_QTY_SCALED: &str = "sent_empty_qty_scaled";
pub const KEY_RECEIVED_FULL_QTY_SCALED: &str = "received_full_qty_scaled";
pub const KEY_LINE_COST_MINOR: &str = "line_cost_minor";

const ALLOWED_KEYS: [&str; 6] = [
    KEY_CONTAINERS,
    KEY_EXCHANGE_ID,
    KEY_LOCATION_ID,
    KEY_NOTE,
    KEY_SUPPLIER_ID,
    KEY_SUPPLIER_REF,
];

const ALLOWED_ROW_KEYS: [&str; 4] = [
    KEY_CONTAINER_ITEM_ID,
    KEY_LINE_COST_MINOR,
    KEY_RECEIVED_FULL_QTY_SCALED,
    KEY_SENT_EMPTY_QTY_SCALED,
];

/// Journal template for `supplier_container_exchange`:
/// 1 DEBIT `INVENTORY` == total cost, matched by CREDIT `CASH_DRAWER`, `CASH_VAULT`, and/or `AP_SUPPLIER`.
pub const SUPPLIER_CONTAINER_EXCHANGE_TEMPLATE: JournalTemplate = JournalTemplate {
    inventory_side: JournalSide::Debit,
    counter_accounts: &[ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT, ACCOUNT_AP_SUPPLIER],
};

/// One container exchange line inside `supplier_container_exchange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplierContainerExchangeRow {
    pub container_item_id: ItemId,
    pub sent_empty_qty_scaled: u64,
    pub received_full_qty_scaled: u64,
    pub line_cost_minor: u64,
}

/// Domain payload of `supplier_container_exchange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplierContainerExchange {
    pub exchange_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub supplier_id: [u8; UUID_LEN],
    pub supplier_ref: String,
    pub note: String,
    pub rows: Vec<SupplierContainerExchangeRow>,
}

impl SupplierContainerExchange {
    /// Computes the checked sum of `line_cost_minor` across all rows (strictly positive, `<= i64::MAX`).
    pub fn total_cost_minor(&self) -> Result<u64, DomainError> {
        for row in &self.rows {
            checked_positive_u63(row.line_cost_minor)?;
        }
        let total = checked_sum_u63(self.rows.iter().map(|r| r.line_cost_minor))?;
        checked_positive_u63(total)?;
        Ok(total)
    }
}

/// Registers `supplier_container_exchange` (`OfflinePos`, `Required` journal, `NotRequired` step-up).
pub fn register_supplier_container_exchange_type(
    registry: &mut TypeRegistry,
) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Validates domain invariants of `supplier_container_exchange`.
pub fn validate_supplier_container_exchange(
    spec: &SupplierContainerExchange,
) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.exchange_id)?;
    validate_non_nil_id(&spec.location_id)?;
    validate_non_nil_id(&spec.supplier_id)?;
    validate_optional_text_bounded(&spec.supplier_ref, MAX_SUPPLIER_REF_BYTES)?;
    validate_optional_note(&spec.note)?;
    let item_ids: Vec<ItemId> = spec.rows.iter().map(|r| r.container_item_id).collect();
    validate_unique_non_nil_items(&item_ids)?;
    for row in &spec.rows {
        validate_u63(row.sent_empty_qty_scaled)?;
        checked_positive_u63(row.received_full_qty_scaled)?;
    }
    checked_sum_u63(spec.rows.iter().map(|r| r.sent_empty_qty_scaled))?;
    checked_sum_u63(spec.rows.iter().map(|r| r.received_full_qty_scaled))?;
    spec.total_cost_minor()?;
    Ok(())
}

fn encode_exchange_rows(
    rows: &[SupplierContainerExchangeRow],
) -> Vec<Vec<(&'static str, CborValue<'_>)>> {
    rows.iter()
        .map(|row| {
            vec![
                (
                    KEY_CONTAINER_ITEM_ID,
                    CborValue::Bytes(row.container_item_id.as_bytes()),
                ),
                (KEY_LINE_COST_MINOR, CborValue::Uint(row.line_cost_minor)),
                (
                    KEY_RECEIVED_FULL_QTY_SCALED,
                    CborValue::Uint(row.received_full_qty_scaled),
                ),
                (
                    KEY_SENT_EMPTY_QTY_SCALED,
                    CborValue::Uint(row.sent_empty_qty_scaled),
                ),
            ]
        })
        .collect()
}

/// Encodes a deterministic CBOR payload with validated journal rows for `supplier_container_exchange`.
pub fn encode_supplier_container_exchange(
    actor_id: [u8; UUID_LEN],
    spec: &SupplierContainerExchange,
    entries: &[JournalRow],
) -> Result<Vec<u8>, DomainError> {
    validate_supplier_container_exchange(spec)?;
    let total = spec.total_cost_minor()?;
    validate_distinct_entry_id_list(entries)?;
    validate_journal_matches(&SUPPLIER_CONTAINER_EXCHANGE_TEMPLATE, total, entries)?;
    let container = CborValue::Map(vec![
        (
            KEY_CONTAINERS,
            CborValue::MapList(encode_exchange_rows(&spec.rows)),
        ),
        (KEY_EXCHANGE_ID, CborValue::Bytes(&spec.exchange_id)),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (KEY_NOTE, CborValue::Text(&spec.note)),
        (KEY_SUPPLIER_ID, CborValue::Bytes(&spec.supplier_id)),
        (KEY_SUPPLIER_REF, CborValue::Text(&spec.supplier_ref)),
    ]);
    encode_container_payload(
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
        &ActorId::from_bytes(actor_id),
        container,
        None,
        Some(entries),
    )
}

fn parse_row(row: MapView<'_, '_>) -> Result<SupplierContainerExchangeRow, DomainError> {
    require_closed_keys(row, &ALLOWED_ROW_KEYS)?;
    Ok(SupplierContainerExchangeRow {
        container_item_id: ItemId::from_bytes(read_bytes16(row, KEY_CONTAINER_ITEM_ID)?),
        sent_empty_qty_scaled: read_u63(row, KEY_SENT_EMPTY_QTY_SCALED)?,
        received_full_qty_scaled: read_u63(row, KEY_RECEIVED_FULL_QTY_SCALED)?,
        line_cost_minor: read_u63(row, KEY_LINE_COST_MINOR)?,
    })
}

/// Decodes `supplier_container_exchange` and verifies its journal matches the exchange cost.
pub fn parse_and_validate_supplier_container_exchange_with_journal(
    payload_bytes: &[u8],
) -> Result<(SupplierContainerExchange, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_container_ext(&root, EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE, false, true)?;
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
    let spec = SupplierContainerExchange {
        exchange_id: read_bytes16(view.container, KEY_EXCHANGE_ID)?,
        location_id: read_bytes16(view.container, KEY_LOCATION_ID)?,
        supplier_id: read_bytes16(view.container, KEY_SUPPLIER_ID)?,
        supplier_ref: read_opt_text_or_empty(
            view.container,
            KEY_SUPPLIER_REF,
            MAX_SUPPLIER_REF_BYTES,
        )?
        .to_owned(),
        note: read_opt_text_or_empty(view.container, KEY_NOTE, MAX_CONTAINER_NOTE_BYTES)?
            .to_owned(),
        rows,
    };
    validate_supplier_container_exchange(&spec)?;
    let total = spec.total_cost_minor()?;
    validate_distinct_entry_id_list(&view.entries)?;
    validate_journal_matches(&SUPPLIER_CONTAINER_EXCHANGE_TEMPLATE, total, &view.entries)?;
    Ok((spec, view.entries))
}

/// Decodes and validates a `supplier_container_exchange` payload (including journal matching).
pub fn parse_supplier_container_exchange(
    payload_bytes: &[u8],
) -> Result<SupplierContainerExchange, DomainError> {
    parse_and_validate_supplier_container_exchange_with_journal(payload_bytes).map(|(spec, _)| spec)
}
