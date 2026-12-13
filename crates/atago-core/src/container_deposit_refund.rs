//! Container deposit refund contract (`container_deposit_refund`,
//! RFC 12B-0 v5, chapters 6, 9, and 10.7; Fase 12B-3, irisan 3H-alpha; ADR-0167 D3, D4).

use crate::ar_credit_common::{
    parse_zero_threshold_step_up, read_opt_text_or_empty, to_zero_threshold_step_up_cbor,
    validate_distinct_entry_ids, validate_optional_note,
};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::container_common::{
    checked_positive_u63, checked_sum_u63, encode_container_payload, open_container_ext,
    validate_distinct_entry_id_list, validate_unique_non_nil_items, DepositRefundMethod,
    ACCOUNT_CONTAINER_DEPOSIT, KEY_CONTAINERS, KEY_CONTAINER_ITEM_ID, KEY_CUSTOMER_ID,
    KEY_EMPTY_RETURNED_QTY_SCALED, KEY_LOCATION_ID, KEY_METHOD_CODE, KEY_NOTE,
    MAX_CONTAINER_NOTE_BYTES,
};
use crate::error::DomainError;
use crate::ext_common::{
    read_bytes16, read_choice, read_opt_bytes16, read_rows, read_u63, require_closed_keys, MapView,
};
use crate::ext_step_up::StepUpReasonCode;
use crate::ids::{ActorId, ItemId};
use crate::journal_rows::{JournalRow, JournalSide};
use crate::sale_container::{MAX_CONTAINER_ROWS, MIN_CONTAINER_ROWS};
use crate::shift_cash_common::{validate_non_nil_id, validate_two_account_journal};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_CONTAINER_DEPOSIT_REFUND: &str = "container_deposit_refund";

pub const KEY_REFUND_ID: &str = "refund_id";
pub const KEY_REFUND_MINOR: &str = "refund_minor";

const ALLOWED_KEYS: [&str; 6] = [
    KEY_CONTAINERS,
    KEY_CUSTOMER_ID,
    KEY_LOCATION_ID,
    KEY_METHOD_CODE,
    KEY_NOTE,
    KEY_REFUND_ID,
];

const ALLOWED_ROW_KEYS: [&str; 3] = [
    KEY_CONTAINER_ITEM_ID,
    KEY_EMPTY_RETURNED_QTY_SCALED,
    KEY_REFUND_MINOR,
];

/// One refunded container line inside `container_deposit_refund`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerDepositRefundRow {
    pub container_item_id: ItemId,
    pub empty_returned_qty_scaled: u64,
    pub refund_minor: u64,
}

/// Domain payload of `container_deposit_refund`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerDepositRefund {
    pub refund_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub customer_id: Option<[u8; UUID_LEN]>,
    pub method: DepositRefundMethod,
    pub note: String,
    pub rows: Vec<ContainerDepositRefundRow>,
}

impl ContainerDepositRefund {
    /// Computes the checked sum of `refund_minor` across all rows (strictly positive, `<= i64::MAX`).
    pub fn total_refund_minor(&self) -> Result<u64, DomainError> {
        for row in &self.rows {
            checked_positive_u63(row.refund_minor)?;
        }
        let total = checked_sum_u63(self.rows.iter().map(|r| r.refund_minor))?;
        checked_positive_u63(total)?;
        Ok(total)
    }
}

/// Registers `container_deposit_refund` (`OfflinePos`, `Required` journal, `Required` step-up).
pub fn register_container_deposit_refund_type(
    registry: &mut TypeRegistry,
) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Validates domain invariants of `container_deposit_refund`.
pub fn validate_container_deposit_refund(spec: &ContainerDepositRefund) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.refund_id)?;
    validate_non_nil_id(&spec.location_id)?;
    if let Some(cid) = &spec.customer_id {
        validate_non_nil_id(cid)?;
    }
    validate_optional_note(&spec.note)?;
    let item_ids: Vec<ItemId> = spec.rows.iter().map(|r| r.container_item_id).collect();
    validate_unique_non_nil_items(&item_ids)?;
    for row in &spec.rows {
        checked_positive_u63(row.empty_returned_qty_scaled)?;
    }
    checked_sum_u63(spec.rows.iter().map(|r| r.empty_returned_qty_scaled))?;
    spec.total_refund_minor()?;
    Ok(())
}

fn encode_refund_rows(
    rows: &[ContainerDepositRefundRow],
) -> Vec<Vec<(&'static str, CborValue<'_>)>> {
    rows.iter()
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
                (KEY_REFUND_MINOR, CborValue::Uint(row.refund_minor)),
            ]
        })
        .collect()
}

/// Encodes a deterministic CBOR payload with matching step-up and 2-row journal.
pub fn encode_container_deposit_refund(
    actor_id: [u8; UUID_LEN],
    spec: &ContainerDepositRefund,
    debit_entry_id: [u8; UUID_LEN],
    credit_entry_id: [u8; UUID_LEN],
) -> Result<Vec<u8>, DomainError> {
    validate_container_deposit_refund(spec)?;
    validate_distinct_entry_ids(&debit_entry_id, &credit_entry_id)?;
    let total = spec.total_refund_minor()?;
    let amount_i64 = i64::try_from(total).map_err(|_| DomainError::InvalidPosPayload)?;
    let entries = [
        JournalRow {
            entry_id: debit_entry_id,
            account_code: String::from(ACCOUNT_CONTAINER_DEPOSIT),
            side: JournalSide::Debit,
            amount_minor: amount_i64,
        },
        JournalRow {
            entry_id: credit_entry_id,
            account_code: String::from(spec.method.credit_account_code()),
            side: JournalSide::Credit,
            amount_minor: amount_i64,
        },
    ];
    let mut fields = vec![
        (
            KEY_CONTAINERS,
            CborValue::MapList(encode_refund_rows(&spec.rows)),
        ),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (KEY_METHOD_CODE, CborValue::Text(spec.method.as_code())),
        (KEY_NOTE, CborValue::Text(&spec.note)),
        (KEY_REFUND_ID, CborValue::Bytes(&spec.refund_id)),
    ];
    if let Some(cid) = &spec.customer_id {
        fields.push((KEY_CUSTOMER_ID, CborValue::Bytes(cid)));
    }
    let step_up = to_zero_threshold_step_up_cbor(StepUpReasonCode::DepositRefund, total)?;
    encode_container_payload(
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
        &ActorId::from_bytes(actor_id),
        CborValue::Map(fields),
        Some(step_up),
        Some(&entries),
    )
}

fn parse_row(row: MapView<'_, '_>) -> Result<ContainerDepositRefundRow, DomainError> {
    require_closed_keys(row, &ALLOWED_ROW_KEYS)?;
    Ok(ContainerDepositRefundRow {
        container_item_id: ItemId::from_bytes(read_bytes16(row, KEY_CONTAINER_ITEM_ID)?),
        empty_returned_qty_scaled: read_u63(row, KEY_EMPTY_RETURNED_QTY_SCALED)?,
        refund_minor: read_u63(row, KEY_REFUND_MINOR)?,
    })
}

/// Decodes `container_deposit_refund` and verifies step-up evidence and its 2-row journal.
pub fn parse_and_validate_container_deposit_refund_with_journal(
    payload_bytes: &[u8],
) -> Result<(ContainerDepositRefund, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_container_ext(&root, EVENT_TYPE_CONTAINER_DEPOSIT_REFUND, true, true)?;
    require_closed_keys(view.container, &ALLOWED_KEYS)?;
    let raw_method = read_choice(
        view.container,
        KEY_METHOD_CODE,
        &DepositRefundMethod::ALLOWED,
    )?;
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
    let spec = ContainerDepositRefund {
        refund_id: read_bytes16(view.container, KEY_REFUND_ID)?,
        location_id: read_bytes16(view.container, KEY_LOCATION_ID)?,
        customer_id: read_opt_bytes16(view.container, KEY_CUSTOMER_ID)?,
        method: DepositRefundMethod::parse_code(raw_method)?,
        note: read_opt_text_or_empty(view.container, KEY_NOTE, MAX_CONTAINER_NOTE_BYTES)?
            .to_owned(),
        rows,
    };
    validate_container_deposit_refund(&spec)?;
    let total = spec.total_refund_minor()?;
    parse_zero_threshold_step_up(view.ext, StepUpReasonCode::DepositRefund, total)?;
    validate_distinct_entry_id_list(&view.entries)?;
    validate_two_account_journal(
        &view.entries,
        ACCOUNT_CONTAINER_DEPOSIT,
        spec.method.credit_account_code(),
        total,
    )?;
    Ok((spec, view.entries))
}

/// Decodes and validates a `container_deposit_refund` payload (including step-up and journal).
pub fn parse_container_deposit_refund(
    payload_bytes: &[u8],
) -> Result<ContainerDepositRefund, DomainError> {
    parse_and_validate_container_deposit_refund_with_journal(payload_bytes).map(|(spec, _)| spec)
}
