//! Canonical V6 row encoders for the 7 immutable append-only Fase 12B-3 tables
//! sealed via [`crate::checkpoint_12b3_digest::AppendOnlyTableHasher`] (ADR-0168 D2).

use crate::cbor::{encode, CborValue};
use crate::checkpoint_12b1a::{validate_decimal, EpochCheckpointMasterRow};
use crate::checkpoint_12b3::{
    V6_APPEND_AR_SETTLEMENTS, V6_APPEND_AR_SETTLEMENT_ALLOCATIONS, V6_APPEND_CONTAINER_MOVEMENTS,
    V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS, V6_APPEND_SALES_RETURN_LINES,
    V6_APPEND_SALE_STOCK_ALLOCATIONS, V6_APPEND_SUPPLIER_AP_SETTLEMENTS,
};
use crate::constants::UUID_LEN;
use crate::daily_rollup::validate_iso_date;
use crate::error::DomainError;

/// Immutable `sale_stock_allocations` row (`0040`).
#[derive(Debug, Clone, Copy)]
pub struct SaleStockAllocationRow<'a> {
    pub sale_event_id: [u8; UUID_LEN],
    pub line_no: u32,
    pub item_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub batch_code: &'a str,
    pub expiry_date: &'a str,
    pub qty: &'a str,
    pub cost_minor: u64,
    pub costed: bool,
    pub needs_review: bool,
}

/// Immutable `sales_return_lines` row (`0041`).
#[derive(Debug, Clone, Copy)]
pub struct SalesReturnLineRow<'a> {
    pub return_event_id: [u8; UUID_LEN],
    pub return_line_no: u32,
    pub original_sale_event_id: [u8; UUID_LEN],
    pub item_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub base_qty_scaled: &'a str,
    pub refund_minor: u64,
    pub restock: bool,
    pub needs_review: bool,
}

/// Immutable `customer_advance_movements` row (`0042`).
#[derive(Debug, Clone, Copy)]
pub struct CustomerAdvanceMovementRow<'a> {
    pub event_id: [u8; UUID_LEN],
    pub event_type: &'a str,
    pub customer_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub delta_minor: i64,
    pub method_code: &'a str,
    pub note: &'a str,
    pub occurred_at_us: u64,
}

/// Immutable `supplier_ap_settlements` row (`0042` + `0044`).
#[derive(Debug, Clone, Copy)]
pub struct SupplierApSettlementRow<'a> {
    pub event_id: [u8; UUID_LEN],
    pub event_type: &'a str,
    pub ref_id: [u8; UUID_LEN],
    pub supplier_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub liability_type: &'a str,
    pub amount_minor: u64,
    pub counter_account: &'a str,
    pub reason_code: &'a str,
    pub external_ref: &'a str,
    pub note: &'a str,
    pub occurred_at_us: u64,
}

/// Immutable `ar_settlements` row (`0043`).
#[derive(Debug, Clone, Copy)]
pub struct ArSettlementRow<'a> {
    pub event_id: [u8; UUID_LEN],
    pub event_type: &'a str,
    pub customer_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub allocation_mode: &'a str,
    pub method_code: &'a str,
    pub reason_code: &'a str,
    pub allow_advance_credit: bool,
    pub paid_minor: u64,
    pub ar_minor: u64,
    pub advance_minor: u64,
    pub applied_minor: u64,
    pub unapplied_minor: u64,
    pub needs_review: bool,
    pub note: &'a str,
    pub occurred_at_us: u64,
}

/// Immutable `ar_settlement_allocations` row (`0043`).
#[derive(Debug, Clone, Copy)]
pub struct ArSettlementAllocationRow {
    pub settlement_event_id: [u8; UUID_LEN],
    pub alloc_seq: u32,
    pub sale_event_id: [u8; UUID_LEN],
    pub customer_id: [u8; UUID_LEN],
    pub allocated_minor: u64,
    pub remaining_after_minor: u64,
    pub occurred_at_us: u64,
}

/// Immutable `container_movements` row (`0045`).
#[derive(Debug, Clone, Copy)]
pub struct ContainerMovementRow<'a> {
    pub event_id: [u8; UUID_LEN],
    pub line_no: u32,
    pub event_type: &'a str,
    pub location_id: [u8; UUID_LEN],
    pub customer_id: Option<[u8; UUID_LEN]>,
    pub supplier_id: Option<[u8; UUID_LEN]>,
    pub container_item_id: [u8; UUID_LEN],
    pub full_delta: &'a str,
    pub empty_delta: &'a str,
    pub loan_delta: &'a str,
    pub deposit_qty_delta: &'a str,
    pub deposit_minor_delta: i64,
    pub sent_empty_delta: &'a str,
    pub received_full_delta: &'a str,
    pub line_cost_minor: u64,
    pub needs_review: bool,
    pub occurred_at_us: u64,
}

fn event_seq_key(event_id: &[u8; UUID_LEN], seq: u32) -> Vec<u8> {
    let mut key = Vec::with_capacity(UUID_LEN + 4);
    key.extend_from_slice(event_id);
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

/// Builds the canonical row of `sale_stock_allocations`.
pub fn sale_stock_allocation_master_row(
    row: &SaleStockAllocationRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    validate_iso_date(row.expiry_date)?;
    validate_decimal(row.qty)?;
    let canonical_row = encode(&CborValue::Map(vec![
        ("batch_code", CborValue::Text(row.batch_code)),
        ("cost_minor", CborValue::Uint(row.cost_minor)),
        ("costed", CborValue::Uint(u64::from(row.costed))),
        ("expiry_date", CborValue::Text(row.expiry_date)),
        ("item_id", CborValue::Bytes(&row.item_id)),
        ("line_no", CborValue::Uint(u64::from(row.line_no))),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
        ("qty", CborValue::Text(row.qty)),
        ("sale_event_id", CborValue::Bytes(&row.sale_event_id)),
    ]))?;
    let batch_len = u32::try_from(row.batch_code.len()).map_err(|_| DomainError::MalformedCbor)?;
    let mut key =
        Vec::with_capacity(UUID_LEN * 2 + 8 + row.batch_code.len() + row.expiry_date.len());
    key.extend_from_slice(&row.sale_event_id);
    key.extend_from_slice(&row.line_no.to_be_bytes());
    key.extend_from_slice(&row.item_id);
    key.extend_from_slice(&batch_len.to_be_bytes());
    key.extend_from_slice(row.batch_code.as_bytes());
    key.extend_from_slice(row.expiry_date.as_bytes());
    Ok(EpochCheckpointMasterRow {
        table_name: V6_APPEND_SALE_STOCK_ALLOCATIONS.to_owned(),
        key,
        canonical_row,
    })
}

/// Builds the canonical row of `sales_return_lines`.
pub fn sales_return_line_master_row(
    row: &SalesReturnLineRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    validate_decimal(row.base_qty_scaled)?;
    let canonical_row = encode(&CborValue::Map(vec![
        ("base_qty_scaled", CborValue::Text(row.base_qty_scaled)),
        ("item_id", CborValue::Bytes(&row.item_id)),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
        (
            "original_sale_event_id",
            CborValue::Bytes(&row.original_sale_event_id),
        ),
        ("refund_minor", CborValue::Uint(row.refund_minor)),
        ("restock", CborValue::Uint(u64::from(row.restock))),
        ("return_event_id", CborValue::Bytes(&row.return_event_id)),
        (
            "return_line_no",
            CborValue::Uint(u64::from(row.return_line_no)),
        ),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_APPEND_SALES_RETURN_LINES.to_owned(),
        key: event_seq_key(&row.return_event_id, row.return_line_no),
        canonical_row,
    })
}

/// Builds the canonical row of `customer_advance_movements`.
pub fn customer_advance_movement_master_row(
    row: &CustomerAdvanceMovementRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    let canonical_row = encode(&CborValue::Map(vec![
        ("customer_id", CborValue::Bytes(&row.customer_id)),
        (
            "delta_abs_minor",
            CborValue::Uint(row.delta_minor.unsigned_abs()),
        ),
        (
            "delta_negative",
            CborValue::Uint(u64::from(row.delta_minor < 0)),
        ),
        ("event_id", CborValue::Bytes(&row.event_id)),
        ("event_type", CborValue::Text(row.event_type)),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("method_code", CborValue::Text(row.method_code)),
        ("note", CborValue::Text(row.note)),
        ("occurred_at_us", CborValue::Uint(row.occurred_at_us)),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS.to_owned(),
        key: row.event_id.to_vec(),
        canonical_row,
    })
}

/// Builds the canonical row of `supplier_ap_settlements`.
pub fn supplier_ap_settlement_master_row(
    row: &SupplierApSettlementRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    let canonical_row = encode(&CborValue::Map(vec![
        ("amount_minor", CborValue::Uint(row.amount_minor)),
        ("counter_account", CborValue::Text(row.counter_account)),
        ("event_id", CborValue::Bytes(&row.event_id)),
        ("event_type", CborValue::Text(row.event_type)),
        ("external_ref", CborValue::Text(row.external_ref)),
        ("liability_type", CborValue::Text(row.liability_type)),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("note", CborValue::Text(row.note)),
        ("occurred_at_us", CborValue::Uint(row.occurred_at_us)),
        ("reason_code", CborValue::Text(row.reason_code)),
        ("ref_id", CborValue::Bytes(&row.ref_id)),
        ("supplier_id", CborValue::Bytes(&row.supplier_id)),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_APPEND_SUPPLIER_AP_SETTLEMENTS.to_owned(),
        key: row.event_id.to_vec(),
        canonical_row,
    })
}

/// Builds the canonical row of `ar_settlements`.
pub fn ar_settlement_master_row(
    row: &ArSettlementRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    let canonical_row = encode(&CborValue::Map(vec![
        ("advance_minor", CborValue::Uint(row.advance_minor)),
        ("allocation_mode", CborValue::Text(row.allocation_mode)),
        (
            "allow_advance_credit",
            CborValue::Uint(u64::from(row.allow_advance_credit)),
        ),
        ("applied_minor", CborValue::Uint(row.applied_minor)),
        ("ar_minor", CborValue::Uint(row.ar_minor)),
        ("customer_id", CborValue::Bytes(&row.customer_id)),
        ("event_id", CborValue::Bytes(&row.event_id)),
        ("event_type", CborValue::Text(row.event_type)),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("method_code", CborValue::Text(row.method_code)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
        ("note", CborValue::Text(row.note)),
        ("occurred_at_us", CborValue::Uint(row.occurred_at_us)),
        ("paid_minor", CborValue::Uint(row.paid_minor)),
        ("reason_code", CborValue::Text(row.reason_code)),
        ("unapplied_minor", CborValue::Uint(row.unapplied_minor)),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_APPEND_AR_SETTLEMENTS.to_owned(),
        key: row.event_id.to_vec(),
        canonical_row,
    })
}

/// Builds the canonical row of `ar_settlement_allocations`.
pub fn ar_settlement_allocation_master_row(
    row: &ArSettlementAllocationRow,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    let canonical_row = encode(&CborValue::Map(vec![
        ("alloc_seq", CborValue::Uint(u64::from(row.alloc_seq))),
        ("allocated_minor", CborValue::Uint(row.allocated_minor)),
        ("customer_id", CborValue::Bytes(&row.customer_id)),
        ("occurred_at_us", CborValue::Uint(row.occurred_at_us)),
        (
            "remaining_after_minor",
            CborValue::Uint(row.remaining_after_minor),
        ),
        ("sale_event_id", CborValue::Bytes(&row.sale_event_id)),
        (
            "settlement_event_id",
            CborValue::Bytes(&row.settlement_event_id),
        ),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_APPEND_AR_SETTLEMENT_ALLOCATIONS.to_owned(),
        key: event_seq_key(&row.settlement_event_id, row.alloc_seq),
        canonical_row,
    })
}

fn validate_container_movement_decimals(row: &ContainerMovementRow<'_>) -> Result<(), DomainError> {
    validate_decimal(row.full_delta)?;
    validate_decimal(row.empty_delta)?;
    validate_decimal(row.loan_delta)?;
    validate_decimal(row.deposit_qty_delta)?;
    validate_decimal(row.sent_empty_delta)?;
    validate_decimal(row.received_full_delta)
}

/// Builds the canonical row of `container_movements`; NULL `customer_id`/`supplier_id` are omitted.
pub fn container_movement_master_row(
    row: &ContainerMovementRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    validate_container_movement_decimals(row)?;
    let mut fields: Vec<(&str, CborValue<'_>)> = vec![
        (
            "container_item_id",
            CborValue::Bytes(&row.container_item_id),
        ),
        (
            "deposit_minor_delta_abs",
            CborValue::Uint(row.deposit_minor_delta.unsigned_abs()),
        ),
        (
            "deposit_minor_delta_negative",
            CborValue::Uint(u64::from(row.deposit_minor_delta < 0)),
        ),
        ("deposit_qty_delta", CborValue::Text(row.deposit_qty_delta)),
        ("empty_delta", CborValue::Text(row.empty_delta)),
        ("event_id", CborValue::Bytes(&row.event_id)),
        ("event_type", CborValue::Text(row.event_type)),
        ("full_delta", CborValue::Text(row.full_delta)),
        ("line_cost_minor", CborValue::Uint(row.line_cost_minor)),
        ("line_no", CborValue::Uint(u64::from(row.line_no))),
        ("loan_delta", CborValue::Text(row.loan_delta)),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
        ("occurred_at_us", CborValue::Uint(row.occurred_at_us)),
        (
            "received_full_delta",
            CborValue::Text(row.received_full_delta),
        ),
        ("sent_empty_delta", CborValue::Text(row.sent_empty_delta)),
    ];
    if let Some(cid) = &row.customer_id {
        fields.push(("customer_id", CborValue::Bytes(cid)));
    }
    if let Some(sid) = &row.supplier_id {
        fields.push(("supplier_id", CborValue::Bytes(sid)));
    }
    let canonical_row = encode(&CborValue::Map(fields))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_APPEND_CONTAINER_MOVEMENTS.to_owned(),
        key: event_seq_key(&row.event_id, row.line_no),
        canonical_row,
    })
}
