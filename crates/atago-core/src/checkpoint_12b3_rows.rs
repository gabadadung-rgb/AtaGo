//! Canonical V6 checkpoint row encoders for the 7 mutable Fase 12B-3 snapshot tables.
//! Signed balances are stored as magnitude + negative flag (the CBOR layer has no negative ints).

use crate::cbor::{encode, CborValue};
use crate::checkpoint_12b1a::{validate_decimal, EpochCheckpointMasterRow};
use crate::checkpoint_12b3::{
    V6_TABLE_AR_OPEN_INVOICES, V6_TABLE_CONTAINER_LOCATION_BALANCES,
    V6_TABLE_CUSTOMER_ADVANCE_BALANCES, V6_TABLE_CUSTOMER_CONTAINER_BALANCES,
    V6_TABLE_CUSTOMER_CREDIT_POLICIES, V6_TABLE_DAILY_ACCOUNT_ROLLUPS,
    V6_TABLE_SUPPLIER_CONTAINER_BALANCES,
};
use crate::constants::UUID_LEN;
use crate::daily_rollup::validate_iso_date;
use crate::error::DomainError;

/// Live `customer_credit_policies` row (`0042`).
#[derive(Debug, Clone, Copy)]
pub struct CustomerCreditPolicyRow<'a> {
    pub customer_id: [u8; UUID_LEN],
    pub price_tier_code: &'a str,
    pub credit_limit_minor: u64,
    pub warning_threshold_bps: u64,
    pub max_container_loan_scaled: u64,
    pub credit_status: &'a str,
    pub win_occurred_at_us: u64,
    pub win_actor_id: [u8; UUID_LEN],
    pub win_event_id: [u8; UUID_LEN],
}

/// Live `customer_advance_balances` row (`0042`).
#[derive(Debug, Clone, Copy)]
pub struct CustomerAdvanceBalanceRow {
    pub customer_id: [u8; UUID_LEN],
    pub balance_minor: i64,
    pub needs_review: bool,
    pub last_event_id: [u8; UUID_LEN],
}

/// Live `ar_open_invoices` row (`0043`).
#[derive(Debug, Clone, Copy)]
pub struct ArOpenInvoiceRow<'a> {
    pub sale_event_id: [u8; UUID_LEN],
    pub customer_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub occurred_at_us: u64,
    pub original_minor: u64,
    pub remaining_minor: u64,
    pub status: &'a str,
    pub needs_review: bool,
    pub last_event_id: [u8; UUID_LEN],
}

/// Live `container_location_balances` row (`0045`).
#[derive(Debug, Clone, Copy)]
pub struct ContainerLocationBalanceRow<'a> {
    pub location_id: [u8; UUID_LEN],
    pub container_item_id: [u8; UUID_LEN],
    pub full_qty: &'a str,
    pub empty_qty: &'a str,
    pub needs_review: bool,
    pub last_event_id: [u8; UUID_LEN],
}

/// Live `customer_container_balances` row (`0045`).
#[derive(Debug, Clone, Copy)]
pub struct CustomerContainerBalanceRow<'a> {
    pub customer_id: [u8; UUID_LEN],
    pub container_item_id: [u8; UUID_LEN],
    pub loaned_qty: &'a str,
    pub deposit_qty: &'a str,
    pub deposit_minor: i64,
    pub needs_review: bool,
    pub last_event_id: [u8; UUID_LEN],
}

/// Live `supplier_container_balances` row (`0045`).
#[derive(Debug, Clone, Copy)]
pub struct SupplierContainerBalanceRow<'a> {
    pub supplier_id: [u8; UUID_LEN],
    pub container_item_id: [u8; UUID_LEN],
    pub sent_empty_qty: &'a str,
    pub received_full_qty: &'a str,
    pub needs_review: bool,
    pub last_event_id: [u8; UUID_LEN],
}

/// Live `daily_account_rollups` row (`0046`).
#[derive(Debug, Clone, Copy)]
pub struct DailyAccountRollupRow<'a> {
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: &'a str,
    pub account_code: &'a str,
    pub debit_minor: u64,
    pub credit_minor: u64,
    pub entry_count: u64,
}

fn pair_id_key(first: &[u8; UUID_LEN], second: &[u8; UUID_LEN]) -> Vec<u8> {
    let mut key = Vec::with_capacity(UUID_LEN * 2);
    key.extend_from_slice(first);
    key.extend_from_slice(second);
    key
}

/// Builds the canonical V6 row of `customer_credit_policies`.
pub fn customer_credit_policy_master_row(
    row: &CustomerCreditPolicyRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    let canonical_row = encode(&CborValue::Map(vec![
        (
            "credit_limit_minor",
            CborValue::Uint(row.credit_limit_minor),
        ),
        ("credit_status", CborValue::Text(row.credit_status)),
        ("customer_id", CborValue::Bytes(&row.customer_id)),
        (
            "max_container_loan_scaled",
            CborValue::Uint(row.max_container_loan_scaled),
        ),
        ("price_tier_code", CborValue::Text(row.price_tier_code)),
        (
            "warning_threshold_bps",
            CborValue::Uint(row.warning_threshold_bps),
        ),
        ("win_actor_id", CborValue::Bytes(&row.win_actor_id)),
        ("win_event_id", CborValue::Bytes(&row.win_event_id)),
        (
            "win_occurred_at_us",
            CborValue::Uint(row.win_occurred_at_us),
        ),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_TABLE_CUSTOMER_CREDIT_POLICIES.to_owned(),
        key: row.customer_id.to_vec(),
        canonical_row,
    })
}

/// Builds the canonical V6 row of `customer_advance_balances`.
pub fn customer_advance_balance_master_row(
    row: &CustomerAdvanceBalanceRow,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    let canonical_row = encode(&CborValue::Map(vec![
        (
            "balance_abs_minor",
            CborValue::Uint(row.balance_minor.unsigned_abs()),
        ),
        (
            "balance_negative",
            CborValue::Uint(u64::from(row.balance_minor < 0)),
        ),
        ("customer_id", CborValue::Bytes(&row.customer_id)),
        ("last_event_id", CborValue::Bytes(&row.last_event_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_TABLE_CUSTOMER_ADVANCE_BALANCES.to_owned(),
        key: row.customer_id.to_vec(),
        canonical_row,
    })
}

/// Builds the canonical V6 row of `ar_open_invoices`.
pub fn ar_open_invoice_master_row(
    row: &ArOpenInvoiceRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    let canonical_row = encode(&CborValue::Map(vec![
        ("customer_id", CborValue::Bytes(&row.customer_id)),
        ("last_event_id", CborValue::Bytes(&row.last_event_id)),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
        ("occurred_at_us", CborValue::Uint(row.occurred_at_us)),
        ("original_minor", CborValue::Uint(row.original_minor)),
        ("remaining_minor", CborValue::Uint(row.remaining_minor)),
        ("sale_event_id", CborValue::Bytes(&row.sale_event_id)),
        ("status", CborValue::Text(row.status)),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_TABLE_AR_OPEN_INVOICES.to_owned(),
        key: row.sale_event_id.to_vec(),
        canonical_row,
    })
}

/// Builds the canonical V6 row of `container_location_balances`.
pub fn container_location_balance_master_row(
    row: &ContainerLocationBalanceRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    validate_decimal(row.full_qty)?;
    validate_decimal(row.empty_qty)?;
    let canonical_row = encode(&CborValue::Map(vec![
        (
            "container_item_id",
            CborValue::Bytes(&row.container_item_id),
        ),
        ("empty_qty", CborValue::Text(row.empty_qty)),
        ("full_qty", CborValue::Text(row.full_qty)),
        ("last_event_id", CborValue::Bytes(&row.last_event_id)),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_TABLE_CONTAINER_LOCATION_BALANCES.to_owned(),
        key: pair_id_key(&row.location_id, &row.container_item_id),
        canonical_row,
    })
}

/// Builds the canonical V6 row of `customer_container_balances`.
pub fn customer_container_balance_master_row(
    row: &CustomerContainerBalanceRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    validate_decimal(row.loaned_qty)?;
    validate_decimal(row.deposit_qty)?;
    let canonical_row = encode(&CborValue::Map(vec![
        (
            "container_item_id",
            CborValue::Bytes(&row.container_item_id),
        ),
        ("customer_id", CborValue::Bytes(&row.customer_id)),
        (
            "deposit_abs_minor",
            CborValue::Uint(row.deposit_minor.unsigned_abs()),
        ),
        (
            "deposit_negative",
            CborValue::Uint(u64::from(row.deposit_minor < 0)),
        ),
        ("deposit_qty", CborValue::Text(row.deposit_qty)),
        ("last_event_id", CborValue::Bytes(&row.last_event_id)),
        ("loaned_qty", CborValue::Text(row.loaned_qty)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_TABLE_CUSTOMER_CONTAINER_BALANCES.to_owned(),
        key: pair_id_key(&row.customer_id, &row.container_item_id),
        canonical_row,
    })
}

/// Builds the canonical V6 row of `supplier_container_balances`.
pub fn supplier_container_balance_master_row(
    row: &SupplierContainerBalanceRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    validate_decimal(row.sent_empty_qty)?;
    validate_decimal(row.received_full_qty)?;
    let canonical_row = encode(&CborValue::Map(vec![
        (
            "container_item_id",
            CborValue::Bytes(&row.container_item_id),
        ),
        ("last_event_id", CborValue::Bytes(&row.last_event_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
        ("received_full_qty", CborValue::Text(row.received_full_qty)),
        ("sent_empty_qty", CborValue::Text(row.sent_empty_qty)),
        ("supplier_id", CborValue::Bytes(&row.supplier_id)),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V6_TABLE_SUPPLIER_CONTAINER_BALANCES.to_owned(),
        key: pair_id_key(&row.supplier_id, &row.container_item_id),
        canonical_row,
    })
}

/// Builds the canonical V6 row of `daily_account_rollups`.
pub fn daily_account_rollup_master_row(
    row: &DailyAccountRollupRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    validate_iso_date(row.business_date_utc)?;
    if row.account_code.trim().is_empty() {
        return Err(DomainError::MalformedCbor);
    }
    let canonical_row = encode(&CborValue::Map(vec![
        ("account_code", CborValue::Text(row.account_code)),
        ("business_date_utc", CborValue::Text(row.business_date_utc)),
        ("credit_minor", CborValue::Uint(row.credit_minor)),
        ("debit_minor", CborValue::Uint(row.debit_minor)),
        ("entry_count", CborValue::Uint(row.entry_count)),
        ("location_id", CborValue::Bytes(&row.location_id)),
    ]))?;
    let code_len = u32::try_from(row.account_code.len()).map_err(|_| DomainError::MalformedCbor)?;
    let mut key =
        Vec::with_capacity(UUID_LEN + row.business_date_utc.len() + 4 + row.account_code.len());
    key.extend_from_slice(&row.location_id);
    key.extend_from_slice(row.business_date_utc.as_bytes());
    key.extend_from_slice(&code_len.to_be_bytes());
    key.extend_from_slice(row.account_code.as_bytes());
    Ok(EpochCheckpointMasterRow {
        table_name: V6_TABLE_DAILY_ACCOUNT_ROLLUPS.to_owned(),
        key,
        canonical_row,
    })
}
