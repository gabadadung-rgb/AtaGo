//! Validation of `body.ext.container` for `sale` / `sale_authorized` schema 2
//! (Fase 12B-3, irisan 3B-5).
//!
//! Covers RFC 12B-0 v5 sections 6 and 10.7, errata E-133..E-137
//! (`SPEC-12B3-021..025`). Does not touch `admit()`, `pos_m1.rs`, or
//! `sale_step_up.rs`.

use crate::constants::{EXT_NS_CONTAINER, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    read_bytes16, read_opt_map, read_rows, read_u63, require_closed_keys, MapView, RowsView,
};
use crate::ids::{ItemId, LocationId};
use crate::sale_v2::SaleV2;

/// Maximum container rows per sale (E-137, `SPEC-12B3-025`).
pub const MAX_CONTAINER_ROWS: usize = 64;
/// Minimum container rows when `body.ext.container` is present (RFC 12B-0 v5 section 10.7).
pub const MIN_CONTAINER_ROWS: usize = 1;

const KEY_CONTAINERS: &str = "containers";
const KEY_LOCATION_ID: &str = "location_id";
const KEY_CONTAINER_ITEM_ID: &str = "container_item_id";
const KEY_SOLD_FULL: &str = "sold_full_qty_scaled";
const KEY_EMPTY_RETURNED: &str = "empty_returned_qty_scaled";
const KEY_BOUGHT_OR_DEPOSIT: &str = "bought_or_deposit_qty_scaled";
const KEY_LOAN: &str = "loan_qty_scaled";

const ALLOWED_CONTAINER_EXT_KEYS: [&str; 2] = [KEY_LOCATION_ID, KEY_CONTAINERS];
const ALLOWED_CONTAINER_ROW_KEYS: [&str; 5] = [
    KEY_CONTAINER_ITEM_ID,
    KEY_SOLD_FULL,
    KEY_EMPTY_RETURNED,
    KEY_BOUGHT_OR_DEPOSIT,
    KEY_LOAN,
];

/// One row inside `body.ext.container.containers`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerRow {
    pub container_item_id: ItemId,
    pub sold_full_qty_scaled: u64,
    pub empty_returned_qty_scaled: u64,
    pub bought_or_deposit_qty_scaled: u64,
    pub loan_qty_scaled: u64,
}

/// Parsed `body.ext.container` map for sale/sale_authorized schema 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerExt {
    pub location_id: [u8; UUID_LEN],
    pub rows: Vec<ContainerRow>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Parses `body.ext.container` if present; otherwise returns `Ok(None)`.
pub fn parse_container_ext(ext: MapView<'_, '_>) -> Result<Option<ContainerExt>, DomainError> {
    let Some(map) = read_opt_map(ext, EXT_NS_CONTAINER)? else {
        return Ok(None);
    };
    require_closed_keys(map, &ALLOWED_CONTAINER_EXT_KEYS)?;
    let location_id = read_bytes16(map, KEY_LOCATION_ID)?;
    let rows = read_rows(map, KEY_CONTAINERS, MIN_CONTAINER_ROWS, MAX_CONTAINER_ROWS)?;
    let parsed = parse_container_rows(rows)?;
    Ok(Some(ContainerExt {
        location_id,
        rows: parsed,
    }))
}

fn parse_container_rows(rows: RowsView<'_, '_>) -> Result<Vec<ContainerRow>, DomainError> {
    let mut parsed = Vec::with_capacity(rows.len());
    for row in rows {
        parsed.push(parse_container_row(row.as_slice())?);
    }
    Ok(parsed)
}

fn parse_container_row(row: MapView<'_, '_>) -> Result<ContainerRow, DomainError> {
    require_closed_keys(row, &ALLOWED_CONTAINER_ROW_KEYS)?;
    Ok(ContainerRow {
        container_item_id: ItemId::from_bytes(read_bytes16(row, KEY_CONTAINER_ITEM_ID)?),
        sold_full_qty_scaled: read_u63(row, KEY_SOLD_FULL)?,
        empty_returned_qty_scaled: read_u63(row, KEY_EMPTY_RETURNED)?,
        bought_or_deposit_qty_scaled: read_u63(row, KEY_BOUGHT_OR_DEPOSIT)?,
        loan_qty_scaled: read_u63(row, KEY_LOAN)?,
    })
}

fn has_duplicate_container_ids(rows: &[ContainerRow]) -> bool {
    for (i, a) in rows.iter().enumerate() {
        for b in rows.iter().skip(i + 1) {
            if a.container_item_id == b.container_item_id {
                return true;
            }
        }
    }
    false
}

fn invariant_holds(row: &ContainerRow) -> Result<bool, DomainError> {
    let sum = row
        .empty_returned_qty_scaled
        .checked_add(row.bought_or_deposit_qty_scaled)
        .and_then(|v| v.checked_add(row.loan_qty_scaled))
        .ok_or_else(invalid)?;
    Ok(sum == row.sold_full_qty_scaled)
}

fn validate_row_invariant(row: &ContainerRow, sale: &SaleV2) -> Result<(), DomainError> {
    if !invariant_holds(row)? {
        return Err(invalid());
    }
    if row.loan_qty_scaled > 0 && sale.customer_id.is_none() {
        return Err(invalid());
    }
    Ok(())
}

fn validate_rows_against_sale(rows: &[ContainerRow], sale: &SaleV2) -> Result<(), DomainError> {
    for row in rows {
        validate_row_invariant(row, sale)?;
    }
    Ok(())
}

/// Validates `body.ext.container` against the parsed `SaleV2`.
pub fn validate_sale_container(sale: &SaleV2) -> Result<(), DomainError> {
    let Some(container) = sale.container.as_ref() else {
        return Ok(());
    };
    if LocationId::from_bytes(container.location_id) != sale.location_id {
        return Err(invalid());
    }
    if has_duplicate_container_ids(&container.rows) {
        return Err(invalid());
    }
    validate_rows_against_sale(&container.rows, sale)
}
