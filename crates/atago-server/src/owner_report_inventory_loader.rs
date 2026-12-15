//! Bounded source-row loader for Owner Report 4, FEFO/MAC Inventory Valuation (E-049, E-056,
//! E-249, E-260).
//!
//! Runs inside a verified `atago_owner_reader` read transaction. Tenant isolation comes from
//! row-level security; the total number of source rows per report is capped and a larger input
//! is rejected, never truncated.

use atago_core::constants::{INVENTORY_QTY_SCALE, LEGACY_UNSCOPED_LOCATION_ID, UUID_LEN};
use atago_core::owner_report_common::{validate_location_scope, IsoDate};
use atago_core::owner_report_inventory::{
    CatalogTrackingInput, StockBalanceInput, StockCostBalanceInput,
};

use crate::api_error::ServerError;
use crate::owner_report_session::{
    col, hex_uuid, run_budgeted_query, uuid_column, RowBudget, VerifiedOwnerReadTx,
    MAX_REPORT_SOURCE_ROWS,
};

/// Owned source rows for one Inventory Valuation report, ready for `InventoryValuationInput`.
#[derive(Debug, Clone, Default)]
pub struct InventorySources {
    pub stock_balances: Vec<StockBalanceInput>,
    pub stock_cost_balances: Vec<StockCostBalanceInput>,
    pub catalog_tracking: Vec<CatalogTrackingInput>,
}

fn qty_scale_i64() -> Result<i64, ServerError> {
    i64::try_from(INVENTORY_QTY_SCALE).map_err(|_| ServerError::InvalidDatabaseValue)
}

/// Non-zero or review-flagged stock batches; `'infinity'` expiry dates map to `None` (E-056).
fn load_stock_balances(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    scope: &Option<String>,
    qty_scale: i64,
) -> Result<Vec<StockBalanceInput>, ServerError> {
    let sql = "SELECT uuid_send(location_id), uuid_send(item_id), batch_code, \
               CASE WHEN expiry_date = 'infinity'::date THEN NULL \
                    ELSE to_char(expiry_date, 'YYYY-MM-DD') END, \
               (qty * $1::bigint)::bigint, needs_review \
               FROM atago.stock_balances \
               WHERE (qty <> 0 OR needs_review) \
                 AND ($2::text IS NULL OR location_id = $2::text::uuid) \
               ORDER BY location_id, item_id, batch_code, expiry_date LIMIT $3";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[&qty_scale, scope, &limit])?;
    rows.iter()
        .map(|r| {
            Ok(StockBalanceInput {
                location_id: uuid_column(r, 0)?,
                item_id: uuid_column(r, 1)?,
                batch_code: col(r, 2)?,
                expiry_date_utc: col(r, 3)?,
                qty_scaled: col(r, 4)?,
                needs_review: col(r, 5)?,
            })
        })
        .collect()
}

/// Non-zero or review-flagged MAC cost balances (consignment exclusion happens in pure engine).
fn load_stock_cost_balances(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    scope: &Option<String>,
    qty_scale: i64,
) -> Result<Vec<StockCostBalanceInput>, ServerError> {
    let sql = "SELECT uuid_send(location_id), uuid_send(item_id), \
               (owned_qty * $1::bigint)::bigint, total_cost_minor, \
               avg_unit_cost_minor, needs_review \
               FROM atago.stock_cost_balances \
               WHERE (total_cost_minor <> 0 OR needs_review) \
                 AND ($2::text IS NULL OR location_id = $2::text::uuid) \
               ORDER BY location_id, item_id LIMIT $3";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[&qty_scale, scope, &limit])?;
    rows.iter()
        .map(|r| {
            Ok(StockCostBalanceInput {
                location_id: uuid_column(r, 0)?,
                item_id: uuid_column(r, 1)?,
                owned_qty_scaled: col(r, 2)?,
                total_cost_minor: col(r, 3)?,
                avg_unit_cost_minor: col(r, 4)?,
                needs_review: col(r, 5)?,
            })
        })
        .collect()
}

/// Branch-scoped and central (`LEGACY_UNSCOPED_LOCATION_ID`, E-049) catalog tracking flags.
fn load_catalog_tracking(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    scope: &Option<String>,
) -> Result<Vec<CatalogTrackingInput>, ServerError> {
    let central = hex_uuid(&LEGACY_UNSCOPED_LOCATION_ID);
    let sql = "SELECT uuid_send(item_id), uuid_send(location_id), \
               track_inventory, is_consignment \
               FROM atago.catalog_uoms \
               WHERE ($1::text IS NULL OR location_id = $1::text::uuid \
                      OR location_id = $2::text::uuid) \
               ORDER BY item_id, location_id LIMIT $3";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(tx, budget, sql, &[scope, &central, &limit])?;
    rows.iter()
        .map(|r| {
            Ok(CatalogTrackingInput {
                item_id: uuid_column(r, 0)?,
                location_id: uuid_column(r, 1)?,
                track_inventory: col(r, 2)?,
                is_consignment: col(r, 3)?,
            })
        })
        .collect()
}

/// Loads the three source slices of Report 4 under the approved per-report row ceiling.
pub fn load_inventory_sources(
    tx: &mut VerifiedOwnerReadTx<'_>,
    as_of_date_utc: &str,
    location_id: Option<[u8; UUID_LEN]>,
) -> Result<InventorySources, ServerError> {
    load_inventory_sources_with_limit(tx, as_of_date_utc, location_id, MAX_REPORT_SOURCE_ROWS)
}

/// Same as [`load_inventory_sources`] with an explicit ceiling (lets tests prove rejection).
pub fn load_inventory_sources_with_limit(
    tx: &mut VerifiedOwnerReadTx<'_>,
    as_of_date_utc: &str,
    location_id: Option<[u8; UUID_LEN]>,
    max_rows: usize,
) -> Result<InventorySources, ServerError> {
    IsoDate::parse(as_of_date_utc).map_err(|_| ServerError::MalformedWirePayload)?;
    validate_location_scope(location_id).map_err(|_| ServerError::MalformedWirePayload)?;
    let qty_scale = qty_scale_i64()?;
    let scope = location_id.as_ref().map(hex_uuid);
    let mut budget = RowBudget::new(max_rows);
    Ok(InventorySources {
        stock_balances: load_stock_balances(tx, &mut budget, &scope, qty_scale)?,
        stock_cost_balances: load_stock_cost_balances(tx, &mut budget, &scope, qty_scale)?,
        catalog_tracking: load_catalog_tracking(tx, &mut budget, &scope)?,
    })
}
