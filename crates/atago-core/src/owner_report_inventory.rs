//! Pure computation engine for Owner Report 4: FEFO/MAC Inventory Valuation & Expiry Alerts
//! with deterministic keyset cursor pagination
//! (RFC 12B-4 sections 7.1 and 7.2 item 4; errata E-056, E-065..E-071; ADR-0170 D6, D8).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::constants::{INVENTORY_QTY_SCALE, LEGACY_UNSCOPED_LOCATION_ID, UUID_LEN};
use crate::owner_report_common::{
    checked_add_i128, checked_inc_review, checked_inc_u64, i128_to_i64, location_matches,
    paginate_sorted, resolve_page_limit, validate_location_scope, CursorPage, IsoDate,
    OwnerReportError,
};

/// Inclusive upper bound (in days until expiry) for the urgent `0..=7` day FEFO bucket.
pub const EXPIRY_URGENT_MAX_DAYS: i64 = 7;
/// Inclusive upper bound (in days until expiry) for the `8..=30` day FEFO warning bucket.
pub const EXPIRY_WARNING_MAX_DAYS: i64 = 30;
/// PostgreSQL literal representing a non-expiring stock batch (`E-056`).
pub const EXPIRY_INFINITY_LITERAL: &str = "infinity";

/// Three FEFO expiry warning buckets relative to `as_of_date_utc` (RFC 12B-4 §7.2 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryAlertBucket {
    Expired,
    ExpiringWithin7Days,
    Expiring8To30Days,
}

/// Primary-key cursor for `stock_balances` anomalies (`0031`), ordering finite dates before
/// `None` (`'infinity'`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryBatchCursor {
    pub location_id: [u8; UUID_LEN],
    pub item_id: [u8; UUID_LEN],
    pub batch_code: String,
    pub expiry_date_utc: Option<String>,
}

fn cmp_expiry_option(lhs: Option<&str>, rhs: Option<&str>) -> Ordering {
    match (lhs, rhs) {
        (Some(a), Some(b)) => a.cmp(b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

impl Ord for InventoryBatchCursor {
    fn cmp(&self, other: &Self) -> Ordering {
        self.location_id
            .cmp(&other.location_id)
            .then_with(|| self.item_id.cmp(&other.item_id))
            .then_with(|| self.batch_code.cmp(&other.batch_code))
            .then_with(|| {
                cmp_expiry_option(
                    self.expiry_date_utc.as_deref(),
                    other.expiry_date_utc.as_deref(),
                )
            })
    }
}

impl PartialOrd for InventoryBatchCursor {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Canonical FEFO cursor for expiry alerts: `(expiry_date_utc, location_id, item_id, batch_code)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InventoryExpiryCursor {
    pub expiry_date_utc: String,
    pub location_id: [u8; UUID_LEN],
    pub item_id: [u8; UUID_LEN],
    pub batch_code: String,
}

/// One stock batch row from `atago.stock_balances` (`0031`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StockBalanceInput {
    pub location_id: [u8; UUID_LEN],
    pub item_id: [u8; UUID_LEN],
    pub batch_code: String,
    pub expiry_date_utc: Option<String>,
    pub qty_scaled: i64,
    pub needs_review: bool,
}

/// One MAC cost row from `atago.stock_cost_balances` / `item_cost_projections` (`0032`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StockCostBalanceInput {
    pub location_id: [u8; UUID_LEN],
    pub item_id: [u8; UUID_LEN],
    pub owned_qty_scaled: i64,
    pub total_cost_minor: i64,
    pub avg_unit_cost_minor: i64,
    pub needs_review: bool,
}

/// Catalog tracking metadata from `atago.catalog_uoms` (`0030`, E-049).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogTrackingInput {
    pub item_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub track_inventory: bool,
    pub is_consignment: bool,
}

/// Pure inputs for Report 4 (Inventory Valuation & FEFO Expiry Alerts).
#[derive(Debug, Clone)]
pub struct InventoryValuationInput<'a> {
    pub as_of_date_utc: &'a str,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub oversell_after_cursor: Option<InventoryBatchCursor>,
    pub expiry_after_cursor: Option<InventoryExpiryCursor>,
    pub limit: Option<usize>,
    pub stock_balances: &'a [StockBalanceInput],
    pub stock_cost_balances: &'a [StockCostBalanceInput],
    pub catalog_tracking: &'a [CatalogTrackingInput],
}

/// Summary totals across all three FEFO expiry warning buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExpiryBucketSummary {
    pub expired_batch_count: u64,
    pub expired_qty_scaled: i64,
    pub expiring_within_7_days_batch_count: u64,
    pub expiring_within_7_days_qty_scaled: i64,
    pub expiring_8_to_30_days_batch_count: u64,
    pub expiring_8_to_30_days_qty_scaled: i64,
}

/// One paginated oversell or `needs_review` stock batch anomaly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryAnomalyRow {
    pub location_id: [u8; UUID_LEN],
    pub item_id: [u8; UUID_LEN],
    pub batch_code: String,
    pub expiry_date_utc: Option<String>,
    pub qty_scaled: i64,
    pub oversell_flag: bool,
    pub is_consignment: bool,
    pub needs_review: bool,
}

/// One paginated FEFO expiry alert row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryExpiryAlertRow {
    pub location_id: [u8; UUID_LEN],
    pub item_id: [u8; UUID_LEN],
    pub batch_code: String,
    pub expiry_date_utc: String,
    pub qty_scaled: i64,
    pub days_until_expiry: i64,
    pub bucket: ExpiryAlertBucket,
    pub is_consignment: bool,
}

/// Computed Owner Report 4: Inventory Valuation & FEFO Expiry Alerts (RFC 12B-4 §7.2 item 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryValuationReport {
    pub as_of_date_utc: String,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub qty_scale: u64,
    pub tracked_sku_count: u64,
    pub tracked_batch_count: u64,
    pub total_qty_scaled: i64,
    pub total_mac_valuation_minor: i64,
    pub expiry_summary: ExpiryBucketSummary,
    pub oversell_anomalies_page: CursorPage<InventoryAnomalyRow, InventoryBatchCursor>,
    pub expiry_alerts_page: CursorPage<InventoryExpiryAlertRow, InventoryExpiryCursor>,
    pub needs_review_count: u64,
}

type CatalogMap = BTreeMap<([u8; UUID_LEN], [u8; UUID_LEN]), (bool, bool)>;

#[derive(Default)]
struct ExpiryAccum128 {
    expired_batches: u64,
    expired_qty: i128,
    urgent_batches: u64,
    urgent_qty: i128,
    warning_batches: u64,
    warning_qty: i128,
}

impl ExpiryAccum128 {
    fn add(&mut self, bucket: ExpiryAlertBucket, qty_scaled: i64) -> Result<(), OwnerReportError> {
        let qty = i128::from(qty_scaled);
        match bucket {
            ExpiryAlertBucket::Expired => {
                self.expired_batches = checked_inc_u64(self.expired_batches)?;
                self.expired_qty = checked_add_i128(self.expired_qty, qty)?;
            }
            ExpiryAlertBucket::ExpiringWithin7Days => {
                self.urgent_batches = checked_inc_u64(self.urgent_batches)?;
                self.urgent_qty = checked_add_i128(self.urgent_qty, qty)?;
            }
            ExpiryAlertBucket::Expiring8To30Days => {
                self.warning_batches = checked_inc_u64(self.warning_batches)?;
                self.warning_qty = checked_add_i128(self.warning_qty, qty)?;
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<ExpiryBucketSummary, OwnerReportError> {
        Ok(ExpiryBucketSummary {
            expired_batch_count: self.expired_batches,
            expired_qty_scaled: i128_to_i64(self.expired_qty)?,
            expiring_within_7_days_batch_count: self.urgent_batches,
            expiring_within_7_days_qty_scaled: i128_to_i64(self.urgent_qty)?,
            expiring_8_to_30_days_batch_count: self.warning_batches,
            expiring_8_to_30_days_qty_scaled: i128_to_i64(self.warning_qty)?,
        })
    }
}

struct StockScanResult {
    tracked_sku_count: u64,
    tracked_batch_count: u64,
    total_qty_scaled: i64,
    expiry_summary: ExpiryBucketSummary,
    anomalies: Vec<InventoryAnomalyRow>,
    expiry_alerts: Vec<InventoryExpiryAlertRow>,
    review_count: u64,
}

/// Classifies `days_until_expiry = expiry_date - as_of_date_utc` into 3 FEFO warning buckets.
pub const fn classify_expiry_bucket(days_until_expiry: i64) -> Option<ExpiryAlertBucket> {
    if days_until_expiry < 0 {
        Some(ExpiryAlertBucket::Expired)
    } else if days_until_expiry <= EXPIRY_URGENT_MAX_DAYS {
        Some(ExpiryAlertBucket::ExpiringWithin7Days)
    } else if days_until_expiry <= EXPIRY_WARNING_MAX_DAYS {
        Some(ExpiryAlertBucket::Expiring8To30Days)
    } else {
        None
    }
}

fn build_catalog_map(entries: &[CatalogTrackingInput]) -> CatalogMap {
    let mut map = BTreeMap::new();
    for entry in entries {
        map.insert(
            (entry.location_id, entry.item_id),
            (entry.track_inventory, entry.is_consignment),
        );
    }
    map
}

fn resolve_tracking(
    catalog: &CatalogMap,
    location_id: [u8; UUID_LEN],
    item_id: [u8; UUID_LEN],
) -> (bool, bool) {
    if let Some(flags) = catalog.get(&(location_id, item_id)) {
        return *flags;
    }
    if let Some(flags) = catalog.get(&(LEGACY_UNSCOPED_LOCATION_ID, item_id)) {
        return *flags;
    }
    (true, false)
}

fn parse_optional_expiry(raw: Option<&str>) -> Result<Option<(IsoDate, String)>, OwnerReportError> {
    match raw {
        None => Ok(None),
        Some(value) if value == EXPIRY_INFINITY_LITERAL => Ok(None),
        Some(value) => Ok(Some((IsoDate::parse(value)?, value.to_owned()))),
    }
}

fn anomaly_cursor_of(row: &InventoryAnomalyRow) -> InventoryBatchCursor {
    InventoryBatchCursor {
        location_id: row.location_id,
        item_id: row.item_id,
        batch_code: row.batch_code.clone(),
        expiry_date_utc: row.expiry_date_utc.clone(),
    }
}

fn expiry_cursor_of(row: &InventoryExpiryAlertRow) -> InventoryExpiryCursor {
    InventoryExpiryCursor {
        expiry_date_utc: row.expiry_date_utc.clone(),
        location_id: row.location_id,
        item_id: row.item_id,
        batch_code: row.batch_code.clone(),
    }
}

fn scan_stock_balances(
    as_of: IsoDate,
    scope: Option<[u8; UUID_LEN]>,
    catalog: &CatalogMap,
    rows: &[StockBalanceInput],
) -> Result<StockScanResult, OwnerReportError> {
    let mut tracked_skus: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();
    let mut tracked_batch_count: u64 = 0;
    let mut total_qty: i128 = 0;
    let mut expiry_accum = ExpiryAccum128::default();
    let mut anomalies = Vec::new();
    let mut expiry_alerts = Vec::new();
    let mut review_count: u64 = 0;

    for row in rows {
        let parsed_expiry = parse_optional_expiry(row.expiry_date_utc.as_deref())?;
        if !location_matches(scope, row.location_id) {
            continue;
        }
        let (track_inventory, is_consignment) =
            resolve_tracking(catalog, row.location_id, row.item_id);
        if !track_inventory {
            continue;
        }
        tracked_skus.insert(row.item_id);
        tracked_batch_count = checked_inc_u64(tracked_batch_count)?;
        total_qty = checked_add_i128(total_qty, i128::from(row.qty_scaled))?;
        review_count = checked_inc_review(review_count, row.needs_review)?;
        let oversell_flag = row.qty_scaled < 0;
        if oversell_flag || row.needs_review {
            anomalies.push(InventoryAnomalyRow {
                location_id: row.location_id,
                item_id: row.item_id,
                batch_code: row.batch_code.clone(),
                expiry_date_utc: parsed_expiry.as_ref().map(|(_, text)| text.clone()),
                qty_scaled: row.qty_scaled,
                oversell_flag,
                is_consignment,
                needs_review: row.needs_review,
            });
        }
        if row.qty_scaled > 0 {
            if let Some((exp_date, exp_text)) = parsed_expiry {
                let days_until_expiry = exp_date.signed_days_since(as_of)?;
                if let Some(bucket) = classify_expiry_bucket(days_until_expiry) {
                    expiry_accum.add(bucket, row.qty_scaled)?;
                    expiry_alerts.push(InventoryExpiryAlertRow {
                        location_id: row.location_id,
                        item_id: row.item_id,
                        batch_code: row.batch_code.clone(),
                        expiry_date_utc: exp_text,
                        qty_scaled: row.qty_scaled,
                        days_until_expiry,
                        bucket,
                        is_consignment,
                    });
                }
            }
        }
    }

    anomalies.sort_by_key(anomaly_cursor_of);
    expiry_alerts.sort_by_key(expiry_cursor_of);
    let tracked_sku_count =
        u64::try_from(tracked_skus.len()).map_err(|_| OwnerReportError::AmountOverflow)?;

    Ok(StockScanResult {
        tracked_sku_count,
        tracked_batch_count,
        total_qty_scaled: i128_to_i64(total_qty)?,
        expiry_summary: expiry_accum.finish()?,
        anomalies,
        expiry_alerts,
        review_count,
    })
}

fn sum_mac_valuation(
    scope: Option<[u8; UUID_LEN]>,
    catalog: &CatalogMap,
    cost_rows: &[StockCostBalanceInput],
) -> Result<(i64, u64), OwnerReportError> {
    let mut total_mac: i128 = 0;
    let mut review_count: u64 = 0;
    for row in cost_rows {
        if row.total_cost_minor < 0 || row.avg_unit_cost_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        if !location_matches(scope, row.location_id) {
            continue;
        }
        let (track_inventory, is_consignment) =
            resolve_tracking(catalog, row.location_id, row.item_id);
        // E-067: consignment inventory is not owned by the store and is excluded from MAC.
        if !track_inventory || is_consignment {
            continue;
        }
        review_count = checked_inc_review(review_count, row.needs_review)?;
        total_mac = checked_add_i128(total_mac, i128::from(row.total_cost_minor))?;
    }
    Ok((i128_to_i64(total_mac)?, review_count))
}

/// Computes Report 4 (FEFO/MAC Inventory Valuation & Expiry Alerts) purely from projection slices.
pub fn compute_inventory_valuation(
    input: &InventoryValuationInput<'_>,
) -> Result<InventoryValuationReport, OwnerReportError> {
    let as_of = IsoDate::parse(input.as_of_date_utc)?;
    let scope = validate_location_scope(input.location_id)?;
    let _ = resolve_page_limit(input.limit)?;

    let catalog = build_catalog_map(input.catalog_tracking);
    let scan = scan_stock_balances(as_of, scope, &catalog, input.stock_balances)?;
    let (total_mac_valuation_minor, cost_reviews) =
        sum_mac_valuation(scope, &catalog, input.stock_cost_balances)?;

    let oversell_anomalies_page = paginate_sorted(
        scan.anomalies,
        input.oversell_after_cursor.as_ref(),
        input.limit,
        anomaly_cursor_of,
    )?;
    let expiry_alerts_page = paginate_sorted(
        scan.expiry_alerts,
        input.expiry_after_cursor.as_ref(),
        input.limit,
        expiry_cursor_of,
    )?;
    let needs_review_count = scan
        .review_count
        .checked_add(cost_reviews)
        .ok_or(OwnerReportError::AmountOverflow)?;

    Ok(InventoryValuationReport {
        as_of_date_utc: input.as_of_date_utc.to_owned(),
        location_id: scope,
        qty_scale: INVENTORY_QTY_SCALE,
        tracked_sku_count: scan.tracked_sku_count,
        tracked_batch_count: scan.tracked_batch_count,
        total_qty_scaled: scan.total_qty_scaled,
        total_mac_valuation_minor,
        expiry_summary: scan.expiry_summary,
        oversell_anomalies_page,
        expiry_alerts_page,
        needs_review_count,
    })
}
