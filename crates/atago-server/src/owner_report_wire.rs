//! Deterministic CBOR wire encoding and decoding for Owner Report endpoints
//! (Fase 12B-4 gamma 1a, E-073, E-106, E-249, E-260).
//!
//! Uses only the frozen `atago_core::cbor` subset (unsigned integers, bytes, text, maps, lists):
//! booleans encode as `0`/`1`, optional fields are omitted when `None`, signed `i64` values
//! encode as `(<field>_abs, <field>_negative)` pairs (`E-106`), and page sizes are capped at
//! `MAX_OWNER_REPORT_WIRE_PAGE_LIMIT` (`256`) so every reply round-trips via
//! `decode_deterministic`.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{MAX_CBOR_COLLECTION_ELEMENTS, UUID_LEN};
use atago_core::owner_report_aging::{
    AgingBucket, AgingBucketSummary, ArAgingCursor, ArAgingInvoiceRow, ArApAgingReport,
    ArInvoiceStatus,
};
use atago_core::owner_report_common::{validate_location_scope, IsoDate, OwnerReportError};
use atago_core::owner_report_inventory::{
    ExpiryAlertBucket, ExpiryBucketSummary, InventoryAnomalyRow, InventoryBatchCursor,
    InventoryExpiryAlertRow, InventoryExpiryCursor, InventoryValuationReport,
};

use crate::api_error::ServerError;
use crate::wire_cbor::{KEY_SERVER_NOW_MICROS, WIRE_SCHEMA_V1};

/// Maximum items per wire page on Owner report HTTP endpoints (matches `cbor.rs` limit).
pub const MAX_OWNER_REPORT_WIRE_PAGE_LIMIT: usize = MAX_CBOR_COLLECTION_ELEMENTS;

const MAX_BATCH_CODE_BYTES: usize = 32;
const CBOR_FALSE: u64 = 0;
const CBOR_TRUE: u64 = 1;

pub(crate) const KEY_SCHEMA: &str = "schema";
pub(crate) const KEY_AS_OF_DATE_UTC: &str = "as_of_date_utc";
pub(crate) const KEY_LOCATION_ID: &str = "location_id";
pub(crate) const KEY_LIMIT: &str = "limit";
pub(crate) const KEY_AFTER_CURSOR: &str = "after_cursor";
const KEY_OVERSELL_AFTER_CURSOR: &str = "oversell_after_cursor";
const KEY_EXPIRY_AFTER_CURSOR: &str = "expiry_after_cursor";
const KEY_SALE_EVENT_ID: &str = "sale_event_id";
const KEY_CUSTOMER_ID: &str = "customer_id";
const KEY_ITEM_ID: &str = "item_id";
const KEY_BATCH_CODE: &str = "batch_code";
const KEY_EXPIRY_DATE_UTC: &str = "expiry_date_utc";
const KEY_DUE_OR_ISSUE_DATE_UTC: &str = "due_or_issue_date_utc";
const KEY_ORIGINAL_MINOR: &str = "original_minor";
const KEY_REMAINING_MINOR: &str = "remaining_minor";
pub(crate) const KEY_STATUS: &str = "status";
const KEY_DAYS_PAST_DUE_ABS: &str = "days_past_due_abs";
const KEY_DAYS_PAST_DUE_NEG: &str = "days_past_due_negative";
const KEY_BUCKET: &str = "bucket";
pub(crate) const KEY_NEEDS_REVIEW: &str = "needs_review";
pub(crate) const KEY_ITEMS: &str = "items";
pub(crate) const KEY_NEXT_CURSOR: &str = "next_cursor";
pub(crate) const KEY_HAS_MORE: &str = "has_more";
pub(crate) const KEY_TOTAL_MATCHING: &str = "total_matching";
const KEY_AR_BUCKETS: &str = "ar_buckets";
const KEY_OPEN_AR_PAGE: &str = "open_ar_page";
const KEY_AR_LEDGER_ABS: &str = "ar_ledger_balance_minor_abs";
const KEY_AR_LEDGER_NEG: &str = "ar_ledger_balance_minor_negative";
const KEY_CUST_ADV_ABS: &str = "customer_advance_minor_abs";
const KEY_CUST_ADV_NEG: &str = "customer_advance_minor_negative";
const KEY_AP_SUP_BAL_ABS: &str = "ap_supplier_balance_minor_abs";
const KEY_AP_SUP_BAL_NEG: &str = "ap_supplier_balance_minor_negative";
const KEY_AP_CONS_BAL_ABS: &str = "ap_consignment_balance_minor_abs";
const KEY_AP_CONS_BAL_NEG: &str = "ap_consignment_balance_minor_negative";
const KEY_TOTAL_AP_BAL_ABS: &str = "total_ap_balance_minor_abs";
const KEY_TOTAL_AP_BAL_NEG: &str = "total_ap_balance_minor_negative";
const KEY_AP_SUP_SETTLED: &str = "ap_supplier_settled_minor";
const KEY_AP_CONS_SETTLED: &str = "ap_consignment_settled_minor";
const KEY_SUPPLIER_SETTLEMENT_COUNT: &str = "supplier_settlement_count";
pub(crate) const KEY_NEEDS_REVIEW_COUNT: &str = "needs_review_count";
const KEY_QTY_SCALE: &str = "qty_scale";
const KEY_TRACKED_SKU_COUNT: &str = "tracked_sku_count";
const KEY_TRACKED_BATCH_COUNT: &str = "tracked_batch_count";
const KEY_TOTAL_QTY_ABS: &str = "total_qty_scaled_abs";
const KEY_TOTAL_QTY_NEG: &str = "total_qty_scaled_negative";
const KEY_TOTAL_MAC_VALUATION: &str = "total_mac_valuation_minor";
const KEY_EXPIRY_SUMMARY: &str = "expiry_summary";
const KEY_OVERSELL_ANOMALIES_PAGE: &str = "oversell_anomalies_page";
const KEY_EXPIRY_ALERTS_PAGE: &str = "expiry_alerts_page";
const KEY_QTY_SCALED: &str = "qty_scaled";
const KEY_QTY_SCALED_ABS: &str = "qty_scaled_abs";
const KEY_QTY_SCALED_NEG: &str = "qty_scaled_negative";
const KEY_OVERSELL_FLAG: &str = "oversell_flag";
const KEY_IS_CONSIGNMENT: &str = "is_consignment";
const KEY_DAYS_UNTIL_EXPIRY_ABS: &str = "days_until_expiry_abs";
const KEY_DAYS_UNTIL_EXPIRY_NEG: &str = "days_until_expiry_negative";

const ALLOWED_AGING_REQ_KEYS: [&str; 5] = [
    KEY_SCHEMA,
    KEY_AS_OF_DATE_UTC,
    KEY_LOCATION_ID,
    KEY_AFTER_CURSOR,
    KEY_LIMIT,
];

const ALLOWED_INVENTORY_REQ_KEYS: [&str; 6] = [
    KEY_SCHEMA,
    KEY_AS_OF_DATE_UTC,
    KEY_LOCATION_ID,
    KEY_OVERSELL_AFTER_CURSOR,
    KEY_EXPIRY_AFTER_CURSOR,
    KEY_LIMIT,
];

const ALLOWED_AGING_CURSOR_KEYS: [&str; 1] = [KEY_SALE_EVENT_ID];

const ALLOWED_BATCH_CURSOR_KEYS: [&str; 4] = [
    KEY_LOCATION_ID,
    KEY_ITEM_ID,
    KEY_BATCH_CODE,
    KEY_EXPIRY_DATE_UTC,
];

const ALLOWED_EXPIRY_CURSOR_KEYS: [&str; 4] = [
    KEY_EXPIRY_DATE_UTC,
    KEY_LOCATION_ID,
    KEY_ITEM_ID,
    KEY_BATCH_CODE,
];

pub(crate) type MapEntries<'a> = &'a [(&'a str, CborValue<'a>)];

/// Decoded request for `POST /v1/owner/reports/aging`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgingReportRequest {
    pub as_of_date_utc: String,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub after_cursor: Option<ArAgingCursor>,
    pub limit: Option<usize>,
}

/// Decoded request for `POST /v1/owner/reports/inventory-valuation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryValuationRequest {
    pub as_of_date_utc: String,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub oversell_after_cursor: Option<InventoryBatchCursor>,
    pub expiry_after_cursor: Option<InventoryExpiryCursor>,
    pub limit: Option<usize>,
}

pub(crate) const fn bool_u64(flag: bool) -> u64 {
    if flag {
        CBOR_TRUE
    } else {
        CBOR_FALSE
    }
}

pub(crate) fn push_signed<'a>(
    entries: &mut Vec<(&'a str, CborValue<'a>)>,
    abs_key: &'a str,
    neg_key: &'a str,
    value: i64,
) {
    entries.push((abs_key, CborValue::Uint(value.unsigned_abs())));
    entries.push((neg_key, CborValue::Uint(bool_u64(value < 0))));
}

pub(crate) fn u64_nonneg(value: i64) -> Result<u64, ServerError> {
    u64::try_from(value).map_err(|_| ServerError::InvalidDatabaseValue)
}

pub(crate) fn lookup<'a>(entries: MapEntries<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, val)| val)
}

pub(crate) fn expect_closed_map<'a>(
    value: &'a CborValue<'a>,
    allowed_keys: &[&str],
) -> Result<MapEntries<'a>, ServerError> {
    let entries = match value {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(ServerError::MalformedWirePayload),
    };
    if entries.iter().any(|(k, _)| !allowed_keys.contains(k)) {
        return Err(ServerError::MalformedWirePayload);
    }
    Ok(entries)
}

pub(crate) fn expect_root_v1<'a>(
    root: &'a CborValue<'a>,
    allowed_keys: &[&str],
) -> Result<MapEntries<'a>, ServerError> {
    let entries = expect_closed_map(root, allowed_keys)?;
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => Ok(entries),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

fn require_text<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a str, ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Text(raw)) => Ok(raw),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn require_uuid16(
    entries: MapEntries<'_>,
    key: &'static str,
) -> Result<[u8; UUID_LEN], ServerError> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => <[u8; UUID_LEN]>::try_from(*raw)
            .map_err(|_| ServerError::InvalidFieldLength { field: key }),
        _ => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn optional_location_scope(
    entries: MapEntries<'_>,
) -> Result<Option<[u8; UUID_LEN]>, ServerError> {
    let loc = match lookup(entries, KEY_LOCATION_ID) {
        None => None,
        Some(CborValue::Bytes(raw)) => {
            Some(
                <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| ServerError::InvalidFieldLength {
                    field: KEY_LOCATION_ID,
                })?,
            )
        }
        Some(_) => return Err(ServerError::MalformedWirePayload),
    };
    validate_location_scope(loc).map_err(ServerError::OwnerReportRejected)
}

pub(crate) fn optional_wire_limit(entries: MapEntries<'_>) -> Result<Option<usize>, ServerError> {
    match lookup(entries, KEY_LIMIT) {
        None => Ok(None),
        Some(CborValue::Uint(val)) => {
            let parsed = usize::try_from(*val).map_err(|_| {
                ServerError::OwnerReportRejected(OwnerReportError::InvalidPageLimit)
            })?;
            if (1..=MAX_OWNER_REPORT_WIRE_PAGE_LIMIT).contains(&parsed) {
                Ok(Some(parsed))
            } else {
                Err(ServerError::OwnerReportRejected(
                    OwnerReportError::InvalidPageLimit,
                ))
            }
        }
        Some(_) => Err(ServerError::MalformedWirePayload),
    }
}

pub(crate) fn parse_iso_date_field(
    entries: MapEntries<'_>,
    key: &str,
) -> Result<String, ServerError> {
    let raw = require_text(entries, key)?;
    IsoDate::parse(raw).map_err(ServerError::OwnerReportRejected)?;
    Ok(raw.to_owned())
}

fn parse_batch_code_field(entries: MapEntries<'_>) -> Result<String, ServerError> {
    let raw = require_text(entries, KEY_BATCH_CODE)?;
    if raw.len() > MAX_BATCH_CODE_BYTES || raw.chars().any(char::is_control) {
        return Err(ServerError::MalformedWirePayload);
    }
    Ok(raw.to_owned())
}

fn decode_aging_cursor(entries: MapEntries<'_>) -> Result<Option<ArAgingCursor>, ServerError> {
    let Some(val) = lookup(entries, KEY_AFTER_CURSOR) else {
        return Ok(None);
    };
    let cursor_entries = expect_closed_map(val, &ALLOWED_AGING_CURSOR_KEYS)?;
    Ok(Some(ArAgingCursor {
        sale_event_id: require_uuid16(cursor_entries, KEY_SALE_EVENT_ID)?,
    }))
}

fn decode_batch_cursor(
    entries: MapEntries<'_>,
) -> Result<Option<InventoryBatchCursor>, ServerError> {
    let Some(val) = lookup(entries, KEY_OVERSELL_AFTER_CURSOR) else {
        return Ok(None);
    };
    let cur = expect_closed_map(val, &ALLOWED_BATCH_CURSOR_KEYS)?;
    let expiry_date_utc = match lookup(cur, KEY_EXPIRY_DATE_UTC) {
        None => None,
        Some(CborValue::Text(raw)) => {
            IsoDate::parse(raw).map_err(ServerError::OwnerReportRejected)?;
            Some((*raw).to_owned())
        }
        Some(_) => return Err(ServerError::MalformedWirePayload),
    };
    Ok(Some(InventoryBatchCursor {
        location_id: require_uuid16(cur, KEY_LOCATION_ID)?,
        item_id: require_uuid16(cur, KEY_ITEM_ID)?,
        batch_code: parse_batch_code_field(cur)?,
        expiry_date_utc,
    }))
}

fn decode_expiry_cursor(
    entries: MapEntries<'_>,
) -> Result<Option<InventoryExpiryCursor>, ServerError> {
    let Some(val) = lookup(entries, KEY_EXPIRY_AFTER_CURSOR) else {
        return Ok(None);
    };
    let cur = expect_closed_map(val, &ALLOWED_EXPIRY_CURSOR_KEYS)?;
    Ok(Some(InventoryExpiryCursor {
        expiry_date_utc: parse_iso_date_field(cur, KEY_EXPIRY_DATE_UTC)?,
        location_id: require_uuid16(cur, KEY_LOCATION_ID)?,
        item_id: require_uuid16(cur, KEY_ITEM_ID)?,
        batch_code: parse_batch_code_field(cur)?,
    }))
}

/// Decodes deterministic CBOR body for `POST /v1/owner/reports/aging`.
pub fn decode_aging_report_request(bytes: &[u8]) -> Result<AgingReportRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_v1(&root, &ALLOWED_AGING_REQ_KEYS)?;
    Ok(AgingReportRequest {
        as_of_date_utc: parse_iso_date_field(entries, KEY_AS_OF_DATE_UTC)?,
        location_id: optional_location_scope(entries)?,
        after_cursor: decode_aging_cursor(entries)?,
        limit: optional_wire_limit(entries)?,
    })
}

/// Decodes deterministic CBOR body for `POST /v1/owner/reports/inventory-valuation`.
pub fn decode_inventory_valuation_request(
    bytes: &[u8],
) -> Result<InventoryValuationRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_v1(&root, &ALLOWED_INVENTORY_REQ_KEYS)?;
    Ok(InventoryValuationRequest {
        as_of_date_utc: parse_iso_date_field(entries, KEY_AS_OF_DATE_UTC)?,
        location_id: optional_location_scope(entries)?,
        oversell_after_cursor: decode_batch_cursor(entries)?,
        expiry_after_cursor: decode_expiry_cursor(entries)?,
        limit: optional_wire_limit(entries)?,
    })
}

const fn invoice_status_str(status: ArInvoiceStatus) -> &'static str {
    match status {
        ArInvoiceStatus::Open => "OPEN",
        ArInvoiceStatus::Partial => "PARTIAL",
        ArInvoiceStatus::Paid => "PAID",
        ArInvoiceStatus::Reversed => "REVERSED",
    }
}

const fn aging_bucket_str(bucket: AgingBucket) -> &'static str {
    match bucket {
        AgingBucket::Current => "CURRENT",
        AgingBucket::Days1To30 => "DAYS_1_TO_30",
        AgingBucket::Days31To60 => "DAYS_31_TO_60",
        AgingBucket::Days61To90 => "DAYS_61_TO_90",
        AgingBucket::Over90Days => "OVER_90_DAYS",
    }
}

const fn expiry_bucket_str(bucket: ExpiryAlertBucket) -> &'static str {
    match bucket {
        ExpiryAlertBucket::Expired => "EXPIRED",
        ExpiryAlertBucket::ExpiringWithin7Days => "EXPIRING_WITHIN_7_DAYS",
        ExpiryAlertBucket::Expiring8To30Days => "EXPIRING_8_TO_30_DAYS",
    }
}

fn aging_buckets_cbor(b: &AgingBucketSummary) -> Result<CborValue<'static>, ServerError> {
    let c0 = u64_nonneg(b.current_minor)?;
    let c1 = u64_nonneg(b.days_1_to_30_minor)?;
    let c2 = u64_nonneg(b.days_31_to_60_minor)?;
    let c3 = u64_nonneg(b.days_61_to_90_minor)?;
    let c4 = u64_nonneg(b.over_90_days_minor)?;
    let tot = u64_nonneg(b.total_open_ar_minor)?;
    Ok(CborValue::Map(vec![
        ("current_minor", CborValue::Uint(c0)),
        ("current_count", CborValue::Uint(b.current_count)),
        ("days_1_to_30_minor", CborValue::Uint(c1)),
        ("days_1_to_30_count", CborValue::Uint(b.days_1_to_30_count)),
        ("days_31_to_60_minor", CborValue::Uint(c2)),
        (
            "days_31_to_60_count",
            CborValue::Uint(b.days_31_to_60_count),
        ),
        ("days_61_to_90_minor", CborValue::Uint(c3)),
        (
            "days_61_to_90_count",
            CborValue::Uint(b.days_61_to_90_count),
        ),
        ("over_90_days_minor", CborValue::Uint(c4)),
        ("over_90_days_count", CborValue::Uint(b.over_90_days_count)),
        ("total_open_ar_minor", CborValue::Uint(tot)),
        (
            "total_open_ar_count",
            CborValue::Uint(b.total_open_ar_count),
        ),
    ]))
}

fn aging_row_cbor<'a>(
    row: &'a ArAgingInvoiceRow,
) -> Result<Vec<(&'a str, CborValue<'a>)>, ServerError> {
    let orig = u64_nonneg(row.original_minor)?;
    let rem = u64_nonneg(row.remaining_minor)?;
    let mut entries = vec![
        (KEY_SALE_EVENT_ID, CborValue::Bytes(&row.sale_event_id)),
        (KEY_CUSTOMER_ID, CborValue::Bytes(&row.customer_id)),
        (KEY_LOCATION_ID, CborValue::Bytes(&row.location_id)),
        (
            KEY_DUE_OR_ISSUE_DATE_UTC,
            CborValue::Text(&row.due_or_issue_date_utc),
        ),
        (KEY_ORIGINAL_MINOR, CborValue::Uint(orig)),
        (KEY_REMAINING_MINOR, CborValue::Uint(rem)),
        (KEY_STATUS, CborValue::Text(invoice_status_str(row.status))),
        (KEY_BUCKET, CborValue::Text(aging_bucket_str(row.bucket))),
        (
            KEY_NEEDS_REVIEW,
            CborValue::Uint(bool_u64(row.needs_review)),
        ),
    ];
    push_signed(
        &mut entries,
        KEY_DAYS_PAST_DUE_ABS,
        KEY_DAYS_PAST_DUE_NEG,
        row.days_past_due,
    );
    Ok(entries)
}

fn aging_page_cbor<'a>(report: &'a ArApAgingReport) -> Result<CborValue<'a>, ServerError> {
    let page = &report.open_ar_page;
    if page.items.len() > MAX_OWNER_REPORT_WIRE_PAGE_LIMIT {
        return Err(ServerError::InternalServerError);
    }
    let mut rows = Vec::with_capacity(page.items.len());
    for row in &page.items {
        rows.push(aging_row_cbor(row)?);
    }
    let mut entries = vec![
        (KEY_ITEMS, CborValue::MapList(rows)),
        (KEY_HAS_MORE, CborValue::Uint(bool_u64(page.has_more))),
        (KEY_TOTAL_MATCHING, CborValue::Uint(page.total_matching)),
    ];
    if let Some(cur) = page.next_cursor.as_ref() {
        entries.push((
            KEY_NEXT_CURSOR,
            CborValue::Map(vec![(
                KEY_SALE_EVENT_ID,
                CborValue::Bytes(&cur.sale_event_id),
            )]),
        ));
    }
    Ok(CborValue::Map(entries))
}

fn push_aging_signed_balances<'a>(
    entries: &mut Vec<(&'a str, CborValue<'a>)>,
    report: &ArApAgingReport,
) {
    push_signed(
        entries,
        KEY_AR_LEDGER_ABS,
        KEY_AR_LEDGER_NEG,
        report.ar_ledger_balance_minor,
    );
    push_signed(
        entries,
        KEY_CUST_ADV_ABS,
        KEY_CUST_ADV_NEG,
        report.customer_advance_minor,
    );
    push_signed(
        entries,
        KEY_AP_SUP_BAL_ABS,
        KEY_AP_SUP_BAL_NEG,
        report.ap_supplier_balance_minor,
    );
    push_signed(
        entries,
        KEY_AP_CONS_BAL_ABS,
        KEY_AP_CONS_BAL_NEG,
        report.ap_consignment_balance_minor,
    );
    push_signed(
        entries,
        KEY_TOTAL_AP_BAL_ABS,
        KEY_TOTAL_AP_BAL_NEG,
        report.total_ap_balance_minor,
    );
}

/// Encodes `ArApAgingReport` (Report 3) into deterministic CBOR bytes.
pub fn encode_aging_report_reply(
    report: &ArApAgingReport,
    server_now_micros: i64,
) -> Result<Vec<u8>, ServerError> {
    let now = u64_nonneg(server_now_micros)?;
    let sup_set = u64_nonneg(report.ap_supplier_settled_minor)?;
    let cons_set = u64_nonneg(report.ap_consignment_settled_minor)?;
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now)),
        (KEY_AS_OF_DATE_UTC, CborValue::Text(&report.as_of_date_utc)),
        (KEY_AR_BUCKETS, aging_buckets_cbor(&report.ar_buckets)?),
        (KEY_OPEN_AR_PAGE, aging_page_cbor(report)?),
        (KEY_AP_SUP_SETTLED, CborValue::Uint(sup_set)),
        (KEY_AP_CONS_SETTLED, CborValue::Uint(cons_set)),
        (
            KEY_SUPPLIER_SETTLEMENT_COUNT,
            CborValue::Uint(report.supplier_settlement_count),
        ),
        (
            KEY_NEEDS_REVIEW_COUNT,
            CborValue::Uint(report.needs_review_count),
        ),
    ];
    if let Some(loc) = report.location_id.as_ref() {
        entries.push((KEY_LOCATION_ID, CborValue::Bytes(loc)));
    }
    push_aging_signed_balances(&mut entries, report);
    encode(&CborValue::Map(entries)).map_err(|_| ServerError::InternalServerError)
}

fn expiry_summary_cbor(s: &ExpiryBucketSummary) -> Result<CborValue<'static>, ServerError> {
    let q0 = u64_nonneg(s.expired_qty_scaled)?;
    let q7 = u64_nonneg(s.expiring_within_7_days_qty_scaled)?;
    let q30 = u64_nonneg(s.expiring_8_to_30_days_qty_scaled)?;
    Ok(CborValue::Map(vec![
        (
            "expired_batch_count",
            CborValue::Uint(s.expired_batch_count),
        ),
        ("expired_qty_scaled", CborValue::Uint(q0)),
        (
            "expiring_within_7_days_batch_count",
            CborValue::Uint(s.expiring_within_7_days_batch_count),
        ),
        ("expiring_within_7_days_qty_scaled", CborValue::Uint(q7)),
        (
            "expiring_8_to_30_days_batch_count",
            CborValue::Uint(s.expiring_8_to_30_days_batch_count),
        ),
        ("expiring_8_to_30_days_qty_scaled", CborValue::Uint(q30)),
    ]))
}

fn anomaly_row_cbor<'a>(row: &'a InventoryAnomalyRow) -> Vec<(&'a str, CborValue<'a>)> {
    let mut entries = vec![
        (KEY_LOCATION_ID, CborValue::Bytes(&row.location_id)),
        (KEY_ITEM_ID, CborValue::Bytes(&row.item_id)),
        (KEY_BATCH_CODE, CborValue::Text(&row.batch_code)),
        (
            KEY_OVERSELL_FLAG,
            CborValue::Uint(bool_u64(row.oversell_flag)),
        ),
        (
            KEY_IS_CONSIGNMENT,
            CborValue::Uint(bool_u64(row.is_consignment)),
        ),
        (
            KEY_NEEDS_REVIEW,
            CborValue::Uint(bool_u64(row.needs_review)),
        ),
    ];
    if let Some(exp) = row.expiry_date_utc.as_deref() {
        entries.push((KEY_EXPIRY_DATE_UTC, CborValue::Text(exp)));
    }
    push_signed(
        &mut entries,
        KEY_QTY_SCALED_ABS,
        KEY_QTY_SCALED_NEG,
        row.qty_scaled,
    );
    entries
}

fn batch_cursor_cbor<'a>(cur: &'a InventoryBatchCursor) -> CborValue<'a> {
    let mut entries = vec![
        (KEY_LOCATION_ID, CborValue::Bytes(&cur.location_id)),
        (KEY_ITEM_ID, CborValue::Bytes(&cur.item_id)),
        (KEY_BATCH_CODE, CborValue::Text(&cur.batch_code)),
    ];
    if let Some(exp) = cur.expiry_date_utc.as_deref() {
        entries.push((KEY_EXPIRY_DATE_UTC, CborValue::Text(exp)));
    }
    CborValue::Map(entries)
}

fn anomalies_page_cbor<'a>(
    report: &'a InventoryValuationReport,
) -> Result<CborValue<'a>, ServerError> {
    let page = &report.oversell_anomalies_page;
    if page.items.len() > MAX_OWNER_REPORT_WIRE_PAGE_LIMIT {
        return Err(ServerError::InternalServerError);
    }
    let rows = page.items.iter().map(anomaly_row_cbor).collect();
    let mut entries = vec![
        (KEY_ITEMS, CborValue::MapList(rows)),
        (KEY_HAS_MORE, CborValue::Uint(bool_u64(page.has_more))),
        (KEY_TOTAL_MATCHING, CborValue::Uint(page.total_matching)),
    ];
    if let Some(cur) = page.next_cursor.as_ref() {
        entries.push((KEY_NEXT_CURSOR, batch_cursor_cbor(cur)));
    }
    Ok(CborValue::Map(entries))
}

fn expiry_alert_row_cbor<'a>(
    row: &'a InventoryExpiryAlertRow,
) -> Result<Vec<(&'a str, CborValue<'a>)>, ServerError> {
    let qty = u64_nonneg(row.qty_scaled)?;
    let mut entries = vec![
        (KEY_LOCATION_ID, CborValue::Bytes(&row.location_id)),
        (KEY_ITEM_ID, CborValue::Bytes(&row.item_id)),
        (KEY_BATCH_CODE, CborValue::Text(&row.batch_code)),
        (KEY_EXPIRY_DATE_UTC, CborValue::Text(&row.expiry_date_utc)),
        (KEY_QTY_SCALED, CborValue::Uint(qty)),
        (KEY_BUCKET, CborValue::Text(expiry_bucket_str(row.bucket))),
        (
            KEY_IS_CONSIGNMENT,
            CborValue::Uint(bool_u64(row.is_consignment)),
        ),
    ];
    push_signed(
        &mut entries,
        KEY_DAYS_UNTIL_EXPIRY_ABS,
        KEY_DAYS_UNTIL_EXPIRY_NEG,
        row.days_until_expiry,
    );
    Ok(entries)
}

fn expiry_alerts_page_cbor<'a>(
    report: &'a InventoryValuationReport,
) -> Result<CborValue<'a>, ServerError> {
    let page = &report.expiry_alerts_page;
    if page.items.len() > MAX_OWNER_REPORT_WIRE_PAGE_LIMIT {
        return Err(ServerError::InternalServerError);
    }
    let mut rows = Vec::with_capacity(page.items.len());
    for row in &page.items {
        rows.push(expiry_alert_row_cbor(row)?);
    }
    let mut entries = vec![
        (KEY_ITEMS, CborValue::MapList(rows)),
        (KEY_HAS_MORE, CborValue::Uint(bool_u64(page.has_more))),
        (KEY_TOTAL_MATCHING, CborValue::Uint(page.total_matching)),
    ];
    if let Some(cur) = page.next_cursor.as_ref() {
        entries.push((
            KEY_NEXT_CURSOR,
            CborValue::Map(vec![
                (KEY_EXPIRY_DATE_UTC, CborValue::Text(&cur.expiry_date_utc)),
                (KEY_LOCATION_ID, CborValue::Bytes(&cur.location_id)),
                (KEY_ITEM_ID, CborValue::Bytes(&cur.item_id)),
                (KEY_BATCH_CODE, CborValue::Text(&cur.batch_code)),
            ]),
        ));
    }
    Ok(CborValue::Map(entries))
}

/// Encodes `InventoryValuationReport` (Report 4) into deterministic CBOR bytes.
pub fn encode_inventory_valuation_reply(
    report: &InventoryValuationReport,
    server_now_micros: i64,
) -> Result<Vec<u8>, ServerError> {
    let now = u64_nonneg(server_now_micros)?;
    let mac = u64_nonneg(report.total_mac_valuation_minor)?;
    let skus = report.tracked_sku_count;
    let batches = report.tracked_batch_count;
    let reviews = report.needs_review_count;
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now)),
        (KEY_AS_OF_DATE_UTC, CborValue::Text(&report.as_of_date_utc)),
        (KEY_QTY_SCALE, CborValue::Uint(report.qty_scale)),
        (KEY_TRACKED_SKU_COUNT, CborValue::Uint(skus)),
        (KEY_TRACKED_BATCH_COUNT, CborValue::Uint(batches)),
        (KEY_TOTAL_MAC_VALUATION, CborValue::Uint(mac)),
        (
            KEY_EXPIRY_SUMMARY,
            expiry_summary_cbor(&report.expiry_summary)?,
        ),
        (KEY_OVERSELL_ANOMALIES_PAGE, anomalies_page_cbor(report)?),
        (KEY_EXPIRY_ALERTS_PAGE, expiry_alerts_page_cbor(report)?),
        (KEY_NEEDS_REVIEW_COUNT, CborValue::Uint(reviews)),
    ];
    if let Some(loc) = report.location_id.as_ref() {
        entries.push((KEY_LOCATION_ID, CborValue::Bytes(loc)));
    }
    push_signed(
        &mut entries,
        KEY_TOTAL_QTY_ABS,
        KEY_TOTAL_QTY_NEG,
        report.total_qty_scaled,
    );
    encode(&CborValue::Map(entries)).map_err(|_| ServerError::InternalServerError)
}
