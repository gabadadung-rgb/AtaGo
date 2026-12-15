//! Pure unit tests for Owner Report 3 & 4 deterministic CBOR wire codec and structured error
//! mapping (Fase 12B-4 gamma 1a step 5; E-073, E-106, E-249, E-260).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{INVENTORY_QTY_SCALE, LEGACY_UNSCOPED_LOCATION_ID, UUID_LEN};
use atago_core::owner_report_aging::{
    AgingBucket, AgingBucketSummary, ArAgingCursor, ArAgingInvoiceRow, ArApAgingReport,
    ArInvoiceStatus,
};
use atago_core::owner_report_common::{CursorPage, OwnerReportError};
use atago_core::owner_report_inventory::{
    ExpiryAlertBucket, ExpiryBucketSummary, InventoryAnomalyRow, InventoryBatchCursor,
    InventoryExpiryAlertRow, InventoryExpiryCursor, InventoryValuationReport,
};
use atago_server::api_error::ServerError;
use atago_server::owner_report_wire::{
    decode_aging_report_request, decode_inventory_valuation_request, encode_aging_report_reply,
    encode_inventory_valuation_reply, AgingReportRequest, InventoryValuationRequest,
    MAX_OWNER_REPORT_WIRE_PAGE_LIMIT,
};
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use http::StatusCode;

const LOC_A: [u8; UUID_LEN] = [0xa1; UUID_LEN];
const SALE_1: [u8; UUID_LEN] = [0xb1; UUID_LEN];
const CUST_1: [u8; UUID_LEN] = [0xc1; UUID_LEN];
const ITEM_1: [u8; UUID_LEN] = [0xd1; UUID_LEN];
const NOW_US: i64 = 1_765_756_800_000_000;

fn map_get<'a>(val: &'a CborValue<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    match val {
        CborValue::Map(entries) => entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn first_row<'a>(val: &'a CborValue<'a>) -> CborValue<'a> {
    let rows = match val {
        CborValue::MapList(rows) => rows,
        _ => unreachable!("expected non-empty CBOR MapList"),
    };
    CborValue::Map(rows.first().unwrap().clone())
}

#[test]
fn structured_owner_report_errors_map_status_codes_and_indonesian_messages() {
    let unavail = ServerError::OwnerReportConnectorUnavailable;
    assert_eq!(unavail.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unavail.error_code(), "OWNER_REPORT_UNAVAILABLE");
    assert!(!unavail.to_string().is_empty());

    let client_cases = [
        (OwnerReportError::RangeTooLarge, "REPORT_RANGE_TOO_LARGE"),
        (
            OwnerReportError::InvalidDateRange,
            "REPORT_INVALID_DATE_RANGE",
        ),
        (
            OwnerReportError::InvalidPageLimit,
            "REPORT_INVALID_PAGE_LIMIT",
        ),
        (
            OwnerReportError::TooManyAccounts,
            "REPORT_TOO_MANY_ACCOUNTS",
        ),
        (OwnerReportError::InvalidDate, "REPORT_INVALID_DATE"),
        (
            OwnerReportError::InvalidLocationId,
            "REPORT_INVALID_LOCATION_ID",
        ),
    ];
    for (inner, code) in client_cases {
        let err = ServerError::OwnerReportRejected(inner);
        assert_eq!(err.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err.error_code(), code);
        assert_eq!(err.to_string(), inner.to_string());
    }

    let internal_cases = [
        (OwnerReportError::AmountOverflow, "REPORT_AMOUNT_OVERFLOW"),
        (OwnerReportError::LedgerImbalance, "REPORT_LEDGER_IMBALANCE"),
        (OwnerReportError::NegativeAmount, "REPORT_NEGATIVE_AMOUNT"),
    ];
    for (inner, code) in internal_cases {
        let err = ServerError::OwnerReportRejected(inner);
        assert_eq!(err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.error_code(), code);
        assert_eq!(err.to_string(), inner.to_string());
    }
}

#[test]
fn aging_request_decodes_valid_payloads_and_rejects_invalid_bounds() {
    assert_eq!(MAX_OWNER_REPORT_WIRE_PAGE_LIMIT, 256);

    let full_raw = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        ("location_id", CborValue::Bytes(&LOC_A)),
        (
            "after_cursor",
            CborValue::Map(vec![("sale_event_id", CborValue::Bytes(&SALE_1))]),
        ),
        ("limit", CborValue::Uint(256)),
    ]))
    .unwrap();
    let decoded = decode_aging_report_request(&full_raw).unwrap();
    assert_eq!(
        decoded,
        AgingReportRequest {
            as_of_date_utc: String::from("2026-06-30"),
            location_id: Some(LOC_A),
            after_cursor: Some(ArAgingCursor {
                sale_event_id: SALE_1,
            }),
            limit: Some(256),
        }
    );

    let min_raw = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
    ]))
    .unwrap();
    let minimal = decode_aging_report_request(&min_raw).unwrap();
    assert_eq!(minimal.location_id, None);
    assert_eq!(minimal.after_cursor, None);
    assert_eq!(minimal.limit, None);

    let over_limit = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        ("limit", CborValue::Uint(257)),
    ]))
    .unwrap();
    assert_eq!(
        decode_aging_report_request(&over_limit),
        Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidPageLimit
        ))
    );

    let zero_limit = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        ("limit", CborValue::Uint(0)),
    ]))
    .unwrap();
    assert_eq!(
        decode_aging_report_request(&zero_limit),
        Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidPageLimit
        ))
    );

    let zero_loc = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        (
            "location_id",
            CborValue::Bytes(&LEGACY_UNSCOPED_LOCATION_ID),
        ),
    ]))
    .unwrap();
    assert_eq!(
        decode_aging_report_request(&zero_loc),
        Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidLocationId
        ))
    );

    let bad_date = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2025-02-29")),
    ]))
    .unwrap();
    assert_eq!(
        decode_aging_report_request(&bad_date),
        Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidDate
        ))
    );

    let extra_key = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        ("extra", CborValue::Uint(1)),
    ]))
    .unwrap();
    assert_eq!(
        decode_aging_report_request(&extra_key),
        Err(ServerError::MalformedWirePayload)
    );
}

#[test]
fn inventory_request_decodes_both_cursors_and_rejects_bad_cursor_fields() {
    let raw = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        ("location_id", CborValue::Bytes(&LOC_A)),
        (
            "oversell_after_cursor",
            CborValue::Map(vec![
                ("location_id", CborValue::Bytes(&LOC_A)),
                ("item_id", CborValue::Bytes(&ITEM_1)),
                ("batch_code", CborValue::Text("B-01")),
            ]),
        ),
        (
            "expiry_after_cursor",
            CborValue::Map(vec![
                ("expiry_date_utc", CborValue::Text("2026-07-05")),
                ("location_id", CborValue::Bytes(&LOC_A)),
                ("item_id", CborValue::Bytes(&ITEM_1)),
                ("batch_code", CborValue::Text("B-01")),
            ]),
        ),
        ("limit", CborValue::Uint(50)),
    ]))
    .unwrap();
    let decoded = decode_inventory_valuation_request(&raw).unwrap();
    assert_eq!(
        decoded,
        InventoryValuationRequest {
            as_of_date_utc: String::from("2026-06-30"),
            location_id: Some(LOC_A),
            oversell_after_cursor: Some(InventoryBatchCursor {
                location_id: LOC_A,
                item_id: ITEM_1,
                batch_code: String::from("B-01"),
                expiry_date_utc: None,
            }),
            expiry_after_cursor: Some(InventoryExpiryCursor {
                expiry_date_utc: String::from("2026-07-05"),
                location_id: LOC_A,
                item_id: ITEM_1,
                batch_code: String::from("B-01"),
            }),
            limit: Some(50),
        }
    );

    let ctrl_batch = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        (
            "oversell_after_cursor",
            CborValue::Map(vec![
                ("location_id", CborValue::Bytes(&LOC_A)),
                ("item_id", CborValue::Bytes(&ITEM_1)),
                ("batch_code", CborValue::Text("BAD\nBATCH")),
            ]),
        ),
    ]))
    .unwrap();
    assert_eq!(
        decode_inventory_valuation_request(&ctrl_batch),
        Err(ServerError::MalformedWirePayload)
    );

    let inf_expiry = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-30")),
        (
            "oversell_after_cursor",
            CborValue::Map(vec![
                ("location_id", CborValue::Bytes(&LOC_A)),
                ("item_id", CborValue::Bytes(&ITEM_1)),
                ("batch_code", CborValue::Text("")),
                ("expiry_date_utc", CborValue::Text("infinity")),
            ]),
        ),
    ]))
    .unwrap();
    assert_eq!(
        decode_inventory_valuation_request(&inf_expiry),
        Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidDate
        ))
    );
}

#[test]
fn aging_reply_roundtrips_deterministic_cbor_with_signed_balances() {
    let report = ArApAgingReport {
        as_of_date_utc: String::from("2026-06-30"),
        location_id: Some(LOC_A),
        ar_buckets: AgingBucketSummary {
            current_minor: 10_000,
            current_count: 1,
            total_open_ar_minor: 10_000,
            total_open_ar_count: 1,
            ..AgingBucketSummary::default()
        },
        open_ar_page: CursorPage {
            items: vec![ArAgingInvoiceRow {
                sale_event_id: SALE_1,
                customer_id: CUST_1,
                location_id: LOC_A,
                due_or_issue_date_utc: String::from("2026-07-05"),
                original_minor: 10_000,
                remaining_minor: 10_000,
                status: ArInvoiceStatus::Open,
                days_past_due: -5,
                bucket: AgingBucket::Current,
                needs_review: true,
            }],
            next_cursor: Some(ArAgingCursor {
                sale_event_id: SALE_1,
            }),
            has_more: true,
            total_matching: 2,
        },
        ar_ledger_balance_minor: 10_000,
        customer_advance_minor: -500,
        ap_supplier_balance_minor: 6_000,
        ap_consignment_balance_minor: -100,
        total_ap_balance_minor: 5_900,
        ap_supplier_settled_minor: 2_000,
        ap_consignment_settled_minor: 500,
        supplier_settlement_count: 2,
        needs_review_count: 1,
    };

    let bytes = encode_aging_report_reply(&report, NOW_US).unwrap();
    let root = decode_deterministic(&bytes).unwrap();
    assert_eq!(
        map_get(&root, "schema"),
        Some(&CborValue::Uint(WIRE_SCHEMA_V1))
    );
    assert_eq!(
        map_get(&root, "customer_advance_minor_abs"),
        Some(&CborValue::Uint(500))
    );
    assert_eq!(
        map_get(&root, "customer_advance_minor_negative"),
        Some(&CborValue::Uint(1))
    );
    assert_eq!(
        map_get(&root, "ap_consignment_balance_minor_abs"),
        Some(&CborValue::Uint(100))
    );
    assert_eq!(
        map_get(&root, "ap_consignment_balance_minor_negative"),
        Some(&CborValue::Uint(1))
    );
    assert_eq!(
        map_get(&root, "ar_ledger_balance_minor_negative"),
        Some(&CborValue::Uint(0))
    );
    let page = map_get(&root, "open_ar_page").unwrap();
    assert_eq!(map_get(page, "has_more"), Some(&CborValue::Uint(1)));
    let row0 = first_row(map_get(page, "items").unwrap());
    assert_eq!(
        map_get(&row0, "days_past_due_abs"),
        Some(&CborValue::Uint(5))
    );
    assert_eq!(
        map_get(&row0, "days_past_due_negative"),
        Some(&CborValue::Uint(1))
    );
    assert_eq!(map_get(&row0, "bucket"), Some(&CborValue::Text("CURRENT")));
}

#[test]
fn inventory_reply_roundtrips_deterministic_cbor_and_rejects_over_256_items() {
    let report = InventoryValuationReport {
        as_of_date_utc: String::from("2026-06-30"),
        location_id: None,
        qty_scale: INVENTORY_QTY_SCALE,
        tracked_sku_count: 2,
        tracked_batch_count: 2,
        total_qty_scaled: -5_000,
        total_mac_valuation_minor: 50_000,
        expiry_summary: ExpiryBucketSummary {
            expired_batch_count: 1,
            expired_qty_scaled: 10_000,
            ..ExpiryBucketSummary::default()
        },
        oversell_anomalies_page: CursorPage {
            items: vec![InventoryAnomalyRow {
                location_id: LOC_A,
                item_id: ITEM_1,
                batch_code: String::new(),
                expiry_date_utc: None,
                qty_scaled: -15_000,
                oversell_flag: true,
                is_consignment: false,
                needs_review: true,
            }],
            next_cursor: None,
            has_more: false,
            total_matching: 1,
        },
        expiry_alerts_page: CursorPage {
            items: vec![InventoryExpiryAlertRow {
                location_id: LOC_A,
                item_id: ITEM_1,
                batch_code: String::from("B-EXP"),
                expiry_date_utc: String::from("2026-06-29"),
                qty_scaled: 10_000,
                days_until_expiry: -1,
                bucket: ExpiryAlertBucket::Expired,
                is_consignment: true,
            }],
            next_cursor: Some(InventoryExpiryCursor {
                expiry_date_utc: String::from("2026-06-29"),
                location_id: LOC_A,
                item_id: ITEM_1,
                batch_code: String::from("B-EXP"),
            }),
            has_more: true,
            total_matching: 2,
        },
        needs_review_count: 1,
    };

    let bytes = encode_inventory_valuation_reply(&report, NOW_US).unwrap();
    let root = decode_deterministic(&bytes).unwrap();
    assert_eq!(map_get(&root, "location_id"), None);
    assert_eq!(
        map_get(&root, "total_qty_scaled_abs"),
        Some(&CborValue::Uint(5_000))
    );
    assert_eq!(
        map_get(&root, "total_qty_scaled_negative"),
        Some(&CborValue::Uint(1))
    );
    let alerts_page = map_get(&root, "expiry_alerts_page").unwrap();
    let alert0 = first_row(map_get(alerts_page, "items").unwrap());
    assert_eq!(
        map_get(&alert0, "days_until_expiry_abs"),
        Some(&CborValue::Uint(1))
    );
    assert_eq!(
        map_get(&alert0, "days_until_expiry_negative"),
        Some(&CborValue::Uint(1))
    );
    assert_eq!(
        map_get(&alert0, "bucket"),
        Some(&CborValue::Text("EXPIRED"))
    );

    let mut oversized = report;
    oversized.oversell_anomalies_page.items = vec![
        InventoryAnomalyRow {
            location_id: LOC_A,
            item_id: ITEM_1,
            batch_code: String::new(),
            expiry_date_utc: None,
            qty_scaled: -1,
            oversell_flag: true,
            is_consignment: false,
            needs_review: false,
        };
        MAX_OWNER_REPORT_WIRE_PAGE_LIMIT + 1
    ];
    assert_eq!(
        encode_inventory_valuation_reply(&oversized, NOW_US),
        Err(ServerError::InternalServerError)
    );
}
