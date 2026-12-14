//! Contract tests for Fase 12B-4, slice alpha-4 (ADR-0170 D6, D8, R2; RFC 12B-4 sections 7.1-7.2).
//!
//! Covers deterministic keyset cursor pagination, Report 3 (AR/AP Aging), Report 4 (FEFO/MAC
//! Inventory Valuation & Expiry Alerts), Report 5 (Cashier Shift Audit, EDC Channel Recap, >48h
//! `aged_clearing_alerts`, and SPEC-12B2-002..004 known limitations), branch isolation, random-order
//! determinism, `i128 -> i64` overflow protection, and the R2 Zero-HPP client isolation guard.
//! Written first (TDD Red).

use std::fs;
use std::path::{Path, PathBuf};

use atago_core::ar_credit_common::{ACCOUNT_AP_CONSIGNMENT, ACCOUNT_AP_SUPPLIER};
use atago_core::constants::{INVENTORY_QTY_SCALE, LEGACY_UNSCOPED_LOCATION_ID, UUID_LEN};
use atago_core::digital_payment_common::{
    ClearingChannel, ACCOUNT_BANK_QRIS, ACCOUNT_CLEARING_DIGITAL_PAYMENT,
    ACCOUNT_CLEARING_EDC_CREDIT, ACCOUNT_CLEARING_EDC_DEBIT,
};
use atago_core::owner_report_aging::{
    classify_aging_bucket, compute_ar_ap_aging, AgingBucket, ApLiabilityKind, ArAgingCursor,
    ArApAgingInput, ArInvoiceStatus, ArOpenInvoiceInput, CustomerAdvanceBalanceInput,
    SupplierApSettlementInput, AGING_BUCKET_1_TO_30_MAX_DAYS, AGING_BUCKET_31_TO_60_MAX_DAYS,
    AGING_BUCKET_61_TO_90_MAX_DAYS,
};
use atago_core::owner_report_common::{
    paginate_sorted, resolve_page_limit, AccountRollupInput, IsoDate, OwnerReportError,
    DEFAULT_REPORT_PAGE_LIMIT, MAX_REPORT_PAGE_LIMIT,
};
use atago_core::owner_report_inventory::{
    classify_expiry_bucket, compute_inventory_valuation, CatalogTrackingInput, ExpiryAlertBucket,
    InventoryBatchCursor, InventoryExpiryCursor, InventoryValuationInput, StockBalanceInput,
    StockCostBalanceInput, EXPIRY_INFINITY_LITERAL, EXPIRY_URGENT_MAX_DAYS,
    EXPIRY_WARNING_MAX_DAYS,
};
use atago_core::owner_report_shift_audit::{
    compute_shift_audit, CashierShiftAuditInput, DailyCloseAuditInput, NonCashChannelRecap,
    ShiftAuditCursor, ShiftAuditInput, ShiftAuditStatus, ShiftNonCashLegInput,
    ShiftVarianceDirection, TreasuryMovementAuditInput, SHIFT_AUDIT_KNOWN_LIMITATIONS,
};
use atago_core::owner_report_trial_balance::UnsettledClearingInput;
use atago_core::sale_journal_match::ACCOUNT_AR_RECEIVABLE;
use atago_core::shift_cash_common::{ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT};

const HOURS_48_MICROS: i64 = 48 * 3_600 * 1_000_000;
const BASE_AS_OF_MICROS: i64 = 1_765_756_800_000_000;

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn rollup(
    location_id: [u8; UUID_LEN],
    date: &str,
    account: &str,
    debit_minor: i64,
    credit_minor: i64,
    entry_count: i64,
) -> AccountRollupInput {
    AccountRollupInput {
        location_id,
        business_date_utc: String::from(date),
        account_code: String::from(account),
        debit_minor,
        credit_minor,
        entry_count,
    }
}

struct InvoiceRowSpec<'a> {
    sale_event_id: [u8; UUID_LEN],
    customer_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    due_or_issue_date_utc: &'a str,
    original_minor: i64,
    remaining_minor: i64,
    status: ArInvoiceStatus,
    needs_review: bool,
}

fn open_invoice(spec: InvoiceRowSpec<'_>) -> ArOpenInvoiceInput {
    ArOpenInvoiceInput {
        sale_event_id: spec.sale_event_id,
        customer_id: spec.customer_id,
        location_id: spec.location_id,
        due_or_issue_date_utc: String::from(spec.due_or_issue_date_utc),
        original_minor: spec.original_minor,
        remaining_minor: spec.remaining_minor,
        status: spec.status,
        needs_review: spec.needs_review,
    }
}

fn clearing_item(
    location_id: [u8; UUID_LEN],
    account_code: &str,
    external_ref: &str,
    amount_minor: i64,
    occurred_at_us: i64,
) -> UnsettledClearingInput {
    UnsettledClearingInput {
        location_id,
        account_code: String::from(account_code),
        external_ref: String::from(external_ref),
        amount_minor,
        occurred_at_us,
    }
}

fn collect_rs_files_sorted(root: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(root)?
        .map(|res| res.map(|entry| entry.path()))
        .collect::<std::io::Result<_>>()?;
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files_sorted(&path, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 1. Shared cursor pagination & signed ISO-8601 date arithmetic
// ---------------------------------------------------------------------------------------------

#[test]
fn cursor_pagination_and_signed_date_arithmetic_enforce_bounds_and_stability(
) -> Result<(), OwnerReportError> {
    assert_eq!(AGING_BUCKET_1_TO_30_MAX_DAYS, 30);
    assert_eq!(AGING_BUCKET_31_TO_60_MAX_DAYS, 60);
    assert_eq!(AGING_BUCKET_61_TO_90_MAX_DAYS, 90);
    assert_eq!(EXPIRY_URGENT_MAX_DAYS, 7);
    assert_eq!(EXPIRY_WARNING_MAX_DAYS, 30);
    assert_eq!(EXPIRY_INFINITY_LITERAL, "infinity");

    let feb29 = IsoDate::parse("2024-02-29")?;
    let mar01 = IsoDate::parse("2024-03-01")?;
    assert_eq!(mar01.signed_days_since(feb29)?, 1);
    assert_eq!(feb29.signed_days_since(mar01)?, -1);
    assert_eq!(feb29.signed_days_since(feb29)?, 0);

    assert_eq!(resolve_page_limit(None)?, DEFAULT_REPORT_PAGE_LIMIT);
    assert_eq!(resolve_page_limit(Some(1))?, 1);
    assert_eq!(
        resolve_page_limit(Some(MAX_REPORT_PAGE_LIMIT))?,
        MAX_REPORT_PAGE_LIMIT
    );
    assert_eq!(
        resolve_page_limit(Some(0)),
        Err(OwnerReportError::InvalidPageLimit)
    );
    assert_eq!(
        resolve_page_limit(Some(MAX_REPORT_PAGE_LIMIT + 1)),
        Err(OwnerReportError::InvalidPageLimit)
    );

    let items = vec![10_u32, 20, 30, 40, 50];
    let p1 = paginate_sorted(items.clone(), None, Some(2), |v| *v)?;
    assert_eq!(p1.items, vec![10, 20]);
    assert_eq!(p1.next_cursor, Some(20));
    assert!(p1.has_more);
    assert_eq!(p1.total_matching, 5);

    let p2 = paginate_sorted(items.clone(), p1.next_cursor.as_ref(), Some(2), |v| *v)?;
    assert_eq!(p2.items, vec![30, 40]);
    assert_eq!(p2.next_cursor, Some(40));
    assert!(p2.has_more);
    assert_eq!(p2.total_matching, 5);

    let p3 = paginate_sorted(items.clone(), p2.next_cursor.as_ref(), Some(2), |v| *v)?;
    assert_eq!(p3.items, vec![50]);
    assert_eq!(p3.next_cursor, None);
    assert!(!p3.has_more);
    assert_eq!(p3.total_matching, 5);

    let p4 = paginate_sorted(items, Some(&50), Some(2), |v| *v)?;
    assert!(p4.items.is_empty());
    assert_eq!(p4.next_cursor, None);
    assert!(!p4.has_more);
    assert_eq!(p4.total_matching, 5);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 2. Report 3: AR/AP Aging (RFC 12B-4 section 7.2 item 3)
// ---------------------------------------------------------------------------------------------

#[test]
fn ar_ap_aging_classifies_exact_boundaries_advances_ap_rollups_and_cursor_pages(
) -> Result<(), OwnerReportError> {
    assert_eq!(classify_aging_bucket(-5), AgingBucket::Current);
    assert_eq!(classify_aging_bucket(0), AgingBucket::Current);
    assert_eq!(classify_aging_bucket(1), AgingBucket::Days1To30);
    assert_eq!(classify_aging_bucket(30), AgingBucket::Days1To30);
    assert_eq!(classify_aging_bucket(31), AgingBucket::Days31To60);
    assert_eq!(classify_aging_bucket(60), AgingBucket::Days31To60);
    assert_eq!(classify_aging_bucket(61), AgingBucket::Days61To90);
    assert_eq!(classify_aging_bucket(90), AgingBucket::Days61To90);
    assert_eq!(classify_aging_bucket(91), AgingBucket::Over90Days);

    let loc_a = id(0x0a);
    let loc_b = id(0x0b);
    let cust_1 = id(0xc1);
    let cust_2 = id(0xc2);
    let cust_3 = id(0xc3);
    let cust_4 = id(0xc4);
    let sup_1 = id(0xd1);

    let invoices = vec![
        // Exact boundary points relative to as_of = 2026-12-14
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x01),
            customer_id: cust_1,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-12-19",
            original_minor: 10_000,
            remaining_minor: 10_000,
            status: ArInvoiceStatus::Open,
            needs_review: false,
        }), // -5d -> Current
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x02),
            customer_id: cust_1,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-12-14",
            original_minor: 25_000,
            remaining_minor: 20_000,
            status: ArInvoiceStatus::Partial,
            needs_review: false,
        }), // 0d -> Current
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x03),
            customer_id: cust_1,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-12-13",
            original_minor: 30_000,
            remaining_minor: 30_000,
            status: ArInvoiceStatus::Open,
            needs_review: true,
        }), // 1d -> 1..=30
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x04),
            customer_id: cust_1,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-11-14",
            original_minor: 40_000,
            remaining_minor: 40_000,
            status: ArInvoiceStatus::Open,
            needs_review: false,
        }), // 30d -> 1..=30
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x05),
            customer_id: cust_2,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-11-13",
            original_minor: 50_000,
            remaining_minor: 50_000,
            status: ArInvoiceStatus::Open,
            needs_review: false,
        }), // 31d -> 31..=60
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x06),
            customer_id: cust_2,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-10-15",
            original_minor: 60_000,
            remaining_minor: 60_000,
            status: ArInvoiceStatus::Partial,
            needs_review: false,
        }), // 60d -> 31..=60
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x07),
            customer_id: cust_2,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-10-14",
            original_minor: 70_000,
            remaining_minor: 70_000,
            status: ArInvoiceStatus::Open,
            needs_review: false,
        }), // 61d -> 61..=90
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x08),
            customer_id: cust_2,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-09-15",
            original_minor: 80_000,
            remaining_minor: 80_000,
            status: ArInvoiceStatus::Open,
            needs_review: true,
        }), // 90d -> 61..=90
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x09),
            customer_id: cust_2,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-09-14",
            original_minor: 90_000,
            remaining_minor: 90_000,
            status: ArInvoiceStatus::Open,
            needs_review: false,
        }), // 91d -> >90
        // Paid & Reversed invoices: excluded from aging buckets, needs_review still counted
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x0a),
            customer_id: cust_1,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-09-01",
            original_minor: 100_000,
            remaining_minor: 0,
            status: ArInvoiceStatus::Paid,
            needs_review: true,
        }),
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x0b),
            customer_id: cust_1,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-09-01",
            original_minor: 100_000,
            remaining_minor: 0,
            status: ArInvoiceStatus::Reversed,
            needs_review: false,
        }),
        // Other branch invoice: ignored when scoped to loc_a
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x0c),
            customer_id: cust_4,
            location_id: loc_b,
            due_or_issue_date_utc: "2026-09-14",
            original_minor: 111_000,
            remaining_minor: 111_000,
            status: ArInvoiceStatus::Open,
            needs_review: true,
        }),
    ];

    let advances = vec![
        CustomerAdvanceBalanceInput {
            customer_id: cust_1,
            location_id: Some(loc_a),
            balance_minor: 75_000,
            needs_review: false,
        },
        // Negative advance balance allowed per E-185
        CustomerAdvanceBalanceInput {
            customer_id: cust_2,
            location_id: Some(loc_a),
            balance_minor: -5_000,
            needs_review: true,
        },
        // Tenant-level advance balance (0042): excluded on single-branch filter, included on None
        CustomerAdvanceBalanceInput {
            customer_id: cust_3,
            location_id: None,
            balance_minor: 40_000,
            needs_review: true,
        },
        CustomerAdvanceBalanceInput {
            customer_id: cust_4,
            location_id: Some(loc_b),
            balance_minor: 25_000,
            needs_review: false,
        },
    ];

    let ap_settlements = vec![
        SupplierApSettlementInput {
            event_id: id(0xe1),
            supplier_id: sup_1,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-10"),
            liability_kind: ApLiabilityKind::ApSupplier,
            amount_minor: 120_000,
            needs_review: false,
        },
        SupplierApSettlementInput {
            event_id: id(0xe2),
            supplier_id: sup_1,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-14"),
            liability_kind: ApLiabilityKind::ApConsignment,
            amount_minor: 45_000,
            needs_review: true,
        },
        // After as_of_date_utc -> excluded
        SupplierApSettlementInput {
            event_id: id(0xe3),
            supplier_id: sup_1,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-15"),
            liability_kind: ApLiabilityKind::ApSupplier,
            amount_minor: 99_000,
            needs_review: true,
        },
        // Other branch -> excluded when scoped to loc_a
        SupplierApSettlementInput {
            event_id: id(0xe4),
            supplier_id: sup_1,
            location_id: loc_b,
            business_date_utc: String::from("2026-12-12"),
            liability_kind: ApLiabilityKind::ApSupplier,
            amount_minor: 60_000,
            needs_review: false,
        },
    ];

    let rollups = vec![
        rollup(
            loc_a,
            "2026-12-10",
            ACCOUNT_AR_RECEIVABLE,
            500_000,
            50_000,
            6,
        ),
        rollup(
            loc_a,
            "2026-12-11",
            ACCOUNT_AP_SUPPLIER,
            120_000,
            420_000,
            4,
        ),
        rollup(
            loc_a,
            "2026-12-12",
            ACCOUNT_AP_CONSIGNMENT,
            45_000,
            125_000,
            2,
        ),
        // After as_of_date_utc -> excluded
        rollup(loc_a, "2026-12-15", ACCOUNT_AP_SUPPLIER, 0, 500_000, 1),
        // Other branch -> excluded when scoped to loc_a
        rollup(loc_b, "2026-12-12", ACCOUNT_AP_SUPPLIER, 0, 200_000, 1),
        rollup(loc_b, "2026-12-12", ACCOUNT_AR_RECEIVABLE, 111_000, 0, 1),
    ];

    // Page 1 of 3 (limit = 3 across 9 open invoices on loc_a)
    let page1 = compute_ar_ap_aging(&ArApAgingInput {
        as_of_date_utc: "2026-12-14",
        location_id: Some(loc_a),
        after_cursor: None,
        limit: Some(3),
        open_invoices: &invoices,
        customer_advance_balances: &advances,
        supplier_ap_settlements: &ap_settlements,
        rollup_rows: &rollups,
    })?;

    assert_eq!(page1.as_of_date_utc, "2026-12-14");
    assert_eq!(page1.location_id, Some(loc_a));
    assert_eq!(page1.ar_buckets.current_minor, 30_000);
    assert_eq!(page1.ar_buckets.current_count, 2);
    assert_eq!(page1.ar_buckets.days_1_to_30_minor, 70_000);
    assert_eq!(page1.ar_buckets.days_1_to_30_count, 2);
    assert_eq!(page1.ar_buckets.days_31_to_60_minor, 110_000);
    assert_eq!(page1.ar_buckets.days_31_to_60_count, 2);
    assert_eq!(page1.ar_buckets.days_61_to_90_minor, 150_000);
    assert_eq!(page1.ar_buckets.days_61_to_90_count, 2);
    assert_eq!(page1.ar_buckets.over_90_days_minor, 90_000);
    assert_eq!(page1.ar_buckets.over_90_days_count, 1);
    assert_eq!(page1.ar_buckets.total_open_ar_minor, 450_000);
    assert_eq!(page1.ar_buckets.total_open_ar_count, 9);

    assert_eq!(page1.ar_ledger_balance_minor, 450_000);
    assert_eq!(page1.customer_advance_minor, 70_000);
    assert_eq!(page1.ap_supplier_balance_minor, 300_000);
    assert_eq!(page1.ap_consignment_balance_minor, 80_000);
    assert_eq!(page1.total_ap_balance_minor, 380_000);
    assert_eq!(page1.ap_supplier_settled_minor, 120_000);
    assert_eq!(page1.ap_consignment_settled_minor, 45_000);
    assert_eq!(page1.supplier_settlement_count, 2);
    assert_eq!(page1.needs_review_count, 5);

    assert_eq!(page1.open_ar_page.items.len(), 3);
    assert!(page1.open_ar_page.has_more);
    assert_eq!(page1.open_ar_page.total_matching, 9);
    assert_eq!(
        page1.open_ar_page.next_cursor,
        Some(ArAgingCursor {
            sale_event_id: id(0x03)
        })
    );

    // Traverse pages 2 and 3 using next_cursor and verify zero duplicates / skips
    let page2 = compute_ar_ap_aging(&ArApAgingInput {
        as_of_date_utc: "2026-12-14",
        location_id: Some(loc_a),
        after_cursor: page1.open_ar_page.next_cursor,
        limit: Some(3),
        open_invoices: &invoices,
        customer_advance_balances: &advances,
        supplier_ap_settlements: &ap_settlements,
        rollup_rows: &rollups,
    })?;
    assert_eq!(page2.open_ar_page.items.len(), 3);
    assert!(page2.open_ar_page.has_more);

    let page3 = compute_ar_ap_aging(&ArApAgingInput {
        as_of_date_utc: "2026-12-14",
        location_id: Some(loc_a),
        after_cursor: page2.open_ar_page.next_cursor,
        limit: Some(3),
        open_invoices: &invoices,
        customer_advance_balances: &advances,
        supplier_ap_settlements: &ap_settlements,
        rollup_rows: &rollups,
    })?;
    assert_eq!(page3.open_ar_page.items.len(), 3);
    assert!(!page3.open_ar_page.has_more);
    assert_eq!(page3.open_ar_page.next_cursor, None);

    let collected_days: Vec<(u8, i64, AgingBucket)> = page1
        .open_ar_page
        .items
        .iter()
        .chain(page2.open_ar_page.items.iter())
        .chain(page3.open_ar_page.items.iter())
        .map(|row| (row.sale_event_id[0], row.days_past_due, row.bucket))
        .collect();
    assert_eq!(
        collected_days,
        vec![
            (0x01, -5, AgingBucket::Current),
            (0x02, 0, AgingBucket::Current),
            (0x03, 1, AgingBucket::Days1To30),
            (0x04, 30, AgingBucket::Days1To30),
            (0x05, 31, AgingBucket::Days31To60),
            (0x06, 60, AgingBucket::Days31To60),
            (0x07, 61, AgingBucket::Days61To90),
            (0x08, 90, AgingBucket::Days61To90),
            (0x09, 91, AgingBucket::Over90Days),
        ]
    );

    // Consolidated mode (`location_id: None`) merges loc_a + loc_b + tenant-level advances
    let consolidated = compute_ar_ap_aging(&ArApAgingInput {
        as_of_date_utc: "2026-12-14",
        location_id: None,
        after_cursor: None,
        limit: None,
        open_invoices: &invoices,
        customer_advance_balances: &advances,
        supplier_ap_settlements: &ap_settlements,
        rollup_rows: &rollups,
    })?;
    assert_eq!(consolidated.ar_buckets.total_open_ar_minor, 561_000);
    assert_eq!(consolidated.ar_buckets.total_open_ar_count, 10);
    assert_eq!(consolidated.customer_advance_minor, 135_000);
    assert_eq!(consolidated.ap_supplier_balance_minor, 500_000);
    assert_eq!(consolidated.ap_supplier_settled_minor, 180_000);
    assert_eq!(consolidated.supplier_settlement_count, 3);
    assert_eq!(consolidated.needs_review_count, 7);
    Ok(())
}

#[test]
fn ar_ap_aging_determinism_overflow_and_invalid_inputs() -> Result<(), OwnerReportError> {
    let loc_a = id(0x1a);
    let cust_1 = id(0xc9);
    let sup_1 = id(0xd9);

    let inv_a = vec![
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x21),
            customer_id: cust_1,
            location_id: loc_a,
            due_or_issue_date_utc: "2024-02-29",
            original_minor: 50_000,
            remaining_minor: 50_000,
            status: ArInvoiceStatus::Open,
            needs_review: false,
        }),
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x22),
            customer_id: cust_1,
            location_id: loc_a,
            due_or_issue_date_utc: "2024-03-01",
            original_minor: 30_000,
            remaining_minor: 30_000,
            status: ArInvoiceStatus::Open,
            needs_review: true,
        }),
    ];
    let mut inv_b = inv_a.clone();
    inv_b.reverse();

    let rep_a = compute_ar_ap_aging(&ArApAgingInput {
        as_of_date_utc: "2024-03-01",
        location_id: Some(loc_a),
        after_cursor: None,
        limit: Some(10),
        open_invoices: &inv_a,
        customer_advance_balances: &[],
        supplier_ap_settlements: &[],
        rollup_rows: &[],
    })?;
    let rep_b = compute_ar_ap_aging(&ArApAgingInput {
        as_of_date_utc: "2024-03-01",
        location_id: Some(loc_a),
        after_cursor: None,
        limit: Some(10),
        open_invoices: &inv_b,
        customer_advance_balances: &[],
        supplier_ap_settlements: &[],
        rollup_rows: &[],
    })?;
    assert_eq!(rep_a, rep_b);
    assert_eq!(rep_a.ar_buckets.days_1_to_30_minor, 50_000);
    assert_eq!(rep_a.ar_buckets.current_minor, 30_000);

    // Invalid page limits, invalid dates, nil location, negative amounts, i128 -> i64 overflow
    for bad_limit in [Some(0), Some(MAX_REPORT_PAGE_LIMIT + 1)] {
        assert_eq!(
            compute_ar_ap_aging(&ArApAgingInput {
                as_of_date_utc: "2026-12-14",
                location_id: Some(loc_a),
                after_cursor: None,
                limit: bad_limit,
                open_invoices: &[],
                customer_advance_balances: &[],
                supplier_ap_settlements: &[],
                rollup_rows: &[],
            }),
            Err(OwnerReportError::InvalidPageLimit)
        );
    }
    assert_eq!(
        compute_ar_ap_aging(&ArApAgingInput {
            as_of_date_utc: "2025-02-29",
            location_id: Some(loc_a),
            after_cursor: None,
            limit: None,
            open_invoices: &[],
            customer_advance_balances: &[],
            supplier_ap_settlements: &[],
            rollup_rows: &[],
        }),
        Err(OwnerReportError::InvalidDate)
    );
    assert_eq!(
        compute_ar_ap_aging(&ArApAgingInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(LEGACY_UNSCOPED_LOCATION_ID),
            after_cursor: None,
            limit: None,
            open_invoices: &[],
            customer_advance_balances: &[],
            supplier_ap_settlements: &[],
            rollup_rows: &[],
        }),
        Err(OwnerReportError::InvalidLocationId)
    );

    let neg_inv = vec![open_invoice(InvoiceRowSpec {
        sale_event_id: id(0x31),
        customer_id: cust_1,
        location_id: loc_a,
        due_or_issue_date_utc: "2026-12-14",
        original_minor: 10_000,
        remaining_minor: -1,
        status: ArInvoiceStatus::Open,
        needs_review: false,
    })];
    assert_eq!(
        compute_ar_ap_aging(&ArApAgingInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(loc_a),
            after_cursor: None,
            limit: None,
            open_invoices: &neg_inv,
            customer_advance_balances: &[],
            supplier_ap_settlements: &[],
            rollup_rows: &[],
        }),
        Err(OwnerReportError::NegativeAmount)
    );

    let neg_ap = vec![SupplierApSettlementInput {
        event_id: id(0x32),
        supplier_id: sup_1,
        location_id: loc_a,
        business_date_utc: String::from("2026-12-14"),
        liability_kind: ApLiabilityKind::ApSupplier,
        amount_minor: -5,
        needs_review: false,
    }];
    assert_eq!(
        compute_ar_ap_aging(&ArApAgingInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(loc_a),
            after_cursor: None,
            limit: None,
            open_invoices: &[],
            customer_advance_balances: &[],
            supplier_ap_settlements: &neg_ap,
            rollup_rows: &[],
        }),
        Err(OwnerReportError::NegativeAmount)
    );

    let overflow_inv = vec![
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x41),
            customer_id: cust_1,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-12-14",
            original_minor: i64::MAX,
            remaining_minor: i64::MAX,
            status: ArInvoiceStatus::Open,
            needs_review: false,
        }),
        open_invoice(InvoiceRowSpec {
            sale_event_id: id(0x42),
            customer_id: cust_1,
            location_id: loc_a,
            due_or_issue_date_utc: "2026-12-14",
            original_minor: 1,
            remaining_minor: 1,
            status: ArInvoiceStatus::Open,
            needs_review: false,
        }),
    ];
    assert_eq!(
        compute_ar_ap_aging(&ArApAgingInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(loc_a),
            after_cursor: None,
            limit: None,
            open_invoices: &overflow_inv,
            customer_advance_balances: &[],
            supplier_ap_settlements: &[],
            rollup_rows: &[],
        }),
        Err(OwnerReportError::AmountOverflow)
    );

    let underflow_adv = vec![
        CustomerAdvanceBalanceInput {
            customer_id: cust_1,
            location_id: Some(loc_a),
            balance_minor: i64::MIN,
            needs_review: true,
        },
        CustomerAdvanceBalanceInput {
            customer_id: id(0xca),
            location_id: Some(loc_a),
            balance_minor: -1,
            needs_review: true,
        },
    ];
    assert_eq!(
        compute_ar_ap_aging(&ArApAgingInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(loc_a),
            after_cursor: None,
            limit: None,
            open_invoices: &[],
            customer_advance_balances: &underflow_adv,
            supplier_ap_settlements: &[],
            rollup_rows: &[],
        }),
        Err(OwnerReportError::AmountOverflow)
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 3. Report 4: FEFO/MAC Inventory Valuation & Expiry Alerts (RFC 12B-4 section 7.2 item 4)
// ---------------------------------------------------------------------------------------------

#[test]
fn inventory_valuation_enforces_fefo_boundaries_mac_consignment_and_oversell_pages(
) -> Result<(), OwnerReportError> {
    assert_eq!(classify_expiry_bucket(-1), Some(ExpiryAlertBucket::Expired));
    assert_eq!(
        classify_expiry_bucket(0),
        Some(ExpiryAlertBucket::ExpiringWithin7Days)
    );
    assert_eq!(
        classify_expiry_bucket(7),
        Some(ExpiryAlertBucket::ExpiringWithin7Days)
    );
    assert_eq!(
        classify_expiry_bucket(8),
        Some(ExpiryAlertBucket::Expiring8To30Days)
    );
    assert_eq!(
        classify_expiry_bucket(30),
        Some(ExpiryAlertBucket::Expiring8To30Days)
    );
    assert_eq!(classify_expiry_bucket(31), None);

    let loc_a = id(0x11);
    let loc_b = id(0x12);
    let item_1 = id(0x01); // Owned tracked (central catalog)
    let item_2 = id(0x02); // Consignment tracked (branch catalog, E-067 excludes from MAC)
    let item_3 = id(0x03); // Service (track_inventory = false -> excluded completely)
    let item_4 = id(0x04); // Unlisted in catalog -> defaults to owned tracked

    let catalog = vec![
        CatalogTrackingInput {
            item_id: item_1,
            location_id: LEGACY_UNSCOPED_LOCATION_ID,
            track_inventory: true,
            is_consignment: false,
        },
        CatalogTrackingInput {
            item_id: item_2,
            location_id: loc_a,
            track_inventory: true,
            is_consignment: true,
        },
        CatalogTrackingInput {
            item_id: item_3,
            location_id: LEGACY_UNSCOPED_LOCATION_ID,
            track_inventory: false,
            is_consignment: false,
        },
    ];

    let stock_balances = vec![
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_1,
            batch_code: String::from("B-EXP"),
            expiry_date_utc: Some(String::from("2026-12-13")), // -1d
            qty_scaled: 20_000,
            needs_review: false,
        },
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_1,
            batch_code: String::from("B-D0"),
            expiry_date_utc: Some(String::from("2026-12-14")), // 0d
            qty_scaled: 10_000,
            needs_review: false,
        },
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_1,
            batch_code: String::from("B-D7"),
            expiry_date_utc: Some(String::from("2026-12-21")), // 7d
            qty_scaled: 15_000,
            needs_review: true,
        },
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_2,
            batch_code: String::from("B-D8"),
            expiry_date_utc: Some(String::from("2026-12-22")), // 8d
            qty_scaled: 30_000,
            needs_review: false,
        },
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_2,
            batch_code: String::from("B-D30"),
            expiry_date_utc: Some(String::from("2027-01-13")), // 30d
            qty_scaled: 5_000,
            needs_review: false,
        },
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_1,
            batch_code: String::from("B-D31"),
            expiry_date_utc: Some(String::from("2027-01-14")), // 31d -> no alert
            qty_scaled: 40_000,
            needs_review: false,
        },
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_1,
            batch_code: String::from("B-INF"),
            expiry_date_utc: Some(String::from(EXPIRY_INFINITY_LITERAL)),
            qty_scaled: 25_000,
            needs_review: false,
        },
        // Same (loc_a, item_4, "") with both finite expiry and None to verify Some(date) < None
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_4,
            batch_code: String::new(),
            expiry_date_utc: None,
            qty_scaled: -10_000,
            needs_review: true,
        },
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_4,
            batch_code: String::new(),
            expiry_date_utc: Some(String::from("2026-12-15")),
            qty_scaled: -5_000,
            needs_review: false,
        },
        // Service item -> ignored completely
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_3,
            batch_code: String::new(),
            expiry_date_utc: None,
            qty_scaled: 100_000,
            needs_review: true,
        },
        // Other branch -> ignored when scoped to loc_a
        StockBalanceInput {
            location_id: loc_b,
            item_id: item_1,
            batch_code: String::from("B-OTHER"),
            expiry_date_utc: Some(String::from("2026-12-14")),
            qty_scaled: 50_000,
            needs_review: true,
        },
    ];

    let cost_balances = vec![
        StockCostBalanceInput {
            location_id: loc_a,
            item_id: item_1,
            owned_qty_scaled: 110_000,
            total_cost_minor: 550_000,
            avg_unit_cost_minor: 50_000,
            needs_review: false,
        },
        // Consignment cost row must be excluded from MAC valuation (E-067)
        StockCostBalanceInput {
            location_id: loc_a,
            item_id: item_2,
            owned_qty_scaled: 35_000,
            total_cost_minor: 999_000,
            avg_unit_cost_minor: 28_543,
            needs_review: true,
        },
        // Service item cost row excluded
        StockCostBalanceInput {
            location_id: loc_a,
            item_id: item_3,
            owned_qty_scaled: 0,
            total_cost_minor: 888_000,
            avg_unit_cost_minor: 0,
            needs_review: true,
        },
        StockCostBalanceInput {
            location_id: loc_a,
            item_id: item_4,
            owned_qty_scaled: -15_000,
            total_cost_minor: 0,
            avg_unit_cost_minor: 10_000,
            needs_review: true,
        },
        StockCostBalanceInput {
            location_id: loc_b,
            item_id: item_1,
            owned_qty_scaled: 50_000,
            total_cost_minor: 250_000,
            avg_unit_cost_minor: 50_000,
            needs_review: false,
        },
    ];

    let rep_p1 = compute_inventory_valuation(&InventoryValuationInput {
        as_of_date_utc: "2026-12-14",
        location_id: Some(loc_a),
        oversell_after_cursor: None,
        expiry_after_cursor: None,
        limit: Some(2),
        stock_balances: &stock_balances,
        stock_cost_balances: &cost_balances,
        catalog_tracking: &catalog,
    })?;

    assert_eq!(rep_p1.as_of_date_utc, "2026-12-14");
    assert_eq!(rep_p1.location_id, Some(loc_a));
    assert_eq!(rep_p1.qty_scale, INVENTORY_QTY_SCALE);
    assert_eq!(rep_p1.tracked_sku_count, 3);
    assert_eq!(rep_p1.tracked_batch_count, 9);
    assert_eq!(rep_p1.total_qty_scaled, 130_000);
    assert_eq!(rep_p1.total_mac_valuation_minor, 550_000);
    assert_eq!(rep_p1.needs_review_count, 3);

    assert_eq!(rep_p1.expiry_summary.expired_batch_count, 1);
    assert_eq!(rep_p1.expiry_summary.expired_qty_scaled, 20_000);
    assert_eq!(rep_p1.expiry_summary.expiring_within_7_days_batch_count, 2);
    assert_eq!(
        rep_p1.expiry_summary.expiring_within_7_days_qty_scaled,
        25_000
    );
    assert_eq!(rep_p1.expiry_summary.expiring_8_to_30_days_batch_count, 2);
    assert_eq!(
        rep_p1.expiry_summary.expiring_8_to_30_days_qty_scaled,
        35_000
    );

    // Traverse oversell anomalies (3 total, limit = 2 -> 2 pages)
    assert_eq!(rep_p1.oversell_anomalies_page.total_matching, 3);
    assert_eq!(rep_p1.oversell_anomalies_page.items.len(), 2);
    assert!(rep_p1.oversell_anomalies_page.has_more);

    let rep_p2 = compute_inventory_valuation(&InventoryValuationInput {
        as_of_date_utc: "2026-12-14",
        location_id: Some(loc_a),
        oversell_after_cursor: rep_p1.oversell_anomalies_page.next_cursor.clone(),
        expiry_after_cursor: rep_p1.expiry_alerts_page.next_cursor.clone(),
        limit: Some(2),
        stock_balances: &stock_balances,
        stock_cost_balances: &cost_balances,
        catalog_tracking: &catalog,
    })?;
    assert_eq!(rep_p2.oversell_anomalies_page.items.len(), 1);
    assert!(!rep_p2.oversell_anomalies_page.has_more);
    assert_eq!(rep_p2.oversell_anomalies_page.next_cursor, None);

    let anomalies: Vec<(u8, Option<&str>, bool, bool)> = rep_p1
        .oversell_anomalies_page
        .items
        .iter()
        .chain(rep_p2.oversell_anomalies_page.items.iter())
        .map(|row| {
            (
                row.item_id[0],
                row.expiry_date_utc.as_deref(),
                row.oversell_flag,
                row.needs_review,
            )
        })
        .collect();
    assert_eq!(
        anomalies,
        vec![
            (0x01, Some("2026-12-21"), false, true),
            (0x04, Some("2026-12-15"), true, false),
            (0x04, None, true, true),
        ]
    );

    // Traverse expiry alerts (5 total, limit = 2 -> 3 pages) in strict FEFO order
    let rep_p3 = compute_inventory_valuation(&InventoryValuationInput {
        as_of_date_utc: "2026-12-14",
        location_id: Some(loc_a),
        oversell_after_cursor: None,
        expiry_after_cursor: rep_p2.expiry_alerts_page.next_cursor.clone(),
        limit: Some(2),
        stock_balances: &stock_balances,
        stock_cost_balances: &cost_balances,
        catalog_tracking: &catalog,
    })?;
    assert_eq!(rep_p3.expiry_alerts_page.items.len(), 1);
    assert!(!rep_p3.expiry_alerts_page.has_more);

    let alerts: Vec<(&str, i64, ExpiryAlertBucket, bool)> = rep_p1
        .expiry_alerts_page
        .items
        .iter()
        .chain(rep_p2.expiry_alerts_page.items.iter())
        .chain(rep_p3.expiry_alerts_page.items.iter())
        .map(|row| {
            (
                row.expiry_date_utc.as_str(),
                row.days_until_expiry,
                row.bucket,
                row.is_consignment,
            )
        })
        .collect();
    assert_eq!(
        alerts,
        vec![
            ("2026-12-13", -1, ExpiryAlertBucket::Expired, false),
            (
                "2026-12-14",
                0,
                ExpiryAlertBucket::ExpiringWithin7Days,
                false
            ),
            (
                "2026-12-21",
                7,
                ExpiryAlertBucket::ExpiringWithin7Days,
                false
            ),
            ("2026-12-22", 8, ExpiryAlertBucket::Expiring8To30Days, true),
            ("2027-01-13", 30, ExpiryAlertBucket::Expiring8To30Days, true),
        ]
    );

    // Verify cursor type ordering directly
    let finite_cur = InventoryBatchCursor {
        location_id: loc_a,
        item_id: item_4,
        batch_code: String::new(),
        expiry_date_utc: Some(String::from("2026-12-15")),
    };
    let inf_cur = InventoryBatchCursor {
        location_id: loc_a,
        item_id: item_4,
        batch_code: String::new(),
        expiry_date_utc: None,
    };
    assert!(finite_cur < inf_cur);
    let _exp_cur = InventoryExpiryCursor {
        expiry_date_utc: String::from("2026-12-13"),
        location_id: loc_a,
        item_id: item_1,
        batch_code: String::from("B-EXP"),
    };

    // Consolidated mode (`location_id: None`) merges loc_a + loc_b
    let consolidated = compute_inventory_valuation(&InventoryValuationInput {
        as_of_date_utc: "2026-12-14",
        location_id: None,
        oversell_after_cursor: None,
        expiry_after_cursor: None,
        limit: None,
        stock_balances: &stock_balances,
        stock_cost_balances: &cost_balances,
        catalog_tracking: &catalog,
    })?;
    assert_eq!(consolidated.tracked_sku_count, 3);
    assert_eq!(consolidated.tracked_batch_count, 10);
    assert_eq!(consolidated.total_qty_scaled, 180_000);
    assert_eq!(consolidated.total_mac_valuation_minor, 800_000);
    assert_eq!(consolidated.needs_review_count, 4);
    Ok(())
}

#[test]
fn inventory_valuation_determinism_overflow_and_invalid_inputs() -> Result<(), OwnerReportError> {
    let loc_a = id(0x2a);
    let item_1 = id(0x51);
    let item_2 = id(0x52);

    let stock_a = vec![
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_1,
            batch_code: String::from("A"),
            expiry_date_utc: Some(String::from("2024-03-01")),
            qty_scaled: 10_000,
            needs_review: true,
        },
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_2,
            batch_code: String::from("B"),
            expiry_date_utc: Some(String::from("2024-02-29")),
            qty_scaled: 20_000,
            needs_review: false,
        },
    ];
    let mut stock_b = stock_a.clone();
    stock_b.reverse();

    let rep_a = compute_inventory_valuation(&InventoryValuationInput {
        as_of_date_utc: "2024-02-28",
        location_id: Some(loc_a),
        oversell_after_cursor: None,
        expiry_after_cursor: None,
        limit: Some(10),
        stock_balances: &stock_a,
        stock_cost_balances: &[],
        catalog_tracking: &[],
    })?;
    let rep_b = compute_inventory_valuation(&InventoryValuationInput {
        as_of_date_utc: "2024-02-28",
        location_id: Some(loc_a),
        oversell_after_cursor: None,
        expiry_after_cursor: None,
        limit: Some(10),
        stock_balances: &stock_b,
        stock_cost_balances: &[],
        catalog_tracking: &[],
    })?;
    assert_eq!(rep_a, rep_b);
    let first_alert = rep_a
        .expiry_alerts_page
        .items
        .first()
        .ok_or(OwnerReportError::InvalidDate)?;
    assert_eq!(first_alert.expiry_date_utc, "2024-02-29");
    assert_eq!(first_alert.days_until_expiry, 1);

    // Invalid date on batch expiry, invalid limit, nil location, negative cost, overflow
    let bad_expiry = vec![StockBalanceInput {
        location_id: loc_a,
        item_id: item_1,
        batch_code: String::from("BAD"),
        expiry_date_utc: Some(String::from("2025-02-29")),
        qty_scaled: 10_000,
        needs_review: false,
    }];
    assert_eq!(
        compute_inventory_valuation(&InventoryValuationInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(loc_a),
            oversell_after_cursor: None,
            expiry_after_cursor: None,
            limit: None,
            stock_balances: &bad_expiry,
            stock_cost_balances: &[],
            catalog_tracking: &[],
        }),
        Err(OwnerReportError::InvalidDate)
    );
    assert_eq!(
        compute_inventory_valuation(&InventoryValuationInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(loc_a),
            oversell_after_cursor: None,
            expiry_after_cursor: None,
            limit: Some(0),
            stock_balances: &[],
            stock_cost_balances: &[],
            catalog_tracking: &[],
        }),
        Err(OwnerReportError::InvalidPageLimit)
    );
    assert_eq!(
        compute_inventory_valuation(&InventoryValuationInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(LEGACY_UNSCOPED_LOCATION_ID),
            oversell_after_cursor: None,
            expiry_after_cursor: None,
            limit: None,
            stock_balances: &[],
            stock_cost_balances: &[],
            catalog_tracking: &[],
        }),
        Err(OwnerReportError::InvalidLocationId)
    );

    let neg_cost = vec![StockCostBalanceInput {
        location_id: loc_a,
        item_id: item_1,
        owned_qty_scaled: 10_000,
        total_cost_minor: -1,
        avg_unit_cost_minor: 100,
        needs_review: false,
    }];
    assert_eq!(
        compute_inventory_valuation(&InventoryValuationInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(loc_a),
            oversell_after_cursor: None,
            expiry_after_cursor: None,
            limit: None,
            stock_balances: &[],
            stock_cost_balances: &neg_cost,
            catalog_tracking: &[],
        }),
        Err(OwnerReportError::NegativeAmount)
    );

    let overflow_qty = vec![
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_1,
            batch_code: String::from("1"),
            expiry_date_utc: None,
            qty_scaled: i64::MAX,
            needs_review: false,
        },
        StockBalanceInput {
            location_id: loc_a,
            item_id: item_2,
            batch_code: String::from("2"),
            expiry_date_utc: None,
            qty_scaled: 1,
            needs_review: false,
        },
    ];
    assert_eq!(
        compute_inventory_valuation(&InventoryValuationInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(loc_a),
            oversell_after_cursor: None,
            expiry_after_cursor: None,
            limit: None,
            stock_balances: &overflow_qty,
            stock_cost_balances: &[],
            catalog_tracking: &[],
        }),
        Err(OwnerReportError::AmountOverflow)
    );

    let overflow_mac = vec![
        StockCostBalanceInput {
            location_id: loc_a,
            item_id: item_1,
            owned_qty_scaled: 10_000,
            total_cost_minor: i64::MAX,
            avg_unit_cost_minor: 1,
            needs_review: false,
        },
        StockCostBalanceInput {
            location_id: loc_a,
            item_id: item_2,
            owned_qty_scaled: 10_000,
            total_cost_minor: 1,
            avg_unit_cost_minor: 1,
            needs_review: false,
        },
    ];
    assert_eq!(
        compute_inventory_valuation(&InventoryValuationInput {
            as_of_date_utc: "2026-12-14",
            location_id: Some(loc_a),
            oversell_after_cursor: None,
            expiry_after_cursor: None,
            limit: None,
            stock_balances: &[],
            stock_cost_balances: &overflow_mac,
            catalog_tracking: &[],
        }),
        Err(OwnerReportError::AmountOverflow)
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 4. Report 5: Cashier Shift Audit & EDC Settlement Slip Reconciliation (RFC 12B-4 §7.2 item 5)
// ---------------------------------------------------------------------------------------------

#[test]
fn shift_audit_computes_variances_edc_channel_recap_48h_alerts_and_known_limitations(
) -> Result<(), OwnerReportError> {
    let loc_a = id(0x31);
    let loc_b = id(0x32);
    let shift_1 = id(0x01);
    let shift_2 = id(0x02);
    let shift_3 = id(0x03);
    let shift_4 = id(0x04);
    let shift_out = id(0x05);
    let shift_b = id(0x06);

    let shifts = vec![
        CashierShiftAuditInput {
            shift_id: shift_1,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-10"),
            status: ShiftAuditStatus::Closed,
            opening_cash_minor: Some(500_000),
            expected_cash_minor: Some(1_200_000),
            counted_cash_minor: Some(1_205_000),
            variance_direction: Some(ShiftVarianceDirection::Over),
            variance_minor: Some(5_000),
            total_payout_minor: 50_000,
            needs_review: false,
        },
        CashierShiftAuditInput {
            shift_id: shift_2,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-11"),
            status: ShiftAuditStatus::Closed,
            opening_cash_minor: Some(500_000),
            expected_cash_minor: Some(900_000),
            counted_cash_minor: Some(888_000),
            variance_direction: Some(ShiftVarianceDirection::Short),
            variance_minor: Some(12_000),
            total_payout_minor: 25_000,
            needs_review: true,
        },
        CashierShiftAuditInput {
            shift_id: shift_3,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-12"),
            status: ShiftAuditStatus::Closed,
            opening_cash_minor: Some(300_000),
            expected_cash_minor: Some(600_000),
            counted_cash_minor: Some(600_000),
            variance_direction: Some(ShiftVarianceDirection::None),
            variance_minor: Some(0),
            total_payout_minor: 0,
            needs_review: false,
        },
        CashierShiftAuditInput {
            shift_id: shift_4,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-14"),
            status: ShiftAuditStatus::Open,
            opening_cash_minor: Some(400_000),
            expected_cash_minor: None,
            counted_cash_minor: None,
            variance_direction: None,
            variance_minor: None,
            total_payout_minor: 10_000,
            needs_review: false,
        },
        // Out of date range
        CashierShiftAuditInput {
            shift_id: shift_out,
            location_id: loc_a,
            business_date_utc: String::from("2026-11-30"),
            status: ShiftAuditStatus::Closed,
            opening_cash_minor: Some(100_000),
            expected_cash_minor: Some(100_000),
            counted_cash_minor: Some(100_000),
            variance_direction: Some(ShiftVarianceDirection::None),
            variance_minor: Some(0),
            total_payout_minor: 0,
            needs_review: true,
        },
        // Other branch
        CashierShiftAuditInput {
            shift_id: shift_b,
            location_id: loc_b,
            business_date_utc: String::from("2026-12-11"),
            status: ShiftAuditStatus::Closed,
            opening_cash_minor: Some(200_000),
            expected_cash_minor: Some(250_000),
            counted_cash_minor: Some(250_000),
            variance_direction: Some(ShiftVarianceDirection::None),
            variance_minor: Some(0),
            total_payout_minor: 5_000,
            needs_review: false,
        },
    ];

    let treasury = vec![
        TreasuryMovementAuditInput {
            event_id: id(0xa1),
            location_id: loc_a,
            business_date_utc: String::from("2026-12-10"),
            event_type: String::from("treasury_transfer"),
            debit_account: String::from("BANK_TRANSFER"),
            credit_account: String::from(ACCOUNT_CASH_VAULT),
            amount_minor: 100_000,
        },
        TreasuryMovementAuditInput {
            event_id: id(0xa2),
            location_id: loc_a,
            business_date_utc: String::from("2026-12-12"),
            event_type: String::from("cash_payout"),
            debit_account: String::from("OPERATING_EXPENSE"),
            credit_account: String::from(ACCOUNT_CASH_DRAWER),
            amount_minor: 250_000,
        },
        TreasuryMovementAuditInput {
            event_id: id(0xa3),
            location_id: loc_b,
            business_date_utc: String::from("2026-12-12"),
            event_type: String::from("treasury_expense"),
            debit_account: String::from("OPERATING_EXPENSE"),
            credit_account: String::from(ACCOUNT_CASH_VAULT),
            amount_minor: 75_000,
        },
    ];

    let daily_closes = vec![
        DailyCloseAuditInput {
            location_id: loc_a,
            business_date_utc: String::from("2026-12-10"),
            closed_shift_ids: vec![shift_1],
            total_net_sales_minor: 1_500_000,
            needs_review: false,
        },
        DailyCloseAuditInput {
            location_id: loc_a,
            business_date_utc: String::from("2026-12-11"),
            closed_shift_ids: vec![shift_2, shift_3],
            total_net_sales_minor: 1_800_000,
            needs_review: true,
        },
        DailyCloseAuditInput {
            location_id: loc_b,
            business_date_utc: String::from("2026-12-11"),
            closed_shift_ids: vec![shift_b],
            total_net_sales_minor: 300_000,
            needs_review: false,
        },
    ];

    let non_cash = vec![
        ShiftNonCashLegInput {
            shift_id: shift_1,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-10"),
            clearing_channel: ClearingChannel::QrisStatic,
            amount_minor: 150_000,
            transaction_count: 3,
        },
        ShiftNonCashLegInput {
            shift_id: shift_1,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-10"),
            clearing_channel: ClearingChannel::EdcDebit,
            amount_minor: 200_000,
            transaction_count: 2,
        },
        ShiftNonCashLegInput {
            shift_id: shift_2,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-11"),
            clearing_channel: ClearingChannel::EdcCredit,
            amount_minor: 350_000,
            transaction_count: 1,
        },
        ShiftNonCashLegInput {
            shift_id: shift_2,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-11"),
            clearing_channel: ClearingChannel::QrisDynamic,
            amount_minor: 120_000,
            transaction_count: 4,
        },
        ShiftNonCashLegInput {
            shift_id: shift_2,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-11"),
            clearing_channel: ClearingChannel::EdcDebit,
            amount_minor: 100_000,
            transaction_count: 1,
        },
        ShiftNonCashLegInput {
            shift_id: shift_3,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-12"),
            clearing_channel: ClearingChannel::VirtualAccount,
            amount_minor: 400_000,
            transaction_count: 2,
        },
        // Other branch -> ignored when scoped to loc_a
        ShiftNonCashLegInput {
            shift_id: shift_b,
            location_id: loc_b,
            business_date_utc: String::from("2026-12-11"),
            clearing_channel: ClearingChannel::EdcCredit,
            amount_minor: 90_000,
            transaction_count: 1,
        },
    ];

    let clearing_items = vec![
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_EDC_DEBIT,
            "EDC-EXACT-48H",
            50_000,
            BASE_AS_OF_MICROS - HOURS_48_MICROS,
        ),
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_EDC_DEBIT,
            "EDC-48H-PLUS-1US",
            75_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS + 1),
        ),
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_EDC_CREDIT,
            "EDC-CR-72H",
            120_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS + 24 * 3_600 * 1_000_000),
        ),
        clearing_item(
            loc_a,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "QRIS-50H",
            30_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS + 2 * 3_600 * 1_000_000),
        ),
        clearing_item(
            loc_a,
            ACCOUNT_BANK_QRIS,
            "NON-CLEARING",
            99_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS * 2),
        ),
        clearing_item(
            loc_b,
            ACCOUNT_CLEARING_EDC_DEBIT,
            "OTHER-BRANCH",
            40_000,
            BASE_AS_OF_MICROS - (HOURS_48_MICROS * 2),
        ),
    ];

    let p1 = compute_shift_audit(&ShiftAuditInput {
        from_date_utc: "2026-12-01",
        to_date_utc: "2026-12-14",
        as_of_micros: BASE_AS_OF_MICROS,
        location_id: Some(loc_a),
        after_cursor: None,
        limit: Some(2),
        cashier_shifts: &shifts,
        treasury_movements: &treasury,
        daily_closes: &daily_closes,
        non_cash_legs: &non_cash,
        unsettled_clearing_items: &clearing_items,
    })?;

    assert_eq!(p1.from_date_utc, "2026-12-01");
    assert_eq!(p1.to_date_utc, "2026-12-14");
    assert_eq!(p1.location_id, Some(loc_a));
    assert_eq!(p1.total_shifts, 4);
    assert_eq!(p1.open_shift_count, 1);
    assert_eq!(p1.closed_shift_count, 3);
    assert_eq!(p1.total_opening_cash_minor, 1_700_000);
    assert_eq!(p1.total_expected_cash_minor, 2_700_000);
    assert_eq!(p1.total_counted_cash_minor, 2_693_000);
    assert_eq!(p1.total_payout_minor, 85_000);
    assert_eq!(p1.total_over_variance_minor, 5_000);
    assert_eq!(p1.total_short_variance_minor, 12_000);
    assert_eq!(p1.net_cash_variance_minor, -7_000);
    assert_eq!(p1.treasury_movement_count, 2);
    assert_eq!(p1.treasury_movement_total_minor, 350_000);
    assert_eq!(p1.daily_closes.len(), 2);
    assert_eq!(p1.total_non_cash_minor, 1_320_000);
    assert_eq!(p1.needs_review_count, 2);

    // Strict ASCII ordering of all 5 non-cash channels for EDC settlement slip matching
    assert_eq!(
        p1.non_cash_by_channel,
        vec![
            NonCashChannelRecap {
                clearing_channel: ClearingChannel::EdcCredit,
                total_minor: 350_000,
                transaction_count: 1,
            },
            NonCashChannelRecap {
                clearing_channel: ClearingChannel::EdcDebit,
                total_minor: 300_000,
                transaction_count: 3,
            },
            NonCashChannelRecap {
                clearing_channel: ClearingChannel::QrisDynamic,
                total_minor: 120_000,
                transaction_count: 4,
            },
            NonCashChannelRecap {
                clearing_channel: ClearingChannel::QrisStatic,
                total_minor: 150_000,
                transaction_count: 3,
            },
            NonCashChannelRecap {
                clearing_channel: ClearingChannel::VirtualAccount,
                total_minor: 400_000,
                transaction_count: 2,
            },
        ]
    );

    // Aged clearing alerts strictly > 48h
    let alert_refs: Vec<&str> = p1
        .aged_clearing_alerts
        .iter()
        .map(|a| a.external_ref.as_str())
        .collect();
    assert_eq!(
        alert_refs,
        vec!["QRIS-50H", "EDC-CR-72H", "EDC-48H-PLUS-1US"]
    );

    // Explicit disclosure of SPEC-12B2-002..004 known limitations
    assert_eq!(p1.known_limitations, SHIFT_AUDIT_KNOWN_LIMITATIONS);
    let spec_ids: Vec<&str> = p1.known_limitations.iter().map(|l| l.spec_id).collect();
    assert_eq!(
        spec_ids,
        vec!["SPEC-12B2-002", "SPEC-12B2-003", "SPEC-12B2-004"]
    );
    for lim in p1.known_limitations {
        assert!(!lim.summary_id.trim().is_empty());
    }

    // Cursor pagination over shifts (4 total, limit = 2 -> 2 pages)
    assert_eq!(p1.shifts_page.items.len(), 2);
    assert!(p1.shifts_page.has_more);
    assert_eq!(
        p1.shifts_page.next_cursor,
        Some(ShiftAuditCursor { shift_id: shift_2 })
    );

    let p2 = compute_shift_audit(&ShiftAuditInput {
        from_date_utc: "2026-12-01",
        to_date_utc: "2026-12-14",
        as_of_micros: BASE_AS_OF_MICROS,
        location_id: Some(loc_a),
        after_cursor: p1.shifts_page.next_cursor,
        limit: Some(2),
        cashier_shifts: &shifts,
        treasury_movements: &treasury,
        daily_closes: &daily_closes,
        non_cash_legs: &non_cash,
        unsettled_clearing_items: &clearing_items,
    })?;
    assert_eq!(p2.shifts_page.items.len(), 2);
    assert!(!p2.shifts_page.has_more);
    assert_eq!(p2.shifts_page.next_cursor, None);

    let shift_summary: Vec<(u8, i64, bool, bool)> = p1
        .shifts_page
        .items
        .iter()
        .chain(p2.shifts_page.items.iter())
        .map(|s| {
            (
                s.shift_id[0],
                s.signed_variance_minor,
                s.daily_close_included,
                s.daily_close_needs_review,
            )
        })
        .collect();
    assert_eq!(
        shift_summary,
        vec![
            (0x01, 5_000, true, false),
            (0x02, -12_000, true, true),
            (0x03, 0, true, true),
            (0x04, 0, false, false),
        ]
    );

    // Consolidated mode (`location_id: None`) merges loc_a + loc_b
    let consolidated = compute_shift_audit(&ShiftAuditInput {
        from_date_utc: "2026-12-01",
        to_date_utc: "2026-12-14",
        as_of_micros: BASE_AS_OF_MICROS,
        location_id: None,
        after_cursor: None,
        limit: None,
        cashier_shifts: &shifts,
        treasury_movements: &treasury,
        daily_closes: &daily_closes,
        non_cash_legs: &non_cash,
        unsettled_clearing_items: &clearing_items,
    })?;
    assert_eq!(consolidated.total_shifts, 5);
    assert_eq!(consolidated.total_non_cash_minor, 1_410_000);
    assert_eq!(consolidated.treasury_movement_total_minor, 425_000);
    assert_eq!(consolidated.aged_clearing_alerts.len(), 4);
    Ok(())
}

#[test]
fn shift_audit_determinism_range_bounds_overflow_and_invalid_inputs() -> Result<(), OwnerReportError>
{
    let loc_a = id(0x41);
    let s1 = id(0x11);
    let s2 = id(0x12);

    let shifts_a = vec![
        CashierShiftAuditInput {
            shift_id: s1,
            location_id: loc_a,
            business_date_utc: String::from("2024-02-29"),
            status: ShiftAuditStatus::Closed,
            opening_cash_minor: Some(100_000),
            expected_cash_minor: Some(200_000),
            counted_cash_minor: Some(200_000),
            variance_direction: Some(ShiftVarianceDirection::None),
            variance_minor: Some(0),
            total_payout_minor: 0,
            needs_review: false,
        },
        CashierShiftAuditInput {
            shift_id: s2,
            location_id: loc_a,
            business_date_utc: String::from("2024-12-31"),
            status: ShiftAuditStatus::Open,
            opening_cash_minor: Some(150_000),
            expected_cash_minor: None,
            counted_cash_minor: None,
            variance_direction: None,
            variance_minor: None,
            total_payout_minor: 0,
            needs_review: false,
        },
    ];
    let mut shifts_b = shifts_a.clone();
    shifts_b.reverse();

    // Exact 366-day leap year range succeeds & is deterministic under reversed inputs
    let rep_a = compute_shift_audit(&ShiftAuditInput {
        from_date_utc: "2024-01-01",
        to_date_utc: "2024-12-31",
        as_of_micros: BASE_AS_OF_MICROS,
        location_id: Some(loc_a),
        after_cursor: None,
        limit: Some(10),
        cashier_shifts: &shifts_a,
        treasury_movements: &[],
        daily_closes: &[],
        non_cash_legs: &[],
        unsettled_clearing_items: &[],
    })?;
    let rep_b = compute_shift_audit(&ShiftAuditInput {
        from_date_utc: "2024-01-01",
        to_date_utc: "2024-12-31",
        as_of_micros: BASE_AS_OF_MICROS,
        location_id: Some(loc_a),
        after_cursor: None,
        limit: Some(10),
        cashier_shifts: &shifts_b,
        treasury_movements: &[],
        daily_closes: &[],
        non_cash_legs: &[],
        unsettled_clearing_items: &[],
    })?;
    assert_eq!(rep_a, rep_b);
    assert_eq!(rep_a.total_shifts, 2);

    // 367 days -> RangeTooLarge, reversed -> InvalidDateRange, negative micros -> InvalidDate
    assert_eq!(
        compute_shift_audit(&ShiftAuditInput {
            from_date_utc: "2024-01-01",
            to_date_utc: "2025-01-01",
            as_of_micros: BASE_AS_OF_MICROS,
            location_id: Some(loc_a),
            after_cursor: None,
            limit: None,
            cashier_shifts: &[],
            treasury_movements: &[],
            daily_closes: &[],
            non_cash_legs: &[],
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::RangeTooLarge)
    );
    assert_eq!(
        compute_shift_audit(&ShiftAuditInput {
            from_date_utc: "2026-12-15",
            to_date_utc: "2026-12-14",
            as_of_micros: BASE_AS_OF_MICROS,
            location_id: Some(loc_a),
            after_cursor: None,
            limit: None,
            cashier_shifts: &[],
            treasury_movements: &[],
            daily_closes: &[],
            non_cash_legs: &[],
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::InvalidDateRange)
    );
    assert_eq!(
        compute_shift_audit(&ShiftAuditInput {
            from_date_utc: "2026-12-01",
            to_date_utc: "2026-12-14",
            as_of_micros: -1,
            location_id: Some(loc_a),
            after_cursor: None,
            limit: None,
            cashier_shifts: &[],
            treasury_movements: &[],
            daily_closes: &[],
            non_cash_legs: &[],
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::InvalidDate)
    );
    assert_eq!(
        compute_shift_audit(&ShiftAuditInput {
            from_date_utc: "2026-12-01",
            to_date_utc: "2026-12-14",
            as_of_micros: BASE_AS_OF_MICROS,
            location_id: Some(loc_a),
            after_cursor: None,
            limit: Some(MAX_REPORT_PAGE_LIMIT + 1),
            cashier_shifts: &[],
            treasury_movements: &[],
            daily_closes: &[],
            non_cash_legs: &[],
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::InvalidPageLimit)
    );
    assert_eq!(
        compute_shift_audit(&ShiftAuditInput {
            from_date_utc: "2026-12-01",
            to_date_utc: "2026-12-14",
            as_of_micros: BASE_AS_OF_MICROS,
            location_id: Some(LEGACY_UNSCOPED_LOCATION_ID),
            after_cursor: None,
            limit: None,
            cashier_shifts: &[],
            treasury_movements: &[],
            daily_closes: &[],
            non_cash_legs: &[],
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::InvalidLocationId)
    );

    let neg_leg = vec![ShiftNonCashLegInput {
        shift_id: s1,
        location_id: loc_a,
        business_date_utc: String::from("2026-12-10"),
        clearing_channel: ClearingChannel::EdcDebit,
        amount_minor: -10,
        transaction_count: 1,
    }];
    assert_eq!(
        compute_shift_audit(&ShiftAuditInput {
            from_date_utc: "2026-12-01",
            to_date_utc: "2026-12-14",
            as_of_micros: BASE_AS_OF_MICROS,
            location_id: Some(loc_a),
            after_cursor: None,
            limit: None,
            cashier_shifts: &[],
            treasury_movements: &[],
            daily_closes: &[],
            non_cash_legs: &neg_leg,
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::NegativeAmount)
    );

    let overflow_legs = vec![
        ShiftNonCashLegInput {
            shift_id: s1,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-10"),
            clearing_channel: ClearingChannel::EdcDebit,
            amount_minor: i64::MAX,
            transaction_count: 1,
        },
        ShiftNonCashLegInput {
            shift_id: s2,
            location_id: loc_a,
            business_date_utc: String::from("2026-12-11"),
            clearing_channel: ClearingChannel::EdcCredit,
            amount_minor: 1,
            transaction_count: 1,
        },
    ];
    assert_eq!(
        compute_shift_audit(&ShiftAuditInput {
            from_date_utc: "2026-12-01",
            to_date_utc: "2026-12-14",
            as_of_micros: BASE_AS_OF_MICROS,
            location_id: Some(loc_a),
            after_cursor: None,
            limit: None,
            cashier_shifts: &[],
            treasury_movements: &[],
            daily_closes: &[],
            non_cash_legs: &overflow_legs,
            unsettled_clearing_items: &[],
        }),
        Err(OwnerReportError::AmountOverflow)
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 5. R2 Zero-HPP Isolation Guard (ADR-0170 R2, SAD section 8.2)
// ---------------------------------------------------------------------------------------------

#[test]
fn r2_zero_hpp_client_crates_contain_zero_owner_report_references() -> std::io::Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = manifest_dir
        .parent()
        .ok_or_else(|| std::io::Error::other("missing crates parent directory"))?;

    let protected_crates = [
        "atago-client-engine",
        "atago-ffi",
        "atago-agent",
        "atago-wasm",
    ];
    let mut total_scanned: usize = 0;

    for crate_name in protected_crates {
        let src_dir = crates_dir.join(crate_name).join("src");
        assert!(
            src_dir.is_dir(),
            "R2 guard expected source directory to exist: {}",
            src_dir.display()
        );
        let mut files = Vec::new();
        collect_rs_files_sorted(&src_dir, &mut files)?;
        assert!(
            !files.is_empty(),
            "R2 guard expected non-empty Rust sources in {}",
            src_dir.display()
        );
        for file_path in files {
            total_scanned += 1;
            let content = fs::read_to_string(&file_path)?;
            assert!(
                !content.contains("owner_report"),
                "R2 Zero-HPP isolation violation: forbidden `owner_report` reference in {}",
                file_path.display()
            );
        }
    }

    assert!(total_scanned >= 4);
    Ok(())
}
