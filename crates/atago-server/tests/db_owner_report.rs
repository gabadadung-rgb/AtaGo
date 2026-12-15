//! Live PostgreSQL tests for the Owner report read boundary (Fase 12B-4 gamma 1a, E-249).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{LEGACY_UNSCOPED_LOCATION_ID, UUID_LEN};
use atago_core::owner_report_aging::{
    compute_ar_ap_aging, AgingBucket, ApLiabilityKind, ArApAgingInput, ArInvoiceStatus,
};
use atago_core::owner_report_inventory::{
    compute_inventory_valuation, ExpiryAlertBucket, InventoryValuationInput,
};
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, HSTS_HEADER_VALUE, MEDIA_TYPE_CBOR, ROUTE_OWNER_REPORT_AGING,
    ROUTE_OWNER_REPORT_INVENTORY_VALUATION,
};
use atago_server::lane_b_session::LaneBSession;
use atago_server::owner_report_aging_loader::{load_aging_sources, load_aging_sources_with_limit};
use atago_server::owner_report_inventory_loader::{
    load_inventory_sources, load_inventory_sources_with_limit,
};
use atago_server::owner_report_session::{
    begin_owner_read_tx, OwnerReportConnector, VerifiedOwnerReadTx, MAX_REPORT_SOURCE_ROWS,
};
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use atago_server::zstd_codec::{
    decompress_zstd_bounded, MAX_ZSTD_COMPRESSED_BYTES, MAX_ZSTD_DECOMPRESSED_BYTES,
};
use axum::body::Body;
use axum::http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY, VARY,
};
use axum::http::{HeaderValue, Request, StatusCode};
use http_body_util::BodyExt;
use postgres::{Client, NoTls};
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const T1: [u8; UUID_LEN] = [0x11; UUID_LEN];
const T2: [u8; UUID_LEN] = [0x22; UUID_LEN];
const DEV1: [u8; UUID_LEN] = [0xd1; UUID_LEN];
const DEV2: [u8; UUID_LEN] = [0xd2; UUID_LEN];
const OWNER1: [u8; UUID_LEN] = [0xa1; UUID_LEN];
const CASHIER1: [u8; UUID_LEN] = [0xa2; UUID_LEN];
const OWNER2: [u8; UUID_LEN] = [0xa3; UUID_LEN];
const S_OWNER1: [u8; UUID_LEN] = [0x51; UUID_LEN];
const S_CASHIER1: [u8; UUID_LEN] = [0x52; UUID_LEN];
const S_OWNER2: [u8; UUID_LEN] = [0x53; UUID_LEN];
const S_REVOKED: [u8; UUID_LEN] = [0x54; UUID_LEN];
const S_UNKNOWN: [u8; UUID_LEN] = [0x5f; UUID_LEN];
const ED_PUB_LEN: usize = 32;
const MLDSA_PUB_LEN: usize = 1952;

fn hex(id: &[u8; UUID_LEN]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn admin() -> Result<Client, Box<dyn std::error::Error>> {
    Ok(Client::connect(
        &std::env::var("ATAGO_TEST_DATABASE_URL")?,
        NoTls,
    )?)
}

fn owner_reader() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let swapped: Vec<String> = url
        .split_whitespace()
        .map(|p| {
            if p.starts_with("user=") {
                "user=atago_owner_reader".to_owned()
            } else {
                p.to_owned()
            }
        })
        .collect();
    Ok(Client::connect(&swapped.join(" "), NoTls)?)
}

fn seed(admin: &mut Client) -> TestResult {
    for (t, name) in [(T1, "owner-report-1"), (T2, "owner-report-2")] {
        admin.execute(
            "INSERT INTO atago.tenants (tenant_id, name) VALUES ($1::text::uuid, $2) ON CONFLICT DO NOTHING",
            &[&hex(&t), &name],
        )?;
    }
    for (t, d, fill) in [(T1, DEV1, 1u8), (T2, DEV2, 2u8)] {
        admin.execute(
            "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) \
             VALUES ($1::text::uuid, $2::text::uuid, $3, $4, 'ACTIVE', now() + interval '30 days') ON CONFLICT DO NOTHING",
            &[&hex(&t), &hex(&d), &vec![fill; ED_PUB_LEN], &vec![fill; MLDSA_PUB_LEN]],
        )?;
    }
    for (t, a, role, fill) in [
        (T1, OWNER1, "OWNER", 3u8),
        (T1, CASHIER1, "CASHIER", 4u8),
        (T2, OWNER2, "OWNER", 5u8),
    ] {
        admin.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name) \
             VALUES ($1::text::uuid, $2::text::uuid, $3, 'ACTIVE', $4) ON CONFLICT DO NOTHING",
            &[&hex(&t), &hex(&a), &vec![fill; ED_PUB_LEN], &role],
        )?;
    }
    for (s, t, d, a, role, revoked) in [
        (S_OWNER1, T1, DEV1, OWNER1, "OWNER", false),
        (S_CASHIER1, T1, DEV1, CASHIER1, "CASHIER", false),
        (S_OWNER2, T2, DEV2, OWNER2, "OWNER", false),
        (S_REVOKED, T1, DEV1, OWNER1, "OWNER", true),
    ] {
        let revoked_at = if revoked { "now()" } else { "NULL" };
        admin.execute(
            &format!(
                "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at, revoked_at) \
                 VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, now() + interval '1 hour', {revoked_at}) \
                 ON CONFLICT DO NOTHING"
            ),
            &[&hex(&s), &hex(&t), &hex(&d), &hex(&a), &role],
        )?;
    }
    Ok(())
}

fn sess(
    session_id: [u8; UUID_LEN],
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
) -> LaneBSession {
    LaneBSession {
        session_id,
        tenant_id,
        device_id,
    }
}

#[test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
fn owner_session_is_verified_and_snapshot_is_read_only() -> TestResult {
    seed(&mut admin()?)?;
    let mut client = owner_reader()?;
    let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV1))?;
    assert_eq!(tx.tenant_id(), T1);
    assert_eq!(tx.device_id(), DEV1);
    assert_eq!(tx.actor_id(), OWNER1);
    let iso: String = tx
        .transaction()
        .query_one("SHOW transaction_isolation", &[])?
        .get(0);
    let ro: String = tx
        .transaction()
        .query_one("SHOW transaction_read_only", &[])?
        .get(0);
    assert_eq!(iso, "repeatable read");
    assert_eq!(ro, "on");
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
fn non_owner_revoked_unknown_and_mismatched_sessions_are_rejected() -> TestResult {
    seed(&mut admin()?)?;
    let mut client = owner_reader()?;
    let cases = [
        ("kasir", sess(S_CASHIER1, T1, DEV1)),
        ("dicabut", sess(S_REVOKED, T1, DEV1)),
        ("tidak dikenal", sess(S_UNKNOWN, T1, DEV1)),
    ];
    for (label, s) in cases {
        let r = begin_owner_read_tx(&mut client, &s).map(|_| ());
        assert!(matches!(r, Err(ServerError::SessionNotActive)), "{label}");
    }
    let r = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T2, DEV1)).map(|_| ());
    assert!(
        matches!(r, Err(ServerError::SessionTenantMismatch)),
        "tenant"
    );
    let r = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV2)).map(|_| ());
    assert!(
        matches!(r, Err(ServerError::DeviceSessionMismatch)),
        "perangkat"
    );
    Ok(())
}

#[test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
fn second_tenant_owner_sees_only_its_own_cost_rows() -> TestResult {
    let mut adm = admin()?;
    seed(&mut adm)?;
    for (t, item, cost) in [
        (T1, [0xc1u8; UUID_LEN], 1_000i64),
        (T2, [0xc2u8; UUID_LEN], 2_000i64),
    ] {
        adm.execute(
            "INSERT INTO atago.item_cost_projections (tenant_id, item_id, cost_price_minor, margin_minor) \
             VALUES ($1::text::uuid, $2::text::uuid, $3, 0) ON CONFLICT DO NOTHING",
            &[&hex(&t), &hex(&item), &cost],
        )?;
    }
    let mut client = owner_reader()?;
    let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER2, T2, DEV2))?;
    let rows = tx.transaction().query(
        "SELECT cost_price_minor FROM atago.item_cost_projections",
        &[],
    )?;
    let costs: Vec<i64> = rows.iter().map(|r| r.get(0)).collect();
    assert_eq!(costs, vec![2_000]);
    tx.rollback()?;
    Ok(())
}

#[test]
fn source_row_ceiling_is_the_approved_value() {
    assert_eq!(MAX_REPORT_SOURCE_ROWS, 100_000);
}

// --- Laporan 3 (Aging): pemuat sumber (gamma 1a langkah 3, E-249, E-260) ---

const L1: [u8; UUID_LEN] = [0xe1; UUID_LEN];
const L2: [u8; UUID_LEN] = [0xe2; UUID_LEN];
const L3: [u8; UUID_LEN] = [0xe3; UUID_LEN];
const AS_OF: &str = "2026-06-30";

fn seed_invoice(
    adm: &mut Client,
    (t, sale, loc): ([u8; UUID_LEN], u8, [u8; UUID_LEN]),
    issue_date: &str,
    amounts: (i64, i64),
    status: &str,
    review: bool,
) -> TestResult {
    adm.execute(
        "INSERT INTO atago.ar_open_invoices (tenant_id, sale_event_id, customer_id, location_id, \
         occurred_at_us, original_minor, remaining_minor, status, needs_review, last_event_id) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, \
         ($5::text::date - DATE '1970-01-01')::bigint * 86400000000 + 3600000000, $6, $7, $8, $9, $2::text::uuid) \
         ON CONFLICT DO NOTHING",
        &[
            &hex(&t),
            &hex(&[sale; UUID_LEN]),
            &hex(&[0xc0; UUID_LEN]),
            &hex(&loc),
            &issue_date,
            &amounts.0,
            &amounts.1,
            &status,
            &review,
        ],
    )?;
    Ok(())
}

fn seed_rollup(
    adm: &mut Client,
    t: [u8; UUID_LEN],
    loc: [u8; UUID_LEN],
    day: &str,
    account: &str,
    amounts: (i64, i64),
) -> TestResult {
    adm.execute(
        "INSERT INTO atago.daily_account_rollups (tenant_id, location_id, business_date_utc, account_code, \
         debit_minor, credit_minor, entry_count) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::date, $4, $5, $6, 1) ON CONFLICT DO NOTHING",
        &[&hex(&t), &hex(&loc), &day, &account, &amounts.0, &amounts.1],
    )?;
    Ok(())
}

fn seed_settlement(
    adm: &mut Client,
    t: [u8; UUID_LEN],
    ev: u8,
    loc: [u8; UUID_LEN],
    liability: &str,
    day: &str,
    amount: i64,
) -> TestResult {
    adm.execute(
        "INSERT INTO atago.supplier_ap_settlements (tenant_id, event_id, event_type, ref_id, supplier_id, \
         location_id, liability_type, amount_minor, counter_account, occurred_at_us) \
         VALUES ($1::text::uuid, $2::text::uuid, 'ap_settlement', $2::text::uuid, $3::text::uuid, \
         $4::text::uuid, $5, $6, 'CASH_VAULT', ($7::text::date - DATE '1970-01-01')::bigint * 86400000000) \
         ON CONFLICT DO NOTHING",
        &[
            &hex(&t),
            &hex(&[ev; UUID_LEN]),
            &hex(&[0xaa; UUID_LEN]),
            &hex(&loc),
            &liability,
            &amount,
            &day,
        ],
    )?;
    Ok(())
}

fn seed_advance(
    adm: &mut Client,
    t: [u8; UUID_LEN],
    cust: u8,
    balance: i64,
    review: bool,
) -> TestResult {
    adm.execute(
        "INSERT INTO atago.customer_advance_balances (tenant_id, customer_id, balance_minor, needs_review, last_event_id) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $2::text::uuid) ON CONFLICT DO NOTHING",
        &[&hex(&t), &hex(&[cust; UUID_LEN]), &balance, &review],
    )?;
    Ok(())
}

fn seed_aging(adm: &mut Client) -> TestResult {
    seed(adm)?;
    seed_invoice(
        adm,
        (T1, 0xb1, L1),
        "2026-01-01",
        (10_000, 10_000),
        "OPEN",
        false,
    )?;
    seed_invoice(
        adm,
        (T1, 0xb2, L2),
        "2026-03-01",
        (5_000, 2_000),
        "PARTIAL",
        false,
    )?;
    seed_invoice(adm, (T1, 0xb3, L1), "2026-01-05", (1_000, 0), "PAID", false)?;
    seed_invoice(
        adm,
        (T1, 0xb4, L1),
        "2026-01-06",
        (3_000, 0),
        "REVERSED",
        true,
    )?;
    seed_invoice(
        adm,
        (T2, 0xb5, L3),
        "2026-02-01",
        (7_777, 7_777),
        "OPEN",
        false,
    )?;
    seed_advance(adm, T1, 0xc1, 4_000, false)?;
    seed_advance(adm, T1, 0xc2, -500, true)?;
    seed_advance(adm, T2, 0xc9, 999, false)?;
    seed_settlement(adm, T1, 0xd1, L1, "AP_SUPPLIER", "2026-02-10", 6_000)?;
    seed_settlement(adm, T1, 0xd2, L2, "AP_CONSIGNMENT", "2026-02-11", 2_500)?;
    seed_settlement(adm, T1, 0xd3, L1, "AP_SUPPLIER", "2026-12-31", 100)?;
    seed_rollup(adm, T1, L1, "2026-01-01", "AR_RECEIVABLE", (10_000, 0))?;
    seed_rollup(adm, T1, L1, "2026-02-10", "AP_SUPPLIER", (0, 6_000))?;
    seed_rollup(adm, T1, L2, "2026-02-11", "AP_CONSIGNMENT", (0, 2_500))?;
    seed_rollup(adm, T1, L1, "2026-02-12", "SALES", (0, 9_999))?;
    seed_rollup(adm, T1, L1, "2026-12-31", "AR_RECEIVABLE", (100, 0))?;
    seed_rollup(adm, T2, L3, "2026-02-01", "AR_RECEIVABLE", (7_777, 0))?;
    Ok(())
}

#[test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
fn aging_loader_returns_only_in_scope_open_rows_with_utc_issue_dates() -> TestResult {
    seed_aging(&mut admin()?)?;
    let mut client = owner_reader()?;
    let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV1))?;
    let all = load_aging_sources(&mut tx, AS_OF, None)?;
    let ids: Vec<[u8; UUID_LEN]> = all.open_invoices.iter().map(|i| i.sale_event_id).collect();
    assert_eq!(
        ids,
        vec![[0xb1; UUID_LEN], [0xb2; UUID_LEN], [0xb4; UUID_LEN]]
    );
    let first = all.open_invoices.first().unwrap();
    assert_eq!(first.due_or_issue_date_utc, "2026-01-01");
    assert_eq!(first.status, ArInvoiceStatus::Open);
    assert_eq!(
        (first.original_minor, first.remaining_minor),
        (10_000, 10_000)
    );
    assert_eq!(all.customer_advance_balances.len(), 2);
    assert!(all
        .customer_advance_balances
        .iter()
        .all(|a| a.location_id.is_none()));
    assert_eq!(
        all.supplier_ap_settlements.len(),
        2,
        "baris setelah as_of dikecualikan"
    );
    let consign = all
        .supplier_ap_settlements
        .iter()
        .find(|s| s.event_id == [0xd2; UUID_LEN]);
    assert_eq!(
        consign.unwrap().liability_kind,
        ApLiabilityKind::ApConsignment
    );
    assert_eq!(consign.unwrap().business_date_utc, "2026-02-11");
    assert_eq!(all.rollup_rows.len(), 3, "hanya akun AR/AP sampai as_of");
    let one = load_aging_sources(&mut tx, AS_OF, Some(L1))?;
    assert_eq!(one.open_invoices.len(), 2);
    assert_eq!(one.supplier_ap_settlements.len(), 1);
    assert_eq!(one.rollup_rows.len(), 2);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
fn aging_loader_output_feeds_the_pure_engine() -> TestResult {
    seed_aging(&mut admin()?)?;
    let mut client = owner_reader()?;
    let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV1))?;
    let s = load_aging_sources(&mut tx, AS_OF, None)?;
    tx.rollback()?;
    let report = compute_ar_ap_aging(&ArApAgingInput {
        as_of_date_utc: AS_OF,
        location_id: None,
        after_cursor: None,
        limit: None,
        open_invoices: &s.open_invoices,
        customer_advance_balances: &s.customer_advance_balances,
        supplier_ap_settlements: &s.supplier_ap_settlements,
        rollup_rows: &s.rollup_rows,
    })?;
    assert_eq!(report.ar_buckets.over_90_days_minor, 12_000);
    assert_eq!(report.ar_buckets.total_open_ar_count, 2);
    assert_eq!(
        report.open_ar_page.items.first().unwrap().bucket,
        AgingBucket::Over90Days
    );
    assert_eq!(report.ar_ledger_balance_minor, 10_000);
    assert_eq!(report.customer_advance_minor, 3_500);
    assert_eq!(report.needs_review_count, 2);
    Ok(())
}

#[test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
fn aging_loader_isolates_tenants_and_rejects_oversized_sources() -> TestResult {
    seed_aging(&mut admin()?)?;
    let mut client = owner_reader()?;
    let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER2, T2, DEV2))?;
    let s = load_aging_sources(&mut tx, AS_OF, None)?;
    assert_eq!(s.open_invoices.len(), 1);
    assert_eq!(
        s.open_invoices.first().unwrap().sale_event_id,
        [0xb5; UUID_LEN]
    );
    assert_eq!(s.customer_advance_balances.len(), 1);
    assert!(s.supplier_ap_settlements.is_empty());
    tx.rollback()?;
    let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV1))?;
    let r = load_aging_sources_with_limit(&mut tx, AS_OF, None, 4).map(|_| ());
    assert!(matches!(
        r,
        Err(ServerError::ReportSourceTooLarge { max: 4 })
    ));
    let ok = load_aging_sources_with_limit(&mut tx, AS_OF, None, 10).map(|s| s.open_invoices.len());
    assert_eq!(ok.unwrap(), 3);
    let bad = load_aging_sources(&mut tx, "2026-13-40", None).map(|_| ());
    assert!(matches!(bad, Err(ServerError::MalformedWirePayload)));
    tx.rollback()?;
    Ok(())
}

// --- Report 4 (Inventory Valuation FEFO/MAC): source loader (gamma 1a step 4, E-049, E-056) ---

const I1: [u8; UUID_LEN] = [0xf1; UUID_LEN];
const I2: [u8; UUID_LEN] = [0xf2; UUID_LEN];
const I3: [u8; UUID_LEN] = [0xf3; UUID_LEN];
const I4: [u8; UUID_LEN] = [0xf4; UUID_LEN];

fn seed_catalog_uom(
    adm: &mut Client,
    (t, item, loc): ([u8; UUID_LEN], [u8; UUID_LEN], [u8; UUID_LEN]),
    track_inventory: bool,
    is_consignment: bool,
) -> TestResult {
    adm.execute(
        "INSERT INTO atago.catalog_uoms (tenant_id, item_id, location_id, base_uom_code, \
         allow_open_price, min_unit_price_minor, track_inventory, is_consignment, require_serial, \
         tax_mode, tax_bps, win_occurred_at_us, win_actor_id, win_event_id) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, 'PCS', false, 0, $4, $5, false, \
         'NONE', 0, 1, decode('00000000000000000000000000000001', 'hex'), \
         decode('00000000000000000000000000000002', 'hex')) ON CONFLICT DO NOTHING",
        &[
            &hex(&t),
            &hex(&item),
            &hex(&loc),
            &track_inventory,
            &is_consignment,
        ],
    )?;
    Ok(())
}

fn seed_stock_balance(
    adm: &mut Client,
    (t, loc, item): ([u8; UUID_LEN], [u8; UUID_LEN], [u8; UUID_LEN]),
    batch_code: &str,
    expiry: &str,
    qty: &str,
    review: bool,
) -> TestResult {
    adm.execute(
        "INSERT INTO atago.stock_balances (tenant_id, location_id, item_id, batch_code, \
         expiry_date, qty, needs_review) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5::text::date, \
         $6::text::numeric(18,4), $7) ON CONFLICT DO NOTHING",
        &[
            &hex(&t),
            &hex(&loc),
            &hex(&item),
            &batch_code,
            &expiry,
            &qty,
            &review,
        ],
    )?;
    Ok(())
}

fn seed_stock_cost(
    adm: &mut Client,
    (t, loc, item): ([u8; UUID_LEN], [u8; UUID_LEN], [u8; UUID_LEN]),
    owned_qty: &str,
    costs: (i64, i64),
    review: bool,
) -> TestResult {
    adm.execute(
        "INSERT INTO atago.stock_cost_balances (tenant_id, location_id, item_id, owned_qty, \
         total_cost_minor, avg_unit_cost_minor, needs_review) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::numeric(18,4), \
         $5, $6, $7) ON CONFLICT DO NOTHING",
        &[
            &hex(&t),
            &hex(&loc),
            &hex(&item),
            &owned_qty,
            &costs.0,
            &costs.1,
            &review,
        ],
    )?;
    Ok(())
}

fn seed_inventory(adm: &mut Client) -> TestResult {
    seed(adm)?;
    seed_catalog_uom(adm, (T1, I1, LEGACY_UNSCOPED_LOCATION_ID), true, false)?;
    seed_catalog_uom(adm, (T1, I2, L1), true, true)?;
    seed_catalog_uom(adm, (T1, I3, LEGACY_UNSCOPED_LOCATION_ID), false, false)?;
    seed_catalog_uom(adm, (T1, I2, L2), true, false)?;
    seed_catalog_uom(adm, (T2, I1, LEGACY_UNSCOPED_LOCATION_ID), true, false)?;
    seed_stock_balance(adm, (T1, L1, I1), "B-EXP", "2026-06-29", "2.5000", false)?;
    seed_stock_balance(adm, (T1, L1, I1), "B-7D", "2026-07-05", "1.2500", true)?;
    seed_stock_balance(adm, (T1, L1, I1), "B-INF", "infinity", "3.0000", false)?;
    seed_stock_balance(adm, (T1, L1, I1), "B-ZERO", "2026-07-01", "0.0000", false)?;
    seed_stock_balance(adm, (T1, L1, I2), "B-30D", "2026-07-20", "4.0000", false)?;
    seed_stock_balance(adm, (T1, L1, I3), "B-SVC", "infinity", "9.0000", true)?;
    seed_stock_balance(adm, (T1, L1, I4), "", "infinity", "-1.5000", false)?;
    seed_stock_balance(adm, (T1, L2, I1), "B-L2", "2026-07-02", "5.0000", false)?;
    seed_stock_balance(adm, (T2, L3, I1), "B-T2", "2026-07-01", "7.0000", false)?;
    seed_stock_cost(adm, (T1, L1, I1), "6.7500", (675_000, 100_000), false)?;
    seed_stock_cost(adm, (T1, L1, I2), "4.0000", (400_000, 100_000), true)?;
    seed_stock_cost(adm, (T1, L1, I3), "0.0000", (0, 0), false)?;
    seed_stock_cost(adm, (T1, L1, I4), "-1.5000", (0, 10_000), true)?;
    seed_stock_cost(adm, (T1, L2, I1), "5.0000", (500_000, 100_000), false)?;
    seed_stock_cost(adm, (T2, L3, I1), "7.0000", (700_000, 100_000), false)?;
    Ok(())
}

#[test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
fn inventory_loader_loads_in_scope_batches_costs_and_central_catalog() -> TestResult {
    seed_inventory(&mut admin()?)?;
    let mut client = owner_reader()?;
    let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV1))?;
    let all = load_inventory_sources(&mut tx, AS_OF, None)?;
    assert_eq!(all.stock_balances.len(), 7);
    assert_eq!(all.stock_cost_balances.len(), 4);
    assert_eq!(all.catalog_tracking.len(), 4);
    let inf_row = all.stock_balances.iter().find(|b| b.batch_code == "B-INF");
    let inf_row = inf_row.unwrap();
    assert!(inf_row.expiry_date_utc.is_none());
    assert_eq!(inf_row.qty_scaled, 30_000);
    let exp_row = all.stock_balances.iter().find(|b| b.batch_code == "B-EXP");
    let exp_row = exp_row.unwrap();
    assert_eq!(exp_row.expiry_date_utc.as_deref(), Some("2026-06-29"));
    assert_eq!(exp_row.qty_scaled, 25_000);
    let neg_row = all.stock_balances.iter().find(|b| b.item_id == I4);
    let neg_row = neg_row.unwrap();
    assert_eq!(neg_row.qty_scaled, -15_000);
    let one = load_inventory_sources(&mut tx, AS_OF, Some(L1))?;
    assert_eq!(one.stock_balances.len(), 6);
    assert_eq!(one.stock_cost_balances.len(), 3);
    assert_eq!(one.catalog_tracking.len(), 3);
    let central_cnt = one
        .catalog_tracking
        .iter()
        .filter(|c| c.location_id == LEGACY_UNSCOPED_LOCATION_ID)
        .count();
    assert_eq!(central_cnt, 2);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
fn inventory_loader_output_feeds_the_pure_engine() -> TestResult {
    seed_inventory(&mut admin()?)?;
    let mut client = owner_reader()?;
    let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV1))?;
    let s = load_inventory_sources(&mut tx, AS_OF, Some(L1))?;
    tx.rollback()?;
    let report = compute_inventory_valuation(&InventoryValuationInput {
        as_of_date_utc: AS_OF,
        location_id: Some(L1),
        oversell_after_cursor: None,
        expiry_after_cursor: None,
        limit: None,
        stock_balances: &s.stock_balances,
        stock_cost_balances: &s.stock_cost_balances,
        catalog_tracking: &s.catalog_tracking,
    })?;
    assert_eq!(report.tracked_sku_count, 3);
    assert_eq!(report.tracked_batch_count, 5);
    assert_eq!(report.total_qty_scaled, 92_500);
    assert_eq!(report.total_mac_valuation_minor, 675_000);
    assert_eq!(report.expiry_summary.expired_batch_count, 1);
    assert_eq!(report.expiry_summary.expired_qty_scaled, 25_000);
    assert_eq!(report.expiry_summary.expiring_within_7_days_batch_count, 1);
    assert_eq!(
        report.expiry_summary.expiring_within_7_days_qty_scaled,
        12_500
    );
    assert_eq!(report.expiry_summary.expiring_8_to_30_days_batch_count, 1);
    assert_eq!(
        report.expiry_summary.expiring_8_to_30_days_qty_scaled,
        40_000
    );
    assert_eq!(report.oversell_anomalies_page.items.len(), 2);
    assert_eq!(report.expiry_alerts_page.items.len(), 3);
    let first_alert = report.expiry_alerts_page.items.first().unwrap();
    assert_eq!(first_alert.bucket, ExpiryAlertBucket::Expired);
    let last_alert = report.expiry_alerts_page.items.last().unwrap();
    assert!(last_alert.is_consignment);
    assert_eq!(report.needs_review_count, 2);
    Ok(())
}

#[test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
fn inventory_loader_isolates_tenants_and_rejects_oversized_or_invalid_inputs() -> TestResult {
    seed_inventory(&mut admin()?)?;
    let mut client = owner_reader()?;
    let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER2, T2, DEV2))?;
    let s = load_inventory_sources(&mut tx, AS_OF, None)?;
    assert_eq!(s.stock_balances.len(), 1);
    let t2_batch = s.stock_balances.first().unwrap();
    assert_eq!(t2_batch.batch_code, "B-T2");
    assert_eq!(t2_batch.qty_scaled, 70_000);
    assert_eq!(s.stock_cost_balances.len(), 1);
    let t2_cost = s.stock_cost_balances.first().unwrap();
    assert_eq!(t2_cost.total_cost_minor, 700_000);
    assert_eq!(s.catalog_tracking.len(), 1);
    tx.rollback()?;
    let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV1))?;
    let over = load_inventory_sources_with_limit(&mut tx, AS_OF, None, 14);
    assert!(matches!(
        over,
        Err(ServerError::ReportSourceTooLarge { max: 14 })
    ));
    let exact = load_inventory_sources_with_limit(&mut tx, AS_OF, None, 15)?;
    assert_eq!(exact.stock_balances.len(), 7);
    let bad_date = load_inventory_sources(&mut tx, "2026-02-30", None);
    assert!(matches!(bad_date, Err(ServerError::MalformedWirePayload)));
    let zero_loc = load_inventory_sources(&mut tx, AS_OF, Some(LEGACY_UNSCOPED_LOCATION_ID));
    assert!(matches!(zero_loc, Err(ServerError::MalformedWirePayload)));
    tx.rollback()?;
    Ok(())
}

// --- Live HTTP -> PostgreSQL 18 E2E for Owner Report 3 & 4 (gamma 1a step 6, Option B1) ---

struct UnusedApiDb;

impl ApiDbConnector for UnusedApiDb {
    fn run_in_session<F, T>(&self, _session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        Err(ServerError::DatabaseUnavailable)
    }
}

struct LiveOwnerReportDb;

impl OwnerReportConnector for LiveOwnerReportDb {
    fn run_owner_read(
        &self,
        session: &LaneBSession,
        op: &mut (dyn FnMut(&mut VerifiedOwnerReadTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        let mut client = owner_reader().map_err(|_| ServerError::DatabaseUnavailable)?;
        let mut tx = begin_owner_read_tx(&mut client, session)?;
        op(&mut tx)?;
        tx.commit()
    }
}

fn live_report_router() -> axum::Router {
    let state = ServerAppState::new(Arc::new(UnusedApiDb))
        .with_tls_enabled(true)
        .with_owner_report_connector(Arc::new(LiveOwnerReportDb));
    build_jalur_a_router(state)
}

fn build_http_req(route: &str, s: LaneBSession, body: Vec<u8>, accept_zstd: bool) -> Request<Body> {
    let mut req = Request::builder()
        .method("POST")
        .uri(route)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .header(AUTHORIZATION, format!("Bearer {}", hex(&s.session_id)))
        .header(HEADER_TENANT_ID, hex(&s.tenant_id))
        .header(HEADER_DEVICE_ID, hex(&s.device_id));
    if accept_zstd {
        req = req.header(ACCEPT_ENCODING, CONTENT_ENCODING_ZSTD);
    }
    req.body(Body::from(body)).unwrap()
}

fn cbor_field<'a>(val: &'a CborValue<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    match val {
        CborValue::Map(entries) => entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v),
        _ => None,
    }
}

#[tokio::test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
async fn http_aging_endpoint_serves_plain_and_zstd_cbor_and_blocks_cashier() -> TestResult {
    tokio::task::spawn_blocking(|| {
        admin()
            .and_then(|mut c| seed_aging(&mut c))
            .map_err(|e| e.to_string())
    })
    .await??;
    let app = live_report_router();
    let body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text(AS_OF)),
    ]))?;

    let resp_zstd = app
        .clone()
        .oneshot(build_http_req(
            ROUTE_OWNER_REPORT_AGING,
            sess(S_OWNER1, T1, DEV1),
            body.clone(),
            true,
        ))
        .await?;
    assert_eq!(resp_zstd.status(), StatusCode::OK);
    assert_eq!(
        resp_zstd.headers().get(STRICT_TRANSPORT_SECURITY),
        Some(&HeaderValue::from_static(HSTS_HEADER_VALUE))
    );
    assert_eq!(
        resp_zstd.headers().get(VARY),
        Some(&HeaderValue::from_static("accept-encoding"))
    );
    assert_eq!(
        resp_zstd.headers().get(CONTENT_ENCODING),
        Some(&HeaderValue::from_static(CONTENT_ENCODING_ZSTD))
    );
    let raw_zstd = resp_zstd.into_body().collect().await?.to_bytes();
    let plain_bytes = decompress_zstd_bounded(
        &raw_zstd,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    )?;
    let root = decode_deterministic(&plain_bytes)?;
    assert_eq!(
        cbor_field(&root, "customer_advance_minor_abs"),
        Some(&CborValue::Uint(3_500))
    );
    assert_eq!(
        cbor_field(&root, "needs_review_count"),
        Some(&CborValue::Uint(2))
    );

    let resp_plain = app
        .clone()
        .oneshot(build_http_req(
            ROUTE_OWNER_REPORT_AGING,
            sess(S_OWNER2, T2, DEV2),
            body.clone(),
            false,
        ))
        .await?;
    assert_eq!(resp_plain.status(), StatusCode::OK);
    assert_eq!(resp_plain.headers().get(CONTENT_ENCODING), None);
    let t2_bytes = resp_plain.into_body().collect().await?.to_bytes();
    let t2_root = decode_deterministic(&t2_bytes)?;
    let t2_buckets = cbor_field(&t2_root, "ar_buckets").unwrap();
    assert_eq!(
        cbor_field(t2_buckets, "total_open_ar_minor"),
        Some(&CborValue::Uint(7_777))
    );

    let resp_cashier = app
        .oneshot(build_http_req(
            ROUTE_OWNER_REPORT_AGING,
            sess(S_CASHIER1, T1, DEV1),
            body,
            true,
        ))
        .await?;
    assert_eq!(resp_cashier.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp_cashier.headers().get(CONTENT_ENCODING), None);
    Ok(())
}

#[tokio::test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
async fn http_inventory_endpoint_serves_plain_and_zstd_cbor_and_isolates_tenants() -> TestResult {
    tokio::task::spawn_blocking(|| {
        admin()
            .and_then(|mut c| seed_inventory(&mut c))
            .map_err(|e| e.to_string())
    })
    .await??;
    let app = live_report_router();
    let body_l1 = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text(AS_OF)),
        ("location_id", CborValue::Bytes(&L1)),
    ]))?;

    let resp_zstd = app
        .clone()
        .oneshot(build_http_req(
            ROUTE_OWNER_REPORT_INVENTORY_VALUATION,
            sess(S_OWNER1, T1, DEV1),
            body_l1,
            true,
        ))
        .await?;
    assert_eq!(resp_zstd.status(), StatusCode::OK);
    assert_eq!(
        resp_zstd.headers().get(VARY),
        Some(&HeaderValue::from_static("accept-encoding"))
    );
    assert_eq!(
        resp_zstd.headers().get(CONTENT_ENCODING),
        Some(&HeaderValue::from_static(CONTENT_ENCODING_ZSTD))
    );
    let raw_zstd = resp_zstd.into_body().collect().await?.to_bytes();
    let plain_bytes = decompress_zstd_bounded(
        &raw_zstd,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    )?;
    let root = decode_deterministic(&plain_bytes)?;
    assert_eq!(
        cbor_field(&root, "tracked_sku_count"),
        Some(&CborValue::Uint(3))
    );
    assert_eq!(
        cbor_field(&root, "tracked_batch_count"),
        Some(&CborValue::Uint(5))
    );
    assert_eq!(
        cbor_field(&root, "total_mac_valuation_minor"),
        Some(&CborValue::Uint(675_000))
    );
    assert_eq!(
        cbor_field(&root, "needs_review_count"),
        Some(&CborValue::Uint(2))
    );

    let body_all = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text(AS_OF)),
    ]))?;
    let resp_t2 = app
        .oneshot(build_http_req(
            ROUTE_OWNER_REPORT_INVENTORY_VALUATION,
            sess(S_OWNER2, T2, DEV2),
            body_all,
            false,
        ))
        .await?;
    assert_eq!(resp_t2.status(), StatusCode::OK);
    assert_eq!(resp_t2.headers().get(CONTENT_ENCODING), None);
    let t2_bytes = resp_t2.into_body().collect().await?.to_bytes();
    let t2_root = decode_deterministic(&t2_bytes)?;
    assert_eq!(
        cbor_field(&t2_root, "tracked_sku_count"),
        Some(&CborValue::Uint(1))
    );
    assert_eq!(
        cbor_field(&t2_root, "total_mac_valuation_minor"),
        Some(&CborValue::Uint(700_000))
    );
    Ok(())
}
