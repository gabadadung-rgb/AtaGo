//! Live PostgreSQL 18 E2E tests for Owner Reports 1 (Income Statement), 2 (Trial Balance),
//! and 5 (Cashier Shift Audit & EDC Reconciliation) over Axum HTTP + `atago_owner_reader`
//! (Fase 12B-4 gamma 1b; E-245..E-248, E-260, E-261).

use std::sync::Arc;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::UUID_LEN;
use atago_core::owner_report_trial_balance::TRIAL_BALANCE_INVENTORY_BASIS;
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, HSTS_HEADER_VALUE, MEDIA_TYPE_CBOR, ROUTE_OWNER_REPORT_INCOME_STATEMENT,
    ROUTE_OWNER_REPORT_SHIFT_AUDIT, ROUTE_OWNER_REPORT_TRIAL_BALANCE,
};
use atago_server::lane_b_session::LaneBSession;
use atago_server::owner_report_income_loader::load_income_sources_with_limit;
use atago_server::owner_report_session::{
    begin_owner_read_tx, OwnerReportConnector, VerifiedOwnerReadTx,
};
use atago_server::owner_report_shift_audit_loader::load_shift_audit_sources_with_limit;
use atago_server::owner_report_trial_balance_loader::load_trial_balance_sources_with_limit;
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

// Distinct UUIDs so this suite never collides with `db_owner_report.rs` in one PG18 DB.
const T1: [u8; UUID_LEN] = [0x61; UUID_LEN];
const T2: [u8; UUID_LEN] = [0x62; UUID_LEN];
const DEV1: [u8; UUID_LEN] = [0x63; UUID_LEN];
const DEV2: [u8; UUID_LEN] = [0x64; UUID_LEN];
const OWNER1: [u8; UUID_LEN] = [0x65; UUID_LEN];
const CASHIER1: [u8; UUID_LEN] = [0x66; UUID_LEN];
const OWNER2: [u8; UUID_LEN] = [0x67; UUID_LEN];
const S_OWNER1: [u8; UUID_LEN] = [0x68; UUID_LEN];
const S_CASHIER1: [u8; UUID_LEN] = [0x69; UUID_LEN];
const S_OWNER2: [u8; UUID_LEN] = [0x6a; UUID_LEN];
const L1: [u8; UUID_LEN] = [0x71; UUID_LEN];
const L2: [u8; UUID_LEN] = [0x72; UUID_LEN];

const DAY_2026_06_10_US: i64 = 1_781_049_600_000_000; // 2026-06-10T00:00:00Z
const DAY_2026_06_15_US: i64 = 1_781_481_600_000_000; // 2026-06-15T00:00:00Z
const DAY_2026_06_20_US: i64 = 1_781_913_600_000_000; // 2026-06-20T00:00:00Z
const HOUR_US: i64 = 3_600_000_000;

fn hex(id: &[u8; UUID_LEN]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn id_tag(a: u8, b: u8) -> [u8; UUID_LEN] {
    let mut out = [a; UUID_LEN];
    out[15] = b;
    out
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

fn seed_identities(adm: &mut Client) -> TestResult {
    for (t, name) in [(T1, "g1b-report-1"), (T2, "g1b-report-2")] {
        adm.execute(
            "INSERT INTO atago.tenants (tenant_id, name) VALUES ($1::text::uuid, $2) ON CONFLICT DO NOTHING",
            &[&hex(&t), &name],
        )?;
    }
    for (t, d, fill) in [(T1, DEV1, 6u8), (T2, DEV2, 7u8)] {
        adm.execute(
            "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) \
             VALUES ($1::text::uuid, $2::text::uuid, $3, $4, 'ACTIVE', now() + interval '30 days') ON CONFLICT DO NOTHING",
            &[&hex(&t), &hex(&d), &vec![fill; 32], &vec![fill; 1952]],
        )?;
    }
    for (t, a, role, fill) in [
        (T1, OWNER1, "OWNER", 8u8),
        (T1, CASHIER1, "CASHIER", 9u8),
        (T2, OWNER2, "OWNER", 10u8),
    ] {
        adm.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name) \
             VALUES ($1::text::uuid, $2::text::uuid, $3, 'ACTIVE', $4) ON CONFLICT DO NOTHING",
            &[&hex(&t), &hex(&a), &vec![fill; 32], &role],
        )?;
    }
    for (s, t, d, a, role) in [
        (S_OWNER1, T1, DEV1, OWNER1, "OWNER"),
        (S_CASHIER1, T1, DEV1, CASHIER1, "CASHIER"),
        (S_OWNER2, T2, DEV2, OWNER2, "OWNER"),
    ] {
        adm.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at, revoked_at) \
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, now() + interval '1 hour', NULL) \
             ON CONFLICT DO NOTHING",
            &[&hex(&s), &hex(&t), &hex(&d), &hex(&a), &role],
        )?;
    }
    Ok(())
}

struct UnusedApiDb;
impl ApiDbConnector for UnusedApiDb {
    fn run_in_session<F, T>(&self, _s: &ApiSession, _op: F) -> Result<T, ServerError>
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

fn live_router() -> axum::Router {
    build_jalur_a_router(
        ServerAppState::new(Arc::new(UnusedApiDb))
            .with_tls_enabled(true)
            .with_owner_report_connector(Arc::new(LiveOwnerReportDb)),
    )
}

fn build_req(
    route: &str,
    s: LaneBSession,
    body: Vec<u8>,
    accept_zstd: bool,
) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    let mut b = Request::builder()
        .method("POST")
        .uri(route)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .header(AUTHORIZATION, format!("Bearer {}", hex(&s.session_id)))
        .header(HEADER_TENANT_ID, hex(&s.tenant_id))
        .header(HEADER_DEVICE_ID, hex(&s.device_id));
    if accept_zstd {
        b = b.header(ACCEPT_ENCODING, CONTENT_ENCODING_ZSTD);
    }
    Ok(b.body(Body::from(body))?)
}

fn cbor_field<'a>(val: &'a CborValue<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    match val {
        CborValue::Map(entries) => entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn cbor_u64(val: &CborValue<'_>, key: &str) -> Result<u64, Box<dyn std::error::Error>> {
    match cbor_field(val, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        other => Err(format!("expected Uint for {key}, got {other:?}").into()),
    }
}

fn seed_rollup(
    adm: &mut Client,
    t: [u8; 16],
    loc: [u8; 16],
    day: &str,
    acct: &str,
    dr: i64,
    cr: i64,
) -> TestResult {
    adm.execute(
        "INSERT INTO atago.daily_account_rollups (tenant_id, location_id, business_date_utc, account_code, debit_minor, credit_minor, entry_count) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::date, $4, $5, $6, 1) \
         ON CONFLICT (tenant_id, location_id, business_date_utc, account_code) DO NOTHING",
        &[&hex(&t), &hex(&loc), &day, &acct, &dr, &cr],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn seed_payment_leg(
    adm: &mut Client,
    t: [u8; 16],
    sale_id: [u8; 16],
    leg_no: i32,
    loc: [u8; 16],
    actor: [u8; 16],
    method_code: &str,
    account_code: &str,
    amount_minor: i64,
    external_ref: &str,
    occurred_at_us: i64,
    status: &str,
    reversed_by: Option<[u8; 16]>,
    shift_id: Option<[u8; 16]>,
    needs_review: bool,
) -> TestResult {
    let rev_hex = reversed_by.as_ref().map(hex);
    let sh_hex = shift_id.as_ref().map(hex);
    adm.execute(
        "INSERT INTO atago.sale_payment_legs \
         (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, \
          amount_minor, external_ref, occurred_at_us, status, reversed_by_event_id, shift_id, needs_review) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, $4::text::uuid, $5::text::uuid, $6, $7, \
                 $8, $9, $10, $11, $12::text::uuid, $13::text::uuid, $14) \
         ON CONFLICT DO NOTHING",
        &[
            &hex(&t), &hex(&sale_id), &leg_no, &hex(&loc), &hex(&actor), &method_code, &account_code,
            &amount_minor, &external_ref, &occurred_at_us, &status, &rev_hex, &sh_hex, &needs_review,
        ],
    )?;
    Ok(())
}

fn seed_all_gamma1b_data(adm: &mut Client) -> TestResult {
    seed_identities(adm)?;

    // --- Balanced daily_account_rollups for T1 (L1 + L2) and T2 (RLS isolation) ---
    // L1 on 2026-06-15: SALES 500_000 (credit) vs CASH_DRAWER 500_000 (debit);
    //   SALES_RETURN 50_000 (debit) vs CASH_DRAWER 50_000 (credit);
    //   PAYMENT_GATEWAY_FEE 3_000 (debit) vs BANK_QRIS 3_000 (credit);
    //   OPERATING_EXPENSE 20_000 (debit) vs CASH_VAULT 20_000 (credit).
    seed_rollup(adm, T1, L1, "2026-06-15", "SALES", 0, 500_000)?;
    seed_rollup(adm, T1, L1, "2026-06-15", "CASH_DRAWER", 500_000, 50_000)?;
    seed_rollup(adm, T1, L1, "2026-06-15", "SALES_RETURN", 50_000, 0)?;
    seed_rollup(adm, T1, L1, "2026-06-15", "PAYMENT_GATEWAY_FEE", 3_000, 0)?;
    seed_rollup(adm, T1, L1, "2026-06-15", "BANK_QRIS", 0, 3_000)?;
    seed_rollup(adm, T1, L1, "2026-06-15", "OPERATING_EXPENSE", 20_000, 0)?;
    seed_rollup(adm, T1, L1, "2026-06-15", "CASH_VAULT", 0, 20_000)?;
    // L2 on 2026-06-15: SALES 200_000 vs CASH_DRAWER 200_000
    seed_rollup(adm, T1, L2, "2026-06-15", "SALES", 0, 200_000)?;
    seed_rollup(adm, T1, L2, "2026-06-15", "CASH_DRAWER", 200_000, 0)?;
    // T2 on 2026-06-15 (must NEVER leak into T1)
    seed_rollup(adm, T2, L1, "2026-06-15", "SALES", 0, 999_000)?;
    seed_rollup(adm, T2, L1, "2026-06-15", "CASH_DRAWER", 999_000, 0)?;

    // --- Shifts (L1) ---
    let sh1 = id_tag(0x81, 1);
    let sh2 = id_tag(0x81, 2);
    adm.execute(
        "INSERT INTO atago.cashier_shifts \
         (tenant_id, shift_id, location_id, opened_by_actor_id, opening_cash_minor, status, \
          expected_cash_minor, counted_cash_minor, variance_direction, variance_minor, \
          total_payout_minor, needs_review, opened_at_us, closed_at_us) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 100000, 'CLOSED', \
                 150000, 145000, 'SHORT', 5000, 10000, false, $5, $6) ON CONFLICT DO NOTHING",
        &[
            &hex(&T1),
            &hex(&sh1),
            &hex(&L1),
            &hex(&CASHIER1),
            &(DAY_2026_06_15_US + HOUR_US),
            &(DAY_2026_06_15_US + 8 * HOUR_US),
        ],
    )?;
    adm.execute(
        "INSERT INTO atago.cashier_shifts \
         (tenant_id, shift_id, location_id, opened_by_actor_id, opening_cash_minor, status, \
          total_payout_minor, needs_review, opened_at_us) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 50000, 'OPEN', \
                 0, true, $5) ON CONFLICT DO NOTHING",
        &[
            &hex(&T1),
            &hex(&sh2),
            &hex(&L1),
            &hex(&CASHIER1),
            &(DAY_2026_06_15_US + 9 * HOUR_US),
        ],
    )?;

    // Treasury movement + daily close on L1
    adm.execute(
        "INSERT INTO atago.treasury_movements \
         (tenant_id, event_id, event_type, location_id, ref_id, debit_account, credit_account, amount_minor, occurred_at_us) \
         VALUES ($1::text::uuid, $2::text::uuid, 'cash_payout', $3::text::uuid, $4::text::uuid, \
                 'OPERATING_EXPENSE', 'CASH_DRAWER', 10000, $5) ON CONFLICT DO NOTHING",
        &[&hex(&T1), &hex(&id_tag(0x82, 1)), &hex(&L1), &hex(&sh1), &(DAY_2026_06_15_US + 2 * HOUR_US)],
    )?;
    adm.execute(
        "INSERT INTO atago.daily_closes \
         (tenant_id, location_id, business_date_utc, closed_shift_ids, total_net_sales_minor, \
          needs_review, win_occurred_at_us, win_actor_id, win_event_id) \
         VALUES ($1::text::uuid, $2::text::uuid, DATE '2026-06-15', ARRAY[$3::text::uuid], 450000, \
                 false, $4, $5, $6) ON CONFLICT DO NOTHING",
        &[
            &hex(&T1),
            &hex(&L1),
            &hex(&sh1),
            &(DAY_2026_06_15_US + 10 * HOUR_US),
            &OWNER1.as_slice(),
            &id_tag(0x83, 1).as_slice(),
        ],
    )?;

    // --- Payment profile + VIRTUAL_ACCOUNT intent for Q3 disambiguation ---
    let prof = id_tag(0x84, 1);
    let intent_va = id_tag(0x84, 2);
    adm.execute(
        "INSERT INTO atago.tenant_payment_profiles \
         (tenant_id, profile_id, location_id, routing_mode, provider_code, lifecycle_status) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, 'PLATFORM_SUB_ACCOUNT', 'xendit', 'ACTIVE') \
         ON CONFLICT DO NOTHING",
        &[&hex(&T1), &hex(&prof), &hex(&L1)],
    )?;
    adm.execute(
        "INSERT INTO atago.digital_payment_intents \
         (tenant_id, intent_id, profile_id, location_id, provider_code, external_ref, channel_kind, \
          method_code, gross_minor, payment_instruction, status, expires_at_us) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 'xendit', 'VA-REF-1', \
                 'VIRTUAL_ACCOUNT', 'BANK_TRANSFER', 40000, 'VA-88001122', 'PAID', $5) \
         ON CONFLICT DO NOTHING",
        &[&hex(&T1), &hex(&intent_va), &hex(&prof), &hex(&L1), &(DAY_2026_06_15_US + 12 * HOUR_US)],
    )?;

    // --- Sales & Payment legs (active, reversed, 5 non-cash channels, aged >48h, unattributed) ---
    let sale_active = id_tag(0x85, 1);
    let sale_rev = id_tag(0x85, 2);
    let sale_rev_by = id_tag(0x85, 9);
    let sale_va = id_tag(0x85, 3);
    let sale_edc_d = id_tag(0x85, 4);
    let sale_edc_c = id_tag(0x85, 5);
    let sale_old_unsettled = id_tag(0x85, 6);
    let sale_l2 = id_tag(0x85, 7);

    // sale_active: QRIS_STATIC + QRIS_DYNAMIC (settled by exact ref)
    seed_payment_leg(
        adm,
        T1,
        sale_active,
        0,
        L1,
        CASHIER1,
        "BANK_QRIS",
        "BANK_QRIS",
        25_000,
        "QRIS-S1",
        DAY_2026_06_15_US + 2 * HOUR_US,
        "ACTIVE",
        None,
        Some(sh1),
        false,
    )?;
    seed_payment_leg(
        adm,
        T1,
        sale_active,
        1,
        L1,
        CASHIER1,
        "DIGITAL_CLEARING",
        "CLEARING_DIGITAL_PAYMENT",
        60_000,
        "QRDYN-1",
        DAY_2026_06_15_US + 2 * HOUR_US,
        "ACTIVE",
        None,
        Some(sh1),
        false,
    )?;
    // sale_rev: REVERSED (COGS & clearing must be ignored)
    seed_payment_leg(
        adm,
        T1,
        sale_rev,
        0,
        L1,
        CASHIER1,
        "EDC_DEBIT",
        "CLEARING_EDC_DEBIT",
        90_000,
        "REV-EDC-1",
        DAY_2026_06_10_US + HOUR_US,
        "REVERSED",
        Some(sale_rev_by),
        Some(sh1),
        false,
    )?;
    // sale_va: DIGITAL_CLEARING with VA-REF-1 -> VirtualAccount (settled by exact ref)
    seed_payment_leg(
        adm,
        T1,
        sale_va,
        0,
        L1,
        CASHIER1,
        "DIGITAL_CLEARING",
        "CLEARING_DIGITAL_PAYMENT",
        40_000,
        "VA-REF-1",
        DAY_2026_06_15_US + 3 * HOUR_US,
        "ACTIVE",
        None,
        Some(sh1),
        false,
    )?;
    // sale_edc_d: EDC_DEBIT, unattributed (shift_id = NULL, needs_review = true), recent (<= 48h on 2026-06-15)
    seed_payment_leg(
        adm,
        T1,
        sale_edc_d,
        0,
        L1,
        CASHIER1,
        "EDC_DEBIT",
        "CLEARING_EDC_DEBIT",
        30_000,
        "EDC-D-UNATTR",
        DAY_2026_06_15_US + 4 * HOUR_US,
        "ACTIVE",
        None,
        None,
        true,
    )?;
    // sale_edc_c: EDC_CREDIT, attributed to sh2
    seed_payment_leg(
        adm,
        T1,
        sale_edc_c,
        0,
        L1,
        CASHIER1,
        "EDC_CREDIT",
        "CLEARING_EDC_CREDIT",
        55_000,
        "EDC-C-1",
        DAY_2026_06_15_US + 10 * HOUR_US,
        "ACTIVE",
        None,
        Some(sh2),
        false,
    )?;
    // sale_old_unsettled: EDC_DEBIT on 2026-06-10 -> > 48h old as of 2026-06-15 & 2026-06-20!
    seed_payment_leg(
        adm,
        T1,
        sale_old_unsettled,
        0,
        L1,
        CASHIER1,
        "EDC_DEBIT",
        "CLEARING_EDC_DEBIT",
        77_000,
        "EDC-OLD-48H",
        DAY_2026_06_10_US + HOUR_US,
        "ACTIVE",
        None,
        Some(sh1),
        false,
    )?;
    // sale_l2: CASH on L2
    seed_payment_leg(
        adm,
        T1,
        sale_l2,
        0,
        L2,
        CASHIER1,
        "CASH",
        "CASH_DRAWER",
        200_000,
        "",
        DAY_2026_06_15_US + 2 * HOUR_US,
        "ACTIVE",
        None,
        Some(sh1),
        false,
    )?;

    // --- Sale COGS allocations (active = 300k L1 + 120k L2; reversed = 70k excluded) ---
    let item1 = id_tag(0x86, 1);
    for (s_id, loc, cost, rev_flag) in [
        (sale_active, L1, 300_000i64, false),
        (sale_rev, L1, 70_000i64, false),
        (sale_l2, L2, 120_000i64, true),
    ] {
        adm.execute(
            "INSERT INTO atago.sale_stock_allocations \
             (tenant_id, sale_event_id, line_no, item_id, location_id, batch_code, expiry_date, qty, cost_minor, costed, needs_review) \
             VALUES ($1::text::uuid, $2::text::uuid, 0, $3::text::uuid, $4::text::uuid, '', 'infinity', 1, $5, true, $6) \
             ON CONFLICT DO NOTHING",
            &[&hex(&T1), &hex(&s_id), &hex(&item1), &hex(&loc), &cost, &rev_flag],
        )?;
    }

    // --- Return line costs (0050): 1 restocked = 25k, 1 unrestocked = 0 with review ---
    adm.execute(
        "INSERT INTO atago.sales_return_line_costs \
         (tenant_id, return_event_id, return_line_no, location_id, occurred_at_us, cost_minor, restocked, needs_review) \
         VALUES ($1::text::uuid, $2::text::uuid, 0, $3::text::uuid, $4, 25000, true, false), \
                ($1::text::uuid, $2::text::uuid, 1, $3::text::uuid, $4, 0, false, true) \
         ON CONFLICT DO NOTHING",
        &[&hex(&T1), &hex(&id_tag(0x87, 1)), &hex(&L1), &(DAY_2026_06_15_US + 5 * HOUR_US)],
    )?;

    // --- Digital payment settlements (MDR + clearing settlement for QRDYN-1 and VA-REF-1) ---
    adm.execute(
        "INSERT INTO atago.digital_payment_settlements \
         (tenant_id, event_id, location_id, clearing_channel, settlement_bank_account, settlement_mode, \
          external_ref, gross_minor, mdr_fee_minor, net_settled_minor, note, occurred_at_us, needs_review) \
         VALUES \
         ($1::text::uuid, $2::text::uuid, $3::text::uuid, 'QRIS_DYNAMIC', 'BANK_QRIS', 'CLEARING_SETTLEMENT', \
          'QRDYN-1', 60000, 2000, 58000, 'qris dyn settle', $4, false), \
         ($1::text::uuid, $5::text::uuid, $3::text::uuid, 'VIRTUAL_ACCOUNT', 'BANK_TRANSFER', 'CLEARING_SETTLEMENT', \
          'VA-REF-1', 40000, 1000, 39000, 'va settle', $4, false) \
         ON CONFLICT DO NOTHING",
        &[
            &hex(&T1), &hex(&id_tag(0x88, 1)), &hex(&L1), &(DAY_2026_06_15_US + 6 * HOUR_US),
            &hex(&id_tag(0x88, 2)),
        ],
    )?;

    Ok(())
}

#[tokio::test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
async fn report1_income_statement_e2e_over_http_with_zstd_and_rls() -> TestResult {
    tokio::task::spawn_blocking(|| {
        admin()
            .and_then(|mut c| seed_all_gamma1b_data(&mut c))
            .map_err(|e| e.to_string())
    })
    .await??;
    let app = live_router();

    // Branch L1 with zstd negotiation
    let body_l1 = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2026-06-01")),
        ("to_date_utc", CborValue::Text("2026-06-30")),
        ("location_id", CborValue::Bytes(&L1)),
    ]))?;
    let resp = app
        .clone()
        .oneshot(build_req(
            ROUTE_OWNER_REPORT_INCOME_STATEMENT,
            sess(S_OWNER1, T1, DEV1),
            body_l1.clone(),
            true,
        )?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(VARY),
        Some(&HeaderValue::from_static("accept-encoding"))
    );
    assert_eq!(
        resp.headers().get(STRICT_TRANSPORT_SECURITY),
        Some(&HeaderValue::from_static(HSTS_HEADER_VALUE))
    );
    assert_eq!(
        resp.headers().get(CONTENT_ENCODING),
        Some(&HeaderValue::from_static(CONTENT_ENCODING_ZSTD))
    );
    let raw_bytes = resp.into_body().collect().await?.to_bytes();
    let plain = decompress_zstd_bounded(
        &raw_bytes,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    )?;
    let decoded = decode_deterministic(&plain)?;
    // L1: gross_sales=500k, deductions=50k, net_rev=450k, cogs=300k-25k=275k, gross_profit=175k, opex=23k, net_profit=152k
    assert_eq!(cbor_u64(&decoded, "gross_sales_minor_abs")?, 500_000);
    assert_eq!(cbor_u64(&decoded, "sales_deductions_minor_abs")?, 50_000);
    assert_eq!(cbor_u64(&decoded, "merchandise_cogs_minor_abs")?, 275_000);
    assert_eq!(cbor_u64(&decoded, "mdr_gateway_fee_minor_abs")?, 3_000);
    assert_eq!(cbor_u64(&decoded, "net_profit_minor_abs")?, 152_000);
    assert_eq!(cbor_u64(&decoded, "net_profit_minor_negative")?, 0);
    assert_eq!(cbor_u64(&decoded, "needs_review_count")?, 1);

    // Tenant-wide T1 consolidates L1 + L2 (never leaks T2's 999_000)
    let body_all = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2026-06-01")),
        ("to_date_utc", CborValue::Text("2026-06-30")),
    ]))?;
    let resp_all = app
        .clone()
        .oneshot(build_req(
            ROUTE_OWNER_REPORT_INCOME_STATEMENT,
            sess(S_OWNER1, T1, DEV1),
            body_all,
            false,
        )?)
        .await?;
    assert_eq!(resp_all.status(), StatusCode::OK);
    let body_all = resp_all.into_body().collect().await?.to_bytes();
    let dec_all = decode_deterministic(&body_all)?;
    assert_eq!(cbor_u64(&dec_all, "gross_sales_minor_abs")?, 700_000);
    assert_eq!(cbor_u64(&dec_all, "merchandise_cogs_minor_abs")?, 395_000);
    assert_eq!(cbor_u64(&dec_all, "needs_review_count")?, 2);

    // Cashier session is rejected 401
    let resp_cashier = app
        .clone()
        .oneshot(build_req(
            ROUTE_OWNER_REPORT_INCOME_STATEMENT,
            sess(S_CASHIER1, T1, DEV1),
            body_l1,
            false,
        )?)
        .await?;
    assert_eq!(resp_cashier.status(), StatusCode::UNAUTHORIZED);

    // RowBudget limit rejection

    tokio::task::spawn_blocking(|| -> Result<(), String> {
        let mut client = owner_reader().map_err(|e| e.to_string())?;
        let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV1))
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            load_income_sources_with_limit(&mut tx, "2026-06-01", "2026-06-30", None, 1),
            Err(ServerError::ReportSourceTooLarge { max: 1 })
        ));
        tx.rollback().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
async fn report2_trial_balance_e2e_clearing_alerts_and_rls() -> TestResult {
    tokio::task::spawn_blocking(|| {
        admin()
            .and_then(|mut c| seed_all_gamma1b_data(&mut c))
            .map_err(|e| e.to_string())
    })
    .await??;
    let app = live_router();

    let body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("as_of_date_utc", CborValue::Text("2026-06-15")),
        ("location_id", CborValue::Bytes(&L1)),
    ]))?;
    let resp = app
        .clone()
        .oneshot(build_req(
            ROUTE_OWNER_REPORT_TRIAL_BALANCE,
            sess(S_OWNER1, T1, DEV1),
            body,
            false,
        )?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await?.to_bytes();
    let decoded = decode_deterministic(&body)?;
    assert_eq!(
        cbor_field(&decoded, "inventory_basis"),
        Some(&CborValue::Text(TRIAL_BALANCE_INVENTORY_BASIS))
    );
    assert_eq!(
        cbor_u64(&decoded, "total_debit_minor")?,
        cbor_u64(&decoded, "total_credit_minor")?
    );
    assert_eq!(cbor_u64(&decoded, "total_debit_minor")?, 573_000);
    assert_eq!(
        cbor_u64(&decoded, "projected_merchandise_cogs_minor_abs")?,
        275_000
    );

    // Only EDC-OLD-48H (2026-06-10 -> > 48h as of 2026-06-15 end of day) triggers an alert!
    let Some(CborValue::MapList(alerts)) = cbor_field(&decoded, "aged_clearing_alerts") else {
        return Err("missing aged_clearing_alerts".into());
    };
    assert_eq!(alerts.len(), 1);
    let alert_map = CborValue::Map(alerts.first().ok_or("empty alerts")?.clone());
    assert_eq!(
        cbor_field(&alert_map, "external_ref"),
        Some(&CborValue::Text("EDC-OLD-48H"))
    );
    assert_eq!(cbor_u64(&alert_map, "amount_minor")?, 77_000);

    // RowBudget limit rejection

    tokio::task::spawn_blocking(|| -> Result<(), String> {
        let mut client = owner_reader().map_err(|e| e.to_string())?;
        let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV1))
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            load_trial_balance_sources_with_limit(
                &mut tx,
                "2026-06-15",
                DAY_2026_06_20_US,
                None,
                1
            ),
            Err(ServerError::ReportSourceTooLarge { max: 1 })
        ));
        tx.rollback().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
#[ignore = "needs ATAGO_TEST_DATABASE_URL (scripts/test_db_worker.sh)"]
async fn report5_shift_audit_e2e_five_channels_unattributed_and_pagination() -> TestResult {
    tokio::task::spawn_blocking(|| {
        admin()
            .and_then(|mut c| seed_all_gamma1b_data(&mut c))
            .map_err(|e| e.to_string())
    })
    .await??;
    let app = live_router();

    // Page 1 (limit = 1)
    let body_p1 = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2026-06-15")),
        ("to_date_utc", CborValue::Text("2026-06-15")),
        ("location_id", CborValue::Bytes(&L1)),
        ("limit", CborValue::Uint(1)),
    ]))?;
    let resp_p1 = app
        .clone()
        .oneshot(build_req(
            ROUTE_OWNER_REPORT_SHIFT_AUDIT,
            sess(S_OWNER1, T1, DEV1),
            body_p1,
            false,
        )?)
        .await?;
    assert_eq!(resp_p1.status(), StatusCode::OK);
    let body_p1 = resp_p1.into_body().collect().await?.to_bytes();
    let dec_p1 = decode_deterministic(&body_p1)?;
    assert_eq!(cbor_u64(&dec_p1, "total_shifts")?, 2);
    assert_eq!(cbor_u64(&dec_p1, "open_shift_count")?, 1);
    assert_eq!(cbor_u64(&dec_p1, "closed_shift_count")?, 1);
    assert_eq!(cbor_u64(&dec_p1, "net_cash_variance_minor_abs")?, 5_000);
    assert_eq!(cbor_u64(&dec_p1, "net_cash_variance_minor_negative")?, 1);
    assert_eq!(cbor_u64(&dec_p1, "unattributed_non_cash_count")?, 1);
    assert_eq!(cbor_u64(&dec_p1, "unattributed_non_cash_minor")?, 30_000);
    // sh2 needs_review (1) + unattributed EDC-D-UNATTR needs_review (1) = 2
    assert_eq!(cbor_u64(&dec_p1, "needs_review_count")?, 2);
    // All 5 non-cash channels present on 2026-06-15:
    // QRIS_STATIC (25k) + QRIS_DYNAMIC (60k) + VIRTUAL_ACCOUNT (40k) + EDC_DEBIT (30k) + EDC_CREDIT (55k) = 210k
    assert_eq!(cbor_u64(&dec_p1, "total_non_cash_minor")?, 210_000);
    let Some(CborValue::MapList(channels)) = cbor_field(&dec_p1, "non_cash_by_channel") else {
        return Err("missing non_cash_by_channel".into());
    };
    assert_eq!(channels.len(), 5);
    let Some(CborValue::MapList(lims)) = cbor_field(&dec_p1, "known_limitations") else {
        return Err("missing known_limitations".into());
    };
    assert_eq!(lims.len(), 3);

    // Follow keyset cursor to page 2
    let page1 = cbor_field(&dec_p1, "shifts_page").ok_or("missing shifts_page")?;
    assert_eq!(cbor_u64(page1, "has_more")?, 1);
    let next_cur = cbor_field(page1, "next_cursor").ok_or("missing next_cursor")?;
    let Some(CborValue::Bytes(cursor_shift_id)) = cbor_field(next_cur, "shift_id") else {
        return Err("missing cursor shift_id".into());
    };
    let body_p2 = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2026-06-15")),
        ("to_date_utc", CborValue::Text("2026-06-15")),
        ("location_id", CborValue::Bytes(&L1)),
        (
            "after_cursor",
            CborValue::Map(vec![("shift_id", CborValue::Bytes(cursor_shift_id))]),
        ),
        ("limit", CborValue::Uint(1)),
    ]))?;
    let resp_p2 = app
        .clone()
        .oneshot(build_req(
            ROUTE_OWNER_REPORT_SHIFT_AUDIT,
            sess(S_OWNER1, T1, DEV1),
            body_p2,
            false,
        )?)
        .await?;
    assert_eq!(resp_p2.status(), StatusCode::OK);
    let body_p2 = resp_p2.into_body().collect().await?.to_bytes();
    let dec_p2 = decode_deterministic(&body_p2)?;
    let page2 = cbor_field(&dec_p2, "shifts_page").ok_or("missing shifts_page p2")?;
    assert_eq!(cbor_u64(page2, "has_more")?, 0);

    // RowBudget limit rejection

    tokio::task::spawn_blocking(|| -> Result<(), String> {
        let mut client = owner_reader().map_err(|e| e.to_string())?;
        let mut tx = begin_owner_read_tx(&mut client, &sess(S_OWNER1, T1, DEV1))
            .map_err(|e| e.to_string())?;
        assert!(matches!(
            load_shift_audit_sources_with_limit(
                &mut tx,
                "2026-06-15",
                "2026-06-15",
                DAY_2026_06_20_US,
                None,
                1
            ),
            Err(ServerError::ReportSourceTooLarge { max: 1 })
        ));
        tx.rollback().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await??;
    Ok(())
}
