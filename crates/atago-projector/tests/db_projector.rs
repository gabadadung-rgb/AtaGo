//! End-to-end PostgreSQL integration tests for `atago-projector` (SAD 7.5, ADR-0120, ADR-0121).
//! Executed via `scripts/test_db_projector.sh` against an isolated temporary PostgreSQL 18 cluster.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE,
};
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::journal_rows::JournalSide;
use atago_core::pos_m1::{
    encode_sale_payload, encode_sale_reversal_payload, parse_sale_payload,
    parse_sale_reversal_payload, SaleItemLine, SaleJournalIds, SaleReversalSpec, SaleSpec,
    ACCOUNT_CASH, ACCOUNT_SALES, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION,
};
use atago_projector::cli::{run_projector_main, EXIT_OK, EXIT_RUNTIME_ERROR};
use atago_projector::error::ProjectorError;
use atago_projector::pncounter::PROJECTOR_NAME_POS_M1;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const T1: [u8; 16] = [
    0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];
const T2: [u8; 16] = [
    0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];
const D1: [u8; 16] = [
    0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd1,
];
const A1: [u8; 16] = [
    0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1,
];
const S_PROJ_T1: [u8; 16] = [
    0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01,
];
const S_PROJ_T2: [u8; 16] = [
    0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01,
];
const S_CASHIER_T1: [u8; 16] = [
    0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02,
];
const ITEM_KOPI: [u8; 16] = [
    0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x01,
];
const ITEM_DRAFT: [u8; 16] = [
    0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x02,
];

struct LedgerEventSpec<'a> {
    tenant: &'a [u8; 16],
    event_id: &'a [u8; 16],
    prev_hash: &'a [u8; 32],
    ev_hash: &'a [u8; 32],
    occurred_us: i64,
    payload: &'a [u8],
    reversal_of: Option<&'a [u8; 16]>,
    journal_policy: &'a str,
    entries: &'a [([u8; 16], &'a str, &'a str, i64)],
}

fn id_n(tag: u8, n: u8) -> [u8; 16] {
    [
        0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn hex16(b: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for byte in b {
        use std::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

fn db_url() -> Result<String, Box<dyn std::error::Error>> {
    std::env::var("ATAGO_TEST_DATABASE_URL").map_err(|_| {
        "ATAGO_TEST_DATABASE_URL tidak disetel; jalankan scripts/test_db_projector.sh".into()
    })
}

fn connect_as(role: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let url = db_url()?;
    let mut client = url.parse::<Config>()?.connect(NoTls)?;
    client.batch_execute(&format!("SET ROLE {role};"))?;
    Ok(client)
}

fn make_sale_payload(
    item_raw: &[u8; 16],
    qty_scaled: u64,
    unit_price_minor: u64,
    e_debit: [u8; 16],
    e_credit: [u8; 16],
) -> Result<(Vec<u8>, i64), Box<dyn std::error::Error>> {
    let actor_id = ActorId::try_from_slice(&A1).map_err(|_| "actor_id tidak valid")?;
    let item_id = ItemId::try_from_slice(item_raw).map_err(|_| "item_id tidak valid")?;
    let line = SaleItemLine::from_qty_and_price(item_id, qty_scaled, unit_price_minor)
        .map_err(|_| "subtotal item tidak valid")?;
    let subtotal = line.subtotal_minor;
    let payload = encode_sale_payload(&SaleSpec {
        actor_id,
        items: vec![line],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: e_debit,
            credit_sales_entry_id: e_credit,
        },
    })
    .map_err(|_| "gagal menyandi payload sale")?;
    Ok((payload, i64::try_from(subtotal)?))
}

fn make_reversal_payload(
    parent_event_raw: &[u8; 16],
    parent_sale_payload: &[u8],
    r_debit: [u8; 16],
    r_credit: [u8; 16],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let actor_id = ActorId::try_from_slice(&A1).map_err(|_| "actor_id tidak valid")?;
    let parent_event_id =
        EventId::try_from_slice(parent_event_raw).map_err(|_| "parent_event_id tidak valid")?;
    Ok(encode_sale_reversal_payload(&SaleReversalSpec {
        actor_id,
        parent_event_id,
        parent_sale_payload,
        replacement_entry_ids: vec![r_debit, r_credit],
    })
    .map_err(|_| "gagal menyandi payload sale_reversal")?)
}

fn insert_ledger_event(su: &mut Client, spec: &LedgerEventSpec<'_>) -> TestResult {
    let tb: &[u8] = spec.tenant;
    let db: &[u8] = &D1;
    let eb: &[u8] = spec.event_id;
    let ph: &[u8] = spec.prev_hash;
    let eh: &[u8] = spec.ev_hash;
    let rev: Option<&[u8]> = spec.reversal_of.map(|r| r.as_slice());
    let zero_sig = vec![0u8; 64];

    let mut tx = su.transaction()?;
    tx.execute(
        "INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5,
            $6, $7, encode($8::bytea, 'hex')::uuid, 'seal-proj-test', $9, $10
        )",
        &[
            &tb,
            &eb,
            &db,
            &ph,
            &eh,
            &spec.occurred_us,
            &spec.payload,
            &rev,
            &zero_sig,
            &spec.journal_policy,
        ],
    )?;

    for (idx, (entry_id, account, side, amount)) in spec.entries.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        let eid_b: &[u8] = entry_id;
        tx.execute(
            "INSERT INTO atago.ledger_entries (
                tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor
            ) VALUES (
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7
            )",
            &[&tb, &eb, &eid_b, &line_no, account, side, amount],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn seed_base_fixtures(su: &mut Client) -> TestResult {
    let t1b: &[u8] = &T1;
    let t2b: &[u8] = &T2;
    let d1b: &[u8] = &D1;
    let a1b: &[u8] = &A1;
    let sp1: &[u8] = &S_PROJ_T1;
    let sp2: &[u8] = &S_PROJ_T2;
    let sc1: &[u8] = &S_CASHIER_T1;
    let ik: &[u8] = &ITEM_KOPI;
    let idraft: &[u8] = &ITEM_DRAFT;
    let pub32 = vec![0x11u8; 32];

    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES
            (encode($1::bytea, 'hex')::uuid, 'Warung Proyektor Satu'),
            (encode($2::bytea, 'hex')::uuid, 'Warung Proyektor Dua')
         ON CONFLICT DO NOTHING",
        &[&t1b, &t2b],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES
            ('seal-proj-test', $1, true)
         ON CONFLICT DO NOTHING",
        &[&pub32],
    )?;
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days')
         ON CONFLICT DO NOTHING",
        &[&t1b, &d1b, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE')
         ON CONFLICT DO NOTHING",
        &[&t1b, &a1b, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour'),
            (encode($5::bytea, 'hex')::uuid, encode($6::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour'),
            (encode($7::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'CASHIER', now() + interval '1 hour')
         ON CONFLICT DO NOTHING",
        &[&sp1, &t1b, &d1b, &a1b, &sp2, &t2b, &sc1],
    )?;
    su.execute(
        "INSERT INTO atago.cashier_catalog_projections (
            tenant_id, item_id, sku, item_name, selling_price_minor, stock_qty, is_active, oversell_flag
        ) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 'SKU-KOPI', 'Kopi Hitam', 15000, 10.0000, true, false),
            (encode($1::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, NULL, 'Item Belum Lengkap', 5000, 5.0000, true, false)
         ON CONFLICT DO NOTHING",
        &[&t1b, &ik, &idraft],
    )?;
    su.execute(
        "INSERT INTO atago.item_cost_projections (tenant_id, item_id, cost_price_minor, margin_minor, payout_minor) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 7000, 8000, 0)
         ON CONFLICT DO NOTHING",
        &[&t1b, &ik],
    )?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn e2e_projector_sale_reversal_idempotency_rls_and_negative_cases() -> TestResult {
    let url = db_url()?;
    let mut su = url.parse::<Config>()?.connect(NoTls)?;
    seed_base_fixtures(&mut su)?;

    let mut proj = connect_as("atago_projector")?;
    let mut cashier = connect_as("atago_cashier_reader")?;

    // 1. Sesi lintas-tenant ditolak (SessionTenantMismatch)
    let cross_err = run_projection_batch(&mut proj, &S_PROJ_T2, &T1, DEFAULT_PROJECTION_BATCH_SIZE)
        .err()
        .ok_or("sesi lintas tenant seharusnya ditolak")?;
    assert_eq!(cross_err, ProjectorError::SessionTenantMismatch);

    // 2. Penjualan #1: 3.5000 unit Kopi Hitam @ 15000 (stok 10.0000 -> 6.5000), ditambah event non-POS FORBIDDEN
    let ev_sale1 = id_n(0x10, 1);
    let e1_d = id_n(0x20, 1);
    let e1_c = id_n(0x20, 2);
    let (payload_sale1, amt1) = make_sale_payload(&ITEM_KOPI, 35_000, 15_000, e1_d, e1_c)?;
    let decoded_s1 = parse_sale_payload(&payload_sale1).map_err(|_| "parse sale1")?;
    let s1_entries: Vec<([u8; 16], &str, &str, i64)> = decoded_s1
        .entries
        .iter()
        .map(|r| {
            let side = match r.side {
                JournalSide::Debit => DIRECTION_DEBIT,
                JournalSide::Credit => DIRECTION_CREDIT,
            };
            (
                r.entry_id,
                if r.account_code == ACCOUNT_CASH {
                    ACCOUNT_CASH
                } else {
                    ACCOUNT_SALES
                },
                side,
                r.amount_minor,
            )
        })
        .collect();
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &T1,
            event_id: &ev_sale1,
            prev_hash: &[0u8; 32],
            ev_hash: &[0x01u8; 32],
            occurred_us: 1_793_491_200_000_001,
            payload: &payload_sale1,
            reversal_of: None,
            journal_policy: "REQUIRED",
            entries: &s1_entries,
        },
    )?;

    let ev_config = id_n(0x10, 2);
    let payload_cfg = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text("shift_open")),
        (
            KEY_BODY,
            CborValue::Map(vec![(KEY_ACTOR_ID, CborValue::Bytes(A1.as_slice()))]),
        ),
    ]))
    .map_err(|_| "gagal menyandi shift_open")?;
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &T1,
            event_id: &ev_config,
            prev_hash: &[0x01u8; 32],
            ev_hash: &[0x02u8; 32],
            occurred_us: 1_793_491_200_000_002,
            payload: &payload_cfg,
            reversal_of: None,
            journal_policy: "FORBIDDEN",
            entries: &[],
        },
    )?;

    let rep1 = run_projection_batch(&mut proj, &S_PROJ_T1, &T1, DEFAULT_PROJECTION_BATCH_SIZE)?;
    assert_eq!(rep1.events_scanned, 2);
    assert_eq!(rep1.sales_projected, 1);
    assert_eq!(rep1.reversals_projected, 0);
    assert_eq!(rep1.events_skipped_or_ignored, 1);
    assert_eq!(rep1.last_ledger_seq, 2);
    let _ = amt1;

    // Idempoten: batch kedua tanpa event baru tidak memproses ulang apapun
    let rep1_idem =
        run_projection_batch(&mut proj, &S_PROJ_T1, &T1, DEFAULT_PROJECTION_BATCH_SIZE)?;
    assert_eq!(rep1_idem.events_scanned, 0);
    assert_eq!(rep1_idem.last_ledger_seq, 2);

    let t1b: &[u8] = &T1;
    let ik: &[u8] = &ITEM_KOPI;
    let row_after_s1 = su.query_one(
        "SELECT stock_qty::text, oversell_flag FROM atago.cashier_catalog_projections
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND item_id = encode($2::bytea, 'hex')::uuid",
        &[&t1b, &ik],
    )?;
    let qty_s1: String = row_after_s1.get(0);
    let oversell_s1: bool = row_after_s1.get(1);
    assert_eq!(qty_s1, "6.5000");
    assert!(!oversell_s1);

    // 3. Penjualan #2: 8.0000 unit -> stok menjadi -1.5000 dan oversell_flag = true
    let ev_sale2 = id_n(0x10, 3);
    let e2_d = id_n(0x20, 3);
    let e2_c = id_n(0x20, 4);
    let (payload_sale2, amt2) = make_sale_payload(&ITEM_KOPI, 80_000, 15_000, e2_d, e2_c)?;
    let decoded_s2 = parse_sale_payload(&payload_sale2).map_err(|_| "parse sale2")?;
    let s2_entries: Vec<([u8; 16], &str, &str, i64)> = decoded_s2
        .entries
        .iter()
        .map(|r| {
            let side = match r.side {
                JournalSide::Debit => DIRECTION_DEBIT,
                JournalSide::Credit => DIRECTION_CREDIT,
            };
            (
                r.entry_id,
                if r.account_code == ACCOUNT_CASH {
                    ACCOUNT_CASH
                } else {
                    ACCOUNT_SALES
                },
                side,
                r.amount_minor,
            )
        })
        .collect();
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &T1,
            event_id: &ev_sale2,
            prev_hash: &[0x02u8; 32],
            ev_hash: &[0x03u8; 32],
            occurred_us: 1_793_491_200_000_003,
            payload: &payload_sale2,
            reversal_of: None,
            journal_policy: "REQUIRED",
            entries: &s2_entries,
        },
    )?;

    let rep2 = run_projection_batch(&mut proj, &S_PROJ_T1, &T1, DEFAULT_PROJECTION_BATCH_SIZE)?;
    assert_eq!(rep2.sales_projected, 1);
    let row_after_s2 = su.query_one(
        "SELECT stock_qty::text, oversell_flag FROM atago.cashier_catalog_projections
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND item_id = encode($2::bytea, 'hex')::uuid",
        &[&t1b, &ik],
    )?;
    let qty_s2: String = row_after_s2.get(0);
    let oversell_s2: bool = row_after_s2.get(1);
    assert_eq!(qty_s2, "-1.5000");
    assert!(oversell_s2);

    // 4. Pembatalan Penjualan #2 -> stok kembali 6.5000, oversell_flag = false, status parent REVERSED
    let ev_rev2 = id_n(0x10, 4);
    let r2_d = id_n(0x20, 5);
    let r2_c = id_n(0x20, 6);
    let payload_rev2 = make_reversal_payload(&ev_sale2, &payload_sale2, r2_d, r2_c)?;
    let decoded_r2 = parse_sale_reversal_payload(&payload_rev2).map_err(|_| "parse rev2")?;
    let r2_entries: Vec<([u8; 16], &str, &str, i64)> = decoded_r2
        .entries
        .iter()
        .map(|r| {
            let side = match r.side {
                JournalSide::Debit => DIRECTION_DEBIT,
                JournalSide::Credit => DIRECTION_CREDIT,
            };
            (
                r.entry_id,
                if r.account_code == ACCOUNT_CASH {
                    ACCOUNT_CASH
                } else {
                    ACCOUNT_SALES
                },
                side,
                r.amount_minor,
            )
        })
        .collect();
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &T1,
            event_id: &ev_rev2,
            prev_hash: &[0x03u8; 32],
            ev_hash: &[0x04u8; 32],
            occurred_us: 1_793_491_200_000_004,
            payload: &payload_rev2,
            reversal_of: Some(&ev_sale2),
            journal_policy: "REQUIRED",
            entries: &r2_entries,
        },
    )?;

    let rep3 = run_projection_batch(&mut proj, &S_PROJ_T1, &T1, DEFAULT_PROJECTION_BATCH_SIZE)?;
    assert_eq!(rep3.reversals_projected, 1);
    assert_eq!(rep3.last_ledger_seq, 4);

    let row_after_rev2 = su.query_one(
        "SELECT stock_qty::text, oversell_flag FROM atago.cashier_catalog_projections
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND item_id = encode($2::bytea, 'hex')::uuid",
        &[&t1b, &ik],
    )?;
    let qty_r2: String = row_after_rev2.get(0);
    let oversell_r2: bool = row_after_rev2.get(1);
    assert_eq!(qty_r2, "6.5000");
    assert!(!oversell_r2);

    let ev_s2b: &[u8] = &ev_sale2;
    let ev_r2b: &[u8] = &ev_rev2;
    let pe_row = su.query_one(
        "SELECT status, uuid_send(reversed_by_event_id) FROM atago.projected_events
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&t1b, &ev_s2b],
    )?;
    let pe_status: String = pe_row.get(0);
    let pe_rev_by: Vec<u8> = pe_row.get(1);
    assert_eq!(pe_status, "REVERSED");
    assert_eq!(pe_rev_by.as_slice(), ev_r2b);

    // 5. Verifikasi view kasir v_active_cashier_catalog & pemisahan hak peran (RBAC/RLS)
    let mut tx_cashier = cashier.transaction()?;
    let sc1b: &[u8] = &S_CASHIER_T1;
    tx_cashier.query_one(
        "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
        &[&sc1b],
    )?;
    let active_count: i64 = tx_cashier
        .query_one("SELECT COUNT(*) FROM atago.v_active_cashier_catalog", &[])?
        .get(0);
    assert_eq!(active_count, 1);
    assert!(tx_cashier
        .query_one("SELECT COUNT(*) FROM atago.item_cost_projections", &[])
        .is_err());
    tx_cashier.rollback()?;

    assert!(proj
        .execute("DELETE FROM atago.cashier_catalog_projections", &[])
        .is_err());
    assert!(proj
        .execute("DELETE FROM atago.projected_events", &[])
        .is_err());

    // 6. Kasus negatif A: pembatalan ganda atas penjualan #2 ditolak DuplicateReversal & offset tidak maju
    let ev_dup_rev = id_n(0x10, 5);
    let rd_d = id_n(0x20, 7);
    let rd_c = id_n(0x20, 8);
    let payload_dup_rev = make_reversal_payload(&ev_sale2, &payload_sale2, rd_d, rd_c)?;
    let decoded_dup = parse_sale_reversal_payload(&payload_dup_rev).map_err(|_| "parse dup")?;
    let dup_entries: Vec<([u8; 16], &str, &str, i64)> = decoded_dup
        .entries
        .iter()
        .map(|r| {
            let side = match r.side {
                JournalSide::Debit => DIRECTION_DEBIT,
                JournalSide::Credit => DIRECTION_CREDIT,
            };
            (
                r.entry_id,
                if r.account_code == ACCOUNT_CASH {
                    ACCOUNT_CASH
                } else {
                    ACCOUNT_SALES
                },
                side,
                r.amount_minor,
            )
        })
        .collect();
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &T1,
            event_id: &ev_dup_rev,
            prev_hash: &[0x04u8; 32],
            ev_hash: &[0x05u8; 32],
            occurred_us: 1_793_491_200_000_005,
            payload: &payload_dup_rev,
            reversal_of: None,
            journal_policy: "REQUIRED",
            entries: &dup_entries,
        },
    )?;
    let dup_err = run_projection_batch(&mut proj, &S_PROJ_T1, &T1, DEFAULT_PROJECTION_BATCH_SIZE)
        .err()
        .ok_or("pembatalan ganda seharusnya gagal")?;
    assert_eq!(dup_err, ProjectorError::DuplicateReversal);

    let offset_after_dup: i64 = su
        .query_one(
            "SELECT last_ledger_seq FROM atago.projection_offsets
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2",
            &[&t1b, &PROJECTOR_NAME_POS_M1],
        )?
        .get(0);
    assert_eq!(offset_after_dup, 4);

    // 7. Kasus negatif B: ketidakcocokan baris jurnal payload vs ledger_entries ditolak JournalEntriesMismatch
    su.execute(
        "UPDATE atago.projection_offsets
         SET last_ledger_seq = 5
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2",
        &[&t1b, &PROJECTOR_NAME_POS_M1],
    )?;
    let ev_bad_journal = id_n(0x10, 6);
    let bj_d = id_n(0x20, 9);
    let bj_c = id_n(0x20, 10);
    let (payload_bad_journal, _) = make_sale_payload(&ITEM_KOPI, 10_000, 15_000, bj_d, bj_c)?;
    let _ = amt2;
    let bad_c = id_n(0x20, 11);
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &T1,
            event_id: &ev_bad_journal,
            prev_hash: &[0x05u8; 32],
            ev_hash: &[0x06u8; 32],
            occurred_us: 1_793_491_200_000_006,
            payload: &payload_bad_journal,
            reversal_of: None,
            journal_policy: "REQUIRED",
            entries: &[
                (bj_d, ACCOUNT_CASH, DIRECTION_DEBIT, 15_000),
                (bad_c, ACCOUNT_SALES, DIRECTION_CREDIT, 15_000),
            ],
        },
    )?;
    let mismatch_err =
        run_projection_batch(&mut proj, &S_PROJ_T1, &T1, DEFAULT_PROJECTION_BATCH_SIZE)
            .err()
            .ok_or("ketidakcocokan jurnal seharusnya gagal")?;
    assert_eq!(mismatch_err, ProjectorError::JournalEntriesMismatch);

    // 8. Uji entrypoint CLI `run_projector_main` pada tenant bersih (T2)
    let socket_dir = std::env::var("PGHOST")?;
    let port = std::env::var("PGPORT")?;
    let dbname = std::env::var("PGDATABASE")?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let cli_ok = run_projector_main(
        [
            "--db-host",
            &socket_dir,
            "--db-port",
            &port,
            "--db-name",
            &dbname,
            "--db-user",
            "atago_projector",
            "--session-id",
            &hex16(&S_PROJ_T2),
            "--tenant-id",
            &hex16(&T2),
        ],
        &mut out,
        &mut err,
    );
    assert_eq!(cli_ok, EXIT_OK, "stderr: {}", String::from_utf8_lossy(&err));
    assert!(String::from_utf8_lossy(&out).contains("OK projected"));

    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let cli_fail = run_projector_main(
        [
            "--db-host",
            &socket_dir,
            "--db-port",
            &port,
            "--db-name",
            &dbname,
            "--db-user",
            "atago_projector",
            "--session-id",
            &hex16(&S_PROJ_T2),
            "--tenant-id",
            &hex16(&T1),
        ],
        &mut out2,
        &mut err2,
    );
    assert_eq!(cli_fail, EXIT_RUNTIME_ERROR);

    let _ = EventId::from_bytes(ev_sale1);
    let _ = EVENT_TYPE_SALE;
    let _ = EVENT_TYPE_SALE_REVERSAL;
    Ok(())
}
