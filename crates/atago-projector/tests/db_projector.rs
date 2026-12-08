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

use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, encode_catalog_price_update_payload, CatalogItemUpsertSpec,
    CatalogPriceUpdateSpec,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::QUARANTINE_TTL_MICROS;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE,
};
use atago_core::constants::{
    KEY_ACCOUNT_CODE, KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF,
    MIN_SCHEMA_VERSION,
};
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::journal_rows::extract_journal_rows;
use atago_core::journal_rows::JournalSide;
use atago_core::payload::encode_validated_payload;
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{
    encode_sale_payload, encode_sale_reversal_payload, parse_sale_payload,
    parse_sale_reversal_payload, SaleItemLine, SaleJournalIds, SaleReversalSpec, SaleSpec,
    ACCOUNT_CASH, ACCOUNT_SALES, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION,
};
use atago_projector::checkpoint::{
    fold_from_epoch_and_tail, reducers_match_bit_identical, EpochFoldEvent,
};
use atago_projector::checkpoint::{
    fold_v2_from_epoch_and_tail, full_reducers_match_bit_identical, verify_checkpoint_v2_snapshot,
    FullEpochFoldEvent,
};
use atago_projector::cli::{run_projector_main, EXIT_OK, EXIT_RUNTIME_ERROR};
use atago_projector::error::ProjectorError;
use atago_projector::pncounter::PROJECTOR_NAME_POS_M1;
use atago_projector::worker::{
    load_latest_epoch_checkpoint, load_latest_epoch_checkpoint_v2, replay_from_checkpoint_and_tail,
    replay_v2_from_checkpoint_and_tail, run_projection_batch, seal_projection_epoch_checkpoint,
    seal_projection_epoch_checkpoint_v2, DEFAULT_PROJECTION_BATCH_SIZE,
};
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
    let base_seq: i64 = su
        .query_one(
            "SELECT COALESCE(MAX(seq), 0) FROM atago.append_only_ledger",
            &[],
        )?
        .get(0);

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
        (KEY_TYPE, CborValue::Text("config_ping")),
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
    assert_eq!(rep1.last_ledger_seq, base_seq + 2);
    let _ = amt1;

    // Idempoten: batch kedua tanpa event baru tidak memproses ulang apapun
    let rep1_idem =
        run_projection_batch(&mut proj, &S_PROJ_T1, &T1, DEFAULT_PROJECTION_BATCH_SIZE)?;
    assert_eq!(rep1_idem.events_scanned, 0);
    assert_eq!(rep1_idem.last_ledger_seq, base_seq + 2);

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
    assert_eq!(rep3.last_ledger_seq, base_seq + 4);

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
    assert_eq!(offset_after_dup, base_seq + 4);

    // 7. Kasus negatif B: ketidakcocokan baris jurnal payload vs ledger_entries ditolak JournalEntriesMismatch
    let target_seq = base_seq + 5;
    su.execute(
        "UPDATE atago.projection_offsets
         SET last_ledger_seq = $3
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2",
        &[&t1b, &PROJECTOR_NAME_POS_M1, &target_seq],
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

    verify_adr0134_9d2_epoch_checkpoint_sealing_and_replay(&mut su, &mut proj)?;

    let _ = EventId::from_bytes(ev_sale1);
    let _ = EVENT_TYPE_SALE;
    let _ = EVENT_TYPE_SALE_REVERSAL;
    Ok(())
}

fn verify_adr0134_9d2_epoch_checkpoint_sealing_and_replay(
    su: &mut Client,
    proj: &mut Client,
) -> TestResult {
    // atago_projector must not SELECT pending_causal_events or quarantined_deltas directly
    assert!(proj
        .execute("SELECT 1 FROM atago.pending_causal_events", &[])
        .is_err());
    assert!(proj
        .execute("SELECT 1 FROM atago.quarantined_deltas", &[])
        .is_err());

    let t3 = id_n(0x00, 0x03);
    let s_proj_t3 = id_n(0x01, 0x03);
    let s_admit_t3 = id_n(0x01, 0x04);
    let t3b: &[u8] = &t3;
    let d1b: &[u8] = &D1;
    let a1b: &[u8] = &A1;
    let sp3: &[u8] = &s_proj_t3;
    let sa3: &[u8] = &s_admit_t3;
    let pub32 = vec![0x11u8; 32];
    let zero_sig64 = vec![0u8; 64];

    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, 'Warung Epoch T3') ON CONFLICT DO NOTHING",
        &[&t3b],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ('seal-proj-test', $1, true) ON CONFLICT DO NOTHING",
        &[&pub32],
    )?;
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days') ON CONFLICT DO NOTHING",
        &[&t3b, &d1b, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') ON CONFLICT DO NOTHING",
        &[&t3b, &a1b, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES \
         (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour'), \
         (encode($5::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour') \
         ON CONFLICT DO NOTHING",
        &[&sp3, &t3b, &d1b, &a1b, &sa3],
    )?;

    let t0: i64 = 1_800_000_000_000_000;
    let day_us: i64 = 86_400_000_000;
    let mut full_events: Vec<EpochFoldEvent> = Vec::new();

    let ev_s1 = id_n(0x31, 1);
    let s1_d = id_n(0x32, 1);
    let s1_c = id_n(0x32, 2);
    let (p_s1, amt1) = make_sale_payload(&ITEM_KOPI, 10_000, 15_000, s1_d, s1_c)?;
    insert_ledger_event(
        su,
        &LedgerEventSpec {
            tenant: &t3,
            event_id: &ev_s1,
            prev_hash: &[0x00u8; 32],
            ev_hash: &[0x31u8; 32],
            occurred_us: t0 + 100_000,
            payload: &p_s1,
            reversal_of: None,
            journal_policy: "REQUIRED",
            entries: &[
                (s1_d, ACCOUNT_CASH, DIRECTION_DEBIT, amt1),
                (s1_c, ACCOUNT_SALES, DIRECTION_CREDIT, amt1),
            ],
        },
    )?;
    let seq1: i64 = su
        .query_one(
            "SELECT seq FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&t3b, &ev_s1.as_slice()],
        )?
        .get(0);
    full_events.push(EpochFoldEvent {
        seq: seq1,
        event_id: EventId::from_bytes(ev_s1),
        payload: p_s1.clone(),
        ledger_entries: parse_sale_payload(&p_s1).map_err(|_| "parse s1")?.entries,
    });

    let ev_s2 = id_n(0x31, 2);
    let s2_d = id_n(0x32, 3);
    let s2_c = id_n(0x32, 4);
    let (p_s2, amt2) = make_sale_payload(&ITEM_KOPI, 20_000, 15_000, s2_d, s2_c)?;
    insert_ledger_event(
        su,
        &LedgerEventSpec {
            tenant: &t3,
            event_id: &ev_s2,
            prev_hash: &[0x31u8; 32],
            ev_hash: &[0x32u8; 32],
            occurred_us: t0 + 1_000_000,
            payload: &p_s2,
            reversal_of: None,
            journal_policy: "REQUIRED",
            entries: &[
                (s2_d, ACCOUNT_CASH, DIRECTION_DEBIT, amt2),
                (s2_c, ACCOUNT_SALES, DIRECTION_CREDIT, amt2),
            ],
        },
    )?;
    let seq2: i64 = su
        .query_one(
            "SELECT seq FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&t3b, &ev_s2.as_slice()],
        )?
        .get(0);
    full_events.push(EpochFoldEvent {
        seq: seq2,
        event_id: EventId::from_bytes(ev_s2),
        payload: p_s2.clone(),
        ledger_entries: parse_sale_payload(&p_s2).map_err(|_| "parse s2")?.entries,
    });

    // Seed pending_causal + releasable quarantined blockers
    let ev_p1 = id_n(0x31, 90);
    let ev_q1 = id_n(0x31, 91);
    let missing_parent = id_n(0x31, 99);
    let dummy_payload = [0xA1_u8, 0x01];
    su.execute(
        "INSERT INTO atago.pending_causal_events \
         (tenant_id, event_id, device_id, reversal_of, occurred_at_us, payload, seal_key_id, seal_sig) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, \
                 encode($4::bytea, 'hex')::uuid, $5, $6, 'seal-proj-test', $7)",
        &[&t3b, &ev_p1.as_slice(), &d1b, &missing_parent.as_slice(), &(t0 + 500_000), &dummy_payload.as_slice(), &zero_sig64.as_slice()],
    )?;
    su.execute(
        "INSERT INTO atago.quarantined_deltas \
         (tenant_id, event_id, device_id, quarantine_reason, reversal_of, occurred_at_us, payload, seal_key_id, seal_sig) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, \
                 'OFFLINE_WINDOW_EXCEEDED', NULL, $4, $5, 'seal-proj-test', $6)",
        &[&t3b, &ev_q1.as_slice(), &d1b, &(t0 + 200_000), &dummy_payload.as_slice(), &zero_sig64.as_slice()],
    )?;

    // Seal epoch 1: frontier clamps to min_releasable_quarantine (t0 + 200_000)
    let now1 = t0 + QUARANTINE_TTL_MICROS + 2_000_000;
    let cp1 = seal_projection_epoch_checkpoint(proj, &s_proj_t3, &t3, now1, day_us)?
        .ok_or("cp1 seharusnya tersegel")?;
    assert_eq!(cp1.epoch_seq, 1);
    assert_eq!(cp1.frontier_us, t0 + 200_000);
    assert_eq!(cp1.last_server_seq, seq2);

    // Widening offline_window_us without advancing seq returns Ok(None) (monotonic hold)
    assert!(seal_projection_epoch_checkpoint(proj, &s_proj_t3, &t3, now1, 100 * day_us)?.is_none());

    // Direct SQL trigger enforcement (P0001)
    let fake_hash = vec![0x99u8; 32];
    for (bad_epoch, bad_frontier, bad_seq, bad_win, bad_sealed) in [
        (2_i64, cp1.frontier_us - 1, seq2, day_us, now1),
        (2_i64, t0 + 300_000, seq2, day_us, now1),
        (2_i64, now1, seq2, day_us, now1),
    ] {
        let mut neg_tx = proj.transaction()?;
        let _: String = neg_tx
            .query_one(
                "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
                &[&sp3],
            )?
            .try_get(0)?;
        let sql_err = neg_tx
            .execute(
                "INSERT INTO atago.projection_epoch_checkpoints \
                 (tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq, snapshot_hash, sealed_at_us) \
                 VALUES (encode($1::bytea, 'hex')::uuid, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &t3b,
                    &PROJECTOR_NAME_POS_M1,
                    &bad_epoch,
                    &bad_frontier,
                    &bad_win,
                    &bad_seq,
                    &fake_hash.as_slice(),
                    &bad_sealed,
                ],
            )
            .err()
            .ok_or("invalid checkpoint insert should have been rejected by trigger")?;
        neg_tx.rollback()?;
        assert_eq!(
            sql_err.as_db_error().map(|d| d.code().code()),
            Some("P0001")
        );
    }

    // Expire both blockers beyond 90d TTL as atago_admit
    let now_exp = now1;
    let mut admit_tx = su.transaction()?;
    admit_tx.batch_execute("SET LOCAL ROLE atago_admit")?;
    let _: String = admit_tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sa3],
        )?
        .try_get(0)?;
    let exp_q: i32 = admit_tx
        .query_one(
            "SELECT atago.expire_quarantined_deltas_beyond_ttl(encode($1::bytea, 'hex')::uuid, $2)",
            &[&t3b, &now_exp],
        )?
        .try_get(0)?;
    let exp_p: i32 = admit_tx
        .query_one(
            "SELECT atago.expire_pending_causal_beyond_ttl(encode($1::bytea, 'hex')::uuid, $2)",
            &[&t3b, &now_exp],
        )?
        .try_get(0)?;
    admit_tx.commit()?;
    assert_eq!(exp_q, 1);
    assert_eq!(exp_p, 1);

    // Append sale 3 and seal epoch 2 (frontier advances past expired blockers)
    let ev_s3 = id_n(0x31, 3);
    let s3_d = id_n(0x32, 5);
    let s3_c = id_n(0x32, 6);
    let (p_s3, amt3) = make_sale_payload(&ITEM_KOPI, 10_000, 15_000, s3_d, s3_c)?;
    insert_ledger_event(
        su,
        &LedgerEventSpec {
            tenant: &t3,
            event_id: &ev_s3,
            prev_hash: &[0x32u8; 32],
            ev_hash: &[0x33u8; 32],
            occurred_us: now_exp - 1_000_000,
            payload: &p_s3,
            reversal_of: None,
            journal_policy: "REQUIRED",
            entries: &[
                (s3_d, ACCOUNT_CASH, DIRECTION_DEBIT, amt3),
                (s3_c, ACCOUNT_SALES, DIRECTION_CREDIT, amt3),
            ],
        },
    )?;
    let seq3: i64 = su
        .query_one(
            "SELECT seq FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&t3b, &ev_s3.as_slice()],
        )?
        .get(0);
    full_events.push(EpochFoldEvent {
        seq: seq3,
        event_id: EventId::from_bytes(ev_s3),
        payload: p_s3.clone(),
        ledger_entries: parse_sale_payload(&p_s3).map_err(|_| "parse s3")?.entries,
    });

    let now2 = now1 + 2 * day_us;
    let cp2 = seal_projection_epoch_checkpoint(proj, &s_proj_t3, &t3, now2, day_us)?
        .ok_or("cp2 seharusnya tersegel")?;
    assert_eq!(cp2.epoch_seq, 2);
    assert!(cp2.frontier_us > cp1.frontier_us);
    assert_eq!(
        load_latest_epoch_checkpoint(proj, &s_proj_t3, &t3)?,
        Some(cp2.clone())
    );

    // Late-arrival reversal of sale #1 (occurred_us <= cp2.frontier_us, seq > cp2.last_server_seq)
    let ev_r1 = id_n(0x31, 4);
    let r1_d = id_n(0x32, 7);
    let r1_c = id_n(0x32, 8);
    let p_r1 = make_reversal_payload(&ev_s1, &p_s1, r1_d, r1_c)?;
    let rev_entries_vec = parse_sale_reversal_payload(&p_r1)
        .map_err(|_| "parse r1")?
        .entries;
    let rev_entries_db: Vec<([u8; 16], &str, &str, i64)> = rev_entries_vec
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
        su,
        &LedgerEventSpec {
            tenant: &t3,
            event_id: &ev_r1,
            prev_hash: &[0x33u8; 32],
            ev_hash: &[0x34u8; 32],
            occurred_us: t0 + 100_000,
            payload: &p_r1,
            reversal_of: Some(&ev_s1),
            journal_policy: "REQUIRED",
            entries: &rev_entries_db,
        },
    )?;
    let seq4: i64 = su
        .query_one(
            "SELECT seq FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&t3b, &ev_r1.as_slice()],
        )?
        .get(0);
    assert!(seq4 > cp2.last_server_seq);
    full_events.push(EpochFoldEvent {
        seq: seq4,
        event_id: EventId::from_bytes(ev_r1),
        payload: p_r1,
        ledger_entries: rev_entries_vec,
    });

    let replayed = replay_from_checkpoint_and_tail(proj, &s_proj_t3, &t3)?;
    let full = fold_from_epoch_and_tail(None, &full_events)?;
    assert!(reducers_match_bit_identical(&replayed, &full));

    // NO_RAW_LEDGER_DELETE invariant
    let ledger_cnt: i64 = su
        .query_one(
            "SELECT count(*) FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&t3b],
        )?
        .get(0);
    let q_cnt: i64 = su
        .query_one(
            "SELECT count(*) FROM atago.quarantined_deltas WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&t3b],
        )?
        .get(0);
    let qe_cnt: i64 = su
        .query_one(
            "SELECT count(*) FROM atago.quarantine_expirations WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&t3b],
        )?
        .get(0);
    let pe_cnt: i64 = su
        .query_one(
            "SELECT count(*) FROM atago.pending_causal_expirations WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&t3b],
        )?
        .get(0);
    assert_eq!(ledger_cnt, 4);
    assert_eq!(q_cnt, 1);
    assert_eq!(qe_cnt, 1);
    assert_eq!(pe_cnt, 1);
    Ok(())
}

fn make_general_journal_payload(
    event_type: &str,
    reversal_of: Option<&[u8; 16]>,
    lines: &[([u8; 16], &str, &str, u64)],
) -> Result<(Vec<u8>, Vec<atago_core::journal_rows::JournalRow>), Box<dyn std::error::Error>> {
    let actor = ActorId::try_from_slice(&A1).map_err(|_| "actor_id tidak valid")?;
    let mut maps = Vec::with_capacity(lines.len());
    for (eid, acc, dir, amt) in lines {
        maps.push(vec![
            (KEY_ENTRY_ID, CborValue::Bytes(eid)),
            (KEY_ACCOUNT_CODE, CborValue::Text(acc)),
            (KEY_DIRECTION, CborValue::Text(dir)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(*amt)),
        ]);
    }
    let mut body = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        (KEY_ENTRIES, CborValue::MapList(maps)),
    ];
    if let Some(parent) = reversal_of {
        body.push((KEY_REVERSAL_OF, CborValue::Bytes(parent)));
    }
    let body_cbor = encode(&CborValue::Map(body)).map_err(|_| "encode body")?;
    let payload = encode_validated_payload(MIN_SCHEMA_VERSION, event_type, &body_cbor, &actor)
        .map_err(|_| "encode validated payload")?;
    let (root, _) = decode_payload(&payload).map_err(|_| "decode_payload")?;
    let rows = extract_journal_rows(&root).map_err(|_| "extract_journal_rows")?;
    Ok((payload, rows))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn e2e_fase10a_lww_cost_general_reversal_and_v2_checkpoints() -> TestResult {
    let url = db_url()?;
    let mut su = url.parse::<Config>()?.connect(NoTls)?;
    let mut proj = connect_as("atago_projector")?;
    let mut cashier = connect_as("atago_cashier_reader")?;

    let t4 = id_n(0x00, 0x44);
    let s_proj_t4 = id_n(0x01, 0x44);
    let s_cashier_t4 = id_n(0x01, 0x45);
    let item_mie = id_n(0x05, 0x44);
    let t4b: &[u8] = &t4;
    let d1b: &[u8] = &D1;
    let a1b: &[u8] = &A1;
    let sp4: &[u8] = &s_proj_t4;
    let sc4: &[u8] = &s_cashier_t4;
    let pub32 = vec![0x11u8; 32];

    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, 'Warung Fase 10A') ON CONFLICT DO NOTHING",
        &[&t4b],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ('seal-proj-test', $1, true) ON CONFLICT DO NOTHING",
        &[&pub32],
    )?;
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days') ON CONFLICT DO NOTHING",
        &[&t4b, &d1b, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') ON CONFLICT DO NOTHING",
        &[&t4b, &a1b, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES          (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour'),          (encode($5::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'CASHIER', now() + interval '1 hour')          ON CONFLICT DO NOTHING",
        &[&sp4, &t4b, &d1b, &a1b, &sc4],
    )?;

    let actor = ActorId::from_bytes(A1);
    let item = ItemId::from_bytes(item_mie);
    let t0: i64 = 1_810_000_000_000_000;
    let day_us: i64 = 86_400_000_000;
    let mut full_events: Vec<FullEpochFoldEvent> = Vec::new();

    let ev1 = id_n(0x41, 1);
    let p1 = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: actor,
        item_id: item,
        sku: Some("MIE-GORENG".to_owned()),
        item_name: Some("Mie Goreng".to_owned()),
        selling_price_minor: None,
        cost_price_minor: Some(8_500),
        payout_minor: Some(500),
        is_active: Some(true),
    })
    .map_err(|_| "encode p1")?;
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &t4,
            event_id: &ev1,
            prev_hash: &[0u8; 32],
            ev_hash: &[0x41u8; 32],
            occurred_us: t0 + 5_000,
            payload: &p1,
            reversal_of: None,
            journal_policy: "FORBIDDEN",
            entries: &[],
        },
    )?;

    let ev2 = id_n(0x41, 2);
    let p2 = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: actor,
        item_id: item,
        sku: Some("STALE-SKU".to_owned()),
        item_name: Some("Nama Usang".to_owned()),
        selling_price_minor: Some(10_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: Some(false),
    })
    .map_err(|_| "encode p2")?;
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &t4,
            event_id: &ev2,
            prev_hash: &[0x41u8; 32],
            ev_hash: &[0x42u8; 32],
            occurred_us: t0 + 1_000,
            payload: &p2,
            reversal_of: None,
            journal_policy: "FORBIDDEN",
            entries: &[],
        },
    )?;

    let ev3 = id_n(0x41, 3);
    let p3 = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: actor,
        item_id: item,
        selling_price_minor: Some(7_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })
    .map_err(|_| "encode p3")?;
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &t4,
            event_id: &ev3,
            prev_hash: &[0x42u8; 32],
            ev_hash: &[0x43u8; 32],
            occurred_us: t0 + 6_000,
            payload: &p3,
            reversal_of: None,
            journal_policy: "FORBIDDEN",
            entries: &[],
        },
    )?;

    let ev4 = id_n(0x41, 4);
    let (p4, amt4) = make_sale_payload(&item_mie, 20_000, 7_000, id_n(0x42, 1), id_n(0x42, 2))?;
    let r4 = parse_sale_payload(&p4).map_err(|_| "parse s4")?.entries;
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &t4,
            event_id: &ev4,
            prev_hash: &[0x43u8; 32],
            ev_hash: &[0x44u8; 32],
            occurred_us: t0 + 7_000,
            payload: &p4,
            reversal_of: None,
            journal_policy: "REQUIRED",
            entries: &[
                (id_n(0x42, 1), ACCOUNT_CASH, DIRECTION_DEBIT, amt4),
                (id_n(0x42, 2), ACCOUNT_SALES, DIRECTION_CREDIT, amt4),
            ],
        },
    )?;

    let ev5 = id_n(0x41, 5);
    let (p5, r5) = make_general_journal_payload(
        "expense",
        None,
        &[
            (id_n(0x42, 3), "LISTRIK", DIRECTION_DEBIT, 30_000),
            (id_n(0x42, 4), ACCOUNT_CASH, DIRECTION_CREDIT, 30_000),
        ],
    )?;
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &t4,
            event_id: &ev5,
            prev_hash: &[0x44u8; 32],
            ev_hash: &[0x45u8; 32],
            occurred_us: t0 + 8_000,
            payload: &p5,
            reversal_of: None,
            journal_policy: "REQUIRED",
            entries: &[
                (id_n(0x42, 3), "LISTRIK", DIRECTION_DEBIT, 30_000),
                (id_n(0x42, 4), ACCOUNT_CASH, DIRECTION_CREDIT, 30_000),
            ],
        },
    )?;

    for (ev, occ, payload, rows) in [
        (ev1, t0 + 5_000, p1, vec![]),
        (ev2, t0 + 1_000, p2, vec![]),
        (ev3, t0 + 6_000, p3, vec![]),
        (ev4, t0 + 7_000, p4, r4),
        (ev5, t0 + 8_000, p5, r5),
    ] {
        let seq: i64 = su
            .query_one(
                "SELECT seq FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
                &[&t4b, &ev.as_slice()],
            )?
            .get(0);
        full_events.push(FullEpochFoldEvent {
            seq,
            occurred_at_us: occ,
            event_id: EventId::from_bytes(ev),
            payload,
            ledger_entries: rows,
        });
    }

    let rep = run_projection_batch(&mut proj, &s_proj_t4, &t4, DEFAULT_PROJECTION_BATCH_SIZE)?;
    assert_eq!(rep.catalog_events_projected, 3);
    assert_eq!(rep.sales_projected, 1);
    assert_eq!(rep.general_journals_projected, 1);

    let item_b: &[u8] = &item_mie;
    let cat_row = su.query_one(
        "SELECT sku, item_name, selling_price_minor, stock_qty::text, is_active, oversell_flag          FROM atago.cashier_catalog_projections          WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND item_id = encode($2::bytea, 'hex')::uuid",
        &[&t4b, &item_b],
    )?;
    assert_eq!(
        cat_row.get::<_, Option<String>>(0).as_deref(),
        Some("MIE-GORENG")
    );
    assert_eq!(
        cat_row.get::<_, Option<String>>(1).as_deref(),
        Some("Mie Goreng")
    );
    assert_eq!(cat_row.get::<_, Option<i64>>(2), Some(7_000));
    assert_eq!(cat_row.get::<_, String>(3), "-2.0000");
    assert!(cat_row.get::<_, bool>(4));
    assert!(cat_row.get::<_, bool>(5));

    let cost_row = su.query_one(
        "SELECT cost_price_minor, selling_price_minor, margin_minor, payout_minor          FROM atago.item_cost_projections          WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND item_id = encode($2::bytea, 'hex')::uuid",
        &[&t4b, &item_b],
    )?;
    assert_eq!(cost_row.get::<_, Option<i64>>(0), Some(8_500));
    assert_eq!(cost_row.get::<_, Option<i64>>(1), Some(7_000));
    assert_eq!(cost_row.get::<_, Option<i64>>(2), Some(-1_500));
    assert_eq!(cost_row.get::<_, i64>(3), 500);

    let now_seal = t0 + QUARANTINE_TTL_MICROS + 10_000_000;
    let cp_v2 = seal_projection_epoch_checkpoint_v2(&mut proj, &s_proj_t4, &t4, now_seal, day_us)?
        .ok_or("cp_v2 seharusnya tersegel")?;
    assert_eq!(cp_v2.base.epoch_seq, 1);
    assert_eq!(cp_v2.catalog_entries.len(), 1);
    assert_eq!(cp_v2.cost_entries.len(), 1);
    assert_eq!(cp_v2.journal_events.len(), 1);
    assert_eq!(
        load_latest_epoch_checkpoint_v2(&mut proj, &s_proj_t4, &t4)?,
        Some(cp_v2.clone())
    );

    let mut tampered = cp_v2;
    if let Some(first_cost) = tampered.cost_entries.get_mut(0) {
        first_cost.margin_minor = Some(123);
    }
    assert!(matches!(
        verify_checkpoint_v2_snapshot(&tampered),
        Err(ProjectorError::CheckpointIntegrityViolation { .. })
    ));

    for blocked_query in [
        "SELECT COUNT(*) FROM atago.item_cost_projections",
        "SELECT COUNT(*) FROM atago.projection_epoch_checkpoint_costs",
    ] {
        let mut tx_c = cashier.transaction()?;
        tx_c.query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sc4],
        )?;
        assert_eq!(
            tx_c.query_one("SELECT COUNT(*) FROM atago.v_active_cashier_catalog", &[])?
                .get::<_, i64>(0),
            1
        );
        let deny = tx_c.query_one(blocked_query, &[]);
        assert_eq!(
            deny.err()
                .and_then(|e| e.as_db_error().map(|d| d.code().code().to_owned()))
                .as_deref(),
            Some("42501")
        );
        tx_c.rollback()?;
    }

    let ev6 = id_n(0x41, 6);
    let (p6, r6) = make_general_journal_payload(
        "expense_reversal",
        Some(&ev5),
        &[
            (id_n(0x42, 5), ACCOUNT_CASH, DIRECTION_DEBIT, 30_000),
            (id_n(0x42, 6), "LISTRIK", DIRECTION_CREDIT, 30_000),
        ],
    )?;
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &t4,
            event_id: &ev6,
            prev_hash: &[0x45u8; 32],
            ev_hash: &[0x46u8; 32],
            occurred_us: t0 + 9_000,
            payload: &p6,
            reversal_of: Some(&ev5),
            journal_policy: "REQUIRED",
            entries: &[
                (id_n(0x42, 5), ACCOUNT_CASH, DIRECTION_DEBIT, 30_000),
                (id_n(0x42, 6), "LISTRIK", DIRECTION_CREDIT, 30_000),
            ],
        },
    )?;
    let seq6: i64 = su
        .query_one(
            "SELECT seq FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&t4b, &ev6.as_slice()],
        )?
        .get(0);
    full_events.push(FullEpochFoldEvent {
        seq: seq6,
        occurred_at_us: t0 + 9_000,
        event_id: EventId::from_bytes(ev6),
        payload: p6,
        ledger_entries: r6,
    });

    let rep2 = run_projection_batch(&mut proj, &s_proj_t4, &t4, DEFAULT_PROJECTION_BATCH_SIZE)?;
    assert_eq!(rep2.reversals_projected, 1);
    assert_eq!(rep2.general_journals_projected, 1);

    let full = fold_v2_from_epoch_and_tail(None, &full_events)?;
    let replayed = replay_v2_from_checkpoint_and_tail(&mut proj, &s_proj_t4, &t4)?;
    assert!(full_reducers_match_bit_identical(&full, &replayed));

    let ev7 = id_n(0x41, 7);
    let (p7, _) = make_general_journal_payload(
        "expense_reversal",
        Some(&ev6),
        &[
            (id_n(0x42, 7), "LISTRIK", DIRECTION_DEBIT, 30_000),
            (id_n(0x42, 8), ACCOUNT_CASH, DIRECTION_CREDIT, 30_000),
        ],
    )?;
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &t4,
            event_id: &ev7,
            prev_hash: &[0x46u8; 32],
            ev_hash: &[0x47u8; 32],
            occurred_us: t0 + 10_000,
            payload: &p7,
            reversal_of: Some(&ev6),
            journal_policy: "REQUIRED",
            entries: &[
                (id_n(0x42, 7), "LISTRIK", DIRECTION_DEBIT, 30_000),
                (id_n(0x42, 8), ACCOUNT_CASH, DIRECTION_CREDIT, 30_000),
            ],
        },
    )?;
    let rev_of_rev_err =
        run_projection_batch(&mut proj, &s_proj_t4, &t4, DEFAULT_PROJECTION_BATCH_SIZE)
            .err()
            .ok_or("reversal of reversal seharusnya gagal")?;
    assert_eq!(rev_of_rev_err, ProjectorError::InvalidReversalTarget);

    let seq7: i64 = su
        .query_one(
            "SELECT seq FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&t4b, &ev7.as_slice()],
        )?
        .get(0);
    su.execute(
        "UPDATE atago.projection_offsets SET last_ledger_seq = $2 WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $3",
        &[&t4b, &seq7, &PROJECTOR_NAME_POS_M1],
    )?;

    let ev8 = id_n(0x41, 8);
    let (p8, _) = make_general_journal_payload(
        "expense",
        None,
        &[
            (id_n(0x42, 9), "AIR", DIRECTION_DEBIT, 12_000),
            (id_n(0x42, 10), ACCOUNT_CASH, DIRECTION_CREDIT, 12_000),
        ],
    )?;
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &t4,
            event_id: &ev8,
            prev_hash: &[0x47u8; 32],
            ev_hash: &[0x48u8; 32],
            occurred_us: t0 + 11_000,
            payload: &p8,
            reversal_of: None,
            journal_policy: "REQUIRED",
            entries: &[
                (id_n(0x42, 9), "AIR", DIRECTION_DEBIT, 12_000),
                (id_n(0x42, 10), ACCOUNT_CASH, DIRECTION_CREDIT, 12_000),
            ],
        },
    )?;
    run_projection_batch(&mut proj, &s_proj_t4, &t4, DEFAULT_PROJECTION_BATCH_SIZE)?;

    let ev9 = id_n(0x41, 9);
    let (p9, _) = make_general_journal_payload(
        "expense_reversal",
        Some(&ev8),
        &[
            (id_n(0x42, 11), "AIR", DIRECTION_DEBIT, 12_000),
            (id_n(0x42, 12), ACCOUNT_CASH, DIRECTION_CREDIT, 12_000),
        ],
    )?;
    insert_ledger_event(
        &mut su,
        &LedgerEventSpec {
            tenant: &t4,
            event_id: &ev9,
            prev_hash: &[0x48u8; 32],
            ev_hash: &[0x49u8; 32],
            occurred_us: t0 + 12_000,
            payload: &p9,
            reversal_of: Some(&ev8),
            journal_policy: "REQUIRED",
            entries: &[
                (id_n(0x42, 11), "AIR", DIRECTION_DEBIT, 12_000),
                (id_n(0x42, 12), ACCOUNT_CASH, DIRECTION_CREDIT, 12_000),
            ],
        },
    )?;
    let unflipped_err =
        run_projection_batch(&mut proj, &s_proj_t4, &t4, DEFAULT_PROJECTION_BATCH_SIZE)
            .err()
            .ok_or("reversal tanpa balik sisi seharusnya gagal")?;
    assert_eq!(unflipped_err, ProjectorError::JournalEntriesMismatch);
    Ok(())
}
