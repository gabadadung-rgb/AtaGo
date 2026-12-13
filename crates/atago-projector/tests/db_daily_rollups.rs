//! End-to-end PostgreSQL tests for `atago.daily_account_rollups` (Fase 12B-3 V6-beta;
//! ADR-0168 D6, D7-B1, D8). Executed via `scripts/test_db_projector.sh`.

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
use atago_core::constants::LEGACY_UNSCOPED_LOCATION_ID;
use atago_core::daily_rollup::utc_business_date_from_micros;
use atago_core::ids::{ActorId, EventId, ItemId, LocationId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::pos_m1::{
    encode_sale_payload, encode_sale_reversal_payload, parse_sale_payload,
    parse_sale_reversal_payload, SaleItemLine, SaleJournalIds, SaleReversalSpec, SaleSpec,
};
use atago_core::shift_cash_common::{ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT};
use atago_core::shift_open::{encode_shift_open, ShiftOpenSpec};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls, Transaction};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];

const BASE_US: i64 = 1_798_000_000_000_000;
const DAY_US: i64 = 86_400_000_000;
const TENANT_TAG: u8 = 0x61;
const DEVICE_TAG: u8 = 0x62;
const ACTOR_TAG: u8 = 0x63;
const SESSION_TAG: u8 = 0x64;
const OWNER_SESS_TAG: u8 = 0x65;
const CASHIER_SESS_TAG: u8 = 0x66;
const LOC_TAG: u8 = 0x67;
const ITEM_TAG: u8 = 0x68;
const SHIFT_TAG: u8 = 0x69;
const EVENT_TAG: u8 = 0x6a;

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x66, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn dbg<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}

fn db_url() -> Result<String, Box<dyn std::error::Error>> {
    std::env::var("ATAGO_TEST_DATABASE_URL").map_err(|_| {
        "ATAGO_TEST_DATABASE_URL tidak disetel; jalankan scripts/test_db_projector.sh".into()
    })
}

fn connect_su() -> Result<Client, Box<dyn std::error::Error>> {
    Ok(db_url()?.parse::<Config>()?.connect(NoTls)?)
}

fn connect_as(role: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_su()?;
    client.batch_execute(&format!("SET ROLE {role};"))?;
    Ok(client)
}

struct Tenant {
    id: Bytes16,
    worker_session: Bytes16,
    owner_session: Bytes16,
    cashier_session: Bytes16,
    device: Bytes16,
    actor: Bytes16,
    tag: u8,
    counter: u8,
    last_hash: [u8; 32],
}

fn insert_session(
    su: &mut Client,
    sid: &[u8],
    tb: &[u8],
    db: &[u8],
    ab: &[u8],
    role: &str,
) -> TestResult {
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
             encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, now() + interval '1 hour')
         ON CONFLICT DO NOTHING",
        &[&sid, &tb, &db, &ab, &role],
    )?;
    Ok(())
}

fn seed_tenant(su: &mut Client, no: u8) -> Result<Tenant, Box<dyn std::error::Error>> {
    let tenant = id_n(TENANT_TAG, no);
    let device = id_n(DEVICE_TAG, no);
    let actor = id_n(ACTOR_TAG, no);
    let worker_session = id_n(SESSION_TAG, no);
    let owner_session = id_n(OWNER_SESS_TAG, no);
    let cashier_session = id_n(CASHIER_SESS_TAG, no);
    let (tb, db, ab): (&[u8], &[u8], &[u8]) = (&tenant, &device, &actor);
    let pub32 = vec![0x22u8; 32];
    let name = format!("Warung Rollup {no}");

    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2) ON CONFLICT DO NOTHING",
        &[&tb, &name],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ('seal-proj-test', $1, true) ON CONFLICT DO NOTHING",
        &[&pub32],
    )?;
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days') ON CONFLICT DO NOTHING",
        &[&tb, &db, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') ON CONFLICT DO NOTHING",
        &[&tb, &ab, &pub32],
    )?;
    insert_session(su, &worker_session, tb, db, ab, "WORKER")?;
    insert_session(su, &owner_session, tb, db, ab, "OWNER")?;
    insert_session(su, &cashier_session, tb, db, ab, "CASHIER")?;

    Ok(Tenant {
        id: tenant,
        worker_session,
        owner_session,
        cashier_session,
        device,
        actor,
        tag: no,
        counter: 0,
        last_hash: [0u8; 32],
    })
}

fn setup(no: u8) -> Result<(Client, Tenant, Client), Box<dyn std::error::Error>> {
    let mut su = connect_su()?;
    let tn = seed_tenant(&mut su, no)?;
    let proj = connect_as("atago_projector")?;
    Ok((su, tn, proj))
}

fn jrow(no: u8, ev: u8, k: u8, acc: &str, side: JournalSide, amt: i64) -> JournalRow {
    JournalRow {
        entry_id: [no, ev, k, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x66, 1],
        account_code: acc.to_owned(),
        side,
        amount_minor: amt,
    }
}

fn two_rows(no: u8, ev: u8, debit: &str, credit: &str, amt: i64) -> Vec<JournalRow> {
    vec![
        jrow(no, ev, 1, debit, JournalSide::Debit, amt),
        jrow(no, ev, 2, credit, JournalSide::Credit, amt),
    ]
}

fn insert_entries(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event: &[u8],
    rows: &[JournalRow],
) -> TestResult {
    for (idx, row) in rows.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        let entry: &[u8] = &row.entry_id;
        let side = match row.side {
            JournalSide::Debit => "DEBIT",
            JournalSide::Credit => "CREDIT",
        };
        tx.execute(
            "INSERT INTO atago.ledger_entries (
                tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor
            ) VALUES (
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7
            )",
            &[
                &tenant,
                &event,
                &entry,
                &line_no,
                &row.account_code,
                &side,
                &row.amount_minor,
            ],
        )?;
    }
    Ok(())
}

fn append_event(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    occurred_at_us: i64,
    payload: &[u8],
    rows: &[JournalRow],
) -> TestResult {
    tn.counter = tn.counter.saturating_add(1);
    let (tag, counter) = (tn.tag, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| if i == 0 { tag } else { counter });
    let prev = tn.last_hash;
    tn.last_hash = next;
    let event = id_n(EVENT_TAG, ev);
    let [tb, db, eb, pb, nb]: [&[u8]; 5] = [&tn.id, &tn.device, &event, &prev, &next];
    let zero_sig = vec![0u8; 64];
    let mut tx = su.transaction()?;
    tx.execute(
        "INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7,
            NULL, 'seal-proj-test', $8, 'REQUIRED'
        )",
        &[
            &tb,
            &eb,
            &db,
            &pb,
            &nb,
            &occurred_at_us,
            &payload,
            &zero_sig,
        ],
    )?;
    insert_entries(&mut tx, tb, eb, rows)?;
    tx.commit()?;
    Ok(())
}

fn encode_general_journal(actor_id: &[u8; 16], rows: &[JournalRow]) -> Result<Vec<u8>, String> {
    let entries: Vec<Vec<(&str, CborValue<'_>)>> = rows
        .iter()
        .map(|r| {
            let side = match r.side {
                JournalSide::Debit => "DEBIT",
                JournalSide::Credit => "CREDIT",
            };
            vec![
                ("account_code", CborValue::Text(&r.account_code)),
                ("amount_minor", CborValue::Uint(r.amount_minor as u64)),
                ("direction", CborValue::Text(side)),
                ("entry_id", CborValue::Bytes(&r.entry_id)),
            ]
        })
        .collect();
    encode(&CborValue::Map(vec![
        (
            "body",
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(actor_id)),
                ("entries", CborValue::MapList(entries)),
            ]),
        ),
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("manual_journal_entry")),
    ]))
    .map_err(dbg)
}

fn build_shift_open(
    tn: &Tenant,
    ev: u8,
    shift_no: u8,
    loc: Bytes16,
    amt: i64,
) -> Result<(Vec<u8>, Vec<JournalRow>), Box<dyn std::error::Error>> {
    let rows = two_rows(tn.tag, ev, ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT, amt);
    let payload = encode_shift_open(&ShiftOpenSpec {
        actor_id: ActorId::from_bytes(tn.actor),
        shift_id: id_n(SHIFT_TAG, shift_no),
        location_id: LocationId::from_bytes(loc),
        opening_cash_minor: u64::try_from(amt)?,
        entries: rows.clone(),
    })
    .map_err(dbg)?;
    Ok((payload, rows))
}

fn rollup_sums(
    su: &mut Client,
    tenant: &[u8],
) -> Result<(i64, i64, i64), Box<dyn std::error::Error>> {
    let row = su.query_one(
        "SELECT COALESCE(SUM(debit_minor), 0)::bigint, \
                COALESCE(SUM(credit_minor), 0)::bigint, \
                COALESCE(SUM(entry_count), 0)::bigint \
         FROM atago.daily_account_rollups \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tenant],
    )?;
    Ok((row.get(0), row.get(1), row.get(2)))
}

fn ledger_sums(
    su: &mut Client,
    tenant: &[u8],
) -> Result<(i64, i64, i64), Box<dyn std::error::Error>> {
    let row = su.query_one(
        "SELECT COALESCE(SUM(CASE WHEN side = 'DEBIT' THEN amount_minor ELSE 0 END), 0)::bigint, \
                COALESCE(SUM(CASE WHEN side = 'CREDIT' THEN amount_minor ELSE 0 END), 0)::bigint, \
                COUNT(*)::bigint \
         FROM atago.ledger_entries \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tenant],
    )?;
    Ok((row.get(0), row.get(1), row.get(2)))
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn v6_daily_rollups_match_ledger_sums_across_modern_and_legacy_paths() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(1)?;
    let loc_a = id_n(LOC_TAG, 1);
    let loc_b = id_n(LOC_TAG, 2);

    // 1. Modern shift_open at loc_a (day 0)
    let (p1, r1) = build_shift_open(&tn, 1, 1, loc_a, 100_000)?;
    append_event(&mut su, &mut tn, 1, BASE_US, &p1, &r1)?;

    // 2. Modern shift_open at loc_b (day 1)
    let (p2, r2) = build_shift_open(&tn, 2, 2, loc_b, 50_000)?;
    append_event(&mut su, &mut tn, 2, BASE_US + DAY_US, &p2, &r2)?;

    // 3. Legacy schema-1 sale (maps to LEGACY_UNSCOPED_LOCATION_ID)
    let p3 = encode_sale_payload(&SaleSpec {
        actor_id: ActorId::from_bytes(tn.actor),
        items: vec![SaleItemLine::from_qty_and_price(
            ItemId::from_bytes(id_n(ITEM_TAG, 1)),
            10_000,
            25_000,
        )
        .map_err(dbg)?],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: jrow(tn.tag, 3, 1, "1101", JournalSide::Debit, 25_000).entry_id,
            credit_sales_entry_id: jrow(tn.tag, 3, 2, "4101", JournalSide::Credit, 25_000).entry_id,
        },
    })
    .map_err(dbg)?;
    let r3 = parse_sale_payload(&p3).map_err(dbg)?.entries;
    append_event(&mut su, &mut tn, 3, BASE_US, &p3, &r3)?;

    // 4. Legacy schema-1 sale_reversal (maps to LEGACY_UNSCOPED_LOCATION_ID)
    let p4 = encode_sale_reversal_payload(&SaleReversalSpec {
        actor_id: ActorId::from_bytes(tn.actor),
        parent_event_id: EventId::from_bytes(id_n(EVENT_TAG, 3)),
        parent_sale_payload: &p3,
        replacement_entry_ids: vec![
            jrow(tn.tag, 4, 1, "4101", JournalSide::Debit, 25_000).entry_id,
            jrow(tn.tag, 4, 2, "1101", JournalSide::Credit, 25_000).entry_id,
        ],
    })
    .map_err(dbg)?;
    let r4 = parse_sale_reversal_payload(&p4).map_err(dbg)?.entries;
    append_event(&mut su, &mut tn, 4, BASE_US, &p4, &r4)?;

    // 5. General journal other_type (maps to LEGACY_UNSCOPED_LOCATION_ID)
    let r5 = two_rows(tn.tag, 5, "5101", "1101", 12_000);
    let p5 = encode_general_journal(&tn.actor, &r5)?;
    append_event(&mut su, &mut tn, 5, BASE_US, &p5, &r5)?;

    run_projection_batch(
        &mut proj,
        &tn.worker_session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    // Idempotent second run must not double-count.
    run_projection_batch(
        &mut proj,
        &tn.worker_session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;

    let tb: &[u8] = &tn.id;
    let r_sums = rollup_sums(&mut su, tb)?;
    let l_sums = ledger_sums(&mut su, tb)?;
    assert_eq!(
        r_sums, l_sums,
        "SUM(daily_account_rollups) wajib sama dengan SUM(ledger_entries)"
    );
    assert_eq!(r_sums, (212_000, 212_000, 10));

    // Verify legacy rows landed under LEGACY_UNSCOPED_LOCATION_ID.
    let legacy_b: &[u8] = &LEGACY_UNSCOPED_LOCATION_ID;
    let day0 = utc_business_date_from_micros(BASE_US).map_err(dbg)?;
    let legacy_entries: i64 = su
        .query_one(
            "SELECT COALESCE(SUM(entry_count), 0)::bigint \
             FROM atago.daily_account_rollups \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND location_id = encode($2::bytea, 'hex')::uuid \
               AND business_date_utc = $3::text::date",
            &[&tb, &legacy_b, &day0],
        )?
        .get(0);
    assert_eq!(
        legacy_entries, 6,
        "3 jalur lama (sale v1, reversal v1, general) wajib di UUID nol"
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn v6_modern_event_with_nil_location_fails_closed_and_rolls_back_atomically() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(2)?;
    let loc_a = id_n(LOC_TAG, 1);

    // Event 1: valid shift_open
    let (p1, r1) = build_shift_open(&tn, 1, 1, loc_a, 75_000)?;
    append_event(&mut su, &mut tn, 1, BASE_US, &p1, &r1)?;

    // Event 2: modern shift_open with nil location_id (built raw to test projector D7-B1 fail-closed)
    let r2 = two_rows(tn.tag, 2, ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT, 30_000);
    let shift2 = id_n(SHIFT_TAG, 2);
    let r2_maps: Vec<Vec<(&str, CborValue<'_>)>> = r2
        .iter()
        .map(|r| {
            let dir = match r.side {
                JournalSide::Debit => "DEBIT",
                JournalSide::Credit => "CREDIT",
            };
            vec![
                ("account_code", CborValue::Text(&r.account_code)),
                ("amount_minor", CborValue::Uint(r.amount_minor as u64)),
                ("direction", CborValue::Text(dir)),
                ("entry_id", CborValue::Bytes(&r.entry_id)),
            ]
        })
        .collect();
    let p2 = encode(&CborValue::Map(vec![
        (
            "body",
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(&tn.actor)),
                ("entries", CborValue::MapList(r2_maps)),
                (
                    "ext",
                    CborValue::Map(vec![(
                        "shift_cash",
                        CborValue::Map(vec![
                            (
                                "location_id",
                                CborValue::Bytes(&LEGACY_UNSCOPED_LOCATION_ID),
                            ),
                            ("opening_cash_minor", CborValue::Uint(30_000)),
                            ("shift_id", CborValue::Bytes(&shift2)),
                        ]),
                    )]),
                ),
            ]),
        ),
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("shift_open")),
    ]))
    .map_err(dbg)?;
    append_event(&mut su, &mut tn, 2, BASE_US + 100, &p2, &r2)?;

    let err = run_projection_batch(
        &mut proj,
        &tn.worker_session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    );
    assert!(
        matches!(err, Err(ProjectorError::MalformedEventPayload)),
        "event modern dengan location_id nol wajib fail-closed, dapat: {err:?}"
    );

    let tb: &[u8] = &tn.id;
    let projected_cnt: i64 = su
        .query_one(
            "SELECT COUNT(*) FROM atago.projected_events WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .get(0);
    let rollup_cnt: i64 = su
        .query_one(
            "SELECT COUNT(*) FROM atago.daily_account_rollups WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .get(0);
    assert_eq!(
        projected_cnt, 0,
        "batch gagal wajib rollback projected_events"
    );
    assert_eq!(
        rollup_cnt, 0,
        "batch gagal wajib rollback daily_account_rollups"
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn v6_daily_rollups_enforce_rls_hpp_isolation_and_no_delete() -> TestResult {
    let (mut su, mut tn1, mut proj) = setup(3)?;
    let mut tn2 = seed_tenant(&mut su, 4)?;
    let loc_a = id_n(LOC_TAG, 1);

    let (p1, r1) = build_shift_open(&tn1, 1, 1, loc_a, 111_000)?;
    append_event(&mut su, &mut tn1, 1, BASE_US, &p1, &r1)?;
    run_projection_batch(
        &mut proj,
        &tn1.worker_session,
        &tn1.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;

    let (p2, r2) = build_shift_open(&tn2, 1, 1, loc_a, 222_000)?;
    append_event(&mut su, &mut tn2, 1, BASE_US, &p2, &r2)?;
    run_projection_batch(
        &mut proj,
        &tn2.worker_session,
        &tn2.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;

    // RLS isolation for owner reader
    let mut owner = connect_as("atago_owner_reader")?;
    let mut tx1 = owner.transaction()?;
    let s1: &[u8] = &tn1.owner_session;
    tx1.query_one(
        "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
        &[&s1],
    )?;
    let sum1: i64 = tx1
        .query_one(
            "SELECT COALESCE(SUM(debit_minor), 0)::bigint FROM atago.daily_account_rollups",
            &[],
        )?
        .get(0);
    tx1.commit()?;
    assert_eq!(
        sum1, 111_000,
        "owner tenant 1 hanya boleh melihat rollup tenant 1"
    );

    // Cashier & API denied (HPP isolation)
    for (role, sid) in [
        ("atago_cashier_reader", &tn1.cashier_session),
        ("atago_api_user", &tn1.worker_session),
    ] {
        let mut c = connect_as(role)?;
        let mut tx = c.transaction()?;
        let sb: &[u8] = sid;
        let _ = tx.query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sb],
        )?;
        let res = tx.query("SELECT COUNT(*) FROM atago.daily_account_rollups", &[]);
        assert!(
            res.is_err(),
            "{role} wajib ditolak membaca daily_account_rollups"
        );
    }

    // Trigger anti-DELETE
    let del = su.execute("DELETE FROM atago.daily_account_rollups", &[]);
    assert!(
        del.is_err(),
        "DELETE pada daily_account_rollups wajib ditolak trigger"
    );
    Ok(())
}
