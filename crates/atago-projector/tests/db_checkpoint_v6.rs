//! End-to-end PostgreSQL tests for Checkpoint Epoch V6 + MMR Peaks (Fase 12B-3 V6-beta;
//! ADR-0168 D1..D13). Executed via `scripts/test_db_projector.sh`.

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

use atago_core::ar_credit_common::{CreditStatus, CustomerPaymentMethod};
use atago_core::checkpoint_12b3::{
    V6_TABLE_CUSTOMER_ADVANCE_BALANCES, V6_TABLE_CUSTOMER_CREDIT_POLICIES,
    V6_TABLE_DAILY_ACCOUNT_ROLLUPS,
};
use atago_core::constants::QUARANTINE_TTL_MICROS;
use atago_core::customer_credit_policy_upsert::{
    encode_customer_credit_policy_upsert, CustomerCreditPolicyUpsert,
};
use atago_core::customer_deposit_in::{encode_customer_deposit_in, CustomerDepositIn};
use atago_core::ids::{ActorId, Hash32, LocationId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::mmr::{compute_mmr_root, MmrAccumulator};
use atago_core::sale_journal_match::ACCOUNT_CUSTOMER_ADVANCE_LIABILITY;
use atago_core::shift_cash_common::{ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT};
use atago_core::shift_open::{encode_shift_open, ShiftOpenSpec};
use atago_projector::checkpoint_v4_seal::seal_projection_epoch_checkpoint_v4;
use atago_projector::checkpoint_v5_seal::seal_projection_epoch_checkpoint_v5;
use atago_projector::checkpoint_v6::{verify_checkpoint_v6_snapshot, SealedEpochCheckpointV6};
use atago_projector::checkpoint_v6_seal::{
    load_latest_epoch_checkpoint_v6, seal_projection_epoch_checkpoint_v6,
};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls, Transaction};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];

const BASE_US: i64 = 1_798_500_000_000_000;
const DAY_US: i64 = 86_400_000_000;
const TENANT_TAG: u8 = 0x71;
const DEVICE_TAG: u8 = 0x72;
const ACTOR_TAG: u8 = 0x73;
const SESSION_TAG: u8 = 0x74;
const LOC_TAG: u8 = 0x75;
const CUST_TAG: u8 = 0x76;
const SHIFT_TAG: u8 = 0x77;
const EVENT_TAG: u8 = 0x78;

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x77, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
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
    session: Bytes16,
    device: Bytes16,
    actor: Bytes16,
    tag: u8,
    counter: u8,
    last_hash: [u8; 32],
}

fn seed_tenant(su: &mut Client, no: u8) -> Result<Tenant, Box<dyn std::error::Error>> {
    let tenant = id_n(TENANT_TAG, no);
    let device = id_n(DEVICE_TAG, no);
    let actor = id_n(ACTOR_TAG, no);
    let session = id_n(SESSION_TAG, no);
    let (tb, db, ab, sb): (&[u8], &[u8], &[u8], &[u8]) = (&tenant, &device, &actor, &session);
    let pub32 = vec![0x33u8; 32];
    let name = format!("Warung Segel V6 {no}");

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
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
             encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour')
         ON CONFLICT DO NOTHING",
        &[&sb, &tb, &db, &ab],
    )?;
    Ok(Tenant {
        id: tenant,
        session,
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
        entry_id: [no, ev, k, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77, 1],
        account_code: acc.to_owned(),
        side,
        amount_minor: amt,
    }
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
    at_offset: i64,
    policy: &str,
    payload: &[u8],
    rows: &[JournalRow],
) -> TestResult {
    tn.counter = tn.counter.saturating_add(1);
    let (tag, counter) = (tn.tag, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| if i == 0 { tag } else { counter });
    let prev = tn.last_hash;
    tn.last_hash = next;
    let event = id_n(EVENT_TAG, ev);
    let occurred = BASE_US + at_offset;
    let [tb, db, eb, pb, nb]: [&[u8]; 5] = [&tn.id, &tn.device, &event, &prev, &next];
    let zero_sig = vec![0u8; 64];
    let sql = format!(
        "INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7,
            NULL, 'seal-proj-test', $8, '{policy}'
        )"
    );
    let mut tx = su.transaction()?;
    tx.execute(
        &sql,
        &[&tb, &eb, &db, &pb, &nb, &occurred, &payload, &zero_sig],
    )?;
    insert_entries(&mut tx, tb, eb, rows)?;
    tx.commit()?;
    Ok(())
}

fn project(proj: &mut Client, tn: &Tenant) -> TestResult {
    run_projection_batch(proj, &tn.session, &tn.id, DEFAULT_PROJECTION_BATCH_SIZE)?;
    Ok(())
}

fn seal_at(step_no: i64) -> i64 {
    BASE_US + QUARANTINE_TTL_MICROS + 10_000_000 + step_no * DAY_US
}

fn seal_v6(
    proj: &mut Client,
    tn: &Tenant,
    step_no: i64,
) -> Result<SealedEpochCheckpointV6, Box<dyn std::error::Error>> {
    Ok(
        seal_projection_epoch_checkpoint_v6(proj, &tn.session, &tn.id, seal_at(step_no), DAY_US)?
            .ok_or("checkpoint V6 seharusnya tersegel")?,
    )
}

fn recompute_mmr_full(
    su: &mut Client,
    tenant: &[u8],
    up_to_seq: i64,
) -> Result<(u64, Hash32, Vec<Hash32>), Box<dyn std::error::Error>> {
    let rows = su.query(
        "SELECT event_hash FROM atago.append_only_ledger \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND seq <= $2 \
         ORDER BY seq ASC",
        &[&tenant, &up_to_seq],
    )?;
    let mut acc = MmrAccumulator::new();
    for row in &rows {
        let raw: Vec<u8> = row.get(0);
        let arr = <[u8; 32]>::try_from(raw).map_err(|_| "event_hash bukan 32 byte")?;
        acc.push_leaf(&Hash32::from_bytes(arr)).map_err(dbg)?;
    }
    let root = acc.root().map_err(dbg)?;
    Ok((acc.leaf_count(), root, acc.peaks().to_vec()))
}

fn append_shift_open(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    shift_no: u8,
    amt: i64,
) -> TestResult {
    let rows = vec![
        jrow(tn.tag, ev, 1, ACCOUNT_CASH_DRAWER, JournalSide::Debit, amt),
        jrow(tn.tag, ev, 2, ACCOUNT_CASH_VAULT, JournalSide::Credit, amt),
    ];
    let payload = encode_shift_open(&ShiftOpenSpec {
        actor_id: ActorId::from_bytes(tn.actor),
        shift_id: id_n(SHIFT_TAG, shift_no),
        location_id: LocationId::from_bytes(id_n(LOC_TAG, 1)),
        opening_cash_minor: u64::try_from(amt)?,
        entries: rows.clone(),
    })
    .map_err(dbg)?;
    append_event(su, tn, ev, i64::from(ev) * 100, "REQUIRED", &payload, &rows)
}

fn append_credit_policy(su: &mut Client, tn: &mut Tenant, ev: u8, cust_no: u8) -> TestResult {
    let payload = encode_customer_credit_policy_upsert(
        tn.actor,
        &CustomerCreditPolicyUpsert {
            customer_id: id_n(CUST_TAG, cust_no),
            price_tier_code: "GROSIR".into(),
            credit_limit_minor: 5_000_000,
            warning_threshold_bps: 8_000,
            max_container_loan_scaled: 20_000,
            credit_status: CreditStatus::Active,
        },
    )
    .map_err(dbg)?;
    append_event(su, tn, ev, i64::from(ev) * 100, "FORBIDDEN", &payload, &[])
}

fn append_customer_deposit(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    cust_no: u8,
    amt: i64,
) -> TestResult {
    let debit_row = jrow(
        tn.tag,
        ev,
        1,
        CustomerPaymentMethod::Cash.debit_account_code(),
        JournalSide::Debit,
        amt,
    );
    let credit_row = jrow(
        tn.tag,
        ev,
        2,
        ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
        JournalSide::Credit,
        amt,
    );
    let payload = encode_customer_deposit_in(
        tn.actor,
        &CustomerDepositIn {
            customer_id: id_n(CUST_TAG, cust_no),
            location_id: id_n(LOC_TAG, 1),
            amount_minor: u64::try_from(amt)?,
            method: CustomerPaymentMethod::Cash,
            note: "dp".into(),
        },
        debit_row.entry_id,
        credit_row.entry_id,
    )
    .map_err(dbg)?;
    append_event(
        su,
        tn,
        ev,
        i64::from(ev) * 100,
        "REQUIRED",
        &payload,
        &[debit_row, credit_row],
    )
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn v6_empty_tenant_seals_with_zero_leaves_and_empty_peaks() -> TestResult {
    let (_su, tn, mut proj) = setup(1)?;
    let cp = seal_v6(&mut proj, &tn, 0)?;
    assert_eq!(cp.mmr_leaf_count, 0);
    assert!(cp.mmr_peaks.is_empty());
    assert_eq!(cp.mmr_root, compute_mmr_root(0, &[]).map_err(dbg)?);
    assert!(cp.rows.is_empty());
    assert_eq!(cp.append_digests.customer_advance_movements.row_count, 0);
    let loaded = load_latest_epoch_checkpoint_v6(&mut proj, &tn.session, &tn.id)?;
    assert_eq!(loaded, Some(cp));
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn v6_transition_v5_to_first_v6_catchup_then_second_v6_incremental_matches_full_mmr() -> TestResult
{
    let (mut su, mut tn, mut proj) = setup(2)?;
    // Phase 1: seed 2 events & seal V5 (epoch 1)
    append_shift_open(&mut su, &mut tn, 1, 1, 100_000)?;
    append_credit_policy(&mut su, &mut tn, 2, 1)?;
    project(&mut proj, &tn)?;
    let v5_ep1 =
        seal_projection_epoch_checkpoint_v5(&mut proj, &tn.session, &tn.id, seal_at(0), DAY_US)?
            .ok_or("V5 epoch 1 seharusnya tersegel")?;
    assert_eq!(v5_ep1.v4.v3.v2.base.epoch_seq, 1);

    // Phase 2: add 2 more events & seal FIRST V6 (epoch 2) -> must catch up MMR from seq 1..4
    append_customer_deposit(&mut su, &mut tn, 3, 1, 250_000)?;
    append_shift_open(&mut su, &mut tn, 4, 2, 50_000)?;
    project(&mut proj, &tn)?;
    let v6_ep2 = seal_v6(&mut proj, &tn, 1)?;
    assert_eq!(v6_ep2.v5.v4.v3.v2.base.epoch_seq, 2);
    assert_eq!(v6_ep2.mmr_leaf_count, 4);
    assert_eq!(v6_ep2.mmr_peaks.len(), 1);
    let (full_cnt2, full_root2, full_peaks2) =
        recompute_mmr_full(&mut su, &tn.id, v6_ep2.v5.v4.v3.v2.base.last_server_seq)?;
    assert_eq!(
        (
            v6_ep2.mmr_leaf_count,
            v6_ep2.mmr_root,
            v6_ep2.mmr_peaks.clone()
        ),
        (full_cnt2, full_root2, full_peaks2)
    );
    assert_eq!(
        v6_ep2.append_digests.customer_advance_movements.row_count,
        1
    );
    assert!(v6_ep2
        .rows
        .iter()
        .any(|r| r.table_name == V6_TABLE_CUSTOMER_CREDIT_POLICIES));
    assert!(v6_ep2
        .rows
        .iter()
        .any(|r| r.table_name == V6_TABLE_CUSTOMER_ADVANCE_BALANCES));
    assert!(v6_ep2
        .rows
        .iter()
        .any(|r| r.table_name == V6_TABLE_DAILY_ACCOUNT_ROLLUPS));
    assert_eq!(
        load_latest_epoch_checkpoint_v6(&mut proj, &tn.session, &tn.id)?,
        Some(v6_ep2.clone())
    );

    // Phase 3: add 3 more events & seal SECOND V6 (epoch 3) -> incremental MMR append (4 -> 7 leaves)
    append_customer_deposit(&mut su, &mut tn, 5, 1, 75_000)?;
    append_credit_policy(&mut su, &mut tn, 6, 2)?;
    append_customer_deposit(&mut su, &mut tn, 7, 2, 40_000)?;
    project(&mut proj, &tn)?;
    let v6_ep3 = seal_v6(&mut proj, &tn, 2)?;
    assert_eq!(v6_ep3.v5.v4.v3.v2.base.epoch_seq, 3);
    assert_eq!(v6_ep3.mmr_leaf_count, 7);
    assert_eq!(v6_ep3.mmr_peaks.len(), 3);
    let (full_cnt3, full_root3, full_peaks3) =
        recompute_mmr_full(&mut su, &tn.id, v6_ep3.v5.v4.v3.v2.base.last_server_seq)?;
    assert_eq!(
        (
            v6_ep3.mmr_leaf_count,
            v6_ep3.mmr_root,
            v6_ep3.mmr_peaks.clone()
        ),
        (full_cnt3, full_root3, full_peaks3)
    );
    assert_eq!(
        v6_ep3.append_digests.customer_advance_movements.row_count,
        3
    );
    assert_eq!(
        load_latest_epoch_checkpoint_v6(&mut proj, &tn.session, &tn.id)?,
        Some(v6_ep3)
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn v6_detects_tampering_in_mutable_rows_append_only_tables_and_mmr() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(3)?;
    append_credit_policy(&mut su, &mut tn, 1, 1)?;
    append_customer_deposit(&mut su, &mut tn, 2, 1, 120_000)?;
    project(&mut proj, &tn)?;
    let cp = seal_v6(&mut proj, &tn, 0)?;
    assert!(verify_checkpoint_v6_snapshot(&cp).is_ok());

    // 1. Tamper mutable row in memory
    let mut bad_mut = cp.clone();
    bad_mut
        .rows
        .iter_mut()
        .next()
        .ok_or("harus ada baris mutable V6")?
        .canonical_row
        .push(0);
    assert!(matches!(
        verify_checkpoint_v6_snapshot(&bad_mut),
        Err(ProjectorError::CheckpointIntegrityViolation { .. })
    ));

    // 2. Tamper MMR root in memory
    let mut bad_mmr = cp.clone();
    bad_mmr.mmr_root = Hash32::from_bytes([0xffu8; 32]);
    assert!(matches!(
        verify_checkpoint_v6_snapshot(&bad_mmr),
        Err(ProjectorError::CheckpointIntegrityViolation { .. })
    ));

    // 3. Tamper append-only table in DB (superuser disables trigger to simulate storage forgery)
    let tb: &[u8] = &tn.id;
    su.batch_execute("ALTER TABLE atago.customer_advance_movements DISABLE TRIGGER trg_customer_advance_movements_immutable;")?;
    su.execute(
        "UPDATE atago.customer_advance_movements SET note = 'forged' WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;
    su.batch_execute("ALTER TABLE atago.customer_advance_movements ENABLE TRIGGER trg_customer_advance_movements_immutable;")?;

    let load_res = load_latest_epoch_checkpoint_v6(&mut proj, &tn.session, &tn.id);
    assert!(
        matches!(
            load_res,
            Err(ProjectorError::CheckpointIntegrityViolation { .. })
        ),
        "pemalsuan tabel append-only wajib terdeteksi saat load V6, dapat: {load_res:?}"
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn v6_rejects_downgrade_to_v5_in_both_projector_and_db_trigger() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(4)?;
    append_shift_open(&mut su, &mut tn, 1, 1, 80_000)?;
    project(&mut proj, &tn)?;
    let ep1 = seal_v6(&mut proj, &tn, 0)?;

    // Rust sealer downgrade rejection
    let v5_try =
        seal_projection_epoch_checkpoint_v5(&mut proj, &tn.session, &tn.id, seal_at(1), DAY_US);
    assert!(matches!(
        v5_try,
        Err(ProjectorError::CheckpointIntegrityViolation { .. })
    ));
    let v4_try =
        seal_projection_epoch_checkpoint_v4(&mut proj, &tn.session, &tn.id, seal_at(1), DAY_US);
    assert!(matches!(
        v4_try,
        Err(ProjectorError::CheckpointIntegrityViolation { .. })
    ));

    // Direct SQL downgrade attempt (with valid session) must be rejected by V6 downgrade trigger
    let tb: &[u8] = &tn.id;
    let sb: &[u8] = &tn.session;
    let h32 = vec![0x44u8; 32];
    let mut tx = su.transaction()?;
    tx.query_one(
        "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
        &[&sb],
    )?;
    let raw_insert = tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoints ( \
            tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, \
            last_server_seq, snapshot_hash, sealed_at_us, snapshot_hash_v2, snapshot_hash_v3, \
            snapshot_hash_v4, snapshot_hash_v5 \
         ) VALUES ( \
            encode($1::bytea, 'hex')::uuid, $2, 2, $3, $4, $5, $6, $7, $6, $6, $6, $6 \
         )",
        &[
            &tb,
            &ep1.v5.v4.v3.v2.base.projector_name,
            &(ep1.v5.v4.v3.v2.base.frontier_us + 10),
            &DAY_US,
            &ep1.v5.v4.v3.v2.base.last_server_seq,
            &h32,
            &seal_at(1),
        ],
    );
    let err = raw_insert
        .err()
        .ok_or("trigger DB wajib menolak insert epoch V5-only setelah V6")?;
    let db_msg = err
        .as_db_error()
        .map(|d| d.message())
        .ok_or("galat bukan DbError PostgreSQL")?;
    assert!(
        db_msg.contains("cannot downgrade epoch checkpoint after V6 has been sealed"),
        "galat trigger DB harus spesifik larangan turun versi V6, dapat: {db_msg}"
    );
    tx.rollback()?;

    // Next V6 epoch succeeds
    let ep2 = seal_v6(&mut proj, &tn, 1)?;
    assert_eq!(
        ep2.v5.v4.v3.v2.base.epoch_seq,
        ep1.v5.v4.v3.v2.base.epoch_seq + 1
    );
    Ok(())
}
