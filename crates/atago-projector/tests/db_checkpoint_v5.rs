//! End-to-end PostgreSQL tests for the V5 epoch checkpoint (Fase 12B-2; `SPEC-12B2-005`,
//! `SPEC-12B1B-014`). Executed via `scripts/test_db_projector.sh`.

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

use atago_core::cash_payout::{encode_cash_payout, CashPayoutSpec};
use atago_core::checkpoint_12b2::{
    compute_checkpoint_snapshot_hash_v5, EpochCheckpointV5State, V5_TABLE_CASHIER_SHIFTS,
    V5_TABLE_DAILY_CLOSES, V5_TABLE_TREASURY_BALANCES, V5_TABLE_TREASURY_MOVEMENTS,
};
use atago_core::checkpoint_12b2_rows::{treasury_balance_master_row, TreasuryBalanceRow};
use atago_core::constants::QUARANTINE_TTL_MICROS;
use atago_core::daily_close::{encode_daily_close, DailyCloseSpec};
use atago_core::equity_movement::{encode_equity_movement, EquityDirection, EquityMovementSpec};
use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::ids::{ActorId, LocationId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::shift_cash_common::{
    TreasuryAccount, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_OVER_SHORT,
    ACCOUNT_CASH_VAULT, ACCOUNT_OPERATING_EXPENSE, ACCOUNT_OWNER_EQUITY,
};
use atago_core::shift_close::{encode_shift_close, ShiftCloseSpec, VarianceDirection};
use atago_core::shift_open::{encode_shift_open, ShiftOpenSpec};
use atago_core::treasury_expense::{encode_treasury_expense, TreasuryExpenseSpec};
use atago_core::treasury_transfer::{encode_treasury_transfer, TreasuryTransferSpec};
use atago_projector::checkpoint_v4_seal::seal_projection_epoch_checkpoint_v4;
use atago_projector::checkpoint_v5::{verify_checkpoint_v5_snapshot, SealedEpochCheckpointV5};
use atago_projector::checkpoint_v5_seal::{
    load_latest_epoch_checkpoint_v5, seal_projection_epoch_checkpoint_v5,
};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{
    run_projection_batch, seal_projection_epoch_checkpoint_v2, seal_projection_epoch_checkpoint_v3,
    DEFAULT_PROJECTION_BATCH_SIZE,
};
use postgres::{Client, Config, NoTls, Transaction};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];

const BASE_US: i64 = 1_797_000_000_000_000;
const DAY_US: i64 = 86_400_000_000;
/// Identifier tags reserved for this file (prefix bytes `0x9a, 0x55` are unique to it).
const TENANT_TAG: u8 = 0x3d;
const DEVICE_TAG: u8 = 0xdd;
const ACTOR_TAG: u8 = 0xad;
const SESSION_TAG: u8 = 0x5d;
const LOC_TAG: u8 = 0x41;
const SHIFT_TAG: u8 = 0x51;
const EVENT_TAG: u8 = 0x43;
const MOVEMENT_TAG: u8 = 0x61;
const TRANSFER_TAG: u8 = 0x62;
const EXPENSE_TAG: u8 = 0x63;
const BUSINESS_DATE: &str = "2026-12-08";

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x55, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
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

fn insert_tenant_rows(su: &mut Client, ids: [&[u8]; 4], name: &str) -> TestResult {
    let [tb, db, ab, sb] = ids;
    let pub32 = vec![0x11u8; 32];
    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2)
         ON CONFLICT DO NOTHING",
        &[&tb, &name],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES
            ('seal-proj-test', $1, true) ON CONFLICT DO NOTHING",
        &[&pub32],
    )?;
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days')
         ON CONFLICT DO NOTHING",
        &[&tb, &db, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE')
         ON CONFLICT DO NOTHING",
        &[&tb, &ab, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid,
             encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour')
         ON CONFLICT DO NOTHING",
        &[&sb, &tb, &db, &ab],
    )?;
    Ok(())
}

fn seed_tenant(su: &mut Client, no: u8) -> Result<Tenant, Box<dyn std::error::Error>> {
    let tenant = id_n(TENANT_TAG, no);
    let device = id_n(DEVICE_TAG, no);
    let actor = id_n(ACTOR_TAG, no);
    let session = id_n(SESSION_TAG, no);
    let ids = [
        tenant.as_slice(),
        device.as_slice(),
        actor.as_slice(),
        session.as_slice(),
    ];
    insert_tenant_rows(su, ids, &format!("Warung Segel V5 {no}"))?;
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

struct Prepared {
    payload: Vec<u8>,
    policy: &'static str,
    rows: Vec<JournalRow>,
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

fn append_event(su: &mut Client, tn: &mut Tenant, ev: u8, at: i64, p: &Prepared) -> TestResult {
    tn.counter = tn.counter.saturating_add(1);
    let (tag, counter) = (tn.tag, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| if i == 0 { tag } else { counter });
    let prev = tn.last_hash;
    tn.last_hash = next;
    let event = id_n(EVENT_TAG, ev);
    let occurred = BASE_US + at;
    let tb: &[u8] = &tn.id;
    let db: &[u8] = &tn.device;
    let eb: &[u8] = &event;
    let pb: &[u8] = &prev;
    let nb: &[u8] = &next;
    let payload: &[u8] = &p.payload;
    let zero_sig = vec![0u8; 64];
    let sql = format!(
        "INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7,
            NULL, 'seal-proj-test', $8, '{}'
        )",
        p.policy
    );
    let mut tx = su.transaction()?;
    tx.execute(
        sql.as_str(),
        &[&tb, &eb, &db, &pb, &nb, &occurred, &payload, &zero_sig],
    )?;
    insert_entries(&mut tx, tb, eb, &p.rows)?;
    tx.commit()?;
    Ok(())
}

fn project(proj: &mut Client, tn: &Tenant) -> TestResult {
    run_projection_batch(proj, &tn.session, &tn.id, DEFAULT_PROJECTION_BATCH_SIZE)?;
    Ok(())
}

// --- Fase 12B-2 event builders (same shapes as db_shift_treasury.rs) ---

struct World {
    no: u8,
    actor: ActorId,
    loc_a: LocationId,
    loc_b: LocationId,
}

fn world(tn: &Tenant) -> World {
    World {
        no: tn.tag,
        actor: ActorId::from_bytes(tn.actor),
        loc_a: LocationId::from_bytes(id_n(LOC_TAG, 1)),
        loc_b: LocationId::from_bytes(id_n(LOC_TAG, 2)),
    }
}

fn jrow(no: u8, ev: u8, k: u8, acc: &str, side: JournalSide, amt: i64) -> JournalRow {
    JournalRow {
        entry_id: [no, ev, k, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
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

fn step(reason: StepUpReasonCode, obs: u64) -> StepUpEvidence {
    StepUpEvidence {
        reason_code: reason,
        threshold_value: 0,
        observed_value: obs,
    }
}

fn required(payload: Vec<u8>, rows: Vec<JournalRow>) -> Prepared {
    Prepared {
        payload,
        policy: "REQUIRED",
        rows,
    }
}

type Built = Result<Prepared, Box<dyn std::error::Error>>;

fn ev_open(w: &World, ev: u8, shift: Bytes16, loc: LocationId, amt: u64) -> Built {
    let rows = two_rows(
        w.no,
        ev,
        ACCOUNT_CASH_DRAWER,
        ACCOUNT_CASH_VAULT,
        i64::try_from(amt)?,
    );
    let payload = encode_shift_open(&ShiftOpenSpec {
        actor_id: w.actor,
        shift_id: shift,
        location_id: loc,
        opening_cash_minor: amt,
        entries: rows.clone(),
    })
    .map_err(dbg)?;
    Ok(required(payload, rows))
}

fn ev_payout(w: &World, ev: u8, shift: Bytes16) -> Built {
    let rows = two_rows(
        w.no,
        ev,
        ACCOUNT_OPERATING_EXPENSE,
        ACCOUNT_CASH_DRAWER,
        20_000,
    );
    let payload = encode_cash_payout(&CashPayoutSpec {
        actor_id: w.actor,
        shift_id: shift,
        location_id: w.loc_a,
        expense_category: "PLASTIK".into(),
        amount_minor: 20_000,
        note: "kresek".into(),
        step_up: step(StepUpReasonCode::CashPayout, 20_000),
        entries: rows.clone(),
    })
    .map_err(dbg)?;
    Ok(required(payload, rows))
}

fn ev_close(w: &World, ev: u8, shift: Bytes16) -> Built {
    let no = w.no;
    let rows = vec![
        jrow(no, ev, 1, ACCOUNT_CASH_VAULT, JournalSide::Debit, 75_000),
        jrow(no, ev, 2, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 75_000),
        jrow(
            no,
            ev,
            3,
            ACCOUNT_CASH_OVER_SHORT,
            JournalSide::Debit,
            5_000,
        ),
        jrow(no, ev, 4, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 5_000),
    ];
    let payload = encode_shift_close(&ShiftCloseSpec {
        actor_id: w.actor,
        shift_id: shift,
        location_id: w.loc_a,
        expected_cash_minor: 80_000,
        counted_cash_minor: 75_000,
        variance_direction: VarianceDirection::Short,
        variance_minor: 5_000,
        step_up: step(StepUpReasonCode::ShiftVariance, 5_000),
        entries: rows.clone(),
    })
    .map_err(dbg)?;
    Ok(required(payload, rows))
}

fn ev_equity(w: &World, ev: u8) -> Built {
    let rows = two_rows(w.no, ev, ACCOUNT_CASH_VAULT, ACCOUNT_OWNER_EQUITY, 500_000);
    let payload = encode_equity_movement(&EquityMovementSpec {
        actor_id: w.actor,
        movement_id: id_n(MOVEMENT_TAG, 1),
        location_id: w.loc_a,
        direction: EquityDirection::Inject,
        account_code: TreasuryAccount::CashVault,
        amount_minor: 500_000,
        external_ref: String::new(),
        note: "modal".into(),
        step_up: step(StepUpReasonCode::EquityMovement, 500_000),
        entries: rows.clone(),
    })
    .map_err(dbg)?;
    Ok(required(payload, rows))
}

fn ev_transfer(w: &World, ev: u8) -> Built {
    let rows = two_rows(w.no, ev, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_VAULT, 200_000);
    let payload = encode_treasury_transfer(&TreasuryTransferSpec {
        actor_id: w.actor,
        transfer_id: id_n(TRANSFER_TAG, 1),
        location_id: w.loc_a,
        from_account: TreasuryAccount::CashVault,
        to_account: TreasuryAccount::BankTransfer,
        amount_minor: 200_000,
        external_ref: "BCA-01".into(),
        step_up: step(StepUpReasonCode::TreasuryTransfer, 200_000),
        entries: rows.clone(),
    })
    .map_err(dbg)?;
    Ok(required(payload, rows))
}

fn ev_expense(w: &World, ev: u8) -> Built {
    let rows = two_rows(
        w.no,
        ev,
        ACCOUNT_OPERATING_EXPENSE,
        ACCOUNT_BANK_TRANSFER,
        50_000,
    );
    let payload = encode_treasury_expense(&TreasuryExpenseSpec {
        actor_id: w.actor,
        expense_id: id_n(EXPENSE_TAG, 1),
        location_id: w.loc_a,
        source_account: TreasuryAccount::BankTransfer,
        expense_category: "LISTRIK".into(),
        amount_minor: 50_000,
        external_ref: "PLN-1".into(),
        note: "token".into(),
        step_up: step(StepUpReasonCode::TreasuryExpense, 50_000),
        entries: rows.clone(),
    })
    .map_err(dbg)?;
    Ok(required(payload, rows))
}

fn ev_daily_close(w: &World, shift: Bytes16) -> Built {
    let payload = encode_daily_close(&DailyCloseSpec {
        actor_id: w.actor,
        location_id: w.loc_a,
        business_date_utc: BUSINESS_DATE.into(),
        closed_shift_ids: vec![shift],
        total_net_sales_minor: 1_250_000,
        step_up: step(StepUpReasonCode::DailyClose, 1_250_000),
    })
    .map_err(dbg)?;
    Ok(Prepared {
        payload,
        policy: "FORBIDDEN",
        rows: Vec::new(),
    })
}

/// Seeds one closed shift (loc A, with payout, equity, transfer, expense, daily close) and one
/// open shift at loc B whose opening drives that location's vault balance below zero.
fn seed_world(su: &mut Client, tn: &mut Tenant, proj: &mut Client) -> TestResult {
    let w = world(tn);
    let (s1, s3) = (id_n(SHIFT_TAG, 1), id_n(SHIFT_TAG, 3));
    let events = [
        ev_open(&w, 1, s1, w.loc_a, 100_000)?,
        ev_payout(&w, 2, s1)?,
        ev_close(&w, 3, s1)?,
        ev_equity(&w, 4)?,
        ev_transfer(&w, 5)?,
        ev_expense(&w, 6)?,
        ev_daily_close(&w, s1)?,
        ev_open(&w, 8, s3, w.loc_b, 10_000)?,
    ];
    for (idx, prepared) in events.iter().enumerate() {
        let ev = u8::try_from(idx + 1)?;
        append_event(su, tn, ev, i64::from(ev) * 100, prepared)?;
        project(proj, tn)?;
    }
    Ok(())
}

// --- seal / load helpers ---

fn seal_at(step_no: i64) -> i64 {
    BASE_US + QUARANTINE_TTL_MICROS + 10_000_000 + step_no * DAY_US
}

fn seal_v5(
    proj: &mut Client,
    tn: &Tenant,
    step_no: i64,
) -> Result<SealedEpochCheckpointV5, Box<dyn std::error::Error>> {
    Ok(
        seal_projection_epoch_checkpoint_v5(proj, &tn.session, &tn.id, seal_at(step_no), DAY_US)?
            .ok_or("checkpoint V5 seharusnya tersegel")?,
    )
}

fn load_v5(
    proj: &mut Client,
    tn: &Tenant,
) -> Result<Option<SealedEpochCheckpointV5>, ProjectorError> {
    load_latest_epoch_checkpoint_v5(proj, &tn.session, &tn.id)
}

fn keys_of(cp: &SealedEpochCheckpointV5, table: &str) -> Vec<Vec<u8>> {
    let rows = cp.rows.iter().filter(|r| r.table_name == table);
    rows.map(|r| r.key.clone()).collect()
}

fn is_integrity_error<T>(result: &Result<T, ProjectorError>) -> bool {
    matches!(
        result,
        Err(ProjectorError::CheckpointIntegrityViolation { .. })
    )
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_v5_keys(cp: &SealedEpochCheckpointV5) {
    let shifts = vec![id_n(SHIFT_TAG, 1).to_vec(), id_n(SHIFT_TAG, 3).to_vec()];
    assert_eq!(keys_of(cp, V5_TABLE_CASHIER_SHIFTS), shifts);
    let mut close_key = id_n(LOC_TAG, 1).to_vec();
    close_key.extend_from_slice(BUSINESS_DATE.as_bytes());
    assert_eq!(keys_of(cp, V5_TABLE_DAILY_CLOSES), vec![close_key]);
    let moves = keys_of(cp, V5_TABLE_TREASURY_MOVEMENTS);
    for ev in [2u8, 4, 5, 6] {
        assert!(
            moves.contains(&id_n(EVENT_TAG, ev).to_vec()),
            "treasury_movements harus memuat event {ev}"
        );
    }
    assert!(!keys_of(cp, V5_TABLE_TREASURY_BALANCES).is_empty());
}

fn vault_balance(
    su: &mut Client,
    tn: &Tenant,
    loc: Bytes16,
) -> Result<(i64, bool, Bytes16), Box<dyn std::error::Error>> {
    let (tb, lb): (&[u8], &[u8]) = (&tn.id, &loc);
    let row = su.query_one(
        "SELECT balance_minor, needs_review, uuid_send(last_event_id) \
         FROM atago.treasury_account_balances \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND location_id = encode($2::bytea, 'hex')::uuid AND account_code = 'CASH_VAULT'",
        &[&tb, &lb],
    )?;
    let last: Vec<u8> = row.get(2);
    let last = Bytes16::try_from(last).map_err(|_| "last_event_id bukan 16 byte")?;
    Ok((row.get(0), row.get(1), last))
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn f2_v5_seal_and_load_roundtrip_binds_all_four_tables() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(1)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let cp = seal_v5(&mut proj, &tn, 0)?;
    assert_v5_keys(&cp);
    assert_eq!(load_v5(&mut proj, &tn)?, Some(cp));
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn f2_open_shift_omits_null_columns_and_negative_balance_is_sealed() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(2)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let cp = seal_v5(&mut proj, &tn, 0)?;
    let shift_row = |n: u8| {
        let key = id_n(SHIFT_TAG, n).to_vec();
        cp.rows
            .iter()
            .find(|r| r.table_name == V5_TABLE_CASHIER_SHIFTS && r.key == key)
            .ok_or("baris shift tidak ada di checkpoint")
    };
    let open = shift_row(3)?;
    let closed = shift_row(1)?;
    assert!(!contains_bytes(&open.canonical_row, b"counted_cash_minor"));
    assert!(!contains_bytes(&open.canonical_row, b"closed_event_id"));
    assert!(contains_bytes(&closed.canonical_row, b"counted_cash_minor"));
    let loc_b = id_n(LOC_TAG, 2);
    let (balance, needs_review, last_event) = vault_balance(&mut su, &tn, loc_b)?;
    assert_eq!(
        balance, -10_000,
        "brankas loc B harus minus sesuai modal shift"
    );
    let expected = treasury_balance_master_row(&TreasuryBalanceRow {
        location_id: loc_b,
        account_code: "CASH_VAULT",
        balance_minor: balance,
        needs_review,
        last_event_id: last_event,
    })
    .map_err(dbg)?;
    assert!(
        cp.rows.contains(&expected),
        "saldo minus harus tersegel apa adanya"
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn f2_header_carries_v4_and_v5_hashes_that_match_an_independent_recompute() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(3)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let cp = seal_v5(&mut proj, &tn, 0)?;
    let epoch = i64::try_from(cp.v4.v3.v2.base.epoch_seq)?;
    let tb: &[u8] = &tn.id;
    let row = su.query_one(
        "SELECT snapshot_hash_v4, snapshot_hash_v5 FROM atago.projection_epoch_checkpoints \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND epoch_seq = $2",
        &[&tb, &epoch],
    )?;
    let (h4, h5): (Option<Vec<u8>>, Option<Vec<u8>>) = (row.get(0), row.get(1));
    assert_eq!(
        h4.as_deref(),
        Some(cp.v4.snapshot_hash_v4.as_bytes().as_slice())
    );
    assert_eq!(
        h5.as_deref(),
        Some(cp.snapshot_hash_v5.as_bytes().as_slice())
    );
    let recomputed = compute_checkpoint_snapshot_hash_v5(
        &cp.v4.snapshot_hash_v4,
        &EpochCheckpointV5State { rows: &cp.rows },
    )
    .map_err(dbg)?;
    assert_eq!(recomputed, cp.snapshot_hash_v5);
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn f2_older_sealers_are_rejected_once_a_v5_checkpoint_exists() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(4)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let first = seal_v5(&mut proj, &tn, 0)?;
    let later = seal_at(1);
    let v4_try = seal_projection_epoch_checkpoint_v4(&mut proj, &tn.session, &tn.id, later, DAY_US);
    assert!(
        is_integrity_error(&v4_try),
        "seal V4 harus ditolak setelah V5"
    );
    let v3_try = seal_projection_epoch_checkpoint_v3(&mut proj, &tn.session, &tn.id, later, DAY_US);
    assert!(
        is_integrity_error(&v3_try),
        "seal V3 harus ditolak setelah V5"
    );
    let v2_try = seal_projection_epoch_checkpoint_v2(&mut proj, &tn.session, &tn.id, later, DAY_US);
    assert!(
        is_integrity_error(&v2_try),
        "seal V2 harus ditolak setelah V5"
    );
    let next = seal_v5(&mut proj, &tn, 1)?;
    assert_eq!(
        next.v4.v3.v2.base.epoch_seq,
        first.v4.v3.v2.base.epoch_seq + 1
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn f2_same_shift_id_in_two_tenants_never_leaks_across_checkpoints() -> TestResult {
    let (mut su, mut tn1, mut proj) = setup(5)?;
    seed_world(&mut su, &mut tn1, &mut proj)?;
    let mut tn2 = seed_tenant(&mut su, 6)?;
    let w2 = world(&tn2);
    let only_open = ev_open(&w2, 1, id_n(SHIFT_TAG, 1), w2.loc_a, 50_000)?;
    append_event(&mut su, &mut tn2, 1, 100, &only_open)?;
    project(&mut proj, &tn2)?;
    let cp1 = seal_v5(&mut proj, &tn1, 0)?;
    let cp2 = seal_v5(&mut proj, &tn2, 0)?;
    assert_eq!(keys_of(&cp1, V5_TABLE_CASHIER_SHIFTS).len(), 2);
    assert_eq!(keys_of(&cp2, V5_TABLE_CASHIER_SHIFTS).len(), 1);
    assert!(keys_of(&cp2, V5_TABLE_DAILY_CLOSES).is_empty());
    assert_eq!(load_v5(&mut proj, &tn1)?, Some(cp1));
    assert_eq!(load_v5(&mut proj, &tn2)?, Some(cp2));
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn f2_v5_row_table_is_append_only() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(7)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    seal_v5(&mut proj, &tn, 0)?;
    let update = su.execute(
        "UPDATE atago.projection_epoch_checkpoint_v5_rows SET canonical_row = '\\x01'::bytea",
        &[],
    );
    assert!(update.is_err(), "UPDATE pada tabel V5 harus ditolak");
    let delete = su.execute("DELETE FROM atago.projection_epoch_checkpoint_v5_rows", &[]);
    assert!(delete.is_err(), "DELETE pada tabel V5 harus ditolak");
    Ok(())
}

/// `SPEC-12B1B-014`: an event sits in the ledger but is not projected yet. The sealed
/// `last_server_seq` must describe the projected state, not the ledger head.
#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn f2_sealed_last_server_seq_follows_projected_state_when_projector_lags() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(9)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let before = seal_v5(&mut proj, &tn, 0)?;
    let w = world(&tn);
    let s4 = id_n(SHIFT_TAG, 4).to_vec();
    let lagging_event = ev_open(&w, 9, id_n(SHIFT_TAG, 4), w.loc_a, 5_000)?;
    append_event(&mut su, &mut tn, 9, 900, &lagging_event)?;
    let lagging = seal_v5(&mut proj, &tn, 1)?;
    assert!(
        !keys_of(&lagging, V5_TABLE_CASHIER_SHIFTS).contains(&s4),
        "event yang belum diproyeksikan tidak boleh muncul di potret"
    );
    assert_eq!(
        lagging.v4.v3.v2.base.last_server_seq, before.v4.v3.v2.base.last_server_seq,
        "last_server_seq tersegel harus mengikuti state yang diproyeksikan, bukan ujung buku besar"
    );
    project(&mut proj, &tn)?;
    let caught_up = seal_v5(&mut proj, &tn, 2)?;
    assert!(keys_of(&caught_up, V5_TABLE_CASHIER_SHIFTS).contains(&s4));
    assert!(
        caught_up.v4.v3.v2.base.last_server_seq > before.v4.v3.v2.base.last_server_seq,
        "setelah diproyeksikan, last_server_seq harus maju"
    );
    Ok(())
}

/// The V3 and V4 sealers share the V5 ceiling: their table snapshots must not claim more than
/// the projected position either (`SPEC-12B1B-014`).
#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn f2_v3_and_v4_sealers_clamp_to_the_projected_position_when_projector_lags() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(10)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let first =
        seal_projection_epoch_checkpoint_v3(&mut proj, &tn.session, &tn.id, seal_at(0), DAY_US)?
            .ok_or("checkpoint V3 seharusnya tersegel")?;
    let projected_seq = first.v2.base.last_server_seq;
    let w = world(&tn);
    let lagging_event = ev_open(&w, 9, id_n(SHIFT_TAG, 4), w.loc_a, 5_000)?;
    append_event(&mut su, &mut tn, 9, 900, &lagging_event)?;
    let lagging =
        seal_projection_epoch_checkpoint_v4(&mut proj, &tn.session, &tn.id, seal_at(1), DAY_US)?
            .ok_or("checkpoint V4 seharusnya tersegel")?;
    assert_eq!(
        lagging.v3.v2.base.last_server_seq, projected_seq,
        "seal V4 tidak boleh melampaui posisi yang sudah diproyeksikan"
    );
    project(&mut proj, &tn)?;
    let caught_up =
        seal_projection_epoch_checkpoint_v4(&mut proj, &tn.session, &tn.id, seal_at(2), DAY_US)?
            .ok_or("checkpoint V4 seharusnya tersegel")?;
    assert!(
        caught_up.v3.v2.base.last_server_seq > projected_seq,
        "setelah diproyeksikan, last_server_seq harus maju"
    );
    Ok(())
}

/// Verification must reject any change to the V5 rows, the V5 hash, or the wrapped V4 layer.
/// The untouched checkpoint is the positive control, so the rejections are not vacuous.
#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn f2_tampered_v5_checkpoints_fail_verification() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(11)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let first = seal_v5(&mut proj, &tn, 0)?;
    let second = seal_v5(&mut proj, &tn, 1)?;
    assert!(
        verify_checkpoint_v5_snapshot(&first).is_ok(),
        "checkpoint utuh harus lolos verifikasi"
    );

    let mut flipped = first.clone();
    flipped
        .rows
        .iter_mut()
        .next()
        .ok_or("checkpoint seharusnya punya baris V5")?
        .canonical_row
        .push(0);
    assert!(is_integrity_error(&verify_checkpoint_v5_snapshot(&flipped)));

    let mut dropped = first.clone();
    dropped
        .rows
        .pop()
        .ok_or("checkpoint seharusnya punya baris V5")?;
    assert!(is_integrity_error(&verify_checkpoint_v5_snapshot(&dropped)));

    let mut wrong_v5 = first.clone();
    wrong_v5.snapshot_hash_v5 = second.snapshot_hash_v5;
    assert!(is_integrity_error(&verify_checkpoint_v5_snapshot(
        &wrong_v5
    )));

    let mut wrong_v4 = first;
    wrong_v4.v4.snapshot_hash_v4 = second.v4.snapshot_hash_v4;
    assert!(is_integrity_error(&verify_checkpoint_v5_snapshot(
        &wrong_v4
    )));
    Ok(())
}
