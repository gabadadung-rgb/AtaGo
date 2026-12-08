//! PostgreSQL E2E tests for Fase 12B-2 shift, payout, treasury, equity, and daily close.

use atago_core::cash_payout::{encode_cash_payout, CashPayoutSpec};
use atago_core::constants::UUID_LEN;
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
use atago_projector::shift_treasury_writer::is_shift_treasury_event_type;
use atago_projector::worker::run_projection_batch;
use postgres::{Client, NoTls};

type Bytes16 = [u8; UUID_LEN];
type TestResult = Result<(), Box<dyn std::error::Error>>;
const LOC_A: u8 = 0x41;
const SHIFT_1: u8 = 0x51;

struct Tenant {
    id: Bytes16,
    actor: Bytes16,
    device: Bytes16,
    session: Bytes16,
    prev_hash: [u8; 32],
}

fn id_n(tag: u8, n: u8) -> Bytes16 {
    let mut b = [0u8; UUID_LEN];
    b[0] = tag;
    b[15] = n;
    b
}
fn db_url() -> Result<String, Box<dyn std::error::Error>> {
    Ok(std::env::var("ATAGO_TEST_DATABASE_URL")?)
}
fn connect_su() -> Result<Client, Box<dyn std::error::Error>> {
    Ok(Client::connect(&db_url()?, NoTls)?)
}
fn connect_as(role: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let mut c = connect_su()?;
    c.batch_execute(&format!("SET ROLE {role}"))?;
    Ok(c)
}

fn seed_tenant(su: &mut Client, no: u8) -> Result<Tenant, Box<dyn std::error::Error>> {
    let (id, actor, device, session) = (
        id_n(0xA0, no),
        id_n(0xB0, no),
        id_n(0xC0, no),
        id_n(0xD0, no),
    );
    let (tb, ab, db, sb) = (&id[..], &actor[..], &device[..], &session[..]);
    let pk = vec![0x11u8; 32];
    su.execute("INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2) ON CONFLICT DO NOTHING", &[&tb, &format!("Toko {no}")])?;
    su.execute("INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ('seal-proj-test', $1, true) ON CONFLICT DO NOTHING", &[&pk])?;
    su.execute("INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days') ON CONFLICT DO NOTHING", &[&tb, &db, &pk])?;
    su.execute("INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') ON CONFLICT DO NOTHING", &[&tb, &ab, &pk])?;
    su.execute("INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour') ON CONFLICT DO NOTHING", &[&sb, &tb, &db, &ab])?;
    Ok(Tenant {
        id,
        actor,
        device,
        session,
        prev_hash: [0u8; 32],
    })
}

fn jrow(no: u8, ev: u8, k: u8, acc: &str, side: JournalSide, amt: i64) -> JournalRow {
    JournalRow {
        entry_id: [no, ev, k, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        account_code: acc.to_owned(),
        side,
        amount_minor: amt,
    }
}

fn append_ev(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    _ev_type: &str,
    payload: &[u8],
    policy: &str,
    rows: &[JournalRow],
) -> Result<Bytes16, Box<dyn std::error::Error>> {
    let ev_id = id_n(0xF0, ev);
    let mut next_hash = [0u8; 32];
    next_hash[0] = ev;
    next_hash[1] = tn.id[15];
    let (tb, db, eb, ph, eh) = (
        &tn.id[..],
        &tn.device[..],
        &ev_id[..],
        &tn.prev_hash[..],
        &next_hash[..],
    );
    let occurred = i64::from(ev) * 100;
    let zero_sig = vec![0u8; 64];
    let sql = format!(
        "INSERT INTO atago.append_only_ledger (tenant_id, event_id, device_id, prev_event_hash, event_hash, occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, NULL, 'seal-proj-test', $8, '{policy}')"
    );
    let mut tx = su.transaction()?;
    tx.execute(
        sql.as_str(),
        &[&tb, &eb, &db, &ph, &eh, &occurred, &payload, &zero_sig],
    )?;
    for (idx, r) in rows.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        tx.execute(
            "INSERT INTO atago.ledger_entries (tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7)",
            &[&tb, &eb, &&r.entry_id[..], &line_no, &r.account_code, &r.side.label(), &r.amount_minor],
        )?;
    }
    tx.commit()?;
    tn.prev_hash = next_hash;
    Ok(ev_id)
}

fn step(reason: StepUpReasonCode, obs: u64) -> StepUpEvidence {
    StepUpEvidence {
        reason_code: reason,
        threshold_value: 0,
        observed_value: obs,
    }
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn e2e_shift_payout_treasury_equity_and_daily_close() -> TestResult {
    assert!(is_shift_treasury_event_type("shift_open"));
    let (mut su, mut proj) = (connect_su()?, connect_as("atago_projector")?);
    let mut tn = seed_tenant(&mut su, 1)?;
    let (loc, shift, actor) = (
        LocationId::from_bytes(id_n(LOC_A, 1)),
        id_n(SHIFT_1, 1),
        ActorId::from_bytes(tn.actor),
    );

    let open_r = vec![
        jrow(1, 1, 1, ACCOUNT_CASH_DRAWER, JournalSide::Debit, 100_000),
        jrow(1, 1, 2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 100_000),
    ];
    let open_p = encode_shift_open(&ShiftOpenSpec {
        actor_id: actor,
        shift_id: shift,
        location_id: loc,
        opening_cash_minor: 100_000,
        entries: open_r.clone(),
    })?;
    append_ev(
        &mut su,
        &mut tn,
        1,
        "shift_open",
        &open_p,
        "REQUIRED",
        &open_r,
    )?;

    let pay_r = vec![
        jrow(
            1,
            2,
            1,
            ACCOUNT_OPERATING_EXPENSE,
            JournalSide::Debit,
            20_000,
        ),
        jrow(1, 2, 2, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 20_000),
    ];
    let pay_p = encode_cash_payout(&CashPayoutSpec {
        actor_id: actor,
        shift_id: shift,
        location_id: loc,
        expense_category: "PLASTIK".into(),
        amount_minor: 20_000,
        note: "kresek".into(),
        step_up: step(StepUpReasonCode::CashPayout, 20_000),
        entries: pay_r.clone(),
    })?;
    append_ev(
        &mut su,
        &mut tn,
        2,
        "cash_payout",
        &pay_p,
        "REQUIRED",
        &pay_r,
    )?;

    let close_r = vec![
        jrow(1, 3, 1, ACCOUNT_CASH_VAULT, JournalSide::Debit, 75_000),
        jrow(1, 3, 2, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 75_000),
        jrow(1, 3, 3, ACCOUNT_CASH_OVER_SHORT, JournalSide::Debit, 5_000),
        jrow(1, 3, 4, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 5_000),
    ];
    let close_p = encode_shift_close(&ShiftCloseSpec {
        actor_id: actor,
        shift_id: shift,
        location_id: loc,
        expected_cash_minor: 80_000,
        counted_cash_minor: 75_000,
        variance_direction: VarianceDirection::Short,
        variance_minor: 5_000,
        step_up: step(StepUpReasonCode::ShiftVariance, 5_000),
        entries: close_r.clone(),
    })?;
    append_ev(
        &mut su,
        &mut tn,
        3,
        "shift_close",
        &close_p,
        "REQUIRED",
        &close_r,
    )?;

    let eq_r = vec![
        jrow(1, 4, 1, ACCOUNT_CASH_VAULT, JournalSide::Debit, 500_000),
        jrow(1, 4, 2, ACCOUNT_OWNER_EQUITY, JournalSide::Credit, 500_000),
    ];
    let eq_p = encode_equity_movement(&EquityMovementSpec {
        actor_id: actor,
        movement_id: id_n(0x61, 1),
        location_id: loc,
        direction: EquityDirection::Inject,
        account_code: TreasuryAccount::CashVault,
        amount_minor: 500_000,
        external_ref: "".into(),
        note: "modal".into(),
        step_up: step(StepUpReasonCode::EquityMovement, 500_000),
        entries: eq_r.clone(),
    })?;
    append_ev(
        &mut su,
        &mut tn,
        4,
        "equity_movement",
        &eq_p,
        "REQUIRED",
        &eq_r,
    )?;

    let tr_r = vec![
        jrow(1, 5, 1, ACCOUNT_BANK_TRANSFER, JournalSide::Debit, 200_000),
        jrow(1, 5, 2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 200_000),
    ];
    let tr_p = encode_treasury_transfer(&TreasuryTransferSpec {
        actor_id: actor,
        transfer_id: id_n(0x62, 1),
        location_id: loc,
        from_account: TreasuryAccount::CashVault,
        to_account: TreasuryAccount::BankTransfer,
        amount_minor: 200_000,
        external_ref: "BCA-01".into(),
        step_up: step(StepUpReasonCode::TreasuryTransfer, 200_000),
        entries: tr_r.clone(),
    })?;
    append_ev(
        &mut su,
        &mut tn,
        5,
        "treasury_transfer",
        &tr_p,
        "REQUIRED",
        &tr_r,
    )?;

    let exp_r = vec![
        jrow(
            1,
            6,
            1,
            ACCOUNT_OPERATING_EXPENSE,
            JournalSide::Debit,
            50_000,
        ),
        jrow(1, 6, 2, ACCOUNT_BANK_TRANSFER, JournalSide::Credit, 50_000),
    ];
    let exp_p = encode_treasury_expense(&TreasuryExpenseSpec {
        actor_id: actor,
        expense_id: id_n(0x63, 1),
        location_id: loc,
        source_account: TreasuryAccount::BankTransfer,
        expense_category: "LISTRIK".into(),
        amount_minor: 50_000,
        external_ref: "PLN-1".into(),
        note: "token".into(),
        step_up: step(StepUpReasonCode::TreasuryExpense, 50_000),
        entries: exp_r.clone(),
    })?;
    append_ev(
        &mut su,
        &mut tn,
        6,
        "treasury_expense",
        &exp_p,
        "REQUIRED",
        &exp_r,
    )?;

    let dc_p = encode_daily_close(&DailyCloseSpec {
        actor_id: actor,
        location_id: loc,
        business_date_utc: "2026-12-08".into(),
        closed_shift_ids: vec![shift],
        total_net_sales_minor: 1_250_000,
        step_up: step(StepUpReasonCode::DailyClose, 1_250_000),
    })?;
    append_ev(&mut su, &mut tn, 7, "daily_close", &dc_p, "FORBIDDEN", &[])?;
    for step_no in 1..=7 {
        let rep = run_projection_batch(&mut proj, &tn.session, &tn.id, 1)
            .map_err(|e| format!("step {step_no}: {e}"))?;
        assert_eq!(rep.events_scanned, 1, "step {step_no}");
    }

    let sr = su.query_one("SELECT status, opening_cash_minor, counted_cash_minor, total_payout_minor, needs_review FROM atago.cashier_shifts WHERE tenant_id = encode($1::bytea, 'hex')::uuid", &[&&tn.id[..]])?;
    assert_eq!(
        (
            sr.get::<_, String>(0),
            sr.get::<_, Option<i64>>(1),
            sr.get::<_, Option<i64>>(2),
            sr.get::<_, i64>(3),
            sr.get::<_, bool>(4)
        ),
        ("CLOSED".into(), Some(100_000), Some(75_000), 20_000, false)
    );
    let vb: i64 = su.query_one("SELECT balance_minor FROM atago.treasury_account_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND account_code = 'CASH_VAULT'", &[&&tn.id[..]])?.get(0);
    let bb: i64 = su.query_one("SELECT balance_minor FROM atago.treasury_account_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND account_code = 'BANK_TRANSFER'", &[&&tn.id[..]])?.get(0);
    let dr: bool = su.query_one("SELECT needs_review FROM atago.daily_closes WHERE tenant_id = encode($1::bytea, 'hex')::uuid", &[&&tn.id[..]])?.get(0);
    assert_eq!((vb, bb, dr), (275_000, 150_000, false));
    Ok(())
}
