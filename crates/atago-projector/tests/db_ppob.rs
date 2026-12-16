//! End-to-end PostgreSQL 18 tests for PPOB Non-Custodial projection (Fase 12B-4 delta-1;
//! migration `0052`; RFC 12B-4 §5.3-§5.4, §6.2, §7.3; Q3).
//! Executed via `scripts/test_db_projector.sh`.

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
use atago_core::constants::QUARANTINE_TTL_MICROS;
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::pos_m1::POS_M1_SCHEMA_VERSION;
use atago_core::ppob_common::{
    compute_ppob_sn_hash, compute_ppob_target_hash, PpobPaymentMethod, PpobProductKind,
    PpobRefundMethod, ACCOUNT_PPOB_BILLER_COST, ACCOUNT_PPOB_DEPOSIT_BALANCE, ACCOUNT_PPOB_SALES,
};
use atago_core::ppob_deposit_topup::{
    encode_ppob_deposit_topup, parse_and_validate_ppob_deposit_topup_with_journal, PpobDepositTopup,
};
use atago_core::ppob_refund::{
    encode_ppob_refund, parse_and_validate_ppob_refund_with_journal, PpobRefund,
};
use atago_core::ppob_sale::{
    encode_ppob_sale, parse_and_validate_ppob_sale_with_journal, PpobSale,
};
use atago_core::ppob_settled::{
    encode_ppob_settled, parse_and_validate_ppob_settled_with_journal, PpobSettled,
};
use atago_core::shift_cash_common::TreasuryAccount;
use atago_projector::checkpoint_v6_seal::{
    load_latest_epoch_checkpoint_v6, seal_projection_epoch_checkpoint_v6,
};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];
type EncodedEvent = Result<(Vec<u8>, Vec<JournalRow>), Box<dyn std::error::Error>>;
const BASE_US: i64 = 1_798_600_000_000_000;

fn id(scope: u8, tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x4d, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, scope, 0x00, tag, n,
    ]
}
fn ev_id(no: u8, ev: u8) -> Bytes16 {
    id(no, 0xe2, ev)
}
fn en_id(no: u8, ev: u8, k: u8) -> Bytes16 {
    let mut out = id(no, 0x9a, k);
    out[13] = ev;
    out
}
fn loc_id() -> Bytes16 {
    id(0, 0x71, 1)
}

struct Tenant {
    no: u8,
    id: Bytes16,
    device: Bytes16,
    actor: Bytes16,
    session: Bytes16,
    counter: u8,
    last_hash: [u8; 32],
}

fn connect_su() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")
        .map_err(|_| "ATAGO_TEST_DATABASE_URL tidak disetel; jalankan test_db_projector.sh")?;
    Ok(url.parse::<Config>()?.connect(NoTls)?)
}

fn setup(no: u8) -> Result<(Client, Tenant, Client), Box<dyn std::error::Error>> {
    let mut su = connect_su()?;
    let tn = Tenant {
        no,
        id: id(no, 0x35, 1),
        device: id(no, 0xd5, 1),
        actor: id(no, 0xa5, 1),
        session: id(no, 0x55, 1),
        counter: 0,
        last_hash: [0u8; 32],
    };
    let (tb, db, ab, sb): (&[u8], &[u8], &[u8], &[u8]) =
        (&tn.id, &tn.device, &tn.actor, &tn.session);
    let pub32 = vec![0x22u8; 32];
    let name = format!("Warung PPOB {}", tn.no);
    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2)",
        &[&tb, &name],
    )?;
    su.execute("INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ('seal-proj-test', $1, true) ON CONFLICT DO NOTHING", &[&pub32])?;
    su.execute("INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days')", &[&tb, &db, &pub32])?;
    su.execute("INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE')", &[&tb, &ab, &pub32])?;
    su.execute("INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour')", &[&sb, &tb, &db, &ab])?;
    let mut proj = connect_su()?;
    proj.batch_execute("SET ROLE atago_projector;")?;
    Ok((su, tn, proj))
}

fn append_event(
    su: &mut Client,
    tn: &mut Tenant,
    ev_no: u8,
    payload: &[u8],
    rows: &[JournalRow],
    rev_of: Option<Bytes16>,
) -> TestResult {
    tn.counter = tn.counter.saturating_add(1);
    let (no, cnt) = (tn.no, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| match i {
        0 => 0x4d,
        1 => no,
        _ => cnt,
    });
    let prev = tn.last_hash;
    tn.last_hash = next;
    let event = ev_id(no, ev_no);
    let occurred = BASE_US + i64::from(ev_no) * 100;
    let [tb, db, eb, pb, nb]: [&[u8]; 5] = [&tn.id, &tn.device, &event, &prev, &next];
    let rev: Option<&[u8]> = rev_of.as_ref().map(|r| r.as_slice());
    let zero_sig = vec![0u8; 64];
    let mut tx = su.transaction()?;
    tx.execute("INSERT INTO atago.append_only_ledger (tenant_id, event_id, device_id, prev_event_hash, event_hash, occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, encode($9::bytea, 'hex')::uuid, 'seal-proj-test', $8, 'REQUIRED')", &[&tb, &eb, &db, &pb, &nb, &occurred, &payload, &zero_sig, &rev])?;
    for (idx, row) in rows.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        let (entry_b, side): (&[u8], &str) = (&row.entry_id, row.side.label());
        tx.execute("INSERT INTO atago.ledger_entries (tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7)", &[&tb, &eb, &entry_b, &line_no, &row.account_code, &side, &row.amount_minor])?;
    }
    tx.commit()?;
    Ok(())
}

fn make_sale(
    tn: &Tenant,
    ev: u8,
    intent: Bytes16,
    method: PpobPaymentMethod,
    ext_ref: &str,
    sell: u64,
) -> EncodedEvent {
    let spec = PpobSale {
        location_id: loc_id(),
        intent_id: intent,
        product_code: "PLN_TOKEN_50K".to_owned(),
        product_kind: PpobProductKind::Prepaid,
        target_hash: compute_ppob_target_hash(&tn.id, "PLN_TOKEN_50K", "531234567890")?,
        payment_method: method,
        payment_external_ref: ext_ref.to_owned(),
        sell_price_minor: sell,
        customer_admin_minor: 2_500,
    };
    let bytes = encode_ppob_sale(tn.actor, &spec, en_id(tn.no, ev, 1), en_id(tn.no, ev, 2))?;
    let (_, rows) = parse_and_validate_ppob_sale_with_journal(&bytes)?;
    Ok((bytes, rows))
}

fn make_settled(tn: &Tenant, ev: u8, sale_ev: Bytes16, intent: Bytes16) -> EncodedEvent {
    let spec = PpobSettled {
        location_id: loc_id(),
        sale_event_id: sale_ev,
        intent_id: intent,
        product_code: "PLN_TOKEN_50K".to_owned(),
        biller_ref: "BLR-001".to_owned(),
        biller_cost_minor: 50_150,
        sn_hash: compute_ppob_sn_hash(&tn.id, &intent, "1111-2222-3333-4444")?,
    };
    let bytes = encode_ppob_settled(tn.actor, &spec, en_id(tn.no, ev, 1), en_id(tn.no, ev, 2))?;
    let (_, rows) = parse_and_validate_ppob_settled_with_journal(&bytes)?;
    Ok((bytes, rows))
}

fn make_refund(
    tn: &Tenant,
    ev: u8,
    sale_ev: Bytes16,
    intent: Bytes16,
    method: PpobRefundMethod,
    minor: u64,
) -> EncodedEvent {
    let spec = PpobRefund {
        location_id: loc_id(),
        sale_event_id: sale_ev,
        intent_id: intent,
        refund_method: method,
        refund_minor: minor,
        note: "Biller gagal, pengembalian dana ke pelanggan".to_owned(),
    };
    let bytes = encode_ppob_refund(tn.actor, &spec, en_id(tn.no, ev, 1), en_id(tn.no, ev, 2))?;
    let (_, rows) = parse_and_validate_ppob_refund_with_journal(&bytes)?;
    Ok((bytes, rows))
}

fn make_reversal(
    event_type: &str,
    actor: &Bytes16,
    parent: &Bytes16,
    rows: &[JournalRow],
) -> EncodedEvent {
    let flipped: Vec<JournalRow> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| JournalRow {
            entry_id: en_id(99, u8::try_from(i + 1).unwrap_or(1), 0xf0),
            account_code: r.account_code.clone(),
            side: match r.side {
                JournalSide::Debit => JournalSide::Credit,
                JournalSide::Credit => JournalSide::Debit,
            },
            amount_minor: r.amount_minor,
        })
        .collect();
    let encoded_rows: Vec<Vec<(&str, CborValue<'_>)>> = flipped
        .iter()
        .map(|r| {
            vec![
                ("account_code", CborValue::Text(&r.account_code)),
                (
                    "amount_minor",
                    CborValue::Uint(u64::try_from(r.amount_minor).unwrap_or(1)),
                ),
                ("direction", CborValue::Text(r.side.label())),
                ("entry_id", CborValue::Bytes(&r.entry_id)),
            ]
        })
        .collect();
    let payload = encode(&CborValue::Map(vec![
        (
            "body",
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(actor)),
                ("entries", CborValue::MapList(encoded_rows)),
                ("reversal_of", CborValue::Bytes(parent)),
            ]),
        ),
        ("schema", CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        ("type", CborValue::Text(event_type)),
    ]))?;
    Ok((payload, flipped))
}

fn query_tx(
    su: &mut Client,
    tb: &[u8],
    ev: &[u8],
) -> Result<(String, Option<i64>, Option<i64>, bool), postgres::Error> {
    let r = su.query_one("SELECT biller_status, sell_price_minor, biller_cost_minor, needs_review FROM atago.ppob_transactions WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid", &[&tb, &ev])?;
    Ok((r.get(0), r.get(1), r.get(2), r.get(3)))
}

fn query_rollup(su: &mut Client, tb: &[u8], acct: &str) -> Result<(i64, i64), postgres::Error> {
    let r = su.query_one("SELECT debit_minor, credit_minor FROM atago.daily_account_rollups WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND account_code = $2", &[&tb, &acct])?;
    Ok((r.get(0), r.get(1)))
}

#[test]
#[ignore = "requires PostgreSQL 18 via scripts/test_db_projector.sh"]
fn ppob_lifecycle_topup_sale_settled_updates_rollups_legs_and_seals_v6() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(1)?;
    let intent = id(1, 0x60, 1);
    let topup = PpobDepositTopup {
        location_id: loc_id(),
        topup_id: id(1, 0x61, 1),
        source_account: TreasuryAccount::BankTransfer,
        amount_minor: 500_000,
        external_ref: "VA-TOPUP-001".to_owned(),
        note: "Isi deposit".to_owned(),
    };
    let topup_b = encode_ppob_deposit_topup(tn.actor, &topup, en_id(1, 1, 1), en_id(1, 1, 2))?;
    let (_, topup_rows) = parse_and_validate_ppob_deposit_topup_with_journal(&topup_b)?;
    append_event(&mut su, &mut tn, 1, &topup_b, &topup_rows, None)?;

    let (sale_b, sale_rows) = make_sale(
        &tn,
        2,
        intent,
        PpobPaymentMethod::DigitalClearing,
        "atg_ppob_001",
        52_500,
    )?;
    append_event(&mut su, &mut tn, 2, &sale_b, &sale_rows, None)?;
    let (set_b, set_rows) = make_settled(&tn, 3, ev_id(1, 2), intent)?;
    append_event(&mut su, &mut tn, 3, &set_b, &set_rows, None)?;

    let report = run_projection_batch(
        &mut proj,
        &tn.session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(report.ppob_events_projected, 3);
    assert_eq!(
        query_tx(&mut su, &tn.id, &ev_id(1, 2))?,
        ("SUCCESS".to_owned(), Some(52_500), Some(50_150), false)
    );

    let (tb, sale_ev): (&[u8], &[u8]) = (&tn.id, &ev_id(1, 2));
    let leg = su.query_one("SELECT method_code, account_code, amount_minor, external_ref, status FROM atago.sale_payment_legs WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND sale_event_id = encode($2::bytea, 'hex')::uuid AND leg_no = 0", &[&tb, &sale_ev])?;
    assert_eq!(leg.get::<_, String>(0), "DIGITAL_CLEARING");
    assert_eq!(leg.get::<_, String>(1), "CLEARING_DIGITAL_PAYMENT");
    assert_eq!(
        (
            leg.get::<_, i64>(2),
            leg.get::<_, String>(3),
            leg.get::<_, String>(4)
        ),
        (52_500, "atg_ppob_001".to_owned(), "ACTIVE".to_owned())
    );

    let bal = su.query_one("SELECT COALESCE(SUM(debit_minor), 0)::bigint, COALESCE(SUM(credit_minor), 0)::bigint FROM atago.daily_account_rollups WHERE tenant_id = encode($1::bytea, 'hex')::uuid", &[&tb])?;
    assert_eq!(
        (bal.get::<_, i64>(0), bal.get::<_, i64>(1)),
        (602_650, 602_650)
    );

    let now_us = BASE_US + QUARANTINE_TTL_MICROS + 10_000;
    let sealed = seal_projection_epoch_checkpoint_v6(
        &mut proj,
        &tn.session,
        &tn.id,
        now_us,
        QUARANTINE_TTL_MICROS,
    )?
    .ok_or("expected sealed V6 checkpoint")?;
    let loaded = load_latest_epoch_checkpoint_v6(&mut proj, &tn.session, &tn.id)?
        .ok_or("expected V6 checkpoint")?;
    assert_eq!(
        (sealed.snapshot_hash_v6, loaded.mmr_leaf_count),
        (loaded.snapshot_hash_v6, 3)
    );
    Ok(())
}

#[test]
#[ignore = "requires PostgreSQL 18 via scripts/test_db_projector.sh"]
fn ppob_refund_marks_tx_failed_and_keeps_clearing_leg_active() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(2)?;
    let intent = id(2, 0x60, 1);
    let (sale_b, sale_rows) = make_sale(
        &tn,
        1,
        intent,
        PpobPaymentMethod::DigitalClearing,
        "atg_ppob_002",
        102_500,
    )?;
    append_event(&mut su, &mut tn, 1, &sale_b, &sale_rows, None)?;
    let (ref_b, ref_rows) =
        make_refund(&tn, 2, ev_id(2, 1), intent, PpobRefundMethod::Cash, 102_500)?;
    append_event(&mut su, &mut tn, 2, &ref_b, &ref_rows, None)?;

    let report = run_projection_batch(
        &mut proj,
        &tn.session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(report.ppob_events_projected, 2);
    assert_eq!(
        query_tx(&mut su, &tn.id, &ev_id(2, 1))?,
        ("FAILED".to_owned(), Some(102_500), None, false)
    );
    assert_eq!(
        query_rollup(&mut su, &tn.id, ACCOUNT_PPOB_SALES)?,
        (102_500, 102_500)
    );

    let (tb, sale_ev): (&[u8], &[u8]) = (&tn.id, &ev_id(2, 1));
    let leg_status: String = su.query_one("SELECT status FROM atago.sale_payment_legs WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND sale_event_id = encode($2::bytea, 'hex')::uuid AND leg_no = 0", &[&tb, &sale_ev])?.get(0);
    assert_eq!(leg_status, "ACTIVE");
    Ok(())
}

#[test]
#[ignore = "requires PostgreSQL 18 via scripts/test_db_projector.sh"]
fn ppob_option_a_out_of_order_and_refund_after_settled_flag_needs_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(3)?;
    let intent = id(3, 0x60, 1);
    let (set_b, set_rows) = make_settled(&tn, 1, ev_id(3, 2), intent)?;
    append_event(&mut su, &mut tn, 1, &set_b, &set_rows, None)?;
    let (sale_b, sale_rows) = make_sale(&tn, 2, intent, PpobPaymentMethod::Cash, "", 52_500)?;
    append_event(&mut su, &mut tn, 2, &sale_b, &sale_rows, None)?;
    let (ref_b, ref_rows) = make_refund(
        &tn,
        3,
        ev_id(3, 2),
        intent,
        PpobRefundMethod::BankTransfer,
        52_500,
    )?;
    append_event(&mut su, &mut tn, 3, &ref_b, &ref_rows, None)?;

    let report = run_projection_batch(
        &mut proj,
        &tn.session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(report.ppob_events_projected, 3);
    assert_eq!(
        query_tx(&mut su, &tn.id, &ev_id(3, 2))?,
        ("SUCCESS".to_owned(), Some(52_500), Some(50_150), true)
    );
    assert_eq!(
        query_rollup(&mut su, &tn.id, ACCOUNT_PPOB_BILLER_COST)?,
        (50_150, 0)
    );
    assert_eq!(
        query_rollup(&mut su, &tn.id, ACCOUNT_PPOB_DEPOSIT_BALANCE)?,
        (0, 50_150)
    );
    Ok(())
}

#[test]
#[ignore = "requires PostgreSQL 18 via scripts/test_db_projector.sh"]
fn ppob_events_reject_general_reversal_and_sale_reversal() -> TestResult {
    for (tenant_no, rev_type) in [(4u8, "general_reversal"), (5u8, "sale_reversal")] {
        let (mut su, mut tn, mut proj) = setup(tenant_no)?;
        let (sale_b, sale_rows) = make_sale(
            &tn,
            1,
            id(tenant_no, 0x60, 1),
            PpobPaymentMethod::Cash,
            "",
            52_500,
        )?;
        append_event(&mut su, &mut tn, 1, &sale_b, &sale_rows, None)?;
        run_projection_batch(
            &mut proj,
            &tn.session,
            &tn.id,
            DEFAULT_PROJECTION_BATCH_SIZE,
        )?;

        let (rev_b, rev_rows) =
            make_reversal(rev_type, &tn.actor, &ev_id(tenant_no, 1), &sale_rows)?;
        append_event(
            &mut su,
            &mut tn,
            2,
            &rev_b,
            &rev_rows,
            Some(ev_id(tenant_no, 1)),
        )?;
        let err = run_projection_batch(
            &mut proj,
            &tn.session,
            &tn.id,
            DEFAULT_PROJECTION_BATCH_SIZE,
        );
        assert_eq!(err, Err(ProjectorError::InvalidReversalTarget));
    }
    Ok(())
}
