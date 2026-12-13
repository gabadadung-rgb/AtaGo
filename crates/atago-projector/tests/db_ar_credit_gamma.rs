//! PostgreSQL E2E tests for Fase 12B-3F irisan `3F-gamma` (migration `0042`):
//! `customer_credit_policy_upsert` (StrictLww) and `customer_deposit_in`
//! (`customer_advance_balances`, `customer_advance_movements`, V5 treasury isolation).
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

use atago_core::ar_credit_common::{CreditStatus, CustomerPaymentMethod};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES,
    KEY_ENTRY_ID, KEY_REVERSAL_OF, KEY_SCHEMA, KEY_TYPE, UUID_LEN,
};
use atago_core::customer_credit_policy_upsert::{
    encode_customer_credit_policy_upsert, CustomerCreditPolicyUpsert,
    EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
};
use atago_core::customer_deposit_in::{
    encode_customer_deposit_in, CustomerDepositIn, EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
};
use atago_core::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_projector::ar_credit_writer::{expects_journal, is_ar_credit_event_type};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, NoTls};

type Bytes16 = [u8; UUID_LEN];
type TestResult = Result<(), Box<dyn std::error::Error>>;

const BASE_US: i64 = 1_796_000_000_000_000;
const TAG_TENANT: u8 = 0x10;
const TAG_ACTOR: u8 = 0x20;
const TAG_DEVICE: u8 = 0x30;
const TAG_SESSION: u8 = 0x40;
const TAG_OWNER_SESSION: u8 = 0x41;
const TAG_CUSTOMER: u8 = 0x50;
const TAG_LOCATION: u8 = 0x60;
const TAG_ENTRY: u8 = 0x70;

struct Tenant {
    no: u8,
    id: Bytes16,
    actor: Bytes16,
    device: Bytes16,
    session: Bytes16,
    owner_session: Bytes16,
    prev_hash: [u8; 32],
}

struct LedgerAppend<'a> {
    ev: u8,
    occurred_at_us: i64,
    payload: &'a [u8],
    policy: &'a str,
    rows: &'a [JournalRow],
    reversal_of: Option<Bytes16>,
}

fn id_for(tag: u8, no: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x3f, 0xc0, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, tag, no, 0xaa, n,
    ]
}

fn ev_id_for(no: u8, ev: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x3f, 0xc0, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, no, 0xee, ev,
    ]
}

fn db_url() -> Result<String, Box<dyn std::error::Error>> {
    std::env::var("ATAGO_TEST_DATABASE_URL").map_err(|_| {
        "ATAGO_TEST_DATABASE_URL tidak disetel; jalankan scripts/test_db_projector.sh".into()
    })
}

fn connect_su() -> Result<Client, Box<dyn std::error::Error>> {
    Ok(Client::connect(&db_url()?, NoTls)?)
}

fn connect_as(role: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_su()?;
    client.batch_execute(&format!("SET ROLE {role};"))?;
    Ok(client)
}

fn seed_tenant(su: &mut Client, no: u8) -> Result<Tenant, Box<dyn std::error::Error>> {
    let id = id_for(TAG_TENANT, no, 1);
    let actor = id_for(TAG_ACTOR, no, 1);
    let device = id_for(TAG_DEVICE, no, 1);
    let session = id_for(TAG_SESSION, no, 1);
    let owner_session = id_for(TAG_OWNER_SESSION, no, 1);
    let (tb, ab, db, sb, osb) = (
        &id[..],
        &actor[..],
        &device[..],
        &session[..],
        &owner_session[..],
    );
    let pk = vec![0x11u8; 32];
    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2) ON CONFLICT DO NOTHING",
        &[&tb, &format!("Toko 3F-Gamma {no}")],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ('seal-proj-test', $1, true) ON CONFLICT DO NOTHING",
        &[&pk],
    )?;
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days') ON CONFLICT DO NOTHING",
        &[&tb, &db, &pk],
    )?;
    su.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') ON CONFLICT DO NOTHING",
        &[&tb, &ab, &pk],
    )?;
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour') ON CONFLICT DO NOTHING",
        &[&sb, &tb, &db, &ab],
    )?;
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'OWNER', now() + interval '1 hour') ON CONFLICT DO NOTHING",
        &[&osb, &tb, &db, &ab],
    )?;
    Ok(Tenant {
        no,
        id,
        actor,
        device,
        session,
        owner_session,
        prev_hash: [0u8; 32],
    })
}

fn append_ledger_ev(
    su: &mut Client,
    tn: &mut Tenant,
    item: &LedgerAppend<'_>,
) -> Result<Bytes16, Box<dyn std::error::Error>> {
    let ev_id = ev_id_for(tn.no, item.ev);
    let mut next_hash = [0u8; 32];
    next_hash[0] = item.ev;
    next_hash[1] = tn.no;
    let (tb, db, eb, ph, eh) = (
        &tn.id[..],
        &tn.device[..],
        &ev_id[..],
        &tn.prev_hash[..],
        &next_hash[..],
    );
    let rev_opt: Option<&[u8]> = item.reversal_of.as_ref().map(|r| r.as_slice());
    let zero_sig = vec![0u8; 64];
    let sql = format!(
        "INSERT INTO atago.append_only_ledger \
         (tenant_id, event_id, device_id, prev_event_hash, event_hash, occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, \
                 $4, $5, $6, $7, encode($8::bytea, 'hex')::uuid, 'seal-proj-test', $9, '{}')",
        item.policy
    );
    let mut tx = su.transaction()?;
    tx.execute(
        sql.as_str(),
        &[
            &tb,
            &eb,
            &db,
            &ph,
            &eh,
            &item.occurred_at_us,
            &item.payload,
            &rev_opt,
            &zero_sig,
        ],
    )?;
    for (idx, r) in item.rows.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        tx.execute(
            "INSERT INTO atago.ledger_entries \
             (tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor) \
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7)",
            &[
                &tb,
                &eb,
                &&r.entry_id[..],
                &line_no,
                &r.account_code,
                &r.side.label(),
                &r.amount_minor,
            ],
        )?;
    }
    tx.commit()?;
    tn.prev_hash = next_hash;
    Ok(ev_id)
}

fn append_ev(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    occurred_at_us: i64,
    payload: &[u8],
    policy: &str,
    rows: &[JournalRow],
) -> Result<Bytes16, Box<dyn std::error::Error>> {
    append_ledger_ev(
        su,
        tn,
        &LedgerAppend {
            ev,
            occurred_at_us,
            payload,
            policy,
            rows,
            reversal_of: None,
        },
    )
}

fn decode_rows(payload: &[u8]) -> Result<Vec<JournalRow>, Box<dyn std::error::Error>> {
    let (root, _) = decode_payload(payload).map_err(|e| format!("{e:?}"))?;
    extract_journal_rows(&root).map_err(|e| format!("{e:?}").into())
}

fn build_general_reversal_payload(
    actor_id: Bytes16,
    parent_event_id: Bytes16,
    rows: &[JournalRow],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut encoded_rows = Vec::with_capacity(rows.len());
    for r in rows {
        let amt = u64::try_from(r.amount_minor)?;
        encoded_rows.push(vec![
            (KEY_ACCOUNT_CODE, CborValue::Text(&r.account_code)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(amt)),
            (KEY_DIRECTION, CborValue::Text(r.side.label())),
            (KEY_ENTRY_ID, CborValue::Bytes(&r.entry_id)),
        ]);
    }
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ENTRIES, CborValue::MapList(encoded_rows)),
        (KEY_REVERSAL_OF, CborValue::Bytes(&parent_event_id)),
    ]);
    let root = CborValue::Map(vec![
        (KEY_BODY, body),
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text("journal_reversal")),
    ]);
    Ok(encode(&root)?)
}

#[test]
fn ar_credit_gamma_event_type_classification() {
    assert!(is_ar_credit_event_type(
        EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT
    ));
    assert!(is_ar_credit_event_type(EVENT_TYPE_CUSTOMER_DEPOSIT_IN));
    assert!(!is_ar_credit_event_type("sale"));
    assert!(!is_ar_credit_event_type("shift_open"));

    assert!(!expects_journal(EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT));
    assert!(expects_journal(EVENT_TYPE_CUSTOMER_DEPOSIT_IN));
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn ar_credit_gamma_policy_lww_insert_replace_stale_and_tiebreaker() -> TestResult {
    let (mut su, mut proj) = (connect_su()?, connect_as("atago_projector")?);
    let mut tn = seed_tenant(&mut su, 1)?;
    let cust = id_for(TAG_CUSTOMER, 1, 1);
    let actor_low = id_for(TAG_ACTOR, 1, 1);
    let actor_high = id_for(TAG_ACTOR, 1, 9);

    let p1 = encode_customer_credit_policy_upsert(
        actor_low,
        &CustomerCreditPolicyUpsert {
            customer_id: cust,
            price_tier_code: "GROSIR".to_owned(),
            credit_limit_minor: 500_000,
            warning_threshold_bps: 8_000,
            max_container_loan_scaled: 30_000,
            credit_status: CreditStatus::Active,
        },
    )?;
    let p2 = encode_customer_credit_policy_upsert(
        actor_low,
        &CustomerCreditPolicyUpsert {
            customer_id: cust,
            price_tier_code: "VIP".to_owned(),
            credit_limit_minor: 1_000_000,
            warning_threshold_bps: 9_000,
            max_container_loan_scaled: 50_000,
            credit_status: CreditStatus::Blocked,
        },
    )?;
    let p_stale = encode_customer_credit_policy_upsert(
        actor_high,
        &CustomerCreditPolicyUpsert {
            customer_id: cust,
            price_tier_code: "USANG".to_owned(),
            credit_limit_minor: 100,
            warning_threshold_bps: 1_000,
            max_container_loan_scaled: 0,
            credit_status: CreditStatus::Active,
        },
    )?;
    let p_tie_win = encode_customer_credit_policy_upsert(
        actor_high,
        &CustomerCreditPolicyUpsert {
            customer_id: cust,
            price_tier_code: "NOL_KREDIT".to_owned(),
            credit_limit_minor: 0,
            warning_threshold_bps: 10_000,
            max_container_loan_scaled: 0,
            credit_status: CreditStatus::Active,
        },
    )?;

    let ev1 = append_ev(&mut su, &mut tn, 1, BASE_US + 100, &p1, "FORBIDDEN", &[])?;
    let _ev2 = append_ev(&mut su, &mut tn, 2, BASE_US + 200, &p2, "FORBIDDEN", &[])?;
    let ev3 = append_ev(
        &mut su,
        &mut tn,
        3,
        BASE_US + 150,
        &p_stale,
        "FORBIDDEN",
        &[],
    )?;

    let r1 = run_projection_batch(
        &mut proj,
        &tn.session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(r1.events_scanned, 3);

    let row = su.query_one(
        "SELECT price_tier_code, credit_limit_minor, warning_threshold_bps, max_container_loan_scaled, credit_status \
         FROM atago.customer_credit_policies \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND customer_id = encode($2::bytea, 'hex')::uuid",
        &[&&tn.id[..], &&cust[..]],
    )?;
    assert_eq!(row.get::<_, String>(0), "VIP");
    assert_eq!(row.get::<_, i64>(1), 1_000_000);
    assert_eq!(row.get::<_, i32>(2), 9_000);
    assert_eq!(row.get::<_, i64>(3), 50_000);
    assert_eq!(row.get::<_, String>(4), "BLOCKED");

    let stale_proj: i64 = su
        .query_one(
            "SELECT COUNT(*) FROM atago.projected_events \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id IN (encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid)",
            &[&&tn.id[..], &&ev1[..], &&ev3[..]],
        )?
        .get(0);
    assert_eq!(stale_proj, 2);

    let ev4 = append_ev(
        &mut su,
        &mut tn,
        4,
        BASE_US + 200,
        &p_tie_win,
        "FORBIDDEN",
        &[],
    )?;
    let r2 = run_projection_batch(
        &mut proj,
        &tn.session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(r2.events_scanned, 1);

    let row2 = su.query_one(
        "SELECT price_tier_code, credit_limit_minor, warning_threshold_bps, credit_status, win_event_id \
         FROM atago.customer_credit_policies \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND customer_id = encode($2::bytea, 'hex')::uuid",
        &[&&tn.id[..], &&cust[..]],
    )?;
    assert_eq!(row2.get::<_, String>(0), "NOL_KREDIT");
    assert_eq!(row2.get::<_, i64>(1), 0);
    assert_eq!(row2.get::<_, i32>(2), 10_000);
    assert_eq!(row2.get::<_, String>(3), "ACTIVE");
    assert_eq!(row2.get::<_, Vec<u8>>(4), ev4.to_vec());
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn ar_credit_gamma_deposit_accumulates_advance_balance_and_isolates_treasury() -> TestResult {
    let (mut su, mut proj) = (connect_su()?, connect_as("atago_projector")?);
    let mut tn = seed_tenant(&mut su, 2)?;
    let cust = id_for(TAG_CUSTOMER, 2, 1);
    let loc = id_for(TAG_LOCATION, 2, 1);

    let deposits = [
        (1u8, 50_000u64, CustomerPaymentMethod::Cash, "DP beras"),
        (2u8, 25_000u64, CustomerPaymentMethod::BankQris, "DP QRIS"),
        (
            3u8,
            75_000u64,
            CustomerPaymentMethod::BankTransfer,
            "DP transfer",
        ),
    ];
    let mut last_ev = [0u8; UUID_LEN];
    for (seq, amt, method, note) in deposits {
        let payload = encode_customer_deposit_in(
            tn.actor,
            &CustomerDepositIn {
                customer_id: cust,
                location_id: loc,
                amount_minor: amt,
                method,
                note: note.to_owned(),
            },
            id_for(TAG_ENTRY, 2, seq * 2 - 1),
            id_for(TAG_ENTRY, 2, seq * 2),
        )?;
        let rows = decode_rows(&payload)?;
        last_ev = append_ev(
            &mut su,
            &mut tn,
            seq,
            BASE_US + i64::from(seq) * 100,
            &payload,
            "REQUIRED",
            &rows,
        )?;
    }

    let r1 = run_projection_batch(
        &mut proj,
        &tn.session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(r1.events_scanned, 3);

    let r_idem = run_projection_batch(
        &mut proj,
        &tn.session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(r_idem.events_scanned, 0);

    let bal = su.query_one(
        "SELECT balance_minor, needs_review, uuid_send(last_event_id) \
         FROM atago.customer_advance_balances \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND customer_id = encode($2::bytea, 'hex')::uuid",
        &[&&tn.id[..], &&cust[..]],
    )?;
    assert_eq!(bal.get::<_, i64>(0), 150_000);
    assert!(!bal.get::<_, bool>(1));
    assert_eq!(bal.get::<_, Vec<u8>>(2), last_ev.to_vec());

    let mov_count: i64 = su
        .query_one(
            "SELECT COUNT(*) FROM atago.customer_advance_movements \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND customer_id = encode($2::bytea, 'hex')::uuid",
            &[&&tn.id[..], &&cust[..]],
        )?
        .get(0);
    assert_eq!(mov_count, 3);

    let immut_err = su.execute(
        "UPDATE atago.customer_advance_movements SET note = 'diubah' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&&tn.id[..]],
    );
    assert!(immut_err.is_err());

    let treasury_count: i64 = su
        .query_one(
            "SELECT COUNT(*) FROM atago.treasury_account_balances \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&&tn.id[..]],
        )?
        .get(0);
    assert_eq!(treasury_count, 0);
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn ar_credit_gamma_rejects_malformed_journal_mismatch_and_general_reversal() -> TestResult {
    let (mut su, mut proj) = (connect_su()?, connect_as("atago_projector")?);

    let mut tn_bad_pol = seed_tenant(&mut su, 3)?;
    let bad_body = CborValue::Map(vec![(KEY_ACTOR_ID, CborValue::Bytes(&tn_bad_pol.actor))]);
    let bad_root = CborValue::Map(vec![
        (KEY_BODY, bad_body),
        (KEY_SCHEMA, CborValue::Uint(1)),
        (
            KEY_TYPE,
            CborValue::Text(EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT),
        ),
    ]);
    let bad_payload = encode(&bad_root)?;
    append_ev(
        &mut su,
        &mut tn_bad_pol,
        1,
        BASE_US + 10,
        &bad_payload,
        "FORBIDDEN",
        &[],
    )?;
    let err = run_projection_batch(
        &mut proj,
        &tn_bad_pol.session,
        &tn_bad_pol.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    );
    assert_eq!(err, Err(ProjectorError::MalformedEventPayload));

    let mut tn_bad_dep = seed_tenant(&mut su, 4)?;
    let cust = id_for(TAG_CUSTOMER, 4, 1);
    let loc = id_for(TAG_LOCATION, 4, 1);
    let dep_payload = encode_customer_deposit_in(
        tn_bad_dep.actor,
        &CustomerDepositIn {
            customer_id: cust,
            location_id: loc,
            amount_minor: 40_000,
            method: CustomerPaymentMethod::Cash,
            note: String::new(),
        },
        id_for(TAG_ENTRY, 4, 1),
        id_for(TAG_ENTRY, 4, 2),
    )?;
    let mut tampered = decode_rows(&dep_payload)?;
    for row in &mut tampered {
        row.amount_minor = 40_001;
    }
    append_ev(
        &mut su,
        &mut tn_bad_dep,
        1,
        BASE_US + 20,
        &dep_payload,
        "REQUIRED",
        &tampered,
    )?;
    let err2 = run_projection_batch(
        &mut proj,
        &tn_bad_dep.session,
        &tn_bad_dep.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    );
    assert_eq!(err2, Err(ProjectorError::JournalEntriesMismatch));

    let mut tn_rev = seed_tenant(&mut su, 5)?;
    let cust5 = id_for(TAG_CUSTOMER, 5, 1);
    let loc5 = id_for(TAG_LOCATION, 5, 1);
    let dep5_payload = encode_customer_deposit_in(
        tn_rev.actor,
        &CustomerDepositIn {
            customer_id: cust5,
            location_id: loc5,
            amount_minor: 60_000,
            method: CustomerPaymentMethod::BankTransfer,
            note: "DP awal".to_owned(),
        },
        id_for(TAG_ENTRY, 5, 1),
        id_for(TAG_ENTRY, 5, 2),
    )?;
    let dep5_rows = decode_rows(&dep5_payload)?;
    let dep5_ev = append_ev(
        &mut su,
        &mut tn_rev,
        1,
        BASE_US + 30,
        &dep5_payload,
        "REQUIRED",
        &dep5_rows,
    )?;
    let ok_batch = run_projection_batch(
        &mut proj,
        &tn_rev.session,
        &tn_rev.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(ok_batch.events_scanned, 1);

    let rev_rows: Vec<JournalRow> = dep5_rows
        .iter()
        .enumerate()
        .map(|(i, r)| JournalRow {
            entry_id: id_for(TAG_ENTRY, 5, u8::try_from(i + 10).unwrap_or(99)),
            account_code: r.account_code.clone(),
            side: match r.side {
                JournalSide::Debit => JournalSide::Credit,
                JournalSide::Credit => JournalSide::Debit,
            },
            amount_minor: r.amount_minor,
        })
        .collect();
    let rev_payload = build_general_reversal_payload(tn_rev.actor, dep5_ev, &rev_rows)?;
    append_ledger_ev(
        &mut su,
        &mut tn_rev,
        &LedgerAppend {
            ev: 2,
            occurred_at_us: BASE_US + 40,
            payload: &rev_payload,
            policy: "REQUIRED",
            rows: &rev_rows,
            reversal_of: Some(dep5_ev),
        },
    )?;
    let err3 = run_projection_batch(
        &mut proj,
        &tn_rev.session,
        &tn_rev.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    );
    assert_eq!(err3, Err(ProjectorError::InvalidReversalTarget));
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn ar_credit_gamma_multi_tenant_rls_isolation_under_owner_reader() -> TestResult {
    let (mut su, mut proj, mut owner) = (
        connect_su()?,
        connect_as("atago_projector")?,
        connect_as("atago_owner_reader")?,
    );
    let mut tn1 = seed_tenant(&mut su, 6)?;
    let mut tn2 = seed_tenant(&mut su, 7)?;
    let cust1 = id_for(TAG_CUSTOMER, 6, 1);
    let cust2 = id_for(TAG_CUSTOMER, 7, 1);
    let loc1 = id_for(TAG_LOCATION, 6, 1);
    let loc2 = id_for(TAG_LOCATION, 7, 1);

    let pol1 = encode_customer_credit_policy_upsert(
        tn1.actor,
        &CustomerCreditPolicyUpsert {
            customer_id: cust1,
            price_tier_code: "T1_TIER".to_owned(),
            credit_limit_minor: 111_000,
            warning_threshold_bps: 7_500,
            max_container_loan_scaled: 10_000,
            credit_status: CreditStatus::Active,
        },
    )?;
    let dep1 = encode_customer_deposit_in(
        tn1.actor,
        &CustomerDepositIn {
            customer_id: cust1,
            location_id: loc1,
            amount_minor: 11_000,
            method: CustomerPaymentMethod::Cash,
            note: String::new(),
        },
        id_for(TAG_ENTRY, 6, 1),
        id_for(TAG_ENTRY, 6, 2),
    )?;
    append_ev(&mut su, &mut tn1, 1, BASE_US + 10, &pol1, "FORBIDDEN", &[])?;
    let dep1_rows = decode_rows(&dep1)?;
    append_ev(
        &mut su,
        &mut tn1,
        2,
        BASE_US + 20,
        &dep1,
        "REQUIRED",
        &dep1_rows,
    )?;

    let pol2 = encode_customer_credit_policy_upsert(
        tn2.actor,
        &CustomerCreditPolicyUpsert {
            customer_id: cust2,
            price_tier_code: "T2_TIER".to_owned(),
            credit_limit_minor: 222_000,
            warning_threshold_bps: 8_500,
            max_container_loan_scaled: 20_000,
            credit_status: CreditStatus::Active,
        },
    )?;
    let dep2 = encode_customer_deposit_in(
        tn2.actor,
        &CustomerDepositIn {
            customer_id: cust2,
            location_id: loc2,
            amount_minor: 22_000,
            method: CustomerPaymentMethod::BankQris,
            note: String::new(),
        },
        id_for(TAG_ENTRY, 7, 1),
        id_for(TAG_ENTRY, 7, 2),
    )?;
    append_ev(&mut su, &mut tn2, 1, BASE_US + 10, &pol2, "FORBIDDEN", &[])?;
    let dep2_rows = decode_rows(&dep2)?;
    append_ev(
        &mut su,
        &mut tn2,
        2,
        BASE_US + 20,
        &dep2,
        "REQUIRED",
        &dep2_rows,
    )?;

    run_projection_batch(
        &mut proj,
        &tn1.session,
        &tn1.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    run_projection_batch(
        &mut proj,
        &tn2.session,
        &tn2.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;

    for (session_id, expected_tier, expected_bal) in [
        (&tn1.owner_session, "T1_TIER", 11_000i64),
        (&tn2.owner_session, "T2_TIER", 22_000i64),
    ] {
        let mut tx = owner.transaction()?;
        let sb: &[u8] = session_id;
        tx.query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sb],
        )?;
        let pol_rows = tx.query(
            "SELECT price_tier_code FROM atago.customer_credit_policies",
            &[],
        )?;
        assert_eq!(pol_rows.len(), 1);
        let tier: String = pol_rows.first().ok_or("missing policy row")?.get(0);
        assert_eq!(tier, expected_tier);

        let bal_rows = tx.query(
            "SELECT balance_minor FROM atago.customer_advance_balances",
            &[],
        )?;
        assert_eq!(bal_rows.len(), 1);
        let bal: i64 = bal_rows.first().ok_or("missing balance row")?.get(0);
        assert_eq!(bal, expected_bal);
        tx.commit()?;
    }
    Ok(())
}
