//! PostgreSQL E2E tests for Fase 12B-3F irisan `3F-epsilon` (migrations `0042`, `0043`, `0044`):
//! `ap_settlement` (`AP_SUPPLIER`, `AP_CONSIGNMENT`, `CASH_VAULT`, `BANK_TRANSFER`),
//! `ar_ap_adjustment` (`CUSTOMER_AR` FIFO write-off/waiver & `SUPPLIER_AP` rebate),
//! plus abnormal/edge cases E1..E5 and multi-tenant RLS isolation.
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

use atago_core::ap_settlement::{
    encode_ap_settlement, ApLiabilityType, ApSettlement, EVENT_TYPE_AP_SETTLEMENT,
};
use atago_core::ar_ap_adjustment::{
    encode_ar_ap_adjustment, AdjustmentPartyType, AdjustmentReasonCode, ArApAdjustment,
    EVENT_TYPE_AR_AP_ADJUSTMENT,
};
use atago_core::ar_credit_common::CustomerPaymentMethod;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    EXT_NS_RETURNS, EXT_NS_STEP_UP, INVENTORY_SCHEMA_VERSION, KEY_ACCOUNT_CODE, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_EXT, KEY_REVERSAL_OF,
    KEY_SCHEMA, KEY_TYPE, SALE_V2_SCHEMA_VERSION, UUID_LEN,
};
use atago_core::customer_credit_policy_upsert::EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT;
use atago_core::customer_deposit_in::EVENT_TYPE_CUSTOMER_DEPOSIT_IN;
use atago_core::debt_settlement::{
    encode_debt_settlement, AllocationMode, DebtSettlement, DebtSettlementJournalSplit,
    EVENT_TYPE_DEBT_SETTLEMENT,
};
use atago_core::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};
use atago_core::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION};
use atago_core::sale_journal_match::{ACCOUNT_AR_RECEIVABLE, ACCOUNT_SALES};
use atago_core::sales_return::EVENT_TYPE_SALES_RETURN;
use atago_core::sales_return_journal_match::ACCOUNT_SALES_RETURN;
use atago_core::shift_cash_common::TreasuryAccount;
use atago_projector::ar_credit_writer::{expects_journal, is_ar_credit_event_type};
use atago_projector::ar_invoice_writer::INVOICE_STATUS_REVERSED;
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, NoTls};

type Bytes16 = [u8; UUID_LEN];
type TestResult = Result<(), Box<dyn std::error::Error>>;
type SettlementSnap = (String, String, String, String, bool, i64, i64, i64, bool);
type ApRowSnap = (String, String, i64, String, String, String, String);

const BASE_US: i64 = 1_798_000_000_000_000;
const UNIT: u64 = 10_000;
const TAG_TENANT: u8 = 0x10;
const TAG_ACTOR: u8 = 0x20;
const TAG_DEVICE: u8 = 0x30;
const TAG_SESSION: u8 = 0x40;
const TAG_OWNER_SESSION: u8 = 0x41;
const TAG_CUSTOMER: u8 = 0x50;
const TAG_SUPPLIER: u8 = 0x55;
const TAG_LOCATION: u8 = 0x60;
const TAG_ITEM: u8 = 0x65;
const TAG_INTENT: u8 = 0x68;
const TAG_ENTRY: u8 = 0x70;
const TAG_REF: u8 = 0x75;
const TAG_RETURN: u8 = 0x7a;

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
        0x01, 0x9a, 0x3f, 0xe0, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, tag, no, 0xcc, n,
    ]
}

fn ev_id_for(no: u8, ev: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x3f, 0xe0, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, no, 0xee, ev,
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
        &[&tb, &format!("Toko 3F-Epsilon {no}")],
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

fn append_ledger(
    su: &mut Client,
    t: &mut Tenant,
    item: &LedgerAppend<'_>,
) -> Result<Bytes16, Box<dyn std::error::Error>> {
    let ev_id = ev_id_for(t.no, item.ev);
    let mut hash = [0u8; 32];
    if let Some(first) = hash.first_mut() {
        *first = t.no;
    }
    if let Some(last) = hash.last_mut() {
        *last = item.ev;
    }
    let sig = vec![0u8; 64];
    let (tb, eb, db) = (&t.id[..], &ev_id[..], &t.device[..]);
    let (pb, hb) = (&t.prev_hash[..], &hash[..]);
    let rev_slice: Option<&[u8]> = item.reversal_of.as_ref().map(|r| &r[..]);
    let mut tx = su.transaction()?;
    tx.execute(
        "INSERT INTO atago.append_only_ledger (tenant_id, event_id, device_id, prev_event_hash, event_hash, occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, CASE WHEN $8::bytea IS NULL THEN NULL ELSE encode($8::bytea, 'hex')::uuid END, 'seal-proj-test', $9, $10)",
        &[&tb, &eb, &db, &pb, &hb, &item.occurred_at_us, &item.payload, &rev_slice, &sig, &item.policy],
    )?;
    for (idx, row) in item.rows.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        let enb: &[u8] = &row.entry_id;
        let side = match row.side {
            JournalSide::Debit => "DEBIT",
            JournalSide::Credit => "CREDIT",
        };
        tx.execute(
            "INSERT INTO atago.ledger_entries (tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7)",
            &[&tb, &eb, &enb, &line_no, &row.account_code, &side, &row.amount_minor],
        )?;
    }
    tx.commit()?;
    t.prev_hash = hash;
    Ok(ev_id)
}

fn append_payload(
    su: &mut Client,
    t: &mut Tenant,
    ev: u8,
    occurred_at_us: i64,
    payload: &[u8],
    reversal_of: Option<Bytes16>,
) -> Result<Bytes16, Box<dyn std::error::Error>> {
    let (root, _) = decode_payload(payload).map_err(|e| format!("{e:?}"))?;
    let rows = extract_journal_rows(&root).map_err(|e| format!("{e:?}"))?;
    let policy = if rows.is_empty() {
        "FORBIDDEN"
    } else {
        "REQUIRED"
    };
    append_ledger(
        su,
        t,
        &LedgerAppend {
            ev,
            occurred_at_us,
            payload,
            policy,
            rows: &rows,
            reversal_of,
        },
    )
}

fn project(proj: &mut Client, t: &Tenant) -> Result<usize, ProjectorError> {
    let rep = run_projection_batch(proj, &t.session, &t.id, DEFAULT_PROJECTION_BATCH_SIZE)?;
    Ok(rep.events_scanned)
}

fn encode_entries_cbor<'a>(entries: &'a [(Bytes16, &'a str, &'a str, u64)]) -> CborValue<'a> {
    let list = entries
        .iter()
        .map(|(eid, acct, dir, amt)| {
            vec![
                (KEY_ACCOUNT_CODE, CborValue::Text(acct)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(*amt)),
                (KEY_DIRECTION, CborValue::Text(dir)),
                (KEY_ENTRY_ID, CborValue::Bytes(eid)),
            ]
        })
        .collect();
    CborValue::MapList(list)
}

fn build_credit_sale_v2(
    t: &Tenant,
    seq: u64,
    customer: Bytes16,
    location: Bytes16,
    ar_minor: u64,
    seed: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let intent = id_for(TAG_INTENT, t.no, seed);
    let item = id_for(TAG_ITEM, t.no, 1);
    let e_dr = id_for(TAG_ENTRY, t.no, seed.saturating_mul(2));
    let e_cr = id_for(TAG_ENTRY, t.no, seed.saturating_mul(2).saturating_add(1));
    let entries = [
        (e_dr, ACCOUNT_AR_RECEIVABLE, "DEBIT", ar_minor),
        (e_cr, ACCOUNT_SALES, "CREDIT", ar_minor),
    ];
    let lines = vec![vec![
        ("base_qty_scaled", CborValue::Uint(UNIT)),
        ("item_id", CborValue::Bytes(&item)),
        ("line_discount_minor", CborValue::Uint(0)),
        ("line_net_minor", CborValue::Uint(ar_minor)),
        ("line_subtotal_minor", CborValue::Uint(ar_minor)),
        ("qty_scaled", CborValue::Uint(UNIT)),
        ("unit_price_minor", CborValue::Uint(ar_minor)),
        ("uom_code", CborValue::Text("PCS")),
    ]];
    let legs = vec![vec![
        ("amount_minor", CborValue::Uint(ar_minor)),
        ("method_code", CborValue::Text("AR_CREDIT")),
    ]];
    let pack = CborValue::Map(vec![
        ("client_intent_id", CborValue::Bytes(&intent)),
        ("customer_id", CborValue::Bytes(&customer)),
        ("lines", CborValue::MapList(lines)),
        ("location_id", CborValue::Bytes(&location)),
        ("manual_discount_minor", CborValue::Uint(0)),
        ("order_label", CborValue::Text("")),
        ("payment_legs", CborValue::MapList(legs)),
        ("policy_epoch", CborValue::Uint(1)),
        ("price_book_code", CborValue::Text("WALK_IN")),
        ("receipt_seq", CborValue::Uint(seq)),
        ("rounding_direction", CborValue::Text("NONE")),
        ("rounding_minor", CborValue::Uint(0)),
        ("service_charge_bps", CborValue::Uint(0)),
        ("service_charge_minor", CborValue::Uint(0)),
        ("tax_bps", CborValue::Uint(0)),
        ("tax_minor", CborValue::Uint(0)),
        ("tax_mode", CborValue::Text("NONE")),
    ]);
    let root = CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t.actor)),
                (KEY_ENTRIES, encode_entries_cbor(&entries)),
                (KEY_EXT, CborValue::Map(vec![("sembako_pack", pack)])),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_SALE)),
    ]);
    Ok(encode(&root).map_err(|e| format!("{e:?}"))?)
}

fn build_ar_sales_return(
    t: &Tenant,
    orig_sale: Bytes16,
    customer: Bytes16,
    location: Bytes16,
    refund_minor: u64,
    seed: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let ret_id = id_for(TAG_RETURN, t.no, seed);
    let item = id_for(TAG_ITEM, t.no, 1);
    let e_dr = id_for(TAG_ENTRY, t.no, seed.saturating_mul(2));
    let e_cr = id_for(TAG_ENTRY, t.no, seed.saturating_mul(2).saturating_add(1));
    let entries = [
        (e_dr, ACCOUNT_SALES_RETURN, "DEBIT", refund_minor),
        (e_cr, ACCOUNT_AR_RECEIVABLE, "CREDIT", refund_minor),
    ];
    let step_up = to_step_up_cbor(&StepUpEvidence {
        reason_code: StepUpReasonCode::SalesReturn,
        threshold_value: 0,
        observed_value: refund_minor,
    })
    .map_err(|e| format!("{e:?}"))?;
    let lines = vec![vec![
        ("base_qty_scaled", CborValue::Uint(UNIT)),
        ("item_id", CborValue::Bytes(&item)),
        ("qty_scaled", CborValue::Uint(UNIT)),
        ("refund_minor", CborValue::Uint(refund_minor)),
        ("restock", CborValue::Uint(0)),
        ("uom_code", CborValue::Text("PCS")),
    ]];
    let ret = CborValue::Map(vec![
        ("customer_id", CborValue::Bytes(&customer)),
        ("lines", CborValue::MapList(lines)),
        ("location_id", CborValue::Bytes(&location)),
        ("original_sale_event_id", CborValue::Bytes(&orig_sale)),
        ("refund_method_code", CborValue::Text("AR_CREDIT")),
        ("return_id", CborValue::Bytes(&ret_id)),
    ]);
    let root = CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t.actor)),
                (KEY_ENTRIES, encode_entries_cbor(&entries)),
                (
                    KEY_EXT,
                    CborValue::Map(vec![(EXT_NS_RETURNS, ret), (EXT_NS_STEP_UP, step_up)]),
                ),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(INVENTORY_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_SALES_RETURN)),
    ]);
    Ok(encode(&root).map_err(|e| format!("{e:?}"))?)
}

fn build_sale_reversal(
    t: &Tenant,
    parent_sale: Bytes16,
    amount_minor: u64,
    seed: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let e_dr = id_for(TAG_ENTRY, t.no, seed.saturating_mul(2));
    let e_cr = id_for(TAG_ENTRY, t.no, seed.saturating_mul(2).saturating_add(1));
    let entries = [
        (e_dr, ACCOUNT_SALES, "DEBIT", amount_minor),
        (e_cr, ACCOUNT_AR_RECEIVABLE, "CREDIT", amount_minor),
    ];
    let root = CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t.actor)),
                (KEY_ENTRIES, encode_entries_cbor(&entries)),
                (KEY_REVERSAL_OF, CborValue::Bytes(&parent_sale)),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_SALE_REVERSAL)),
    ]);
    Ok(encode(&root).map_err(|e| format!("{e:?}"))?)
}

fn build_general_reversal(
    t: &Tenant,
    parent_ev: Bytes16,
    debit_acct: &str,
    credit_acct: &str,
    amount_minor: u64,
    seed: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let e_dr = id_for(TAG_ENTRY, t.no, seed.saturating_mul(2));
    let e_cr = id_for(TAG_ENTRY, t.no, seed.saturating_mul(2).saturating_add(1));
    let entries = [
        (e_dr, debit_acct, "DEBIT", amount_minor),
        (e_cr, credit_acct, "CREDIT", amount_minor),
    ];
    let root = CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t.actor)),
                (KEY_ENTRIES, encode_entries_cbor(&entries)),
                (KEY_REVERSAL_OF, CborValue::Bytes(&parent_ev)),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text("expense_reversal")),
    ]);
    Ok(encode(&root).map_err(|e| format!("{e:?}"))?)
}

fn query_invoice(
    su: &mut Client,
    t: &Tenant,
    sale_ev: &Bytes16,
) -> Result<(i64, String), Box<dyn std::error::Error>> {
    let (tb, sb) = (&t.id[..], &sale_ev[..]);
    let row = su.query_one(
        "SELECT remaining_minor, status FROM atago.ar_open_invoices WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND sale_event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &sb],
    )?;
    Ok((row.try_get(0)?, row.try_get(1)?))
}

fn query_settlement(
    su: &mut Client,
    t: &Tenant,
    ev: &Bytes16,
) -> Result<SettlementSnap, Box<dyn std::error::Error>> {
    let (tb, eb) = (&t.id[..], &ev[..]);
    let row = su.query_one(
        "SELECT event_type, allocation_mode, method_code, reason_code, allow_advance_credit, paid_minor, applied_minor, unapplied_minor, needs_review FROM atago.ar_settlements WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb],
    )?;
    Ok((
        row.try_get(0)?,
        row.try_get(1)?,
        row.try_get(2)?,
        row.try_get(3)?,
        row.try_get(4)?,
        row.try_get(5)?,
        row.try_get(6)?,
        row.try_get(7)?,
        row.try_get(8)?,
    ))
}

fn query_ap_row(
    su: &mut Client,
    t: &Tenant,
    ev: &Bytes16,
) -> Result<ApRowSnap, Box<dyn std::error::Error>> {
    let (tb, eb) = (&t.id[..], &ev[..]);
    let row = su.query_one(
        "SELECT event_type, liability_type, amount_minor, counter_account, reason_code, external_ref, note FROM atago.supplier_ap_settlements WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb],
    )?;
    Ok((
        row.try_get(0)?,
        row.try_get(1)?,
        row.try_get(2)?,
        row.try_get(3)?,
        row.try_get(4)?,
        row.try_get(5)?,
        row.try_get(6)?,
    ))
}

#[test]
fn ar_credit_epsilon_event_type_classification() {
    for ev in [
        EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
        EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
        EVENT_TYPE_DEBT_SETTLEMENT,
        EVENT_TYPE_AP_SETTLEMENT,
        EVENT_TYPE_AR_AP_ADJUSTMENT,
    ] {
        assert!(is_ar_credit_event_type(ev), "expected 3F event type: {ev}");
    }
    assert!(!expects_journal(EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT));
    assert!(expects_journal(EVENT_TYPE_CUSTOMER_DEPOSIT_IN));
    assert!(expects_journal(EVENT_TYPE_DEBT_SETTLEMENT));
    assert!(expects_journal(EVENT_TYPE_AP_SETTLEMENT));
    assert!(expects_journal(EVENT_TYPE_AR_AP_ADJUSTMENT));
    assert!(!is_ar_credit_event_type("sale"));
    assert!(!is_ar_credit_event_type("unknown"));
}

#[test]
#[ignore]
fn pg_ap_settlement_projects_both_liabilities_preserves_v5_and_is_immutable() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let mut t = seed_tenant(&mut su, 1)?;
    let sup = id_for(TAG_SUPPLIER, 1, 1);
    let loc = id_for(TAG_LOCATION, 1, 1);

    let p1 = encode_ap_settlement(
        t.actor,
        &ApSettlement {
            settlement_id: id_for(TAG_REF, 1, 1),
            location_id: loc,
            supplier_id: sup,
            liability_type: ApLiabilityType::ApSupplier,
            paid_minor: 450_000,
            method: TreasuryAccount::CashVault,
            external_ref: "BRK-01".into(),
        },
        id_for(TAG_ENTRY, 1, 1),
        id_for(TAG_ENTRY, 1, 2),
    )?;
    let ev1 = append_payload(&mut su, &mut t, 1, BASE_US + 100, &p1, None)?;

    let p2 = encode_ap_settlement(
        t.actor,
        &ApSettlement {
            settlement_id: id_for(TAG_REF, 1, 2),
            location_id: loc,
            supplier_id: sup,
            liability_type: ApLiabilityType::ApConsignment,
            paid_minor: 300_000,
            method: TreasuryAccount::BankTransfer,
            external_ref: "TRF-KONS-02".into(),
        },
        id_for(TAG_ENTRY, 1, 3),
        id_for(TAG_ENTRY, 1, 4),
    )?;
    let ev2 = append_payload(&mut su, &mut t, 2, BASE_US + 200, &p2, None)?;

    assert_eq!(project(&mut proj, &t)?, 2);
    assert_eq!(project(&mut proj, &t)?, 0);

    assert_eq!(
        query_ap_row(&mut su, &t, &ev1)?,
        (
            "ap_settlement".into(),
            "AP_SUPPLIER".into(),
            450_000,
            "CASH_VAULT".into(),
            String::new(),
            "BRK-01".into(),
            String::new()
        )
    );
    assert_eq!(
        query_ap_row(&mut su, &t, &ev2)?,
        (
            "ap_settlement".into(),
            "AP_CONSIGNMENT".into(),
            300_000,
            "BANK_TRANSFER".into(),
            String::new(),
            "TRF-KONS-02".into(),
            String::new()
        )
    );

    let tb: &[u8] = &t.id;
    let v5_cnt: i64 = su
        .query_one(
            "SELECT COUNT(*) FROM atago.treasury_account_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .try_get(0)?;
    assert_eq!(v5_cnt, 0);

    let eb1: &[u8] = &ev1;
    assert!(su
        .execute(
            "UPDATE atago.supplier_ap_settlements SET amount_minor = 1 WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tb, &eb1],
        )
        .is_err());
    assert!(su
        .execute(
            "DELETE FROM atago.supplier_ap_settlements WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tb, &eb1],
        )
        .is_err());
    Ok(())
}

#[test]
#[ignore]
fn pg_ar_ap_adjustment_customer_fifo_tiebreak_and_supplier_rebate() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let mut t = seed_tenant(&mut su, 2)?;
    let cust = id_for(TAG_CUSTOMER, 2, 1);
    let sup = id_for(TAG_SUPPLIER, 2, 1);
    let loc = id_for(TAG_LOCATION, 2, 1);

    let ps_b = build_credit_sale_v2(&t, 1, cust, loc, 100_000, 1)?;
    let sale_b = append_payload(&mut su, &mut t, 2, BASE_US + 1_000, &ps_b, None)?;
    let ps_a = build_credit_sale_v2(&t, 2, cust, loc, 100_000, 2)?;
    let sale_a = append_payload(&mut su, &mut t, 1, BASE_US + 1_000, &ps_a, None)?;

    let p_adj_ar = encode_ar_ap_adjustment(
        t.actor,
        &ArApAdjustment {
            adjustment_id: id_for(TAG_REF, 2, 1),
            location_id: loc,
            party_type: AdjustmentPartyType::CustomerAr,
            party_id: cust,
            reason_code: AdjustmentReasonCode::BadDebtWriteOff,
            amount_minor: 140_000,
            note: "piutang macet audit".into(),
        },
        id_for(TAG_ENTRY, 2, 20),
        id_for(TAG_ENTRY, 2, 21),
    )?;
    let ev_adj_ar = append_payload(&mut su, &mut t, 3, BASE_US + 2_000, &p_adj_ar, None)?;

    let p_adj_ap = encode_ar_ap_adjustment(
        t.actor,
        &ArApAdjustment {
            adjustment_id: id_for(TAG_REF, 2, 2),
            location_id: loc,
            party_type: AdjustmentPartyType::SupplierAp,
            party_id: sup,
            reason_code: AdjustmentReasonCode::SupplierRebate,
            amount_minor: 75_000,
            note: "rabat triwulan".into(),
        },
        id_for(TAG_ENTRY, 2, 22),
        id_for(TAG_ENTRY, 2, 23),
    )?;
    let ev_adj_ap = append_payload(&mut su, &mut t, 4, BASE_US + 3_000, &p_adj_ap, None)?;

    assert_eq!(project(&mut proj, &t)?, 4);
    assert_eq!(query_invoice(&mut su, &t, &sale_a)?, (0, "PAID".into()));
    assert_eq!(
        query_invoice(&mut su, &t, &sale_b)?,
        (60_000, "PARTIAL".into())
    );
    assert_eq!(
        query_settlement(&mut su, &t, &ev_adj_ar)?,
        (
            "ar_ap_adjustment".into(),
            "FIFO_OLDEST_FIRST".into(),
            String::new(),
            "BAD_DEBT_WRITE_OFF".into(),
            false,
            140_000,
            140_000,
            0,
            false
        )
    );
    assert_eq!(
        query_ap_row(&mut su, &t, &ev_adj_ap)?,
        (
            "ar_ap_adjustment".into(),
            "AP_SUPPLIER".into(),
            75_000,
            "OTHER_INCOME".into(),
            "SUPPLIER_REBATE".into(),
            String::new(),
            "rabat triwulan".into()
        )
    );

    let (tb, eb) = (&t.id[..], &ev_adj_ar[..]);
    let allocs = su.query(
        "SELECT alloc_seq, decode(replace(sale_event_id::text, '-', ''), 'hex'), allocated_minor, remaining_after_minor FROM atago.ar_settlement_allocations WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND settlement_event_id = encode($2::bytea, 'hex')::uuid ORDER BY alloc_seq",
        &[&tb, &eb],
    )?;
    assert_eq!(allocs.len(), 2);
    let r0 = allocs.first().ok_or("missing alloc 0")?;
    let r1 = allocs.get(1).ok_or("missing alloc 1")?;
    assert_eq!(r0.try_get::<_, Vec<u8>>(1)?, sale_a.to_vec());
    assert_eq!(r0.try_get::<_, i64>(2)?, 100_000);
    assert_eq!(r1.try_get::<_, Vec<u8>>(1)?, sale_b.to_vec());
    assert_eq!(r1.try_get::<_, i64>(2)?, 40_000);

    let adv_cnt: i64 = su
        .query_one(
            "SELECT COUNT(*) FROM atago.customer_advance_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .try_get(0)?;
    assert_eq!(adv_cnt, 0);
    Ok(())
}

#[test]
#[ignore]
fn pg_ar_ap_adjustment_abnormal_over_writeoff_orphan_after_reversal_and_full_lifecycle(
) -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let mut t = seed_tenant(&mut su, 3)?;
    let loc = id_for(TAG_LOCATION, 3, 1);

    // E1: Over-writeoff (open 50_000, write-off 80_000 -> unapplied 30_000, needs_review = true)
    let c1 = id_for(TAG_CUSTOMER, 3, 1);
    let ps1 = build_credit_sale_v2(&t, 1, c1, loc, 50_000, 1)?;
    let sale1 = append_payload(&mut su, &mut t, 1, BASE_US + 100, &ps1, None)?;
    let padj1 = encode_ar_ap_adjustment(
        t.actor,
        &ArApAdjustment {
            adjustment_id: id_for(TAG_REF, 3, 1),
            location_id: loc,
            party_type: AdjustmentPartyType::CustomerAr,
            party_id: c1,
            reason_code: AdjustmentReasonCode::BadDebtWriteOff,
            amount_minor: 80_000,
            note: "kelebihan hapus buku".into(),
        },
        id_for(TAG_ENTRY, 3, 20),
        id_for(TAG_ENTRY, 3, 21),
    )?;
    let ev_e1 = append_payload(&mut su, &mut t, 2, BASE_US + 200, &padj1, None)?;

    // E2: Orphan adjustment (no open invoices -> applied 0, unapplied 15_000, needs_review = true)
    let c2 = id_for(TAG_CUSTOMER, 3, 2);
    let padj2 = encode_ar_ap_adjustment(
        t.actor,
        &ArApAdjustment {
            adjustment_id: id_for(TAG_REF, 3, 2),
            location_id: loc,
            party_type: AdjustmentPartyType::CustomerAr,
            party_id: c2,
            reason_code: AdjustmentReasonCode::SettlementRoundingWaiver,
            amount_minor: 15_000,
            note: "orphan tanpa faktur".into(),
        },
        id_for(TAG_ENTRY, 3, 22),
        id_for(TAG_ENTRY, 3, 23),
    )?;
    let ev_e2 = append_payload(&mut su, &mut t, 3, BASE_US + 300, &padj2, None)?;

    // E3: Adjustment after sale_reversal -> reversed invoice untouched, unapplied = 20_000
    let c3 = id_for(TAG_CUSTOMER, 3, 3);
    let ps3 = build_credit_sale_v2(&t, 2, c3, loc, 90_000, 3)?;
    let sale3 = append_payload(&mut su, &mut t, 4, BASE_US + 400, &ps3, None)?;
    let prev3 = build_sale_reversal(&t, sale3, 90_000, 4)?;
    append_payload(&mut su, &mut t, 5, BASE_US + 500, &prev3, Some(sale3))?;
    let padj3 = encode_ar_ap_adjustment(
        t.actor,
        &ArApAdjustment {
            adjustment_id: id_for(TAG_REF, 3, 3),
            location_id: loc,
            party_type: AdjustmentPartyType::CustomerAr,
            party_id: c3,
            reason_code: AdjustmentReasonCode::BadDebtWriteOff,
            amount_minor: 20_000,
            note: "setelah reversal".into(),
        },
        id_for(TAG_ENTRY, 3, 24),
        id_for(TAG_ENTRY, 3, 25),
    )?;
    let ev_e3 = append_payload(&mut su, &mut t, 6, BASE_US + 600, &padj3, None)?;

    // E4: Full lifecycle: credit sale 100k -> debt_settlement 40k -> sales_return 50k -> waiver 10k
    let c4 = id_for(TAG_CUSTOMER, 3, 4);
    let ps4 = build_credit_sale_v2(&t, 3, c4, loc, 100_000, 5)?;
    let sale4 = append_payload(&mut su, &mut t, 7, BASE_US + 700, &ps4, None)?;
    let pset4 = encode_debt_settlement(
        t.actor,
        &DebtSettlement {
            customer_id: c4,
            location_id: loc,
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 40_000,
            method: CustomerPaymentMethod::Cash,
            specific_invoices: Vec::new(),
        },
        DebtSettlementJournalSplit {
            ar_minor: 40_000,
            advance_minor: 0,
        },
        id_for(TAG_ENTRY, 3, 26),
        id_for(TAG_ENTRY, 3, 27),
        None,
    )?;
    append_payload(&mut su, &mut t, 8, BASE_US + 800, &pset4, None)?;
    let pret4 = build_ar_sales_return(&t, sale4, c4, loc, 50_000, 15)?;
    append_payload(&mut su, &mut t, 9, BASE_US + 900, &pret4, None)?;
    let pwaiv4 = encode_ar_ap_adjustment(
        t.actor,
        &ArApAdjustment {
            adjustment_id: id_for(TAG_REF, 3, 4),
            location_id: loc,
            party_type: AdjustmentPartyType::CustomerAr,
            party_id: c4,
            reason_code: AdjustmentReasonCode::SettlementRoundingWaiver,
            amount_minor: 10_000,
            note: "pembulatan pelunasan akhir".into(),
        },
        id_for(TAG_ENTRY, 3, 32),
        id_for(TAG_ENTRY, 3, 33),
    )?;
    let ev_e4 = append_payload(&mut su, &mut t, 10, BASE_US + 1_000, &pwaiv4, None)?;

    assert_eq!(project(&mut proj, &t)?, 10);

    assert_eq!(query_invoice(&mut su, &t, &sale1)?, (0, "PAID".into()));
    let s_e1 = query_settlement(&mut su, &t, &ev_e1)?;
    assert_eq!((s_e1.6, s_e1.7, s_e1.8), (50_000, 30_000, true));

    let s_e2 = query_settlement(&mut su, &t, &ev_e2)?;
    assert_eq!((s_e2.6, s_e2.7, s_e2.8), (0, 15_000, true));

    assert_eq!(
        query_invoice(&mut su, &t, &sale3)?,
        (0, INVOICE_STATUS_REVERSED.into())
    );
    let s_e3 = query_settlement(&mut su, &t, &ev_e3)?;
    assert_eq!((s_e3.6, s_e3.7, s_e3.8), (0, 20_000, true));

    assert_eq!(query_invoice(&mut su, &t, &sale4)?, (0, "PAID".into()));
    let s_e4 = query_settlement(&mut su, &t, &ev_e4)?;
    assert_eq!((s_e4.6, s_e4.7, s_e4.8), (10_000, 0, false));
    Ok(())
}

#[test]
#[ignore]
fn pg_epsilon_tampered_journal_reversal_block_and_tenant_rls_isolation() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;

    // E5a: Tampered journal on ap_settlement -> JournalEntriesMismatch, zero AP rows
    let mut t4 = seed_tenant(&mut su, 4)?;
    let p_ap4 = encode_ap_settlement(
        t4.actor,
        &ApSettlement {
            settlement_id: id_for(TAG_REF, 4, 1),
            location_id: id_for(TAG_LOCATION, 4, 1),
            supplier_id: id_for(TAG_SUPPLIER, 4, 1),
            liability_type: ApLiabilityType::ApSupplier,
            paid_minor: 100_000,
            method: TreasuryAccount::CashVault,
            external_ref: "TAMPER".into(),
        },
        id_for(TAG_ENTRY, 4, 1),
        id_for(TAG_ENTRY, 4, 2),
    )?;
    let tampered_rows = vec![
        JournalRow {
            entry_id: id_for(TAG_ENTRY, 4, 1),
            account_code: "AP_SUPPLIER".into(),
            side: JournalSide::Debit,
            amount_minor: 99_999,
        },
        JournalRow {
            entry_id: id_for(TAG_ENTRY, 4, 2),
            account_code: "CASH_VAULT".into(),
            side: JournalSide::Credit,
            amount_minor: 99_999,
        },
    ];
    append_ledger(
        &mut su,
        &mut t4,
        &LedgerAppend {
            ev: 1,
            occurred_at_us: BASE_US + 100,
            payload: &p_ap4,
            policy: "REQUIRED",
            rows: &tampered_rows,
            reversal_of: None,
        },
    )?;
    assert_eq!(
        project(&mut proj, &t4),
        Err(ProjectorError::JournalEntriesMismatch)
    );

    // E5b: Malformed ar_ap_adjustment payload -> MalformedEventPayload
    let mut t5 = seed_tenant(&mut su, 5)?;
    let bad_entries = [
        (id_for(TAG_ENTRY, 5, 1), "AP_SUPPLIER", "DEBIT", 50_000),
        (id_for(TAG_ENTRY, 5, 2), "OTHER_INCOME", "CREDIT", 50_000),
    ];
    let bad_payload = encode(&CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t5.actor)),
                (KEY_ENTRIES, encode_entries_cbor(&bad_entries)),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_AR_AP_ADJUSTMENT)),
    ]))
    .map_err(|e| format!("{e:?}"))?;
    append_payload(&mut su, &mut t5, 1, BASE_US + 100, &bad_payload, None)?;
    assert_eq!(
        project(&mut proj, &t5),
        Err(ProjectorError::MalformedEventPayload)
    );

    // E5c: General reversal targeting ap_settlement -> InvalidReversalTarget
    let mut t6 = seed_tenant(&mut su, 6)?;
    let p_ap6 = encode_ap_settlement(
        t6.actor,
        &ApSettlement {
            settlement_id: id_for(TAG_REF, 6, 1),
            location_id: id_for(TAG_LOCATION, 6, 1),
            supplier_id: id_for(TAG_SUPPLIER, 6, 1),
            liability_type: ApLiabilityType::ApSupplier,
            paid_minor: 220_000,
            method: TreasuryAccount::CashVault,
            external_ref: "OK-T6".into(),
        },
        id_for(TAG_ENTRY, 6, 1),
        id_for(TAG_ENTRY, 6, 2),
    )?;
    let ev_ap6 = append_payload(&mut su, &mut t6, 1, BASE_US + 100, &p_ap6, None)?;
    assert_eq!(project(&mut proj, &t6)?, 1);
    let rev_ap6 = build_general_reversal(&t6, ev_ap6, "CASH_VAULT", "AP_SUPPLIER", 220_000, 3)?;
    append_payload(&mut su, &mut t6, 2, BASE_US + 200, &rev_ap6, Some(ev_ap6))?;
    assert_eq!(
        project(&mut proj, &t6),
        Err(ProjectorError::InvalidReversalTarget)
    );

    // E5d: General reversal targeting ar_ap_adjustment -> InvalidReversalTarget
    let mut t7 = seed_tenant(&mut su, 7)?;
    let p_adj7 = encode_ar_ap_adjustment(
        t7.actor,
        &ArApAdjustment {
            adjustment_id: id_for(TAG_REF, 7, 1),
            location_id: id_for(TAG_LOCATION, 7, 1),
            party_type: AdjustmentPartyType::SupplierAp,
            party_id: id_for(TAG_SUPPLIER, 7, 1),
            reason_code: AdjustmentReasonCode::SupplierRebate,
            amount_minor: 33_000,
            note: "rebate T7".into(),
        },
        id_for(TAG_ENTRY, 7, 1),
        id_for(TAG_ENTRY, 7, 2),
    )?;
    let ev_adj7 = append_payload(&mut su, &mut t7, 1, BASE_US + 100, &p_adj7, None)?;
    assert_eq!(project(&mut proj, &t7)?, 1);
    let rev_adj7 = build_general_reversal(&t7, ev_adj7, "OTHER_INCOME", "AP_SUPPLIER", 33_000, 3)?;
    append_payload(&mut su, &mut t7, 2, BASE_US + 200, &rev_adj7, Some(ev_adj7))?;
    assert_eq!(
        project(&mut proj, &t7),
        Err(ProjectorError::InvalidReversalTarget)
    );

    // E5e: Multi-tenant RLS isolation via atago_owner_reader (t6 sees only t6, never t7)
    let mut owner = connect_as("atago_owner_reader")?;
    let mut otx = owner.transaction()?;
    let sess6: &[u8] = &t6.owner_session;
    otx.execute(
        "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex')::uuid::text, true)",
        &[&sess6],
    )?;
    let visible = otx.query(
        "SELECT decode(replace(event_id::text, '-', ''), 'hex'), external_ref FROM atago.supplier_ap_settlements",
        &[],
    )?;
    otx.commit()?;
    assert_eq!(visible.len(), 1);
    let only = visible.first().ok_or("missing visible row")?;
    assert_eq!(only.try_get::<_, Vec<u8>>(0)?, ev_ap6.to_vec());
    assert_eq!(only.try_get::<_, String>(1)?, "OK-T6");
    Ok(())
}
