//! PostgreSQL E2E tests for Fase 12B-3F irisan `3F-delta` (migration `0043`):
//! `ar_open_invoices`, `ar_settlements`, `ar_settlement_allocations`, `debt_settlement`
//! (FIFO tie-break, SPECIFIC_INVOICES, overpayment -> advance), and AR/advance hooks on
//! `sale` v2, `sales_return`, and `sale_reversal` — including abnormal & fail-closed cases.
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

use atago_core::ar_allocation::SpecificInvoiceAllocation;
use atago_core::ar_credit_common::CustomerPaymentMethod;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    EXT_NS_RETURNS, EXT_NS_STEP_UP, INVENTORY_SCHEMA_VERSION, KEY_ACCOUNT_CODE, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_EXT, KEY_REVERSAL_OF,
    KEY_SCHEMA, KEY_TYPE, SALE_V2_SCHEMA_VERSION, UUID_LEN,
};
use atago_core::customer_deposit_in::{encode_customer_deposit_in, CustomerDepositIn};
use atago_core::debt_settlement::{
    encode_debt_settlement, AllocationMode, DebtSettlement, DebtSettlementJournalSplit,
    EVENT_TYPE_DEBT_SETTLEMENT,
};
use atago_core::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};
use atago_core::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION};
use atago_core::sale_journal_match::{
    ACCOUNT_AR_RECEIVABLE, ACCOUNT_CASH_DRAWER, ACCOUNT_CUSTOMER_ADVANCE_LIABILITY, ACCOUNT_SALES,
};
use atago_core::sales_return::EVENT_TYPE_SALES_RETURN;
use atago_core::sales_return_journal_match::ACCOUNT_SALES_RETURN;
use atago_projector::ar_credit_writer::{expects_journal, is_ar_credit_event_type};
use atago_projector::ar_invoice_writer::INVOICE_STATUS_REVERSED;
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, NoTls};

type Bytes16 = [u8; UUID_LEN];
type TestResult = Result<(), Box<dyn std::error::Error>>;
type SettlementSnap = (i64, i64, i64, i64, i64, bool);

const BASE_US: i64 = 1_797_000_000_000_000;
const UNIT: u64 = 10_000;
const TAG_TENANT: u8 = 0x10;
const TAG_ACTOR: u8 = 0x20;
const TAG_DEVICE: u8 = 0x30;
const TAG_SESSION: u8 = 0x40;
const TAG_OWNER_SESSION: u8 = 0x41;
const TAG_CUSTOMER: u8 = 0x50;
const TAG_LOCATION: u8 = 0x60;
const TAG_ITEM: u8 = 0x65;
const TAG_INTENT: u8 = 0x68;
const TAG_ENTRY: u8 = 0x70;
const TAG_RETURN: u8 = 0x75;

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

struct SaleSpec {
    seq: u64,
    customer: Bytes16,
    location: Bytes16,
    item: Bytes16,
    ar_minor: u64,
    advance_minor: u64,
    cash_minor: u64,
    tag_seed: u8,
}

struct ReturnSpec {
    ret_id: Bytes16,
    location: Bytes16,
    original_sale: Bytes16,
    customer: Bytes16,
    item: Bytes16,
    method_code: &'static str,
    credit_account: &'static str,
    refund_minor: u64,
    entry_seed: u8,
}

fn id_for(tag: u8, no: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x3f, 0xd0, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, tag, no, 0xbb, n,
    ]
}

fn ev_id_for(no: u8, ev: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x3f, 0xd0, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, no, 0xdd, ev,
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
        &[&tb, &format!("Toko 3F-Delta {no}")],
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
    hash[0] = t.no;
    hash[31] = item.ev;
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

fn build_sale_v2(t: &Tenant, spec: &SaleSpec) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let total = spec.ar_minor + spec.advance_minor + spec.cash_minor;
    let intent = id_for(TAG_INTENT, t.no, spec.tag_seed);
    let mut legs: Vec<Vec<(&str, CborValue<'_>)>> = Vec::new();
    let mut jrows: Vec<(Bytes16, &str, &str, u64)> = Vec::new();
    let mut k = spec.tag_seed.saturating_mul(4);
    if spec.ar_minor > 0 {
        legs.push(vec![
            ("amount_minor", CborValue::Uint(spec.ar_minor)),
            ("method_code", CborValue::Text("AR_CREDIT")),
        ]);
        jrows.push((
            id_for(TAG_ENTRY, t.no, k),
            ACCOUNT_AR_RECEIVABLE,
            "DEBIT",
            spec.ar_minor,
        ));
        k = k.saturating_add(1);
    }
    if spec.advance_minor > 0 {
        legs.push(vec![
            ("amount_minor", CborValue::Uint(spec.advance_minor)),
            ("method_code", CborValue::Text("CUSTOMER_ADVANCE")),
        ]);
        jrows.push((
            id_for(TAG_ENTRY, t.no, k),
            ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            "DEBIT",
            spec.advance_minor,
        ));
        k = k.saturating_add(1);
    }
    if spec.cash_minor > 0 {
        legs.push(vec![
            ("amount_minor", CborValue::Uint(spec.cash_minor)),
            ("method_code", CborValue::Text("CASH")),
        ]);
        jrows.push((
            id_for(TAG_ENTRY, t.no, k),
            ACCOUNT_CASH_DRAWER,
            "DEBIT",
            spec.cash_minor,
        ));
        k = k.saturating_add(1);
    }
    jrows.push((id_for(TAG_ENTRY, t.no, k), ACCOUNT_SALES, "CREDIT", total));
    let line = vec![
        ("base_qty_scaled", CborValue::Uint(UNIT)),
        ("item_id", CborValue::Bytes(&spec.item)),
        ("line_discount_minor", CborValue::Uint(0)),
        ("line_net_minor", CborValue::Uint(total)),
        ("line_subtotal_minor", CborValue::Uint(total)),
        ("qty_scaled", CborValue::Uint(UNIT)),
        ("unit_price_minor", CborValue::Uint(total)),
        ("uom_code", CborValue::Text("PCS")),
    ];
    let pack = CborValue::Map(vec![
        ("client_intent_id", CborValue::Bytes(&intent)),
        ("customer_id", CborValue::Bytes(&spec.customer)),
        ("lines", CborValue::MapList(vec![line])),
        ("location_id", CborValue::Bytes(&spec.location)),
        ("manual_discount_minor", CborValue::Uint(0)),
        ("order_label", CborValue::Text("")),
        ("payment_legs", CborValue::MapList(legs)),
        ("policy_epoch", CborValue::Uint(1)),
        ("price_book_code", CborValue::Text("WALK_IN")),
        ("receipt_seq", CborValue::Uint(spec.seq)),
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
                (KEY_ENTRIES, encode_entries_cbor(&jrows)),
                (KEY_EXT, CborValue::Map(vec![("sembako_pack", pack)])),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_SALE)),
    ]);
    Ok(encode(&root)?)
}

fn build_sales_return(
    t: &Tenant,
    spec: &ReturnSpec,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let e1 = id_for(TAG_ENTRY, t.no, spec.entry_seed);
    let e2 = id_for(TAG_ENTRY, t.no, spec.entry_seed.saturating_add(1));
    let jrows = [
        (e1, ACCOUNT_SALES_RETURN, "DEBIT", spec.refund_minor),
        (e2, spec.credit_account, "CREDIT", spec.refund_minor),
    ];
    let line = vec![
        ("base_qty_scaled", CborValue::Uint(UNIT)),
        ("item_id", CborValue::Bytes(&spec.item)),
        ("qty_scaled", CborValue::Uint(UNIT)),
        ("refund_minor", CborValue::Uint(spec.refund_minor)),
        ("restock", CborValue::Uint(0)),
        ("uom_code", CborValue::Text("PCS")),
    ];
    let returns = CborValue::Map(vec![
        ("customer_id", CborValue::Bytes(&spec.customer)),
        ("lines", CborValue::MapList(vec![line])),
        ("location_id", CborValue::Bytes(&spec.location)),
        (
            "original_sale_event_id",
            CborValue::Bytes(&spec.original_sale),
        ),
        ("refund_method_code", CborValue::Text(spec.method_code)),
        ("return_id", CborValue::Bytes(&spec.ret_id)),
    ]);
    let step_up = to_step_up_cbor(&StepUpEvidence {
        reason_code: StepUpReasonCode::SalesReturn,
        threshold_value: 0,
        observed_value: spec.refund_minor,
    })?;
    let root = CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t.actor)),
                (KEY_ENTRIES, encode_entries_cbor(&jrows)),
                (
                    KEY_EXT,
                    CborValue::Map(vec![(EXT_NS_RETURNS, returns), (EXT_NS_STEP_UP, step_up)]),
                ),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(INVENTORY_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_SALES_RETURN)),
    ]);
    Ok(encode(&root)?)
}

fn build_sale_reversal(
    t: &Tenant,
    parent_sale_id: Bytes16,
    parent_payload: &[u8],
    entry_seed: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (parent_root, _) = decode_payload(parent_payload).map_err(|e| format!("{e:?}"))?;
    let parent_rows = extract_journal_rows(&parent_root).map_err(|e| format!("{e:?}"))?;
    let mut mirrored: Vec<(Bytes16, String, &str, u64)> = Vec::with_capacity(parent_rows.len());
    for (idx, row) in parent_rows.iter().enumerate() {
        let seed = entry_seed.saturating_add(u8::try_from(idx)?);
        let dir = match row.side {
            JournalSide::Debit => "CREDIT",
            JournalSide::Credit => "DEBIT",
        };
        mirrored.push((
            id_for(TAG_ENTRY, t.no, seed),
            row.account_code.clone(),
            dir,
            u64::try_from(row.amount_minor)?,
        ));
    }
    let list: Vec<Vec<(&str, CborValue<'_>)>> = mirrored
        .iter()
        .map(|(eid, acct, dir, amt)| {
            vec![
                (KEY_ACCOUNT_CODE, CborValue::Text(acct.as_str())),
                (KEY_AMOUNT_MINOR, CborValue::Uint(*amt)),
                (KEY_DIRECTION, CborValue::Text(dir)),
                (KEY_ENTRY_ID, CborValue::Bytes(eid)),
            ]
        })
        .collect();
    let root = CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t.actor)),
                (KEY_ENTRIES, CborValue::MapList(list)),
                (KEY_REVERSAL_OF, CborValue::Bytes(&parent_sale_id)),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_SALE_REVERSAL)),
    ]);
    Ok(encode(&root)?)
}

fn build_general_reversal(
    t: &Tenant,
    parent_event_id: Bytes16,
    parent_payload: &[u8],
    entry_seed: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (parent_root, _) = decode_payload(parent_payload).map_err(|e| format!("{e:?}"))?;
    let parent_rows = extract_journal_rows(&parent_root).map_err(|e| format!("{e:?}"))?;
    let mut mirrored: Vec<(Bytes16, String, &str, u64)> = Vec::with_capacity(parent_rows.len());
    for (idx, row) in parent_rows.iter().enumerate() {
        let seed = entry_seed.saturating_add(u8::try_from(idx)?);
        let dir = match row.side {
            JournalSide::Debit => "CREDIT",
            JournalSide::Credit => "DEBIT",
        };
        mirrored.push((
            id_for(TAG_ENTRY, t.no, seed),
            row.account_code.clone(),
            dir,
            u64::try_from(row.amount_minor)?,
        ));
    }
    let list: Vec<Vec<(&str, CborValue<'_>)>> = mirrored
        .iter()
        .map(|(eid, acct, dir, amt)| {
            vec![
                (KEY_ACCOUNT_CODE, CborValue::Text(acct.as_str())),
                (KEY_AMOUNT_MINOR, CborValue::Uint(*amt)),
                (KEY_DIRECTION, CborValue::Text(dir)),
                (KEY_ENTRY_ID, CborValue::Bytes(eid)),
            ]
        })
        .collect();
    let root = CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t.actor)),
                (KEY_ENTRIES, CborValue::MapList(list)),
                (KEY_REVERSAL_OF, CborValue::Bytes(&parent_event_id)),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text("general_reversal")),
    ]);
    Ok(encode(&root)?)
}

fn query_invoice(
    su: &mut Client,
    tenant: &Bytes16,
    sale_ev: &Bytes16,
) -> Result<(i64, i64, String, bool), Box<dyn std::error::Error>> {
    let (tb, sb) = (&tenant[..], &sale_ev[..]);
    let row = su.query_one(
        "SELECT original_minor, remaining_minor, status, needs_review FROM atago.ar_open_invoices WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND sale_event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &sb],
    )?;
    Ok((
        row.try_get(0)?,
        row.try_get(1)?,
        row.try_get(2)?,
        row.try_get(3)?,
    ))
}

fn query_settlement(
    su: &mut Client,
    tenant: &Bytes16,
    ev: &Bytes16,
) -> Result<SettlementSnap, Box<dyn std::error::Error>> {
    let (tb, eb) = (&tenant[..], &ev[..]);
    let row = su.query_one(
        "SELECT paid_minor, ar_minor, advance_minor, applied_minor, unapplied_minor, needs_review FROM atago.ar_settlements WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb],
    )?;
    Ok((
        row.try_get(0)?,
        row.try_get(1)?,
        row.try_get(2)?,
        row.try_get(3)?,
        row.try_get(4)?,
        row.try_get(5)?,
    ))
}

fn query_advance(
    su: &mut Client,
    tenant: &Bytes16,
    cust: &Bytes16,
) -> Result<(i64, bool), Box<dyn std::error::Error>> {
    let (tb, cb) = (&tenant[..], &cust[..]);
    let row = su.query_one(
        "SELECT balance_minor, needs_review FROM atago.customer_advance_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND customer_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &cb],
    )?;
    Ok((row.try_get(0)?, row.try_get(1)?))
}

fn query_return_review(
    su: &mut Client,
    tenant: &Bytes16,
    ret_ev: &Bytes16,
) -> Result<bool, Box<dyn std::error::Error>> {
    let (tb, rb) = (&tenant[..], &ret_ev[..]);
    let row = su.query_one(
        "SELECT needs_review FROM atago.sales_return_lines WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND return_event_id = encode($2::bytea, 'hex')::uuid AND return_line_no = 0",
        &[&tb, &rb],
    )?;
    Ok(row.try_get(0)?)
}

fn assert_immutable_0043(su: &mut Client, tenant: &Bytes16, ev: &Bytes16) -> TestResult {
    let (tb, eb) = (&tenant[..], &ev[..]);
    let upd_s = su.execute(
        "UPDATE atago.ar_settlements SET needs_review = true WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb],
    );
    assert!(upd_s.is_err(), "UPDATE on ar_settlements must be blocked");
    let del_s = su.execute(
        "DELETE FROM atago.ar_settlements WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb],
    );
    assert!(del_s.is_err(), "DELETE on ar_settlements must be blocked");
    let upd_a = su.execute(
        "UPDATE atago.ar_settlement_allocations SET allocated_minor = 1 WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND settlement_event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb],
    );
    assert!(
        upd_a.is_err(),
        "UPDATE on ar_settlement_allocations must be blocked"
    );
    let del_a = su.execute(
        "DELETE FROM atago.ar_settlement_allocations WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND settlement_event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb],
    );
    assert!(
        del_a.is_err(),
        "DELETE on ar_settlement_allocations must be blocked"
    );
    Ok(())
}

#[test]
fn ar_credit_delta_event_type_classification() {
    assert!(is_ar_credit_event_type(EVENT_TYPE_DEBT_SETTLEMENT));
    assert!(expects_journal(EVENT_TYPE_DEBT_SETTLEMENT));
    assert_eq!(INVOICE_STATUS_REVERSED, "REVERSED");
    assert!(!is_ar_credit_event_type("ap_settlement"));
    assert!(!is_ar_credit_event_type("ar_ap_adjustment"));
}

#[test]
#[ignore]
fn ar_credit_delta_fifo_tiebreaker_advance_deduction_and_idempotency() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let mut t = seed_tenant(&mut su, 1)?;
    let cust = id_for(TAG_CUSTOMER, 1, 1);
    let loc = id_for(TAG_LOCATION, 1, 1);
    let item = id_for(TAG_ITEM, 1, 1);

    let dep = encode_customer_deposit_in(
        t.actor,
        &CustomerDepositIn {
            customer_id: cust,
            location_id: loc,
            amount_minor: 100_000,
            method: CustomerPaymentMethod::Cash,
            note: "DP awal".to_owned(),
        },
        id_for(TAG_ENTRY, 1, 1),
        id_for(TAG_ENTRY, 1, 2),
    )?;
    append_payload(&mut su, &mut t, 0x01, BASE_US, &dep, None)?;

    // Two sales with IDENTICAL timestamp BASE_US+10: ev 0x10 must beat ev 0x11 by UUID tie-break.
    // Third sale has smaller UUID 0x05 but LATER timestamp BASE_US+100: must be allocated last.
    let s1_payload = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 1,
            customer: cust,
            location: loc,
            item,
            ar_minor: 60_000,
            advance_minor: 40_000,
            cash_minor: 0,
            tag_seed: 2,
        },
    )?;
    let s1 = append_payload(&mut su, &mut t, 0x10, BASE_US + 10, &s1_payload, None)?;

    let s2_payload = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 2,
            customer: cust,
            location: loc,
            item,
            ar_minor: 50_000,
            advance_minor: 0,
            cash_minor: 0,
            tag_seed: 3,
        },
    )?;
    let s2 = append_payload(&mut su, &mut t, 0x11, BASE_US + 10, &s2_payload, None)?;

    let s3_payload = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 3,
            customer: cust,
            location: loc,
            item,
            ar_minor: 30_000,
            advance_minor: 0,
            cash_minor: 0,
            tag_seed: 4,
        },
    )?;
    let s3 = append_payload(&mut su, &mut t, 0x05, BASE_US + 100, &s3_payload, None)?;

    let settle_payload = encode_debt_settlement(
        t.actor,
        &DebtSettlement {
            customer_id: cust,
            location_id: loc,
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 80_000,
            method: CustomerPaymentMethod::Cash,
            specific_invoices: Vec::new(),
        },
        DebtSettlementJournalSplit {
            ar_minor: 80_000,
            advance_minor: 0,
        },
        id_for(TAG_ENTRY, 1, 30),
        id_for(TAG_ENTRY, 1, 31),
        None,
    )?;
    let st_ev = append_payload(&mut su, &mut t, 0x20, BASE_US + 200, &settle_payload, None)?;

    let r1 = run_projection_batch(&mut proj, &t.session, &t.id, DEFAULT_PROJECTION_BATCH_SIZE)?;
    assert_eq!(r1.events_scanned, 5);
    assert_eq!(query_advance(&mut su, &t.id, &cust)?, (60_000, false));
    assert_eq!(
        query_invoice(&mut su, &t.id, &s1)?,
        (60_000, 0, "PAID".to_owned(), false)
    );
    assert_eq!(
        query_invoice(&mut su, &t.id, &s2)?,
        (50_000, 30_000, "PARTIAL".to_owned(), false)
    );
    assert_eq!(
        query_invoice(&mut su, &t.id, &s3)?,
        (30_000, 30_000, "OPEN".to_owned(), false)
    );
    assert_eq!(
        query_settlement(&mut su, &t.id, &st_ev)?,
        (80_000, 80_000, 0, 80_000, 0, false)
    );

    let tb: &[u8] = &t.id;
    let seb: &[u8] = &st_ev;
    let allocs = su.query(
        "SELECT alloc_seq, uuid_send(sale_event_id), allocated_minor, remaining_after_minor FROM atago.ar_settlement_allocations WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND settlement_event_id = encode($2::bytea, 'hex')::uuid ORDER BY alloc_seq ASC",
        &[&tb, &seb],
    )?;
    assert_eq!(allocs.len(), 2);
    let a0 = allocs.first().ok_or("missing alloc 0")?;
    let a1 = allocs.get(1).ok_or("missing alloc 1")?;
    assert_eq!(a0.try_get::<_, i32>(0)?, 0);
    assert_eq!(a0.try_get::<_, Vec<u8>>(1)?, s1.to_vec());
    assert_eq!(a0.try_get::<_, i64>(2)?, 60_000);
    assert_eq!(a0.try_get::<_, i64>(3)?, 0);
    assert_eq!(a1.try_get::<_, i32>(0)?, 1);
    assert_eq!(a1.try_get::<_, Vec<u8>>(1)?, s2.to_vec());
    assert_eq!(a1.try_get::<_, i64>(2)?, 20_000);
    assert_eq!(a1.try_get::<_, i64>(3)?, 30_000);

    let treasury_cnt: i64 = su
        .query_one(
            "SELECT COUNT(*) FROM atago.treasury_account_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .try_get(0)?;
    assert_eq!(treasury_cnt, 0);
    assert_immutable_0043(&mut su, &t.id, &st_ev)?;

    let r2 = run_projection_batch(&mut proj, &t.session, &t.id, DEFAULT_PROJECTION_BATCH_SIZE)?;
    assert_eq!(r2.events_scanned, 0);
    assert_eq!(
        query_invoice(&mut su, &t.id, &s2)?,
        (50_000, 30_000, "PARTIAL".to_owned(), false)
    );
    Ok(())
}

#[test]
#[ignore]
fn ar_credit_delta_specific_overpayment_and_out_of_order_abnormal_cases() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let mut t = seed_tenant(&mut su, 2)?;
    let cust_a = id_for(TAG_CUSTOMER, 2, 1);
    let cust_b = id_for(TAG_CUSTOMER, 2, 2);
    let cust_c = id_for(TAG_CUSTOMER, 2, 3);
    let cust_d = id_for(TAG_CUSTOMER, 2, 4);
    let loc = id_for(TAG_LOCATION, 2, 1);
    let item = id_for(TAG_ITEM, 2, 1);

    // A1: FIFO settlement arrives before offline invoice -> unapplied + needs_review, no halt.
    let ooo_settle = encode_debt_settlement(
        t.actor,
        &DebtSettlement {
            customer_id: cust_a,
            location_id: loc,
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 45_000,
            method: CustomerPaymentMethod::BankQris,
            specific_invoices: Vec::new(),
        },
        DebtSettlementJournalSplit {
            ar_minor: 45_000,
            advance_minor: 0,
        },
        id_for(TAG_ENTRY, 2, 1),
        id_for(TAG_ENTRY, 2, 2),
        None,
    )?;
    let ooo_ev = append_payload(&mut su, &mut t, 0x01, BASE_US, &ooo_settle, None)?;
    let late_sale = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 1,
            customer: cust_a,
            location: loc,
            item,
            ar_minor: 45_000,
            advance_minor: 0,
            cash_minor: 0,
            tag_seed: 2,
        },
    )?;
    let late_ev = append_payload(&mut su, &mut t, 0x02, BASE_US + 10, &late_sale, None)?;

    // A2: Advance sale arrives before deposit -> negative balance & sticky needs_review latch.
    let neg_sale = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 2,
            customer: cust_b,
            location: loc,
            item,
            ar_minor: 0,
            advance_minor: 30_000,
            cash_minor: 0,
            tag_seed: 3,
        },
    )?;
    append_payload(&mut su, &mut t, 0x03, BASE_US + 20, &neg_sale, None)?;
    let later_dep = encode_customer_deposit_in(
        t.actor,
        &CustomerDepositIn {
            customer_id: cust_b,
            location_id: loc,
            amount_minor: 50_000,
            method: CustomerPaymentMethod::Cash,
            note: "DP susulan".to_owned(),
        },
        id_for(TAG_ENTRY, 2, 20),
        id_for(TAG_ENTRY, 2, 21),
    )?;
    append_payload(&mut su, &mut t, 0x04, BASE_US + 30, &later_dep, None)?;

    // A3: SPECIFIC_INVOICES + overpayment to advance + over-allocated + other customer + missing + PAID.
    let c1_p = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 3,
            customer: cust_c,
            location: loc,
            item,
            ar_minor: 40_000,
            advance_minor: 0,
            cash_minor: 0,
            tag_seed: 6,
        },
    )?;
    let inv_c1 = append_payload(&mut su, &mut t, 0x10, BASE_US + 40, &c1_p, None)?;
    let c2_p = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 4,
            customer: cust_c,
            location: loc,
            item,
            ar_minor: 20_000,
            advance_minor: 0,
            cash_minor: 0,
            tag_seed: 7,
        },
    )?;
    let inv_c2 = append_payload(&mut su, &mut t, 0x11, BASE_US + 35, &c2_p, None)?;
    let d1_p = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 5,
            customer: cust_d,
            location: loc,
            item,
            ar_minor: 70_000,
            advance_minor: 0,
            cash_minor: 0,
            tag_seed: 8,
        },
    )?;
    let inv_d1 = append_payload(&mut su, &mut t, 0x12, BASE_US + 45, &d1_p, None)?;
    let pay_c2 = encode_debt_settlement(
        t.actor,
        &DebtSettlement {
            customer_id: cust_c,
            location_id: loc,
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 20_000,
            method: CustomerPaymentMethod::Cash,
            specific_invoices: Vec::new(),
        },
        DebtSettlementJournalSplit {
            ar_minor: 20_000,
            advance_minor: 0,
        },
        id_for(TAG_ENTRY, 2, 40),
        id_for(TAG_ENTRY, 2, 41),
        None,
    )?;
    append_payload(&mut su, &mut t, 0x13, BASE_US + 50, &pay_c2, None)?;

    let inv_missing = ev_id_for(2, 0xFE);
    let spec_pay = encode_debt_settlement(
        t.actor,
        &DebtSettlement {
            customer_id: cust_c,
            location_id: loc,
            allocation_mode: AllocationMode::SpecificInvoices,
            allow_advance_credit: true,
            paid_minor: 100_000,
            method: CustomerPaymentMethod::BankTransfer,
            specific_invoices: vec![
                SpecificInvoiceAllocation {
                    sale_event_id: inv_c1,
                    allocated_minor: 50_000,
                },
                SpecificInvoiceAllocation {
                    sale_event_id: inv_d1,
                    allocated_minor: 15_000,
                },
                SpecificInvoiceAllocation {
                    sale_event_id: inv_missing,
                    allocated_minor: 10_000,
                },
                SpecificInvoiceAllocation {
                    sale_event_id: inv_c2,
                    allocated_minor: 10_000,
                },
            ],
        },
        DebtSettlementJournalSplit {
            ar_minor: 85_000,
            advance_minor: 15_000,
        },
        id_for(TAG_ENTRY, 2, 50),
        id_for(TAG_ENTRY, 2, 51),
        Some(id_for(TAG_ENTRY, 2, 52)),
    )?;
    let spec_ev = append_payload(&mut su, &mut t, 0x14, BASE_US + 60, &spec_pay, None)?;

    run_projection_batch(&mut proj, &t.session, &t.id, DEFAULT_PROJECTION_BATCH_SIZE)?;

    // Verify A1
    assert_eq!(
        query_settlement(&mut su, &t.id, &ooo_ev)?,
        (45_000, 45_000, 0, 0, 45_000, true)
    );
    assert_eq!(
        query_invoice(&mut su, &t.id, &late_ev)?,
        (45_000, 45_000, "OPEN".to_owned(), false)
    );
    // Verify A2 sticky latch
    assert_eq!(query_advance(&mut su, &t.id, &cust_b)?, (20_000, true));
    // Verify A3
    assert_eq!(
        query_invoice(&mut su, &t.id, &inv_c1)?,
        (40_000, 0, "PAID".to_owned(), false)
    );
    assert_eq!(
        query_invoice(&mut su, &t.id, &inv_c2)?,
        (20_000, 0, "PAID".to_owned(), false)
    );
    assert_eq!(
        query_invoice(&mut su, &t.id, &inv_d1)?,
        (70_000, 70_000, "OPEN".to_owned(), false)
    );
    assert_eq!(
        query_settlement(&mut su, &t.id, &spec_ev)?,
        (100_000, 85_000, 15_000, 40_000, 45_000, true)
    );
    assert_eq!(query_advance(&mut su, &t.id, &cust_c)?, (15_000, false));
    Ok(())
}

#[test]
#[ignore]
fn ar_credit_delta_sales_return_and_sale_reversal_normal_and_abnormal() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let mut t = seed_tenant(&mut su, 3)?;
    let cust_a = id_for(TAG_CUSTOMER, 3, 1);
    let cust_b = id_for(TAG_CUSTOMER, 3, 2);
    let loc = id_for(TAG_LOCATION, 3, 1);
    let item = id_for(TAG_ITEM, 3, 1);

    // S1: AR_CREDIT 100_000 -> R1 partial 30_000 (clean) -> R2 over-return 90_000 (clamp + review)
    // -> R3 wrong customer on PAID S1 -> R4 missing parent.
    let s1_p = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 1,
            customer: cust_a,
            location: loc,
            item,
            ar_minor: 100_000,
            advance_minor: 0,
            cash_minor: 0,
            tag_seed: 1,
        },
    )?;
    let s1 = append_payload(&mut su, &mut t, 0x01, BASE_US, &s1_p, None)?;
    let r1_p = build_sales_return(
        &t,
        &ReturnSpec {
            ret_id: id_for(TAG_RETURN, 3, 1),
            location: loc,
            original_sale: s1,
            customer: cust_a,
            item,
            method_code: "AR_CREDIT",
            credit_account: ACCOUNT_AR_RECEIVABLE,
            refund_minor: 30_000,
            entry_seed: 10,
        },
    )?;
    let r1 = append_payload(&mut su, &mut t, 0x02, BASE_US + 10, &r1_p, None)?;
    run_projection_batch(&mut proj, &t.session, &t.id, DEFAULT_PROJECTION_BATCH_SIZE)?;
    assert_eq!(
        query_invoice(&mut su, &t.id, &s1)?,
        (100_000, 70_000, "PARTIAL".to_owned(), false)
    );
    assert!(!query_return_review(&mut su, &t.id, &r1)?);

    let r2_p = build_sales_return(
        &t,
        &ReturnSpec {
            ret_id: id_for(TAG_RETURN, 3, 2),
            location: loc,
            original_sale: s1,
            customer: cust_a,
            item,
            method_code: "AR_CREDIT",
            credit_account: ACCOUNT_AR_RECEIVABLE,
            refund_minor: 90_000,
            entry_seed: 12,
        },
    )?;
    let r2 = append_payload(&mut su, &mut t, 0x03, BASE_US + 20, &r2_p, None)?;
    let r3_p = build_sales_return(
        &t,
        &ReturnSpec {
            ret_id: id_for(TAG_RETURN, 3, 3),
            location: loc,
            original_sale: s1,
            customer: cust_b,
            item,
            method_code: "AR_CREDIT",
            credit_account: ACCOUNT_AR_RECEIVABLE,
            refund_minor: 10_000,
            entry_seed: 14,
        },
    )?;
    let r3 = append_payload(&mut su, &mut t, 0x04, BASE_US + 30, &r3_p, None)?;
    let r4_p = build_sales_return(
        &t,
        &ReturnSpec {
            ret_id: id_for(TAG_RETURN, 3, 4),
            location: loc,
            original_sale: ev_id_for(3, 0xFA),
            customer: cust_a,
            item,
            method_code: "AR_CREDIT",
            credit_account: ACCOUNT_AR_RECEIVABLE,
            refund_minor: 15_000,
            entry_seed: 16,
        },
    )?;
    let r4 = append_payload(&mut su, &mut t, 0x05, BASE_US + 40, &r4_p, None)?;

    // S2 cash sale + CUSTOMER_ADVANCE return (+20_000).
    let s2_p = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 2,
            customer: cust_a,
            location: loc,
            item,
            ar_minor: 0,
            advance_minor: 0,
            cash_minor: 50_000,
            tag_seed: 6,
        },
    )?;
    let s2 = append_payload(&mut su, &mut t, 0x06, BASE_US + 50, &s2_p, None)?;
    let r5_p = build_sales_return(
        &t,
        &ReturnSpec {
            ret_id: id_for(TAG_RETURN, 3, 5),
            location: loc,
            original_sale: s2,
            customer: cust_a,
            item,
            method_code: "CUSTOMER_ADVANCE",
            credit_account: ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            refund_minor: 20_000,
            entry_seed: 30,
        },
    )?;
    append_payload(&mut su, &mut t, 0x07, BASE_US + 60, &r5_p, None)?;

    // A5 + A4d: Cust B deposit 50_000 -> S3 (AR 60k + ADV 20k) -> partial settle 25k ->
    // sale_reversal (REVERSED + needs_review + restore ADV 20k) -> return on REVERSED (no ADV credit)
    // -> SPECIFIC settle targeting REVERSED S3 (unapplied + needs_review).
    let dep_b = encode_customer_deposit_in(
        t.actor,
        &CustomerDepositIn {
            customer_id: cust_b,
            location_id: loc,
            amount_minor: 50_000,
            method: CustomerPaymentMethod::Cash,
            note: "DP B".to_owned(),
        },
        id_for(TAG_ENTRY, 3, 40),
        id_for(TAG_ENTRY, 3, 41),
    )?;
    append_payload(&mut su, &mut t, 0x10, BASE_US + 70, &dep_b, None)?;
    let s3_p = build_sale_v2(
        &t,
        &SaleSpec {
            seq: 3,
            customer: cust_b,
            location: loc,
            item,
            ar_minor: 60_000,
            advance_minor: 20_000,
            cash_minor: 0,
            tag_seed: 12,
        },
    )?;
    let s3 = append_payload(&mut su, &mut t, 0x11, BASE_US + 80, &s3_p, None)?;
    let st_b = encode_debt_settlement(
        t.actor,
        &DebtSettlement {
            customer_id: cust_b,
            location_id: loc,
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 25_000,
            method: CustomerPaymentMethod::Cash,
            specific_invoices: Vec::new(),
        },
        DebtSettlementJournalSplit {
            ar_minor: 25_000,
            advance_minor: 0,
        },
        id_for(TAG_ENTRY, 3, 60),
        id_for(TAG_ENTRY, 3, 61),
        None,
    )?;
    append_payload(&mut su, &mut t, 0x12, BASE_US + 90, &st_b, None)?;
    let rev_s3 = build_sale_reversal(&t, s3, &s3_p, 70)?;
    append_payload(&mut su, &mut t, 0x13, BASE_US + 100, &rev_s3, Some(s3))?;
    let r6_p = build_sales_return(
        &t,
        &ReturnSpec {
            ret_id: id_for(TAG_RETURN, 3, 6),
            location: loc,
            original_sale: s3,
            customer: cust_b,
            item,
            method_code: "CUSTOMER_ADVANCE",
            credit_account: ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            refund_minor: 10_000,
            entry_seed: 80,
        },
    )?;
    let r6 = append_payload(&mut su, &mut t, 0x14, BASE_US + 110, &r6_p, None)?;
    let post_rev_st = encode_debt_settlement(
        t.actor,
        &DebtSettlement {
            customer_id: cust_b,
            location_id: loc,
            allocation_mode: AllocationMode::SpecificInvoices,
            allow_advance_credit: false,
            paid_minor: 15_000,
            method: CustomerPaymentMethod::Cash,
            specific_invoices: vec![SpecificInvoiceAllocation {
                sale_event_id: s3,
                allocated_minor: 15_000,
            }],
        },
        DebtSettlementJournalSplit {
            ar_minor: 15_000,
            advance_minor: 0,
        },
        id_for(TAG_ENTRY, 3, 90),
        id_for(TAG_ENTRY, 3, 91),
        None,
    )?;
    let post_rev_ev = append_payload(&mut su, &mut t, 0x15, BASE_US + 120, &post_rev_st, None)?;

    run_projection_batch(&mut proj, &t.session, &t.id, DEFAULT_PROJECTION_BATCH_SIZE)?;

    assert_eq!(
        query_invoice(&mut su, &t.id, &s1)?,
        (100_000, 0, "PAID".to_owned(), true)
    );
    assert!(query_return_review(&mut su, &t.id, &r2)?);
    assert!(query_return_review(&mut su, &t.id, &r3)?);
    assert!(query_return_review(&mut su, &t.id, &r4)?);
    assert_eq!(query_advance(&mut su, &t.id, &cust_a)?, (20_000, false));
    assert_eq!(
        query_invoice(&mut su, &t.id, &s3)?,
        (60_000, 0, INVOICE_STATUS_REVERSED.to_owned(), true)
    );
    assert_eq!(query_advance(&mut su, &t.id, &cust_b)?, (50_000, false));
    assert!(query_return_review(&mut su, &t.id, &r6)?);
    assert_eq!(
        query_settlement(&mut su, &t.id, &post_rev_ev)?,
        (15_000, 15_000, 0, 0, 15_000, true)
    );
    Ok(())
}

#[test]
#[ignore]
fn ar_credit_delta_rejects_integrity_violations_and_isolates_tenants() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;

    // B1a: tampered ledger_entries -> JournalEntriesMismatch.
    let mut t4 = seed_tenant(&mut su, 4)?;
    let cust4 = id_for(TAG_CUSTOMER, 4, 1);
    let loc4 = id_for(TAG_LOCATION, 4, 1);
    let valid_st = encode_debt_settlement(
        t4.actor,
        &DebtSettlement {
            customer_id: cust4,
            location_id: loc4,
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 50_000,
            method: CustomerPaymentMethod::Cash,
            specific_invoices: Vec::new(),
        },
        DebtSettlementJournalSplit {
            ar_minor: 50_000,
            advance_minor: 0,
        },
        id_for(TAG_ENTRY, 4, 1),
        id_for(TAG_ENTRY, 4, 2),
        None,
    )?;
    let tampered_rows = vec![
        JournalRow {
            entry_id: id_for(TAG_ENTRY, 4, 1),
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Debit,
            amount_minor: 50_001,
        },
        JournalRow {
            entry_id: id_for(TAG_ENTRY, 4, 2),
            account_code: ACCOUNT_AR_RECEIVABLE.to_owned(),
            side: JournalSide::Credit,
            amount_minor: 50_001,
        },
    ];
    append_ledger(
        &mut su,
        &mut t4,
        &LedgerAppend {
            ev: 1,
            occurred_at_us: BASE_US,
            payload: &valid_st,
            policy: "REQUIRED",
            rows: &tampered_rows,
            reversal_of: None,
        },
    )?;
    assert_eq!(
        run_projection_batch(
            &mut proj,
            &t4.session,
            &t4.id,
            DEFAULT_PROJECTION_BATCH_SIZE
        ),
        Err(ProjectorError::JournalEntriesMismatch)
    );

    // B1b: malformed debt_settlement (allow_advance_credit=0 with advance leg) -> MalformedEventPayload.
    let mut t5 = seed_tenant(&mut su, 5)?;
    let cust5 = id_for(TAG_CUSTOMER, 5, 1);
    let loc5 = id_for(TAG_LOCATION, 5, 1);
    let bad_jrows = [
        (
            id_for(TAG_ENTRY, 5, 1),
            ACCOUNT_CASH_DRAWER,
            "DEBIT",
            100_000u64,
        ),
        (
            id_for(TAG_ENTRY, 5, 2),
            ACCOUNT_AR_RECEIVABLE,
            "CREDIT",
            60_000u64,
        ),
        (
            id_for(TAG_ENTRY, 5, 3),
            ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            "CREDIT",
            40_000u64,
        ),
    ];
    let bad_payload = encode(&CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t5.actor)),
                (KEY_ENTRIES, encode_entries_cbor(&bad_jrows)),
                (
                    KEY_EXT,
                    CborValue::Map(vec![(
                        "ar_credit",
                        CborValue::Map(vec![
                            ("allocation_mode", CborValue::Text("FIFO_OLDEST_FIRST")),
                            ("allow_advance_credit", CborValue::Uint(0)),
                            ("customer_id", CborValue::Bytes(&cust5)),
                            ("location_id", CborValue::Bytes(&loc5)),
                            ("method_code", CborValue::Text("CASH")),
                            ("paid_minor", CborValue::Uint(100_000)),
                        ]),
                    )]),
                ),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(INVENTORY_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_DEBT_SETTLEMENT)),
    ]))?;
    append_payload(&mut su, &mut t5, 1, BASE_US, &bad_payload, None)?;
    assert_eq!(
        run_projection_batch(
            &mut proj,
            &t5.session,
            &t5.id,
            DEFAULT_PROJECTION_BATCH_SIZE
        ),
        Err(ProjectorError::MalformedEventPayload)
    );

    // B2: general reversal targeting debt_settlement -> InvalidReversalTarget.
    let mut t6 = seed_tenant(&mut su, 6)?;
    let cust6 = id_for(TAG_CUSTOMER, 6, 1);
    let loc6 = id_for(TAG_LOCATION, 6, 1);
    let item6 = id_for(TAG_ITEM, 6, 1);
    let s6 = build_sale_v2(
        &t6,
        &SaleSpec {
            seq: 1,
            customer: cust6,
            location: loc6,
            item: item6,
            ar_minor: 50_000,
            advance_minor: 0,
            cash_minor: 0,
            tag_seed: 1,
        },
    )?;
    append_payload(&mut su, &mut t6, 1, BASE_US, &s6, None)?;
    let st6 = encode_debt_settlement(
        t6.actor,
        &DebtSettlement {
            customer_id: cust6,
            location_id: loc6,
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 20_000,
            method: CustomerPaymentMethod::Cash,
            specific_invoices: Vec::new(),
        },
        DebtSettlementJournalSplit {
            ar_minor: 20_000,
            advance_minor: 0,
        },
        id_for(TAG_ENTRY, 6, 10),
        id_for(TAG_ENTRY, 6, 11),
        None,
    )?;
    let st6_id = append_payload(&mut su, &mut t6, 2, BASE_US + 10, &st6, None)?;
    run_projection_batch(
        &mut proj,
        &t6.session,
        &t6.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    let grev = build_general_reversal(&t6, st6_id, &st6, 20)?;
    append_payload(&mut su, &mut t6, 3, BASE_US + 20, &grev, Some(st6_id))?;
    assert_eq!(
        run_projection_batch(
            &mut proj,
            &t6.session,
            &t6.id,
            DEFAULT_PROJECTION_BATCH_SIZE
        ),
        Err(ProjectorError::InvalidReversalTarget)
    );

    // B4: multi-tenant RLS isolation on all three 0043 tables under atago_owner_reader.
    let mut t7 = seed_tenant(&mut su, 7)?;
    let cust7 = id_for(TAG_CUSTOMER, 7, 1);
    let loc7 = id_for(TAG_LOCATION, 7, 1);
    let item7 = id_for(TAG_ITEM, 7, 1);
    let s7 = build_sale_v2(
        &t7,
        &SaleSpec {
            seq: 1,
            customer: cust7,
            location: loc7,
            item: item7,
            ar_minor: 90_000,
            advance_minor: 0,
            cash_minor: 0,
            tag_seed: 1,
        },
    )?;
    append_payload(&mut su, &mut t7, 1, BASE_US, &s7, None)?;
    let st7 = encode_debt_settlement(
        t7.actor,
        &DebtSettlement {
            customer_id: cust7,
            location_id: loc7,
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
        id_for(TAG_ENTRY, 7, 10),
        id_for(TAG_ENTRY, 7, 11),
        None,
    )?;
    append_payload(&mut su, &mut t7, 2, BASE_US + 10, &st7, None)?;
    run_projection_batch(
        &mut proj,
        &t7.session,
        &t7.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;

    let mut owner = connect_as("atago_owner_reader")?;
    for (sess, expected_orig, expected_paid) in [
        (&t6.owner_session, 50_000i64, 20_000i64),
        (&t7.owner_session, 90_000i64, 40_000i64),
    ] {
        let mut tx = owner.transaction()?;
        let sb: &[u8] = sess;
        tx.query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sb],
        )?;
        let invs = tx.query("SELECT original_minor FROM atago.ar_open_invoices", &[])?;
        assert_eq!(invs.len(), 1);
        assert_eq!(
            invs.first().ok_or("no inv")?.try_get::<_, i64>(0)?,
            expected_orig
        );
        let sets = tx.query("SELECT paid_minor FROM atago.ar_settlements", &[])?;
        assert_eq!(sets.len(), 1);
        assert_eq!(
            sets.first().ok_or("no set")?.try_get::<_, i64>(0)?,
            expected_paid
        );
        let als = tx.query(
            "SELECT allocated_minor FROM atago.ar_settlement_allocations",
            &[],
        )?;
        assert_eq!(als.len(), 1);
        assert_eq!(
            als.first().ok_or("no alloc")?.try_get::<_, i64>(0)?,
            expected_paid
        );
        tx.commit()?;
    }
    Ok(())
}
