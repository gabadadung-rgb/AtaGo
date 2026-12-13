//! PostgreSQL E2E and unit tests for Fase 12B-3G / 3H returnable containers
//! (migration `0045`; ADR-0167 D1..D7; `SPEC-12B3-031` / `E-144`).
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
use atago_core::constants::{
    EXT_NS_CONTAINER, EXT_NS_RETURNS, EXT_NS_SEMBAKO_PACK, EXT_NS_STEP_UP, KEY_ACCOUNT_CODE,
    KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_EXT,
    KEY_REVERSAL_OF, KEY_SCHEMA, KEY_TYPE, SALE_V2_SCHEMA_VERSION, UUID_LEN,
};
use atago_core::container_common::{
    DepositRefundMethod, ACCOUNT_CONTAINER_DEPOSIT, ACCOUNT_CONTAINER_SALES,
};
use atago_core::container_deposit_refund::{
    encode_container_deposit_refund, ContainerDepositRefund, ContainerDepositRefundRow,
    EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
};
use atago_core::container_loan_return::{
    encode_container_loan_return, ContainerLoanReturn, ContainerLoanReturnRow,
    EVENT_TYPE_CONTAINER_LOAN_RETURN,
};
use atago_core::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};
use atago_core::ids::ItemId;
use atago_core::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION};
use atago_core::sale_container::ContainerRow;
use atago_core::sale_journal_match::{ACCOUNT_CASH_DRAWER, ACCOUNT_SALES};
use atago_core::sales_return::EVENT_TYPE_SALES_RETURN;
use atago_core::sales_return_journal_match::ACCOUNT_SALES_RETURN;
use atago_core::supplier_container_exchange::{
    encode_supplier_container_exchange, SupplierContainerExchange, SupplierContainerExchangeRow,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
};
use atago_projector::container_writer::{
    allocate_deposit_minor, expects_journal, is_container_event_type,
};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, NoTls};

type Bytes16 = [u8; UUID_LEN];
type TestResult = Result<(), Box<dyn std::error::Error>>;
type LocBalSnap = (String, String, bool);
type CustBalSnap = (String, String, i64, bool);
type SupBalSnap = (String, String, bool);

const BASE_US: i64 = 1_799_000_000_000_000;
const UNIT: u64 = 10_000;
const ACCT_INVENTORY: &str = "INVENTORY";
const ACCT_CASH_VAULT: &str = "CASH_VAULT";
const ACCT_AP_SUPPLIER: &str = "AP_SUPPLIER";
const TAG_TENANT: u8 = 0x10;
const TAG_ACTOR: u8 = 0x20;
const TAG_DEVICE: u8 = 0x30;
const TAG_SESSION: u8 = 0x40;
const TAG_OWNER_SESSION: u8 = 0x41;
const TAG_CASHIER_SESSION: u8 = 0x42;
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
    cashier_session: Bytes16,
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

struct SaleLineArg {
    item: Bytes16,
    qty_scaled: u64,
    unit_price_minor: u64,
}

struct SaleContainerSpec<'a> {
    seq: u64,
    location: Bytes16,
    customer: Option<Bytes16>,
    lines: &'a [SaleLineArg],
    containers: &'a [ContainerRow],
    credit_rows: &'a [(&'a str, u64)],
    seed: u8,
}

fn id_for(tag: u8, no: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x38, 0xc0, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, tag, no, 0xdd, n,
    ]
}

fn ev_id_for(no: u8, ev: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x38, 0xc0, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, no, 0xee, ev,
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
    let cashier_session = id_for(TAG_CASHIER_SESSION, no, 1);
    let (tb, ab, db, sb, osb, csb) = (
        &id[..],
        &actor[..],
        &device[..],
        &session[..],
        &owner_session[..],
        &cashier_session[..],
    );
    let pk = vec![0x11u8; 32];
    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2) ON CONFLICT DO NOTHING",
        &[&tb, &format!("Toko 3H {no}")],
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
    for (sess, role_name) in [(sb, "WORKER"), (osb, "OWNER"), (csb, "CASHIER")] {
        su.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, now() + interval '1 hour') ON CONFLICT DO NOTHING",
            &[&sess, &tb, &db, &ab, &role_name],
        )?;
    }
    Ok(Tenant {
        no,
        id,
        actor,
        device,
        session,
        owner_session,
        cashier_session,
        prev_hash: [0u8; 32],
    })
}

fn seed_catalog(
    su: &mut Client,
    t: &Tenant,
    loc: Bytes16,
    item: Bytes16,
    returnable: bool,
    track_inventory: bool,
) -> TestResult {
    let (tb, lb, ib) = (&t.id[..], &loc[..], &item[..]);
    let (ab, eb) = (&t.actor[..], &id_for(TAG_REF, t.no, 99)[..]);
    let (dep, sale_price) = if returnable {
        (50_000i64, 150_000i64)
    } else {
        (0i64, 0i64)
    };
    su.execute(
        "INSERT INTO atago.catalog_uoms ( \
             tenant_id, location_id, item_id, base_uom_code, allow_open_price, \
             min_unit_price_minor, track_inventory, is_consignment, require_serial, \
             tax_mode, tax_bps, container_is_returnable, container_deposit_minor, \
             container_sale_price_minor, win_occurred_at_us, win_actor_id, win_event_id \
         ) VALUES ( \
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
             encode($3::bytea, 'hex')::uuid, 'PCS', false, 0, $4, false, false, \
             'NONE', 0, $5, $6, $7, $8, $9, $10 \
         ) ON CONFLICT DO NOTHING",
        &[
            &tb,
            &lb,
            &ib,
            &track_inventory,
            &returnable,
            &dep,
            &sale_price,
            &BASE_US,
            &ab,
            &eb,
        ],
    )?;
    Ok(())
}

fn seed_stock_balance(
    su: &mut Client,
    t: &Tenant,
    loc: Bytes16,
    item: Bytes16,
    qty_text: &str,
) -> TestResult {
    let (tb, lb, ib) = (&t.id[..], &loc[..], &item[..]);
    su.execute(
        "INSERT INTO atago.stock_balances ( \
             tenant_id, location_id, item_id, batch_code, expiry_date, qty, needs_review \
         ) VALUES ( \
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
             encode($3::bytea, 'hex')::uuid, '', 'infinity'::date, $4::text::numeric(18,4), false \
         )",
        &[&tb, &lb, &ib, &qty_text],
    )?;
    Ok(())
}

fn seed_credit_policy(
    su: &mut Client,
    t: &Tenant,
    customer: Bytes16,
    max_container_loan_scaled: i64,
) -> TestResult {
    let (tb, cb, ab) = (&t.id[..], &customer[..], &t.actor[..]);
    let eb = &id_for(TAG_REF, t.no, 98)[..];
    su.execute(
        "INSERT INTO atago.customer_credit_policies ( \
             tenant_id, customer_id, price_tier_code, credit_limit_minor, \
             warning_threshold_bps, max_container_loan_scaled, credit_status, \
             win_occurred_at_us, win_actor_id, win_event_id \
         ) VALUES ( \
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
             'WALK_IN', 500000, 8000, $3, 'ACTIVE', $4, $5, $6 \
         ) ON CONFLICT DO NOTHING",
        &[&tb, &cb, &max_container_loan_scaled, &BASE_US, &ab, &eb],
    )?;
    Ok(())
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

fn build_sale_v2(
    t: &Tenant,
    spec: &SaleContainerSpec<'_>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let intent = id_for(TAG_INTENT, t.no, spec.seed);
    let total_minor: u64 = spec.credit_rows.iter().map(|(_, amt)| *amt).sum();
    let mut entries: Vec<(Bytes16, &str, &str, u64)> = Vec::new();
    entries.push((
        id_for(TAG_ENTRY, t.no, spec.seed.saturating_mul(4)),
        ACCOUNT_CASH_DRAWER,
        "DEBIT",
        total_minor,
    ));
    for (idx, (acct, amt)) in spec.credit_rows.iter().enumerate() {
        let offset = u8::try_from(idx.saturating_add(1))?;
        entries.push((
            id_for(
                TAG_ENTRY,
                t.no,
                spec.seed.saturating_mul(4).saturating_add(offset),
            ),
            acct,
            "CREDIT",
            *amt,
        ));
    }
    let lines: Vec<Vec<(&str, CborValue<'_>)>> = spec
        .lines
        .iter()
        .map(|l| {
            let sub = l.qty_scaled / UNIT * l.unit_price_minor;
            vec![
                ("base_qty_scaled", CborValue::Uint(l.qty_scaled)),
                ("item_id", CborValue::Bytes(&l.item)),
                ("line_discount_minor", CborValue::Uint(0)),
                ("line_net_minor", CborValue::Uint(sub)),
                ("line_subtotal_minor", CborValue::Uint(sub)),
                ("qty_scaled", CborValue::Uint(l.qty_scaled)),
                ("unit_price_minor", CborValue::Uint(l.unit_price_minor)),
                ("uom_code", CborValue::Text("PCS")),
            ]
        })
        .collect();
    let legs = vec![vec![
        ("amount_minor", CborValue::Uint(total_minor)),
        ("method_code", CborValue::Text("CASH")),
    ]];
    let mut pack_fields = vec![
        ("client_intent_id", CborValue::Bytes(&intent)),
        ("lines", CborValue::MapList(lines)),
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
    ];
    if let Some(ref cid) = spec.customer {
        pack_fields.push(("customer_id", CborValue::Bytes(cid)));
    }
    let c_rows: Vec<Vec<(&str, CborValue<'_>)>> = spec
        .containers
        .iter()
        .map(|r| {
            vec![
                (
                    "bought_or_deposit_qty_scaled",
                    CborValue::Uint(r.bought_or_deposit_qty_scaled),
                ),
                (
                    "container_item_id",
                    CborValue::Bytes(r.container_item_id.as_bytes()),
                ),
                (
                    "empty_returned_qty_scaled",
                    CborValue::Uint(r.empty_returned_qty_scaled),
                ),
                ("loan_qty_scaled", CborValue::Uint(r.loan_qty_scaled)),
                (
                    "sold_full_qty_scaled",
                    CborValue::Uint(r.sold_full_qty_scaled),
                ),
            ]
        })
        .collect();
    let container_map = CborValue::Map(vec![
        ("containers", CborValue::MapList(c_rows)),
        ("location_id", CborValue::Bytes(&spec.location)),
    ]);
    let root = CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t.actor)),
                (KEY_ENTRIES, encode_entries_cbor(&entries)),
                (
                    KEY_EXT,
                    CborValue::Map(vec![
                        (EXT_NS_CONTAINER, container_map),
                        (EXT_NS_SEMBAKO_PACK, CborValue::Map(pack_fields)),
                    ]),
                ),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_SALE)),
    ]);
    Ok(encode(&root).map_err(|e| format!("{e:?}"))?)
}

fn build_sale_reversal(
    t: &Tenant,
    parent_sale_id: Bytes16,
    parent_payload: &[u8],
    seed: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (root, _) = decode_payload(parent_payload).map_err(|e| format!("{e:?}"))?;
    let parent_rows = extract_journal_rows(&root).map_err(|e| format!("{e:?}"))?;
    let mut rev_entries: Vec<(Bytes16, String, &'static str, u64)> = Vec::new();
    for (idx, row) in parent_rows.iter().enumerate() {
        let dir = match row.side {
            JournalSide::Debit => "CREDIT",
            JournalSide::Credit => "DEBIT",
        };
        let amt = u64::try_from(row.amount_minor)?;
        let eid = id_for(
            TAG_ENTRY,
            t.no,
            64u8.saturating_add(seed.saturating_mul(4))
                .saturating_add(u8::try_from(idx)?),
        );
        rev_entries.push((eid, row.account_code.clone(), dir, amt));
    }
    let refs: Vec<(Bytes16, &str, &str, u64)> = rev_entries
        .iter()
        .map(|(eid, acct, dir, amt)| (*eid, acct.as_str(), *dir, *amt))
        .collect();
    let payload_root = CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t.actor)),
                (KEY_ENTRIES, encode_entries_cbor(&refs)),
                (KEY_REVERSAL_OF, CborValue::Bytes(&parent_sale_id)),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_SALE_REVERSAL)),
    ]);
    Ok(encode(&payload_root).map_err(|e| format!("{e:?}"))?)
}

fn build_cash_sales_return(
    t: &Tenant,
    orig_sale: Bytes16,
    location: Bytes16,
    item: Bytes16,
    refund_minor: u64,
    seed: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let ret_id = id_for(TAG_RETURN, t.no, seed);
    let base = 112u8.saturating_add(seed.saturating_mul(2));
    let e_dr = id_for(TAG_ENTRY, t.no, base);
    let e_cr = id_for(TAG_ENTRY, t.no, base.saturating_add(1));
    let entries = [
        (e_dr, ACCOUNT_SALES_RETURN, "DEBIT", refund_minor),
        (e_cr, ACCOUNT_CASH_DRAWER, "CREDIT", refund_minor),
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
        ("lines", CborValue::MapList(lines)),
        ("location_id", CborValue::Bytes(&location)),
        ("original_sale_event_id", CborValue::Bytes(&orig_sale)),
        ("refund_method_code", CborValue::Text("CASH")),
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
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_SALES_RETURN)),
    ]);
    Ok(encode(&root).map_err(|e| format!("{e:?}"))?)
}

fn build_general_reversal(
    t: &Tenant,
    target: Bytes16,
    seed: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let base = 136u8.saturating_add(seed.saturating_mul(2));
    let e1 = id_for(TAG_ENTRY, t.no, base);
    let e2 = id_for(TAG_ENTRY, t.no, base.saturating_add(1));
    let entries = [
        (e1, ACCOUNT_CASH_DRAWER, "DEBIT", 1_000),
        (e2, ACCOUNT_SALES, "CREDIT", 1_000),
    ];
    let root = CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&t.actor)),
                (KEY_ENTRIES, encode_entries_cbor(&entries)),
                (KEY_REVERSAL_OF, CborValue::Bytes(&target)),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text("general_container_reversal_test")),
    ]);
    Ok(encode(&root).map_err(|e| format!("{e:?}"))?)
}

fn encode_sup_exchange_ap(
    t: &Tenant,
    loc: Bytes16,
    sup: Bytes16,
    rows: Vec<SupplierContainerExchangeRow>,
    seed: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let total: u64 = rows.iter().map(|r| r.line_cost_minor).sum();
    let total_i64 = i64::try_from(total)?;
    let base = 160u8.saturating_add(seed.saturating_mul(2));
    let entries = vec![
        JournalRow {
            entry_id: id_for(TAG_ENTRY, t.no, base),
            account_code: ACCT_INVENTORY.to_owned(),
            side: JournalSide::Debit,
            amount_minor: total_i64,
        },
        JournalRow {
            entry_id: id_for(TAG_ENTRY, t.no, base.saturating_add(1)),
            account_code: ACCT_AP_SUPPLIER.to_owned(),
            side: JournalSide::Credit,
            amount_minor: total_i64,
        },
    ];
    let spec = SupplierContainerExchange {
        exchange_id: id_for(TAG_REF, t.no, seed),
        location_id: loc,
        supplier_id: sup,
        supplier_ref: format!("SJ-{seed}"),
        note: String::new(),
        rows,
    };
    Ok(encode_supplier_container_exchange(t.actor, &spec, &entries)
        .map_err(|e| format!("{e:?}"))?)
}

fn read_loc_bal(
    su: &mut Client,
    t: &Tenant,
    loc: Bytes16,
    item: Bytes16,
) -> Result<Option<LocBalSnap>, Box<dyn std::error::Error>> {
    let (tb, lb, ib) = (&t.id[..], &loc[..], &item[..]);
    let row = su.query_opt(
        "SELECT full_qty::text, empty_qty::text, needs_review FROM atago.container_location_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND location_id = encode($2::bytea, 'hex')::uuid AND container_item_id = encode($3::bytea, 'hex')::uuid",
        &[&tb, &lb, &ib],
    )?;
    Ok(row.map(|r| (r.get(0), r.get(1), r.get(2))))
}

fn read_cust_bal(
    su: &mut Client,
    t: &Tenant,
    cust: Bytes16,
    item: Bytes16,
) -> Result<Option<CustBalSnap>, Box<dyn std::error::Error>> {
    let (tb, cb, ib) = (&t.id[..], &cust[..], &item[..]);
    let row = su.query_opt(
        "SELECT loaned_qty::text, deposit_qty::text, deposit_minor, needs_review FROM atago.customer_container_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND customer_id = encode($2::bytea, 'hex')::uuid AND container_item_id = encode($3::bytea, 'hex')::uuid",
        &[&tb, &cb, &ib],
    )?;
    Ok(row.map(|r| (r.get(0), r.get(1), r.get(2), r.get(3))))
}

fn read_sup_bal(
    su: &mut Client,
    t: &Tenant,
    sup: Bytes16,
    item: Bytes16,
) -> Result<Option<SupBalSnap>, Box<dyn std::error::Error>> {
    let (tb, sb, ib) = (&t.id[..], &sup[..], &item[..]);
    let row = su.query_opt(
        "SELECT sent_empty_qty::text, received_full_qty::text, needs_review FROM atago.supplier_container_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND supplier_id = encode($2::bytea, 'hex')::uuid AND container_item_id = encode($3::bytea, 'hex')::uuid",
        &[&tb, &sb, &ib],
    )?;
    Ok(row.map(|r| (r.get(0), r.get(1), r.get(2))))
}

fn count_rows(su: &mut Client, sql: &str, tb: &[u8]) -> Result<i64, Box<dyn std::error::Error>> {
    let row = su.query_one(sql, &[&tb])?;
    Ok(row.get(0))
}

#[test]
fn container_3h_event_type_classification_and_allocation() {
    assert!(is_container_event_type(EVENT_TYPE_CONTAINER_LOAN_RETURN));
    assert!(is_container_event_type(EVENT_TYPE_CONTAINER_DEPOSIT_REFUND));
    assert!(is_container_event_type(
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE
    ));
    assert!(!is_container_event_type(EVENT_TYPE_SALE));

    assert!(!expects_journal(EVENT_TYPE_CONTAINER_LOAN_RETURN));
    assert!(expects_journal(EVENT_TYPE_CONTAINER_DEPOSIT_REFUND));
    assert!(expects_journal(EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE));

    let rows = vec![
        ContainerRow {
            container_item_id: ItemId::from_bytes([1u8; 16]),
            sold_full_qty_scaled: 20_000,
            empty_returned_qty_scaled: 10_000,
            bought_or_deposit_qty_scaled: 10_000,
            loan_qty_scaled: 0,
        },
        ContainerRow {
            container_item_id: ItemId::from_bytes([2u8; 16]),
            sold_full_qty_scaled: 10_000,
            empty_returned_qty_scaled: 10_000,
            bought_or_deposit_qty_scaled: 0,
            loan_qty_scaled: 0,
        },
        ContainerRow {
            container_item_id: ItemId::from_bytes([3u8; 16]),
            sold_full_qty_scaled: 20_000,
            empty_returned_qty_scaled: 0,
            bought_or_deposit_qty_scaled: 20_000,
            loan_qty_scaled: 0,
        },
    ];
    let split = allocate_deposit_minor(&rows, 100_000);
    assert_eq!(split, Ok(vec![33_333, 0, 66_667]));
    assert_eq!(allocate_deposit_minor(&rows, 0), Ok(vec![0, 0, 0]));
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn pg_sale_container_exchange_buy_deposit_walkin_loan_policy_and_stock_isolation() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let mut t = seed_tenant(&mut su, 1)?;
    let loc = id_for(TAG_LOCATION, t.no, 1);
    let sup = id_for(TAG_SUPPLIER, t.no, 1);
    let cust1 = id_for(TAG_CUSTOMER, t.no, 1);
    let cust_no_pol = id_for(TAG_CUSTOMER, t.no, 2);
    let item_isi = id_for(TAG_ITEM, t.no, 1);
    let item_lpg = id_for(TAG_ITEM, t.no, 2);
    let item_galon = id_for(TAG_ITEM, t.no, 3);
    let item_plain = id_for(TAG_ITEM, t.no, 4);

    seed_catalog(&mut su, &t, loc, item_isi, false, false)?;
    seed_catalog(&mut su, &t, loc, item_lpg, true, true)?;
    seed_catalog(&mut su, &t, loc, item_galon, true, false)?;
    seed_catalog(&mut su, &t, loc, item_plain, false, false)?;
    seed_stock_balance(&mut su, &t, loc, item_lpg, "5.0000")?;
    seed_credit_policy(&mut su, &t, cust1, 30_000)?;

    // Stock full containers via supplier_container_exchange
    let init_ex = encode_sup_exchange_ap(
        &t,
        loc,
        sup,
        vec![
            SupplierContainerExchangeRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                sent_empty_qty_scaled: 0,
                received_full_qty_scaled: 10 * UNIT,
                line_cost_minor: 200_000,
            },
            SupplierContainerExchangeRow {
                container_item_id: ItemId::from_bytes(item_galon),
                sent_empty_qty_scaled: 0,
                received_full_qty_scaled: 10 * UNIT,
                line_cost_minor: 150_000,
            },
        ],
        1,
    )?;
    append_payload(&mut su, &mut t, 1, BASE_US + 100, &init_ex, None)?;

    // Sale 1: 1:1 exchange (LPG x2)
    let s1 = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 1,
            location: loc,
            customer: None,
            lines: &[SaleLineArg {
                item: item_isi,
                qty_scaled: 2 * UNIT,
                unit_price_minor: 20_000,
            }],
            containers: &[ContainerRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                sold_full_qty_scaled: 2 * UNIT,
                empty_returned_qty_scaled: 2 * UNIT,
                bought_or_deposit_qty_scaled: 0,
                loan_qty_scaled: 0,
            }],
            credit_rows: &[(ACCOUNT_SALES, 40_000)],
            seed: 2,
        },
    )?;
    append_payload(&mut su, &mut t, 2, BASE_US + 200, &s1, None)?;

    // Sale 2: Jual putus (CONTAINER_SALES, no deposit liability)
    let s2 = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 2,
            location: loc,
            customer: Some(cust1),
            lines: &[SaleLineArg {
                item: item_isi,
                qty_scaled: UNIT,
                unit_price_minor: 170_000,
            }],
            containers: &[ContainerRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                sold_full_qty_scaled: UNIT,
                empty_returned_qty_scaled: 0,
                bought_or_deposit_qty_scaled: UNIT,
                loan_qty_scaled: 0,
            }],
            credit_rows: &[(ACCOUNT_SALES, 20_000), (ACCOUNT_CONTAINER_SALES, 150_000)],
            seed: 3,
        },
    )?;
    append_payload(&mut su, &mut t, 3, BASE_US + 300, &s2, None)?;
    assert_eq!(project(&mut proj, &t)?, 3);

    // Verify stock_balances of item_lpg untouched at 5.0000
    let sb_row = su.query_one(
        "SELECT qty::text FROM atago.stock_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND item_id = encode($2::bytea, 'hex')::uuid",
        &[&&t.id[..], &&item_lpg[..]],
    )?;
    let sb_qty: String = sb_row.get(0);
    assert_eq!(sb_qty, "5.0000");
    assert_eq!(
        read_loc_bal(&mut su, &t, loc, item_lpg)?,
        Some(("7.0000".to_owned(), "2.0000".to_owned(), false))
    );
    assert_eq!(read_cust_bal(&mut su, &t, cust1, item_lpg)?, None);

    // Sale 3: Pure container-only deposit split (no SALES account) across LPG (1) & Galon (2)
    let s3 = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 3,
            location: loc,
            customer: Some(cust1),
            lines: &[SaleLineArg {
                item: item_isi,
                qty_scaled: UNIT,
                unit_price_minor: 100_000,
            }],
            containers: &[
                ContainerRow {
                    container_item_id: ItemId::from_bytes(item_lpg),
                    sold_full_qty_scaled: UNIT,
                    empty_returned_qty_scaled: 0,
                    bought_or_deposit_qty_scaled: UNIT,
                    loan_qty_scaled: 0,
                },
                ContainerRow {
                    container_item_id: ItemId::from_bytes(item_galon),
                    sold_full_qty_scaled: 2 * UNIT,
                    empty_returned_qty_scaled: 0,
                    bought_or_deposit_qty_scaled: 2 * UNIT,
                    loan_qty_scaled: 0,
                },
            ],
            credit_rows: &[(ACCOUNT_CONTAINER_DEPOSIT, 100_000)],
            seed: 4,
        },
    )?;
    append_payload(&mut su, &mut t, 4, BASE_US + 400, &s3, None)?;

    // Sale 4: Walk-in deposit (customer_id = None)
    let s4 = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 4,
            location: loc,
            customer: None,
            lines: &[SaleLineArg {
                item: item_isi,
                qty_scaled: UNIT,
                unit_price_minor: 50_000,
            }],
            containers: &[ContainerRow {
                container_item_id: ItemId::from_bytes(item_galon),
                sold_full_qty_scaled: UNIT,
                empty_returned_qty_scaled: 0,
                bought_or_deposit_qty_scaled: UNIT,
                loan_qty_scaled: 0,
            }],
            credit_rows: &[(ACCOUNT_CONTAINER_DEPOSIT, 50_000)],
            seed: 5,
        },
    )?;
    let ev4 = append_payload(&mut su, &mut t, 5, BASE_US + 500, &s4, None)?;
    assert_eq!(project(&mut proj, &t)?, 2);

    assert_eq!(
        read_cust_bal(&mut su, &t, cust1, item_lpg)?,
        Some(("0.0000".to_owned(), "1.0000".to_owned(), 33_333, false))
    );
    assert_eq!(
        read_cust_bal(&mut su, &t, cust1, item_galon)?,
        Some(("0.0000".to_owned(), "2.0000".to_owned(), 66_667, false))
    );
    let walkin_row = su.query_one(
        "SELECT customer_id IS NULL, deposit_qty_delta::text, deposit_minor_delta, needs_review FROM atago.container_movements WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&&t.id[..], &&ev4[..]],
    )?;
    assert!(walkin_row.get::<_, bool>(0));
    assert_eq!(walkin_row.get::<_, String>(1), "1.0000");
    assert_eq!(walkin_row.get::<_, i64>(2), 50_000);
    assert!(!walkin_row.get::<_, bool>(3));

    // Sale 5: Loan 2 LPG (total 2 <= 3 -> clean); Sale 6: Loan 2 Galon (total 4 > 3 -> review)
    let s5 = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 5,
            location: loc,
            customer: Some(cust1),
            lines: &[SaleLineArg {
                item: item_isi,
                qty_scaled: 2 * UNIT,
                unit_price_minor: 20_000,
            }],
            containers: &[ContainerRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                sold_full_qty_scaled: 2 * UNIT,
                empty_returned_qty_scaled: 0,
                bought_or_deposit_qty_scaled: 0,
                loan_qty_scaled: 2 * UNIT,
            }],
            credit_rows: &[(ACCOUNT_SALES, 40_000)],
            seed: 6,
        },
    )?;
    let s6 = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 6,
            location: loc,
            customer: Some(cust1),
            lines: &[SaleLineArg {
                item: item_isi,
                qty_scaled: 2 * UNIT,
                unit_price_minor: 15_000,
            }],
            containers: &[ContainerRow {
                container_item_id: ItemId::from_bytes(item_galon),
                sold_full_qty_scaled: 2 * UNIT,
                empty_returned_qty_scaled: 0,
                bought_or_deposit_qty_scaled: 0,
                loan_qty_scaled: 2 * UNIT,
            }],
            credit_rows: &[(ACCOUNT_SALES, 30_000)],
            seed: 7,
        },
    )?;
    // Sale 7: Missing policy customer; Sale 8: Non-returnable item_plain
    let s7 = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 7,
            location: loc,
            customer: Some(cust_no_pol),
            lines: &[SaleLineArg {
                item: item_isi,
                qty_scaled: UNIT,
                unit_price_minor: 20_000,
            }],
            containers: &[ContainerRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                sold_full_qty_scaled: UNIT,
                empty_returned_qty_scaled: 0,
                bought_or_deposit_qty_scaled: 0,
                loan_qty_scaled: UNIT,
            }],
            credit_rows: &[(ACCOUNT_SALES, 20_000)],
            seed: 8,
        },
    )?;
    let s8 = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 8,
            location: loc,
            customer: None,
            lines: &[SaleLineArg {
                item: item_isi,
                qty_scaled: UNIT,
                unit_price_minor: 10_000,
            }],
            containers: &[ContainerRow {
                container_item_id: ItemId::from_bytes(item_plain),
                sold_full_qty_scaled: UNIT,
                empty_returned_qty_scaled: UNIT,
                bought_or_deposit_qty_scaled: 0,
                loan_qty_scaled: 0,
            }],
            credit_rows: &[(ACCOUNT_SALES, 10_000)],
            seed: 9,
        },
    )?;
    append_payload(&mut su, &mut t, 6, BASE_US + 600, &s5, None)?;
    append_payload(&mut su, &mut t, 7, BASE_US + 700, &s6, None)?;
    append_payload(&mut su, &mut t, 8, BASE_US + 800, &s7, None)?;
    append_payload(&mut su, &mut t, 9, BASE_US + 900, &s8, None)?;
    assert_eq!(project(&mut proj, &t)?, 4);

    assert_eq!(
        read_cust_bal(&mut su, &t, cust1, item_lpg)?,
        Some(("2.0000".to_owned(), "1.0000".to_owned(), 33_333, false))
    );
    assert_eq!(
        read_cust_bal(&mut su, &t, cust1, item_galon)?,
        Some(("2.0000".to_owned(), "2.0000".to_owned(), 66_667, true))
    );
    assert_eq!(
        read_cust_bal(&mut su, &t, cust_no_pol, item_lpg)?,
        Some(("1.0000".to_owned(), "0.0000".to_owned(), 0, true))
    );
    assert_eq!(
        read_loc_bal(&mut su, &t, loc, item_plain)?,
        Some(("-1.0000".to_owned(), "1.0000".to_owned(), true))
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn pg_loan_return_deposit_refund_supplier_exchange_normal_and_abnormal() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let mut t = seed_tenant(&mut su, 2)?;
    let loc = id_for(TAG_LOCATION, t.no, 1);
    let sup = id_for(TAG_SUPPLIER, t.no, 1);
    let cust = id_for(TAG_CUSTOMER, t.no, 1);
    let item_isi = id_for(TAG_ITEM, t.no, 1);
    let item_lpg = id_for(TAG_ITEM, t.no, 2);

    seed_catalog(&mut su, &t, loc, item_isi, false, false)?;
    seed_catalog(&mut su, &t, loc, item_lpg, true, false)?;
    seed_credit_policy(&mut su, &t, cust, 50_000)?;

    // 1. Supplier initial full delivery (5 full)
    let ex1 = encode_sup_exchange_ap(
        &t,
        loc,
        sup,
        vec![SupplierContainerExchangeRow {
            container_item_id: ItemId::from_bytes(item_lpg),
            sent_empty_qty_scaled: 0,
            received_full_qty_scaled: 5 * UNIT,
            line_cost_minor: 100_000,
        }],
        1,
    )?;
    append_payload(&mut su, &mut t, 1, BASE_US + 100, &ex1, None)?;

    // 2. Sale with 2 loan + 2 deposit (100_000)
    let sale = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 1,
            location: loc,
            customer: Some(cust),
            lines: &[SaleLineArg {
                item: item_isi,
                qty_scaled: 4 * UNIT,
                unit_price_minor: 45_000,
            }],
            containers: &[ContainerRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                sold_full_qty_scaled: 4 * UNIT,
                empty_returned_qty_scaled: 0,
                bought_or_deposit_qty_scaled: 2 * UNIT,
                loan_qty_scaled: 2 * UNIT,
            }],
            credit_rows: &[
                (ACCOUNT_SALES, 80_000),
                (ACCOUNT_CONTAINER_DEPOSIT, 100_000),
            ],
            seed: 2,
        },
    )?;
    append_payload(&mut su, &mut t, 2, BASE_US + 200, &sale, None)?;

    // 3. Normal loan return (2 empty returned)
    let lr_ok = encode_container_loan_return(
        t.actor,
        &ContainerLoanReturn {
            return_id: id_for(TAG_REF, t.no, 3),
            location_id: loc,
            customer_id: cust,
            note: "kembali pinjaman".to_owned(),
            rows: vec![ContainerLoanReturnRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                empty_returned_qty_scaled: 2 * UNIT,
            }],
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    append_payload(&mut su, &mut t, 3, BASE_US + 300, &lr_ok, None)?;

    // 4. Normal customer deposit refund (1 unit, 50_000, CASH)
    let dr_ok = encode_container_deposit_refund(
        t.actor,
        &ContainerDepositRefund {
            refund_id: id_for(TAG_REF, t.no, 4),
            location_id: loc,
            customer_id: Some(cust),
            method: DepositRefundMethod::Cash,
            note: String::new(),
            rows: vec![ContainerDepositRefundRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                empty_returned_qty_scaled: UNIT,
                refund_minor: 50_000,
            }],
        },
        id_for(TAG_ENTRY, t.no, 200),
        id_for(TAG_ENTRY, t.no, 201),
    )
    .map_err(|e| format!("{e:?}"))?;
    append_payload(&mut su, &mut t, 4, BASE_US + 400, &dr_ok, None)?;

    // 5. Walk-in deposit refund (customer_id = None, CASH, 50_000)
    let dr_walkin = encode_container_deposit_refund(
        t.actor,
        &ContainerDepositRefund {
            refund_id: id_for(TAG_REF, t.no, 5),
            location_id: loc,
            customer_id: None,
            method: DepositRefundMethod::Cash,
            note: "walk-in".to_owned(),
            rows: vec![ContainerDepositRefundRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                empty_returned_qty_scaled: UNIT,
                refund_minor: 50_000,
            }],
        },
        id_for(TAG_ENTRY, t.no, 202),
        id_for(TAG_ENTRY, t.no, 203),
    )
    .map_err(|e| format!("{e:?}"))?;
    let ev_walkin = append_payload(&mut su, &mut t, 5, BASE_US + 500, &dr_walkin, None)?;

    // 6. Normal supplier exchange (send 2 empty, receive 3 full, split CASH_VAULT + AP_SUPPLIER)
    let ex2_entries = vec![
        JournalRow {
            entry_id: id_for(TAG_ENTRY, t.no, 204),
            account_code: ACCT_INVENTORY.to_owned(),
            side: JournalSide::Debit,
            amount_minor: 60_000,
        },
        JournalRow {
            entry_id: id_for(TAG_ENTRY, t.no, 205),
            account_code: ACCT_CASH_VAULT.to_owned(),
            side: JournalSide::Credit,
            amount_minor: 20_000,
        },
        JournalRow {
            entry_id: id_for(TAG_ENTRY, t.no, 206),
            account_code: ACCT_AP_SUPPLIER.to_owned(),
            side: JournalSide::Credit,
            amount_minor: 40_000,
        },
    ];
    let ex2 = encode_supplier_container_exchange(
        t.actor,
        &SupplierContainerExchange {
            exchange_id: id_for(TAG_REF, t.no, 6),
            location_id: loc,
            supplier_id: sup,
            supplier_ref: "SJ-SPLIT".to_owned(),
            note: String::new(),
            rows: vec![SupplierContainerExchangeRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                sent_empty_qty_scaled: 2 * UNIT,
                received_full_qty_scaled: 3 * UNIT,
                line_cost_minor: 60_000,
            }],
        },
        &ex2_entries,
    )
    .map_err(|e| format!("{e:?}"))?;
    append_payload(&mut su, &mut t, 6, BASE_US + 600, &ex2, None)?;
    assert_eq!(project(&mut proj, &t)?, 6);

    assert_eq!(
        read_loc_bal(&mut su, &t, loc, item_lpg)?,
        Some(("4.0000".to_owned(), "2.0000".to_owned(), false))
    );
    assert_eq!(
        read_cust_bal(&mut su, &t, cust, item_lpg)?,
        Some(("0.0000".to_owned(), "1.0000".to_owned(), 50_000, false))
    );
    assert_eq!(
        read_sup_bal(&mut su, &t, sup, item_lpg)?,
        Some(("2.0000".to_owned(), "8.0000".to_owned(), false))
    );
    let wi_row = su.query_one(
        "SELECT customer_id IS NULL, deposit_minor_delta FROM atago.container_movements WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&&t.id[..], &&ev_walkin[..]],
    )?;
    assert!(wi_row.get::<_, bool>(0));
    assert_eq!(wi_row.get::<_, i64>(1), -50_000);

    // 7. Abnormal over-return loan (loaned_qty goes -1 -> review)
    let lr_over = encode_container_loan_return(
        t.actor,
        &ContainerLoanReturn {
            return_id: id_for(TAG_REF, t.no, 7),
            location_id: loc,
            customer_id: cust,
            note: String::new(),
            rows: vec![ContainerLoanReturnRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                empty_returned_qty_scaled: UNIT,
            }],
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    append_payload(&mut su, &mut t, 7, BASE_US + 700, &lr_over, None)?;

    // 8. Abnormal over-refund deposit (BANK_TRANSFER, 80_000 > 50_000 -> negative & review)
    let dr_over = encode_container_deposit_refund(
        t.actor,
        &ContainerDepositRefund {
            refund_id: id_for(TAG_REF, t.no, 8),
            location_id: loc,
            customer_id: Some(cust),
            method: DepositRefundMethod::BankTransfer,
            note: String::new(),
            rows: vec![ContainerDepositRefundRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                empty_returned_qty_scaled: UNIT,
                refund_minor: 80_000,
            }],
        },
        id_for(TAG_ENTRY, t.no, 207),
        id_for(TAG_ENTRY, t.no, 208),
    )
    .map_err(|e| format!("{e:?}"))?;
    append_payload(&mut su, &mut t, 8, BASE_US + 800, &dr_over, None)?;

    // 9. Out-of-order supplier exchange (send 10 empty while empty_qty = 4 -> -6 & review)
    let ex_ooo = encode_sup_exchange_ap(
        &t,
        loc,
        sup,
        vec![SupplierContainerExchangeRow {
            container_item_id: ItemId::from_bytes(item_lpg),
            sent_empty_qty_scaled: 10 * UNIT,
            received_full_qty_scaled: 10 * UNIT,
            line_cost_minor: 200_000,
        }],
        11,
    )?;
    append_payload(&mut su, &mut t, 9, BASE_US + 900, &ex_ooo, None)?;
    assert_eq!(project(&mut proj, &t)?, 3);

    assert_eq!(
        read_cust_bal(&mut su, &t, cust, item_lpg)?,
        Some(("-1.0000".to_owned(), "0.0000".to_owned(), -30_000, true))
    );
    assert_eq!(
        read_loc_bal(&mut su, &t, loc, item_lpg)?,
        Some(("14.0000".to_owned(), "-6.0000".to_owned(), true))
    );
    assert_eq!(
        read_sup_bal(&mut su, &t, sup, item_lpg)?,
        Some(("12.0000".to_owned(), "18.0000".to_owned(), true))
    );

    // Treasury balances (0037) completely untouched & idempotent rerun scans 0
    assert_eq!(
        count_rows(
            &mut su,
            "SELECT count(*) FROM atago.treasury_account_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &t.id,
        )?,
        0
    );
    assert_eq!(project(&mut proj, &t)?, 0);
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn pg_sale_reversal_exact_restore_and_sales_return_container_review() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let mut t = seed_tenant(&mut su, 3)?;
    let loc = id_for(TAG_LOCATION, t.no, 1);
    let sup = id_for(TAG_SUPPLIER, t.no, 1);
    let cust = id_for(TAG_CUSTOMER, t.no, 1);
    let item_isi = id_for(TAG_ITEM, t.no, 1);
    let item_lpg = id_for(TAG_ITEM, t.no, 2);
    let item_galon = id_for(TAG_ITEM, t.no, 3);

    seed_catalog(&mut su, &t, loc, item_isi, false, false)?;
    seed_catalog(&mut su, &t, loc, item_lpg, true, false)?;
    seed_catalog(&mut su, &t, loc, item_galon, true, false)?;
    seed_credit_policy(&mut su, &t, cust, 50_000)?;

    let init = encode_sup_exchange_ap(
        &t,
        loc,
        sup,
        vec![
            SupplierContainerExchangeRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                sent_empty_qty_scaled: 0,
                received_full_qty_scaled: 10 * UNIT,
                line_cost_minor: 200_000,
            },
            SupplierContainerExchangeRow {
                container_item_id: ItemId::from_bytes(item_galon),
                sent_empty_qty_scaled: 0,
                received_full_qty_scaled: 10 * UNIT,
                line_cost_minor: 150_000,
            },
        ],
        15,
    )?;
    append_payload(&mut su, &mut t, 1, BASE_US + 100, &init, None)?;

    // Sale 1: multi-row deposit (33_333 + 66_667) + loan + empty_returned
    let sale1 = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 1,
            location: loc,
            customer: Some(cust),
            lines: &[SaleLineArg {
                item: item_isi,
                qty_scaled: 5 * UNIT,
                unit_price_minor: 30_000,
            }],
            containers: &[
                ContainerRow {
                    container_item_id: ItemId::from_bytes(item_lpg),
                    sold_full_qty_scaled: 3 * UNIT,
                    empty_returned_qty_scaled: UNIT,
                    bought_or_deposit_qty_scaled: UNIT,
                    loan_qty_scaled: UNIT,
                },
                ContainerRow {
                    container_item_id: ItemId::from_bytes(item_galon),
                    sold_full_qty_scaled: 2 * UNIT,
                    empty_returned_qty_scaled: 0,
                    bought_or_deposit_qty_scaled: 2 * UNIT,
                    loan_qty_scaled: 0,
                },
            ],
            credit_rows: &[
                (ACCOUNT_SALES, 50_000),
                (ACCOUNT_CONTAINER_DEPOSIT, 100_000),
            ],
            seed: 2,
        },
    )?;
    let ev_s1 = append_payload(&mut su, &mut t, 2, BASE_US + 200, &sale1, None)?;
    assert_eq!(project(&mut proj, &t)?, 2);

    // Reverse Sale 1 -> bit-identical restoration back to (10, 0, false) and (0, 0, 0, false)
    let rev1 = build_sale_reversal(&t, ev_s1, &sale1, 3)?;
    append_payload(&mut su, &mut t, 3, BASE_US + 300, &rev1, Some(ev_s1))?;
    assert_eq!(project(&mut proj, &t)?, 1);

    assert_eq!(
        read_loc_bal(&mut su, &t, loc, item_lpg)?,
        Some(("10.0000".to_owned(), "0.0000".to_owned(), false))
    );
    assert_eq!(
        read_loc_bal(&mut su, &t, loc, item_galon)?,
        Some(("10.0000".to_owned(), "0.0000".to_owned(), false))
    );
    assert_eq!(
        read_cust_bal(&mut su, &t, cust, item_lpg)?,
        Some(("0.0000".to_owned(), "0.0000".to_owned(), 0, false))
    );
    assert_eq!(
        read_cust_bal(&mut su, &t, cust, item_galon)?,
        Some(("0.0000".to_owned(), "0.0000".to_owned(), 0, false))
    );

    // Sale 2 sells item_lpg in lines + container, then sales_return touches item_lpg
    let sale2 = build_sale_v2(
        &t,
        &SaleContainerSpec {
            seq: 2,
            location: loc,
            customer: None,
            lines: &[SaleLineArg {
                item: item_lpg,
                qty_scaled: UNIT,
                unit_price_minor: 25_000,
            }],
            containers: &[ContainerRow {
                container_item_id: ItemId::from_bytes(item_lpg),
                sold_full_qty_scaled: UNIT,
                empty_returned_qty_scaled: UNIT,
                bought_or_deposit_qty_scaled: 0,
                loan_qty_scaled: 0,
            }],
            credit_rows: &[(ACCOUNT_SALES, 25_000)],
            seed: 4,
        },
    )?;
    let ev_s2 = append_payload(&mut su, &mut t, 4, BASE_US + 400, &sale2, None)?;
    let ret = build_cash_sales_return(&t, ev_s2, loc, item_lpg, 25_000, 5)?;
    let ev_ret = append_payload(&mut su, &mut t, 5, BASE_US + 500, &ret, None)?;
    assert_eq!(project(&mut proj, &t)?, 2);

    // sales_return flagged needs_review = true, container_location_balances NOT altered by return
    let ret_rev: bool = su
        .query_one(
            "SELECT needs_review FROM atago.sales_return_lines WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND return_event_id = encode($2::bytea, 'hex')::uuid",
            &[&&t.id[..], &&ev_ret[..]],
        )?
        .get(0);
    assert!(ret_rev);
    assert_eq!(
        read_loc_bal(&mut su, &t, loc, item_lpg)?,
        Some(("9.0000".to_owned(), "1.0000".to_owned(), false))
    );

    // Reversing Sale 2 after prior sales_return restores qty AND latches needs_review = true
    let rev2 = build_sale_reversal(&t, ev_s2, &sale2, 6)?;
    let ev_rev2 = append_payload(&mut su, &mut t, 6, BASE_US + 600, &rev2, Some(ev_s2))?;
    assert_eq!(project(&mut proj, &t)?, 1);

    assert_eq!(
        read_loc_bal(&mut su, &t, loc, item_lpg)?,
        Some(("10.0000".to_owned(), "0.0000".to_owned(), true))
    );
    let rev2_mv_review: bool = su
        .query_one(
            "SELECT needs_review FROM atago.container_movements WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&&t.id[..], &&ev_rev2[..]],
        )?
        .get(0);
    assert!(rev2_mv_review);
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn pg_container_integrity_general_reversal_block_and_tenant_rls() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let mut t1 = seed_tenant(&mut su, 4)?;
    let mut t2 = seed_tenant(&mut su, 5)?;
    let loc1 = id_for(TAG_LOCATION, t1.no, 1);
    let loc2 = id_for(TAG_LOCATION, t2.no, 1);
    let cust1 = id_for(TAG_CUSTOMER, t1.no, 1);
    let cust2 = id_for(TAG_CUSTOMER, t2.no, 1);
    let sup1 = id_for(TAG_SUPPLIER, t1.no, 1);
    let sup2 = id_for(TAG_SUPPLIER, t2.no, 1);
    let item1 = id_for(TAG_ITEM, t1.no, 1);
    let item2 = id_for(TAG_ITEM, t2.no, 1);

    seed_catalog(&mut su, &t1, loc1, item1, true, false)?;
    seed_catalog(&mut su, &t2, loc2, item2, true, false)?;

    // 1. Project all 3 container types cleanly for T1
    let ex_t1 = encode_sup_exchange_ap(
        &t1,
        loc1,
        sup1,
        vec![SupplierContainerExchangeRow {
            container_item_id: ItemId::from_bytes(item1),
            sent_empty_qty_scaled: 0,
            received_full_qty_scaled: 2 * UNIT,
            line_cost_minor: 40_000,
        }],
        1,
    )?;
    let lr_t1 = encode_container_loan_return(
        t1.actor,
        &ContainerLoanReturn {
            return_id: id_for(TAG_REF, t1.no, 2),
            location_id: loc1,
            customer_id: cust1,
            note: String::new(),
            rows: vec![ContainerLoanReturnRow {
                container_item_id: ItemId::from_bytes(item1),
                empty_returned_qty_scaled: UNIT,
            }],
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    let dr_t1 = encode_container_deposit_refund(
        t1.actor,
        &ContainerDepositRefund {
            refund_id: id_for(TAG_REF, t1.no, 3),
            location_id: loc1,
            customer_id: Some(cust1),
            method: DepositRefundMethod::Cash,
            note: String::new(),
            rows: vec![ContainerDepositRefundRow {
                container_item_id: ItemId::from_bytes(item1),
                empty_returned_qty_scaled: UNIT,
                refund_minor: 50_000,
            }],
        },
        id_for(TAG_ENTRY, t1.no, 200),
        id_for(TAG_ENTRY, t1.no, 201),
    )
    .map_err(|e| format!("{e:?}"))?;

    let ev_ex = append_payload(&mut su, &mut t1, 1, BASE_US + 100, &ex_t1, None)?;
    let ev_lr = append_payload(&mut su, &mut t1, 2, BASE_US + 200, &lr_t1, None)?;
    let ev_dr = append_payload(&mut su, &mut t1, 3, BASE_US + 300, &dr_t1, None)?;
    assert_eq!(project(&mut proj, &t1)?, 3);

    // 2. Project T2 data so multi-tenant RLS has rows in both tenants
    let ex_t2 = encode_sup_exchange_ap(
        &t2,
        loc2,
        sup2,
        vec![SupplierContainerExchangeRow {
            container_item_id: ItemId::from_bytes(item2),
            sent_empty_qty_scaled: 0,
            received_full_qty_scaled: 3 * UNIT,
            line_cost_minor: 60_000,
        }],
        1,
    )?;
    let lr_t2 = encode_container_loan_return(
        t2.actor,
        &ContainerLoanReturn {
            return_id: id_for(TAG_REF, t2.no, 2),
            location_id: loc2,
            customer_id: cust2,
            note: String::new(),
            rows: vec![ContainerLoanReturnRow {
                container_item_id: ItemId::from_bytes(item2),
                empty_returned_qty_scaled: UNIT,
            }],
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    append_payload(&mut su, &mut t2, 1, BASE_US + 100, &ex_t2, None)?;
    append_payload(&mut su, &mut t2, 2, BASE_US + 200, &lr_t2, None)?;
    assert_eq!(project(&mut proj, &t2)?, 2);

    // 3. Multi-tenant RLS verification as atago_owner_reader & 42501 denial as atago_cashier_reader
    let mut owner = connect_as("atago_owner_reader")?;
    for (sess, expected_mv) in [(t1.owner_session, 3i64), (t2.owner_session, 2i64)] {
        let mut tx = owner.transaction()?;
        tx.execute(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex')::uuid::text, true)",
            &[&&sess[..]],
        )?;
        for tbl in [
            "container_location_balances",
            "customer_container_balances",
            "supplier_container_balances",
        ] {
            let cnt: i64 = tx
                .query_one(&format!("SELECT count(*) FROM atago.{tbl}"), &[])?
                .get(0);
            assert_eq!(cnt, 1, "RLS count mismatch on {tbl}");
        }
        let mv_cnt: i64 = tx
            .query_one("SELECT count(*) FROM atago.container_movements", &[])?
            .get(0);
        assert_eq!(mv_cnt, expected_mv);
        tx.commit()?;
    }

    let mut cashier = connect_as("atago_cashier_reader")?;
    for tbl in [
        "container_location_balances",
        "customer_container_balances",
        "supplier_container_balances",
        "container_movements",
    ] {
        let mut tx = cashier.transaction()?;
        tx.execute(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex')::uuid::text, true)",
            &[&&t1.cashier_session[..]],
        )?;
        let err = tx.query(&format!("SELECT count(*) FROM atago.{tbl}"), &[]);
        assert!(err.is_err(), "cashier must not read {tbl}");
        let sqlstate = err
            .err()
            .and_then(|e| e.code().map(|c| c.code().to_owned()));
        assert_eq!(sqlstate.as_deref(), Some("42501"));
        tx.rollback()?;
    }

    // 4. General journal reversal blocked on all 3 container event types (separate isolated tenants)
    for (idx, target) in [ev_ex, ev_lr, ev_dr].iter().enumerate() {
        let mut t_bad = seed_tenant(&mut su, 6u8.saturating_add(u8::try_from(idx)?))?;
        let loc_b = id_for(TAG_LOCATION, t_bad.no, 1);
        let cust_b = id_for(TAG_CUSTOMER, t_bad.no, 1);
        let sup_b = id_for(TAG_SUPPLIER, t_bad.no, 1);
        let item_b = id_for(TAG_ITEM, t_bad.no, 1);
        let _ = target;
        let p = match idx {
            0 => encode_sup_exchange_ap(
                &t_bad,
                loc_b,
                sup_b,
                vec![SupplierContainerExchangeRow {
                    container_item_id: ItemId::from_bytes(item_b),
                    sent_empty_qty_scaled: 0,
                    received_full_qty_scaled: UNIT,
                    line_cost_minor: 20_000,
                }],
                1,
            )?,
            1 => encode_container_loan_return(
                t_bad.actor,
                &ContainerLoanReturn {
                    return_id: id_for(TAG_REF, t_bad.no, 1),
                    location_id: loc_b,
                    customer_id: cust_b,
                    note: String::new(),
                    rows: vec![ContainerLoanReturnRow {
                        container_item_id: ItemId::from_bytes(item_b),
                        empty_returned_qty_scaled: UNIT,
                    }],
                },
            )
            .map_err(|e| format!("{e:?}"))?,
            _ => encode_container_deposit_refund(
                t_bad.actor,
                &ContainerDepositRefund {
                    refund_id: id_for(TAG_REF, t_bad.no, 1),
                    location_id: loc_b,
                    customer_id: Some(cust_b),
                    method: DepositRefundMethod::Cash,
                    note: String::new(),
                    rows: vec![ContainerDepositRefundRow {
                        container_item_id: ItemId::from_bytes(item_b),
                        empty_returned_qty_scaled: UNIT,
                        refund_minor: 25_000,
                    }],
                },
                id_for(TAG_ENTRY, t_bad.no, 202),
                id_for(TAG_ENTRY, t_bad.no, 203),
            )
            .map_err(|e| format!("{e:?}"))?,
        };
        let ev_target = append_payload(&mut su, &mut t_bad, 1, BASE_US + 100, &p, None)?;
        assert_eq!(project(&mut proj, &t_bad)?, 1);
        let rev = build_general_reversal(&t_bad, ev_target, 4)?;
        append_payload(&mut su, &mut t_bad, 2, BASE_US + 200, &rev, Some(ev_target))?;
        assert!(matches!(
            project(&mut proj, &t_bad),
            Err(ProjectorError::InvalidReversalTarget)
        ));
    }

    // 5. Skewed ledger_entries on deposit_refund & forbidden journal on loan_return rejected
    let mut t_skew = seed_tenant(&mut su, 10)?;
    let loc_s = id_for(TAG_LOCATION, t_skew.no, 1);
    let item_s = id_for(TAG_ITEM, t_skew.no, 1);
    let dr_s = encode_container_deposit_refund(
        t_skew.actor,
        &ContainerDepositRefund {
            refund_id: id_for(TAG_REF, t_skew.no, 1),
            location_id: loc_s,
            customer_id: None,
            method: DepositRefundMethod::Cash,
            note: String::new(),
            rows: vec![ContainerDepositRefundRow {
                container_item_id: ItemId::from_bytes(item_s),
                empty_returned_qty_scaled: UNIT,
                refund_minor: 50_000,
            }],
        },
        id_for(TAG_ENTRY, t_skew.no, 204),
        id_for(TAG_ENTRY, t_skew.no, 205),
    )
    .map_err(|e| format!("{e:?}"))?;
    let skewed_rows = vec![
        JournalRow {
            entry_id: id_for(TAG_ENTRY, t_skew.no, 204),
            account_code: ACCOUNT_CONTAINER_DEPOSIT.to_owned(),
            side: JournalSide::Debit,
            amount_minor: 49_999,
        },
        JournalRow {
            entry_id: id_for(TAG_ENTRY, t_skew.no, 205),
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Credit,
            amount_minor: 49_999,
        },
    ];
    append_ledger(
        &mut su,
        &mut t_skew,
        &LedgerAppend {
            ev: 1,
            occurred_at_us: BASE_US + 100,
            payload: &dr_s,
            policy: "REQUIRED",
            rows: &skewed_rows,
            reversal_of: None,
        },
    )?;
    assert!(matches!(
        project(&mut proj, &t_skew),
        Err(ProjectorError::JournalEntriesMismatch)
    ));
    assert_eq!(
        count_rows(
            &mut su,
            "SELECT count(*) FROM atago.container_movements WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &t_skew.id,
        )?,
        0
    );

    let mut t_forb = seed_tenant(&mut su, 11)?;
    let lr_f = encode_container_loan_return(
        t_forb.actor,
        &ContainerLoanReturn {
            return_id: id_for(TAG_REF, t_forb.no, 1),
            location_id: id_for(TAG_LOCATION, t_forb.no, 1),
            customer_id: id_for(TAG_CUSTOMER, t_forb.no, 1),
            note: String::new(),
            rows: vec![ContainerLoanReturnRow {
                container_item_id: ItemId::from_bytes(id_for(TAG_ITEM, t_forb.no, 1)),
                empty_returned_qty_scaled: UNIT,
            }],
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    append_ledger(
        &mut su,
        &mut t_forb,
        &LedgerAppend {
            ev: 1,
            occurred_at_us: BASE_US + 100,
            payload: &lr_f,
            policy: "REQUIRED",
            rows: &skewed_rows,
            reversal_of: None,
        },
    )?;
    assert!(matches!(
        project(&mut proj, &t_forb),
        Err(ProjectorError::JournalEntriesMismatch)
    ));
    Ok(())
}
