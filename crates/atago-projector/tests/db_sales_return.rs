//! End-to-end PostgreSQL tests for `sales_return` projection (Option A, `E-174`) and
//! `SPEC-12B3-038` (`sale_reversal` after partial return) (Fase 12B-3, irisan 3E-3).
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
use atago_core::constants::{EXT_NS_RETURNS, EXT_NS_STEP_UP, SALE_V2_SCHEMA_VERSION};
use atago_core::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};
use atago_core::ids::{ActorId, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::pos_m1::{
    encode_sale_payload, parse_sale_payload, SaleItemLine, SaleJournalIds, SaleSpec,
};
use atago_core::sale_journal_match::{ACCOUNT_CASH_DRAWER, ACCOUNT_SALES, ACCOUNT_TAX_PAYABLE};
use atago_core::sales_return::EVENT_TYPE_SALES_RETURN;
use atago_core::sales_return_journal_match::ACCOUNT_SALES_RETURN;
use atago_projector::error::ProjectorError;
use atago_projector::pncounter::PROJECTOR_NAME_POS_M1;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls, Transaction};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];
type MacSnapshot = (String, i64, i64, bool);
type CatalogFlags = (bool, bool, bool);

const LOW: Bytes16 = [0x11; 16];
const UNIT: u64 = 10_000;
const BASE_US: i64 = 1_795_000_000_000_000;
const EVENT_SPACING_US: i64 = 10;
const NO_EXPIRY: &str = "infinity";
const EXPIRY_NEAR: &str = "2027-02-15";
const EXPIRY_FAR: &str = "2027-06-01";
const LOC_A: u8 = 1;
const LOC_B: u8 = 2;
const ITEM_A: u8 = 1;
const ITEM_B: u8 = 2;
const ITEM_P: u8 = 4;
const ITEM_C1: u8 = 5;
const ITEM_C2: u8 = 6;
const ITEM_S: u8 = 7;

const CAT_PLAIN: CatalogFlags = (true, false, false);
const CAT_SERIAL: CatalogFlags = (true, false, true);
const CAT_CONSIGN: CatalogFlags = (true, true, false);
const CAT_SERVICE: CatalogFlags = (false, false, false);

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x3e, 0x30, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn eid(no: u8, ev: u8, k: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x3e, 0x30, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, no, ev, 0x88, k,
    ]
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
    tag: u8,
    counter: u8,
    last_hash: [u8; 32],
}

fn insert_tenant_and_device(
    su: &mut Client,
    tenant: &Bytes16,
    device: &Bytes16,
    no: u8,
) -> TestResult {
    let (tb, db): (&[u8], &[u8]) = (tenant, device);
    let pub32 = vec![0x11u8; 32];
    let name = format!("Warung Sales Return {no}");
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
    Ok(())
}

fn insert_actor_and_session(
    su: &mut Client,
    tenant: &Bytes16,
    device: &Bytes16,
    ids: (&Bytes16, &Bytes16),
) -> TestResult {
    let (tb, db): (&[u8], &[u8]) = (tenant, device);
    let (ab, sb): (&[u8], &[u8]) = (ids.0, ids.1);
    let pub32 = vec![0x11u8; 32];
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

fn setup(no: u8) -> Result<(Client, Tenant, Client), Box<dyn std::error::Error>> {
    let mut su = connect_su()?;
    let tenant = id_n(0x44, no);
    let device = id_n(0xd5, no);
    let actor = id_n(0xa5, no);
    let session = id_n(0x55, no);
    insert_tenant_and_device(&mut su, &tenant, &device, no)?;
    insert_actor_and_session(&mut su, &tenant, &device, (&actor, &session))?;
    let tn = Tenant {
        id: tenant,
        session,
        device,
        tag: no,
        counter: 0,
        last_hash: [0u8; 32],
    };
    let proj = connect_as("atago_projector")?;
    Ok((su, tn, proj))
}

struct Prepared {
    payload: Vec<u8>,
    policy: &'static str,
    rows: Vec<JournalRow>,
}

struct LedgerLink {
    tenant: Bytes16,
    device: Bytes16,
    event: Bytes16,
    prev: [u8; 32],
    next: [u8; 32],
    occurred: i64,
    reversal_of: Option<Bytes16>,
}

fn insert_ledger_row(tx: &mut Transaction<'_>, link: &LedgerLink, p: &Prepared) -> TestResult {
    let (tb, db, eb): (&[u8], &[u8], &[u8]) = (&link.tenant, &link.device, &link.event);
    let (pb, nb): (&[u8], &[u8]) = (&link.prev, &link.next);
    let rev: Option<&[u8]> = link.reversal_of.as_ref().map(|r| r.as_slice());
    let payload: &[u8] = &p.payload;
    let zero_sig = vec![0u8; 64];
    let sql = format!(
        "INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7,
            encode($9::bytea, 'hex')::uuid, 'seal-proj-test', $8, '{}'
        )",
        p.policy
    );
    tx.execute(
        sql.as_str(),
        &[
            &tb,
            &eb,
            &db,
            &pb,
            &nb,
            &link.occurred,
            &payload,
            &zero_sig,
            &rev,
        ],
    )?;
    Ok(())
}

fn insert_journal_rows(
    tx: &mut Transaction<'_>,
    tenant: &Bytes16,
    event: &Bytes16,
    rows: &[JournalRow],
) -> TestResult {
    let (tb, eb): (&[u8], &[u8]) = (tenant, event);
    for (idx, row) in rows.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        let entry: &[u8] = &row.entry_id;
        tx.execute(
            "INSERT INTO atago.ledger_entries (
                tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor
            ) VALUES (
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7
            )",
            &[
                &tb,
                &eb,
                &entry,
                &line_no,
                &row.account_code,
                &row.side.label(),
                &row.amount_minor,
            ],
        )?;
    }
    Ok(())
}

fn append_event_full(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    at: i64,
    p: &Prepared,
    reversal_of: Option<Bytes16>,
) -> TestResult {
    tn.counter = tn.counter.saturating_add(1);
    let (tag, counter) = (tn.tag, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| if i == 0 { tag } else { counter });
    let link = LedgerLink {
        tenant: tn.id,
        device: tn.device,
        event: id_n(0x41, ev),
        prev: tn.last_hash,
        next,
        occurred: BASE_US + at,
        reversal_of,
    };
    tn.last_hash = next;
    let mut tx = su.transaction()?;
    insert_ledger_row(&mut tx, &link, p)?;
    insert_journal_rows(&mut tx, &link.tenant, &link.event, &p.rows)?;
    tx.commit()?;
    Ok(())
}

fn append_event(su: &mut Client, tn: &mut Tenant, ev: u8, at: i64, p: &Prepared) -> TestResult {
    append_event_full(su, tn, ev, at, p, None)
}

fn project(proj: &mut Client, tn: &Tenant) -> TestResult {
    run_projection_batch(proj, &tn.session, &tn.id, DEFAULT_PROJECTION_BATCH_SIZE)?;
    Ok(())
}

fn sort_map<'a>(entries: &mut Vec<(&'a str, CborValue<'a>)>) {
    entries.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
}

fn cbor_map<'a>(mut entries: Vec<(&'a str, CborValue<'a>)>) -> CborValue<'a> {
    sort_map(&mut entries);
    CborValue::Map(entries)
}

fn cbor_map_list<'a>(rows: Vec<Vec<(&'a str, CborValue<'a>)>>) -> CborValue<'a> {
    CborValue::MapList(
        rows.into_iter()
            .map(|mut r| {
                sort_map(&mut r);
                r
            })
            .collect(),
    )
}

struct SaleLineSpec<'a> {
    item: u8,
    units: u64,
    price: u64,
    serials: &'a [&'a str],
}

fn build_sale_v2(
    no: u8,
    ev: u8,
    loc: u8,
    tax_mode: &str,
    tax_bps: u64,
    tax_minor: u64,
    lines: &[SaleLineSpec<'_>],
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let gross: u64 = lines.iter().map(|l| l.units * l.price).sum();
    let net_payable = if tax_mode == "EXCLUSIVE" {
        gross + tax_minor
    } else {
        gross
    };
    let sales_credit = if tax_mode == "INCLUSIVE" {
        gross - tax_minor
    } else {
        gross
    };
    let item_ids: Vec<Bytes16> = lines.iter().map(|l| id_n(0x10, l.item)).collect();
    let mut line_maps = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        let item_b = item_ids.get(idx).ok_or("missing item")?;
        let sub = line.units * line.price;
        let serials: Vec<&str> = line.serials.to_vec();
        line_maps.push(vec![
            ("item_id", CborValue::Bytes(item_b)),
            ("uom_code", CborValue::Text("PCS")),
            ("qty_scaled", CborValue::Uint(line.units * UNIT)),
            ("base_qty_scaled", CborValue::Uint(line.units * UNIT)),
            ("unit_price_minor", CborValue::Uint(line.price)),
            ("line_subtotal_minor", CborValue::Uint(sub)),
            ("line_discount_minor", CborValue::Uint(0)),
            ("line_net_minor", CborValue::Uint(sub)),
            ("serial_numbers", CborValue::TextList(serials)),
        ]);
    }
    let legs = cbor_map_list(vec![vec![
        ("method_code", CborValue::Text("CASH")),
        ("amount_minor", CborValue::Uint(net_payable)),
        ("external_ref", CborValue::Text("")),
    ]]);
    let loc_b = id_n(0x20, loc);
    let intent_b = id_n(0x61, ev);
    let pack = cbor_map(vec![
        ("client_intent_id", CborValue::Bytes(&intent_b)),
        ("location_id", CborValue::Bytes(&loc_b)),
        ("receipt_seq", CborValue::Uint(u64::from(ev))),
        ("order_label", CborValue::Text("")),
        ("policy_epoch", CborValue::Uint(1)),
        ("price_book_code", CborValue::Text("WALK_IN")),
        ("tax_mode", CborValue::Text(tax_mode)),
        ("service_charge_bps", CborValue::Uint(0)),
        ("service_charge_minor", CborValue::Uint(0)),
        ("tax_bps", CborValue::Uint(tax_bps)),
        ("tax_minor", CborValue::Uint(tax_minor)),
        ("lines", cbor_map_list(line_maps)),
        ("manual_discount_minor", CborValue::Uint(0)),
        ("rounding_direction", CborValue::Text("NONE")),
        ("rounding_minor", CborValue::Uint(0)),
        ("payment_legs", legs),
    ]);
    let ext = cbor_map(vec![("sembako_pack", pack)]);

    let (e_cash, e_sales, e_tax) = (eid(no, ev, 1), eid(no, ev, 2), eid(no, ev, 3));
    let mut entry_maps = vec![
        vec![
            ("entry_id", CborValue::Bytes(&e_cash)),
            ("account_code", CborValue::Text(ACCOUNT_CASH_DRAWER)),
            ("direction", CborValue::Text("DEBIT")),
            ("amount_minor", CborValue::Uint(net_payable)),
        ],
        vec![
            ("entry_id", CborValue::Bytes(&e_sales)),
            ("account_code", CborValue::Text(ACCOUNT_SALES)),
            ("direction", CborValue::Text("CREDIT")),
            ("amount_minor", CborValue::Uint(sales_credit)),
        ],
    ];
    let mut rows = vec![
        JournalRow {
            entry_id: e_cash,
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Debit,
            amount_minor: i64::try_from(net_payable)?,
        },
        JournalRow {
            entry_id: e_sales,
            account_code: ACCOUNT_SALES.to_owned(),
            side: JournalSide::Credit,
            amount_minor: i64::try_from(sales_credit)?,
        },
    ];
    if tax_minor > 0 {
        entry_maps.push(vec![
            ("entry_id", CborValue::Bytes(&e_tax)),
            ("account_code", CborValue::Text(ACCOUNT_TAX_PAYABLE)),
            ("direction", CborValue::Text("CREDIT")),
            ("amount_minor", CborValue::Uint(tax_minor)),
        ]);
        rows.push(JournalRow {
            entry_id: e_tax,
            account_code: ACCOUNT_TAX_PAYABLE.to_owned(),
            side: JournalSide::Credit,
            amount_minor: i64::try_from(tax_minor)?,
        });
    }
    let body = cbor_map(vec![
        ("actor_id", CborValue::Bytes(&LOW)),
        ("entries", cbor_map_list(entry_maps)),
        ("ext", ext),
    ]);
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
        ("type", CborValue::Text("sale")),
        ("body", body),
    ]);
    Ok(Prepared {
        payload: encode(&root)?,
        policy: "REQUIRED",
        rows,
    })
}

fn build_sale_schema1(
    no: u8,
    ev: u8,
    item: u8,
    qty_scaled: u64,
    price: u64,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let line =
        SaleItemLine::from_qty_and_price(ItemId::from_bytes(id_n(0x10, item)), qty_scaled, price)
            .map_err(|_| "invalid schema1 line")?;
    let payload = encode_sale_payload(&SaleSpec {
        actor_id: ActorId::from_bytes(LOW),
        items: vec![line],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: eid(no, ev, 1),
            credit_sales_entry_id: eid(no, ev, 2),
        },
    })
    .map_err(|_| "encode schema1 sale")?;
    let decoded = parse_sale_payload(&payload).map_err(|_| "decode schema1 sale")?;
    Ok(Prepared {
        payload,
        policy: "REQUIRED",
        rows: decoded.entries,
    })
}

struct ReturnLineSpec<'a> {
    item: u8,
    units_scaled: u64,
    refund_minor: u64,
    restock: bool,
    serials: &'a [&'a str],
}

fn build_sales_return(
    no: u8,
    ev: u8,
    loc: u8,
    parent_ev: u8,
    tax_debit_minor: u64,
    lines: &[ReturnLineSpec<'_>],
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let total_refund: u64 = lines.iter().map(|l| l.refund_minor).sum();
    let sales_return_debit = total_refund.saturating_sub(tax_debit_minor);
    let item_ids: Vec<Bytes16> = lines.iter().map(|l| id_n(0x10, l.item)).collect();
    let mut line_maps = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        let item_b = item_ids.get(idx).ok_or("missing item")?;
        let serials: Vec<&str> = line.serials.to_vec();
        line_maps.push(vec![
            ("item_id", CborValue::Bytes(item_b)),
            ("uom_code", CborValue::Text("PCS")),
            ("qty_scaled", CborValue::Uint(line.units_scaled)),
            ("base_qty_scaled", CborValue::Uint(line.units_scaled)),
            ("refund_minor", CborValue::Uint(line.refund_minor)),
            ("restock", CborValue::Uint(if line.restock { 1 } else { 0 })),
            ("serial_numbers", CborValue::TextList(serials)),
        ]);
    }
    let (ret_id, loc_b, parent_b) = (id_n(0x71, ev), id_n(0x20, loc), id_n(0x41, parent_ev));
    let returns_map = cbor_map(vec![
        ("return_id", CborValue::Bytes(&ret_id)),
        ("location_id", CborValue::Bytes(&loc_b)),
        ("original_sale_event_id", CborValue::Bytes(&parent_b)),
        ("refund_method_code", CborValue::Text("CASH")),
        ("lines", cbor_map_list(line_maps)),
    ]);
    let step_up = to_step_up_cbor(&StepUpEvidence {
        reason_code: StepUpReasonCode::SalesReturn,
        threshold_value: 0,
        observed_value: total_refund,
    });
    let ext = cbor_map(vec![
        (EXT_NS_RETURNS, returns_map),
        (EXT_NS_STEP_UP, step_up?),
    ]);
    let (e_sr, e_cash, e_tax) = (eid(no, ev, 1), eid(no, ev, 2), eid(no, ev, 3));
    let mut entry_maps = vec![
        vec![
            ("entry_id", CborValue::Bytes(&e_sr)),
            ("account_code", CborValue::Text(ACCOUNT_SALES_RETURN)),
            ("direction", CborValue::Text("DEBIT")),
            ("amount_minor", CborValue::Uint(sales_return_debit)),
        ],
        vec![
            ("entry_id", CborValue::Bytes(&e_cash)),
            ("account_code", CborValue::Text(ACCOUNT_CASH_DRAWER)),
            ("direction", CborValue::Text("CREDIT")),
            ("amount_minor", CborValue::Uint(total_refund)),
        ],
    ];
    let mut rows = vec![
        JournalRow {
            entry_id: e_sr,
            account_code: ACCOUNT_SALES_RETURN.to_owned(),
            side: JournalSide::Debit,
            amount_minor: i64::try_from(sales_return_debit)?,
        },
        JournalRow {
            entry_id: e_cash,
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Credit,
            amount_minor: i64::try_from(total_refund)?,
        },
    ];
    if tax_debit_minor > 0 {
        entry_maps.push(vec![
            ("entry_id", CborValue::Bytes(&e_tax)),
            ("account_code", CborValue::Text(ACCOUNT_TAX_PAYABLE)),
            ("direction", CborValue::Text("DEBIT")),
            ("amount_minor", CborValue::Uint(tax_debit_minor)),
        ]);
        rows.push(JournalRow {
            entry_id: e_tax,
            account_code: ACCOUNT_TAX_PAYABLE.to_owned(),
            side: JournalSide::Debit,
            amount_minor: i64::try_from(tax_debit_minor)?,
        });
    }
    let body = cbor_map(vec![
        ("actor_id", CborValue::Bytes(&LOW)),
        ("entries", cbor_map_list(entry_maps)),
        ("ext", ext),
    ]);
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text(EVENT_TYPE_SALES_RETURN)),
        ("body", body),
    ]);
    Ok(Prepared {
        payload: encode(&root)?,
        policy: "REQUIRED",
        rows,
    })
}

fn build_malformed_sales_return(no: u8, ev: u8) -> Result<Prepared, Box<dyn std::error::Error>> {
    let (e_sr, e_cash) = (eid(no, ev, 1), eid(no, ev, 2));
    let entry_maps = vec![
        vec![
            ("entry_id", CborValue::Bytes(&e_sr)),
            ("account_code", CborValue::Text(ACCOUNT_SALES_RETURN)),
            ("direction", CborValue::Text("DEBIT")),
            ("amount_minor", CborValue::Uint(1_000)),
        ],
        vec![
            ("entry_id", CborValue::Bytes(&e_cash)),
            ("account_code", CborValue::Text(ACCOUNT_CASH_DRAWER)),
            ("direction", CborValue::Text("CREDIT")),
            ("amount_minor", CborValue::Uint(1_000)),
        ],
    ];
    let body = cbor_map(vec![
        ("actor_id", CborValue::Bytes(&LOW)),
        ("entries", cbor_map_list(entry_maps)),
        ("ext", cbor_map(vec![])),
    ]);
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text(EVENT_TYPE_SALES_RETURN)),
        ("body", body),
    ]);
    let rows = vec![
        JournalRow {
            entry_id: e_sr,
            account_code: ACCOUNT_SALES_RETURN.to_owned(),
            side: JournalSide::Debit,
            amount_minor: 1_000,
        },
        JournalRow {
            entry_id: e_cash,
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Credit,
            amount_minor: 1_000,
        },
    ];
    Ok(Prepared {
        payload: encode(&root)?,
        policy: "REQUIRED",
        rows,
    })
}

fn build_reversal(
    no: u8,
    ev: u8,
    parent_ev: u8,
    amount: u64,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let parent_b = id_n(0x41, parent_ev);
    let (e_sales, e_cash) = (eid(no, ev, 1), eid(no, ev, 2));
    let entries = cbor_map_list(vec![
        vec![
            ("entry_id", CborValue::Bytes(&e_sales)),
            ("account_code", CborValue::Text(ACCOUNT_SALES)),
            ("direction", CborValue::Text("DEBIT")),
            ("amount_minor", CborValue::Uint(amount)),
        ],
        vec![
            ("entry_id", CborValue::Bytes(&e_cash)),
            ("account_code", CborValue::Text(ACCOUNT_CASH_DRAWER)),
            ("direction", CborValue::Text("CREDIT")),
            ("amount_minor", CborValue::Uint(amount)),
        ],
    ]);
    let body = cbor_map(vec![
        ("actor_id", CborValue::Bytes(&LOW)),
        ("entries", entries),
        ("reversal_of", CborValue::Bytes(&parent_b)),
    ]);
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale_reversal")),
        ("body", body),
    ]);
    let rows = vec![
        JournalRow {
            entry_id: e_sales,
            account_code: ACCOUNT_SALES.to_owned(),
            side: JournalSide::Debit,
            amount_minor: i64::try_from(amount)?,
        },
        JournalRow {
            entry_id: e_cash,
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Credit,
            amount_minor: i64::try_from(amount)?,
        },
    ];
    Ok(Prepared {
        payload: encode(&root)?,
        policy: "REQUIRED",
        rows,
    })
}

fn seed_catalog(su: &mut Client, tn: &Tenant, item: u8, flags: CatalogFlags) -> TestResult {
    let (tb, ib, lb): (&[u8], &[u8], &[u8]) = (&tn.id, &id_n(0x10, item), &id_n(0x20, LOC_A));
    let ev: &[u8] = &id_n(0x77, item);
    su.execute(
        "INSERT INTO atago.catalog_uoms (
            tenant_id, item_id, location_id, base_uom_code, allow_open_price, min_unit_price_minor,
            track_inventory, is_consignment, require_serial, tax_mode, tax_bps,
            win_occurred_at_us, win_actor_id, win_event_id
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid,
            'PCS', false, 0, $4, $5, $6, 'NONE', 0, 1, $1, $7
        )",
        &[&tb, &ib, &lb, &flags.0, &flags.1, &flags.2, &ev],
    )?;
    Ok(())
}

fn seed_stock(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
    batch: &str,
    expiry: &str,
    units: u64,
) -> TestResult {
    let (tb, lb, ib): (&[u8], &[u8], &[u8]) = (&tn.id, &id_n(0x20, LOC_A), &id_n(0x10, item));
    let qty = format!("{units}.0000");
    su.execute(
        "INSERT INTO atago.stock_balances (
            tenant_id, location_id, item_id, batch_code, expiry_date, qty, needs_review
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5::text::date, $6::text::numeric(18,4), false
        )",
        &[&tb, &lb, &ib, &batch, &expiry, &qty],
    )?;
    Ok(())
}

fn seed_mac(su: &mut Client, tn: &Tenant, item: u8, units: u64, total_cost: i64) -> TestResult {
    let (tb, lb, ib): (&[u8], &[u8], &[u8]) = (&tn.id, &id_n(0x20, LOC_A), &id_n(0x10, item));
    let qty = format!("{units}.0000");
    let avg = if units == 0 {
        0
    } else {
        total_cost / i64::try_from(units)?
    };
    su.execute(
        "INSERT INTO atago.stock_cost_balances (
            tenant_id, location_id, item_id, owned_qty, total_cost_minor, avg_unit_cost_minor, needs_review
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4::text::numeric(18,4), $5, $6, false
        )",
        &[&tb, &lb, &ib, &qty, &total_cost, &avg],
    )?;
    Ok(())
}

fn seed_bom(su: &mut Client, tn: &Tenant, parent: u8, parts: &[(u8, i64)]) -> TestResult {
    let (tb, pb, ev): (&[u8], &[u8], &[u8]) = (&tn.id, &id_n(0x10, parent), &id_n(0x78, parent));
    su.execute(
        "INSERT INTO atago.item_boms (tenant_id, parent_item_id, win_occurred_at_us, win_actor_id, win_event_id)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 1, $1, $3)",
        &[&tb, &pb, &ev],
    )?;
    for &(comp, qty_scaled) in parts {
        let cb: &[u8] = &id_n(0x10, comp);
        su.execute(
            "INSERT INTO atago.item_bom_components (tenant_id, parent_item_id, component_item_id, component_base_qty_scaled)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4)",
            &[&tb, &pb, &cb, &qty_scaled],
        )?;
    }
    Ok(())
}

fn seed_serial(su: &mut Client, tn: &Tenant, item: u8, serial: &str) -> TestResult {
    let (tb, lb, ib, ev): (&[u8], &[u8], &[u8], &[u8]) = (
        &tn.id,
        &id_n(0x20, LOC_A),
        &id_n(0x10, item),
        &id_n(0x79, item),
    );
    su.execute(
        "INSERT INTO atago.serial_numbers (tenant_id, item_id, serial_number, location_id, batch_code, status, needs_review, last_event_id)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3,
                 encode($4::bytea, 'hex')::uuid, '', 'IN_STOCK', false, encode($5::bytea, 'hex')::uuid)",
        &[&tb, &ib, &serial, &lb, &ev],
    )?;
    Ok(())
}

fn read_bal(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
    batch: &str,
    expiry: &str,
) -> Result<Option<(String, bool)>, Box<dyn std::error::Error>> {
    let (tb, lb, ib): (&[u8], &[u8], &[u8]) = (&tn.id, &id_n(0x20, LOC_A), &id_n(0x10, item));
    let row = su.query_opt(
        "SELECT qty::text, needs_review FROM atago.stock_balances
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND location_id = encode($2::bytea, 'hex')::uuid
           AND item_id = encode($3::bytea, 'hex')::uuid
           AND batch_code = $4 AND expiry_date = $5::text::date",
        &[&tb, &lb, &ib, &batch, &expiry],
    )?;
    Ok(row.map(|r| (r.get(0), r.get(1))))
}

fn read_mac(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
) -> Result<Option<MacSnapshot>, Box<dyn std::error::Error>> {
    let (tb, lb, ib): (&[u8], &[u8], &[u8]) = (&tn.id, &id_n(0x20, LOC_A), &id_n(0x10, item));
    let row = su.query_opt(
        "SELECT owned_qty::text, total_cost_minor, avg_unit_cost_minor, needs_review
         FROM atago.stock_cost_balances
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND location_id = encode($2::bytea, 'hex')::uuid
           AND item_id = encode($3::bytea, 'hex')::uuid",
        &[&tb, &lb, &ib],
    )?;
    Ok(row.map(|r| (r.get(0), r.get(1), r.get(2), r.get(3))))
}

fn read_serial(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
    serial: &str,
) -> Result<Option<(String, bool)>, Box<dyn std::error::Error>> {
    let (tb, ib): (&[u8], &[u8]) = (&tn.id, &id_n(0x10, item));
    let row = su.query_opt(
        "SELECT status, needs_review FROM atago.serial_numbers
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND item_id = encode($2::bytea, 'hex')::uuid
           AND serial_number = $3",
        &[&tb, &ib, &serial],
    )?;
    Ok(row.map(|r| (r.get(0), r.get(1))))
}

fn read_return_lines_count(
    su: &mut Client,
    tn: &Tenant,
    parent_ev: u8,
) -> Result<i64, Box<dyn std::error::Error>> {
    let (tb, pb): (&[u8], &[u8]) = (&tn.id, &id_n(0x41, parent_ev));
    let cnt: i64 = su
        .query_one(
            "SELECT COUNT(*) FROM atago.sales_return_lines
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND original_sale_event_id = encode($2::bytea, 'hex')::uuid",
            &[&tb, &pb],
        )?
        .get(0);
    Ok(cnt)
}

fn read_return_line_review(
    su: &mut Client,
    tn: &Tenant,
    ret_ev: u8,
    line_no: i32,
) -> Result<Option<bool>, Box<dyn std::error::Error>> {
    let (tb, eb): (&[u8], &[u8]) = (&tn.id, &id_n(0x41, ret_ev));
    let row = su.query_opt(
        "SELECT needs_review FROM atago.sales_return_lines
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND return_event_id = encode($2::bytea, 'hex')::uuid
           AND return_line_no = $3",
        &[&tb, &eb, &line_no],
    )?;
    Ok(row.map(|r| r.get(0)))
}

fn read_projected_status(
    su: &mut Client,
    tn: &Tenant,
    ev: u8,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let (tb, eb): (&[u8], &[u8]) = (&tn.id, &id_n(0x41, ev));
    let row = su.query_opt(
        "SELECT status FROM atago.projected_events
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb],
    )?;
    Ok(row.map(|r| r.get(0)))
}

fn read_offset(su: &mut Client, tn: &Tenant) -> Result<Option<i64>, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let row = su.query_opt(
        "SELECT last_ledger_seq FROM atago.projection_offsets
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2",
        &[&tb, &PROJECTOR_NAME_POS_M1],
    )?;
    Ok(row.map(|r| r.get(0)))
}

fn read_max_ledger_seq(su: &mut Client, tn: &Tenant) -> Result<i64, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let seq: i64 = su.query_one(
        "SELECT MAX(seq) FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?.get(0);
    Ok(seq)
}

#[test]
#[ignore]
fn sales_return_restock_true_restores_fefo_allocation_and_hpp_mac() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(1)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR, 2)?;
    seed_stock(&mut su, &tn, ITEM_A, "B2", EXPIRY_FAR, 4)?;
    seed_mac(&mut su, &tn, ITEM_A, 6, 6_000)?;
    let sale = build_sale_v2(
        tn.tag,
        1,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_A,
            units: 4,
            price: 2_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &sale)?;
    project(&mut proj, &tn)?;
    let ret = build_sales_return(
        tn.tag,
        2,
        LOC_A,
        1,
        0,
        &[ReturnLineSpec {
            item: ITEM_A,
            units_scaled: 2 * UNIT,
            refund_minor: 4_000,
            restock: true,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 2, 2 * EVENT_SPACING_US, &ret)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR)?,
        Some(("1.0000".to_owned(), false))
    );
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_A, "B2", EXPIRY_FAR)?,
        Some(("3.0000".to_owned(), false))
    );
    assert_eq!(
        read_mac(&mut su, &tn, ITEM_A)?,
        Some(("4.0000".to_owned(), 4_000, 1_000, false))
    );
    assert_eq!(read_return_lines_count(&mut su, &tn, 1)?, 1);
    Ok(())
}

#[test]
#[ignore]
fn sales_return_restock_false_does_not_restore_stock_or_hpp() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(2)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR, 5)?;
    seed_mac(&mut su, &tn, ITEM_A, 5, 5_000)?;
    let sale = build_sale_v2(
        tn.tag,
        1,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_A,
            units: 3,
            price: 2_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &sale)?;
    project(&mut proj, &tn)?;
    let ret = build_sales_return(
        tn.tag,
        2,
        LOC_A,
        1,
        0,
        &[ReturnLineSpec {
            item: ITEM_A,
            units_scaled: UNIT,
            refund_minor: 2_000,
            restock: false,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 2, 2 * EVENT_SPACING_US, &ret)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR)?,
        Some(("2.0000".to_owned(), false))
    );
    assert_eq!(
        read_mac(&mut su, &tn, ITEM_A)?,
        Some(("2.0000".to_owned(), 2_000, 1_000, false))
    );
    assert_eq!(read_return_lines_count(&mut su, &tn, 1)?, 1);
    Ok(())
}

#[test]
#[ignore]
fn sales_return_updates_serials_to_in_stock_or_out_and_flags_anomalies() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(3)?;
    seed_catalog(&mut su, &tn, ITEM_S, CAT_SERIAL)?;
    seed_stock(&mut su, &tn, ITEM_S, "B1", EXPIRY_NEAR, 3)?;
    seed_mac(&mut su, &tn, ITEM_S, 3, 3_000)?;
    seed_serial(&mut su, &tn, ITEM_S, "SN-1")?;
    seed_serial(&mut su, &tn, ITEM_S, "SN-2")?;
    let sale = build_sale_v2(
        tn.tag,
        1,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_S,
            units: 2,
            price: 2_000,
            serials: &["SN-1", "SN-2"],
        }],
    )?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &sale)?;
    project(&mut proj, &tn)?;
    let ret1 = build_sales_return(
        tn.tag,
        2,
        LOC_A,
        1,
        0,
        &[ReturnLineSpec {
            item: ITEM_S,
            units_scaled: UNIT,
            refund_minor: 2_000,
            restock: true,
            serials: &["SN-1"],
        }],
    )?;
    let ret2 = build_sales_return(
        tn.tag,
        3,
        LOC_A,
        1,
        0,
        &[ReturnLineSpec {
            item: ITEM_S,
            units_scaled: UNIT,
            refund_minor: 2_000,
            restock: false,
            serials: &["SN-2"],
        }],
    )?;
    let ret_unknown = build_sales_return(
        tn.tag,
        4,
        LOC_A,
        1,
        0,
        &[ReturnLineSpec {
            item: ITEM_S,
            units_scaled: UNIT,
            refund_minor: 2_000,
            restock: true,
            serials: &["SN-UNKNOWN"],
        }],
    )?;
    append_event(&mut su, &mut tn, 2, 2 * EVENT_SPACING_US, &ret1)?;
    append_event(&mut su, &mut tn, 3, 3 * EVENT_SPACING_US, &ret2)?;
    append_event(&mut su, &mut tn, 4, 4 * EVENT_SPACING_US, &ret_unknown)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        read_serial(&mut su, &tn, ITEM_S, "SN-1")?,
        Some(("IN_STOCK".to_owned(), false))
    );
    assert_eq!(
        read_serial(&mut su, &tn, ITEM_S, "SN-2")?,
        Some(("OUT".to_owned(), false))
    );
    assert_eq!(
        read_serial(&mut su, &tn, ITEM_S, "SN-UNKNOWN")?,
        Some(("IN_STOCK".to_owned(), true))
    );
    Ok(())
}

#[test]
#[ignore]
fn sales_return_fallback_when_parent_has_no_allocations_flags_needs_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(4)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 2)?;
    seed_mac(&mut su, &tn, ITEM_A, 2, 2_000)?;
    seed_catalog(&mut su, &tn, ITEM_B, CAT_PLAIN)?;
    seed_mac(&mut su, &tn, ITEM_B, 1, 1_000)?;
    seed_catalog(&mut su, &tn, ITEM_C2, CAT_CONSIGN)?;
    let sale = build_sale_v2(
        tn.tag,
        1,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_A,
            units: 2,
            price: 2_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &sale)?;
    project(&mut proj, &tn)?;
    let ret = build_sales_return(
        tn.tag,
        2,
        LOC_A,
        1,
        0,
        &[
            ReturnLineSpec {
                item: ITEM_A,
                units_scaled: 3 * UNIT,
                refund_minor: 6_000,
                restock: true,
                serials: &[],
            },
            ReturnLineSpec {
                item: ITEM_B,
                units_scaled: UNIT,
                refund_minor: 1_000,
                restock: true,
                serials: &[],
            },
            ReturnLineSpec {
                item: ITEM_C2,
                units_scaled: UNIT,
                refund_minor: 1_000,
                restock: true,
                serials: &[],
            },
        ],
    )?;
    append_event(&mut su, &mut tn, 2, 2 * EVENT_SPACING_US, &ret)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY)?,
        Some(("3.0000".to_owned(), true))
    );
    assert_eq!(
        read_mac(&mut su, &tn, ITEM_A)?,
        Some(("3.0000".to_owned(), 3_000, 1_000, true))
    );
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_B, "", NO_EXPIRY)?,
        Some(("1.0000".to_owned(), true))
    );
    assert_eq!(
        read_mac(&mut su, &tn, ITEM_B)?,
        Some(("2.0000".to_owned(), 2_000, 1_000, true))
    );
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_C2, "", NO_EXPIRY)?,
        Some(("1.0000".to_owned(), true))
    );
    assert_eq!(read_mac(&mut su, &tn, ITEM_C2)?, None);
    Ok(())
}

#[test]
#[ignore]
fn sales_return_recipe_and_consignment_and_untracked_item() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(5)?;
    seed_catalog(&mut su, &tn, ITEM_P, CAT_SERVICE)?;
    seed_catalog(&mut su, &tn, ITEM_C1, CAT_PLAIN)?;
    seed_catalog(&mut su, &tn, ITEM_C2, CAT_CONSIGN)?;
    seed_catalog(&mut su, &tn, ITEM_B, CAT_SERVICE)?;
    seed_bom(
        &mut su,
        &tn,
        ITEM_P,
        &[(ITEM_C1, 10_000), (ITEM_C2, 20_000)],
    )?;
    seed_stock(&mut su, &tn, ITEM_C1, "C1B", EXPIRY_NEAR, 5)?;
    seed_mac(&mut su, &tn, ITEM_C1, 5, 5_000)?;
    seed_stock(&mut su, &tn, ITEM_C2, "C2B", EXPIRY_NEAR, 10)?;
    let sale = build_sale_v2(
        tn.tag,
        1,
        LOC_A,
        "NONE",
        0,
        0,
        &[
            SaleLineSpec {
                item: ITEM_P,
                units: 2,
                price: 5_000,
                serials: &[],
            },
            SaleLineSpec {
                item: ITEM_B,
                units: 1,
                price: 1_000,
                serials: &[],
            },
        ],
    )?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &sale)?;
    project(&mut proj, &tn)?;
    let ret = build_sales_return(
        tn.tag,
        2,
        LOC_A,
        1,
        0,
        &[
            ReturnLineSpec {
                item: ITEM_P,
                units_scaled: UNIT,
                refund_minor: 5_000,
                restock: true,
                serials: &[],
            },
            ReturnLineSpec {
                item: ITEM_B,
                units_scaled: UNIT,
                refund_minor: 1_000,
                restock: true,
                serials: &[],
            },
        ],
    )?;
    append_event(&mut su, &mut tn, 2, 2 * EVENT_SPACING_US, &ret)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_C1, "C1B", EXPIRY_NEAR)?,
        Some(("4.0000".to_owned(), false))
    );
    assert_eq!(
        read_mac(&mut su, &tn, ITEM_C1)?,
        Some(("4.0000".to_owned(), 4_000, 1_000, false))
    );
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_C2, "C2B", EXPIRY_NEAR)?,
        Some(("8.0000".to_owned(), false))
    );
    assert_eq!(read_mac(&mut su, &tn, ITEM_C2)?, None);
    assert_eq!(read_bal(&mut su, &tn, ITEM_B, "", NO_EXPIRY)?, None);
    Ok(())
}

#[test]
#[ignore]
fn sales_return_excess_tax_payable_projects_with_needs_review_and_advances_offset() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(6)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR, 5)?;
    seed_mac(&mut su, &tn, ITEM_A, 5, 5_000)?;
    let sale = build_sale_v2(
        tn.tag,
        1,
        LOC_A,
        "EXCLUSIVE",
        1_000,
        1_000,
        &[SaleLineSpec {
            item: ITEM_A,
            units: 2,
            price: 5_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &sale)?;
    project(&mut proj, &tn)?;
    let ret1 = build_sales_return(
        tn.tag,
        2,
        LOC_A,
        1,
        500,
        &[ReturnLineSpec {
            item: ITEM_A,
            units_scaled: UNIT,
            refund_minor: 5_500,
            restock: true,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 2, 2 * EVENT_SPACING_US, &ret1)?;
    project(&mut proj, &tn)?;
    assert_eq!(read_return_line_review(&mut su, &tn, 2, 0)?, Some(false));

    let ret2_excess_tax = build_sales_return(
        tn.tag,
        3,
        LOC_A,
        1,
        600,
        &[ReturnLineSpec {
            item: ITEM_A,
            units_scaled: UNIT,
            refund_minor: 5_500,
            restock: true,
            serials: &[],
        }],
    )?;
    let follow = build_sale_v2(
        tn.tag,
        4,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_A,
            units: 1,
            price: 2_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 3, 3 * EVENT_SPACING_US, &ret2_excess_tax)?;
    append_event(&mut su, &mut tn, 4, 4 * EVENT_SPACING_US, &follow)?;
    project(&mut proj, &tn)?;
    assert_eq!(read_return_line_review(&mut su, &tn, 3, 0)?, Some(true));
    assert_eq!(
        read_projected_status(&mut su, &tn, 3)?,
        Some("ACTIVE".to_owned())
    );
    assert_eq!(
        read_projected_status(&mut su, &tn, 4)?,
        Some("ACTIVE".to_owned())
    );
    assert_eq!(
        read_offset(&mut su, &tn)?,
        Some(read_max_ledger_seq(&mut su, &tn)?)
    );
    Ok(())
}

#[test]
#[ignore]
fn sales_return_wrong_location_flags_needs_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(7)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR, 3)?;
    seed_mac(&mut su, &tn, ITEM_A, 3, 3_000)?;
    let sale = build_sale_v2(
        tn.tag,
        1,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_A,
            units: 2,
            price: 2_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &sale)?;
    project(&mut proj, &tn)?;
    let ret = build_sales_return(
        tn.tag,
        2,
        LOC_B,
        1,
        0,
        &[ReturnLineSpec {
            item: ITEM_A,
            units_scaled: UNIT,
            refund_minor: 2_000,
            restock: true,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 2, 2 * EVENT_SPACING_US, &ret)?;
    project(&mut proj, &tn)?;
    assert_eq!(read_return_line_review(&mut su, &tn, 2, 0)?, Some(true));
    Ok(())
}

#[test]
#[ignore]
fn sales_return_missing_parent_projects_fallback_with_needs_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(8)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 2)?;
    seed_mac(&mut su, &tn, ITEM_A, 2, 2_000)?;
    seed_catalog(&mut su, &tn, ITEM_S, CAT_SERIAL)?;
    seed_stock(&mut su, &tn, ITEM_S, "B1", EXPIRY_NEAR, 1)?;
    seed_mac(&mut su, &tn, ITEM_S, 1, 1_000)?;
    seed_serial(&mut su, &tn, ITEM_S, "SN-H1")?;
    seed_catalog(&mut su, &tn, ITEM_B, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_B, "B1", EXPIRY_NEAR, 2)?;
    seed_mac(&mut su, &tn, ITEM_B, 2, 2_000)?;

    let sale_s = build_sale_v2(
        tn.tag,
        1,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_S,
            units: 1,
            price: 2_000,
            serials: &["SN-H1"],
        }],
    )?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &sale_s)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        read_serial(&mut su, &tn, ITEM_S, "SN-H1")?,
        Some(("SOLD".to_owned(), false))
    );

    let ret_missing = build_sales_return(
        tn.tag,
        2,
        LOC_A,
        99,
        0,
        &[
            ReturnLineSpec {
                item: ITEM_A,
                units_scaled: UNIT,
                refund_minor: 2_000,
                restock: true,
                serials: &[],
            },
            ReturnLineSpec {
                item: ITEM_S,
                units_scaled: UNIT,
                refund_minor: 2_000,
                restock: true,
                serials: &["SN-H1"],
            },
        ],
    )?;
    let follow = build_sale_v2(
        tn.tag,
        3,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_B,
            units: 1,
            price: 2_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 2, 2 * EVENT_SPACING_US, &ret_missing)?;
    append_event(&mut su, &mut tn, 3, 3 * EVENT_SPACING_US, &follow)?;
    project(&mut proj, &tn)?;
    assert_eq!(read_return_line_review(&mut su, &tn, 2, 0)?, Some(true));
    assert_eq!(read_return_line_review(&mut su, &tn, 2, 1)?, Some(true));
    assert_eq!(
        read_projected_status(&mut su, &tn, 2)?,
        Some("ACTIVE".to_owned())
    );
    assert_eq!(
        read_projected_status(&mut su, &tn, 3)?,
        Some("ACTIVE".to_owned())
    );
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY)?,
        Some(("3.0000".to_owned(), true))
    );
    assert_eq!(
        read_mac(&mut su, &tn, ITEM_A)?,
        Some(("3.0000".to_owned(), 3_000, 1_000, true))
    );
    assert_eq!(
        read_serial(&mut su, &tn, ITEM_S, "SN-H1")?,
        Some(("IN_STOCK".to_owned(), true))
    );
    assert_eq!(
        read_offset(&mut su, &tn)?,
        Some(read_max_ledger_seq(&mut su, &tn)?)
    );
    Ok(())
}

#[test]
#[ignore]
fn sales_return_reversed_parent_records_review_without_restocking() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(12)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR, 3)?;
    seed_mac(&mut su, &tn, ITEM_A, 3, 3_000)?;
    seed_catalog(&mut su, &tn, ITEM_S, CAT_SERIAL)?;
    seed_stock(&mut su, &tn, ITEM_S, "B1", EXPIRY_NEAR, 2)?;
    seed_mac(&mut su, &tn, ITEM_S, 2, 2_000)?;
    seed_serial(&mut su, &tn, ITEM_S, "SN-H2")?;

    let sale = build_sale_v2(
        tn.tag,
        1,
        LOC_A,
        "NONE",
        0,
        0,
        &[
            SaleLineSpec {
                item: ITEM_A,
                units: 2,
                price: 2_000,
                serials: &[],
            },
            SaleLineSpec {
                item: ITEM_S,
                units: 1,
                price: 2_000,
                serials: &["SN-H2"],
            },
        ],
    )?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &sale)?;
    project(&mut proj, &tn)?;
    let rev = build_reversal(tn.tag, 2, 1, 6_000)?;
    append_event_full(
        &mut su,
        &mut tn,
        2,
        2 * EVENT_SPACING_US,
        &rev,
        Some(id_n(0x41, 1)),
    )?;
    project(&mut proj, &tn)?;

    let ret_rev = build_sales_return(
        tn.tag,
        3,
        LOC_A,
        1,
        0,
        &[
            ReturnLineSpec {
                item: ITEM_A,
                units_scaled: UNIT,
                refund_minor: 2_000,
                restock: true,
                serials: &[],
            },
            ReturnLineSpec {
                item: ITEM_S,
                units_scaled: UNIT,
                refund_minor: 2_000,
                restock: false,
                serials: &["SN-H2"],
            },
        ],
    )?;
    let follow = build_sale_v2(
        tn.tag,
        4,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_A,
            units: 1,
            price: 2_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 3, 3 * EVENT_SPACING_US, &ret_rev)?;
    append_event(&mut su, &mut tn, 4, 4 * EVENT_SPACING_US, &follow)?;
    project(&mut proj, &tn)?;
    assert_eq!(read_return_line_review(&mut su, &tn, 3, 0)?, Some(true));
    assert_eq!(read_return_line_review(&mut su, &tn, 3, 1)?, Some(true));
    assert_eq!(
        read_projected_status(&mut su, &tn, 3)?,
        Some("ACTIVE".to_owned())
    );
    assert_eq!(
        read_projected_status(&mut su, &tn, 4)?,
        Some("ACTIVE".to_owned())
    );
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR)?,
        Some(("2.0000".to_owned(), false))
    );
    assert_eq!(
        read_mac(&mut su, &tn, ITEM_A)?,
        Some(("2.0000".to_owned(), 2_000, 1_000, false))
    );
    assert_eq!(
        read_serial(&mut su, &tn, ITEM_S, "SN-H2")?,
        Some(("IN_STOCK".to_owned(), false))
    );
    assert_eq!(
        read_offset(&mut su, &tn)?,
        Some(read_max_ledger_seq(&mut su, &tn)?)
    );
    Ok(())
}

#[test]
#[ignore]
fn sales_return_non_schema2_parent_records_review_without_restocking() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(13)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR, 5)?;
    seed_mac(&mut su, &tn, ITEM_A, 5, 5_000)?;
    seed_catalog(&mut su, &tn, ITEM_B, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_B, "B1", EXPIRY_NEAR, 2)?;
    seed_mac(&mut su, &tn, ITEM_B, 2, 2_000)?;

    let s1 = build_sale_schema1(tn.tag, 1, ITEM_A, UNIT, 2_000)?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &s1)?;
    project(&mut proj, &tn)?;

    let ret = build_sales_return(
        tn.tag,
        2,
        LOC_A,
        1,
        0,
        &[ReturnLineSpec {
            item: ITEM_A,
            units_scaled: UNIT,
            refund_minor: 2_000,
            restock: true,
            serials: &[],
        }],
    )?;
    let follow = build_sale_v2(
        tn.tag,
        3,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_B,
            units: 1,
            price: 2_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 2, 2 * EVENT_SPACING_US, &ret)?;
    append_event(&mut su, &mut tn, 3, 3 * EVENT_SPACING_US, &follow)?;
    project(&mut proj, &tn)?;
    assert_eq!(read_return_line_review(&mut su, &tn, 2, 0)?, Some(true));
    assert_eq!(
        read_projected_status(&mut su, &tn, 2)?,
        Some("ACTIVE".to_owned())
    );
    assert_eq!(
        read_projected_status(&mut su, &tn, 3)?,
        Some("ACTIVE".to_owned())
    );
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR)?,
        Some(("5.0000".to_owned(), false))
    );
    assert_eq!(read_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY)?, None);
    assert_eq!(
        read_mac(&mut su, &tn, ITEM_A)?,
        Some(("5.0000".to_owned(), 5_000, 1_000, false))
    );
    assert_eq!(
        read_offset(&mut su, &tn)?,
        Some(read_max_ledger_seq(&mut su, &tn)?)
    );
    Ok(())
}

#[test]
#[ignore]
fn sales_return_structural_failures_still_reject_without_advancing_offset() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(14)?;
    let bad_payload = build_malformed_sales_return(tn.tag, 1)?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &bad_payload)?;
    let Err(err_a) = run_projection_batch(
        &mut proj,
        &tn.session,
        &tn.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    ) else {
        return Err("malformed sales_return must fail".into());
    };
    assert_eq!(err_a, ProjectorError::MalformedEventPayload);
    assert_eq!(read_offset(&mut su, &tn)?, None);

    let (mut su2, mut tn2, mut proj2) = setup(15)?;
    let mut bad_journal = build_sales_return(
        tn2.tag,
        1,
        LOC_A,
        99,
        0,
        &[ReturnLineSpec {
            item: ITEM_A,
            units_scaled: UNIT,
            refund_minor: 2_000,
            restock: true,
            serials: &[],
        }],
    )?;
    for row in &mut bad_journal.rows {
        row.amount_minor = row.amount_minor.saturating_add(1_000);
    }
    append_event(&mut su2, &mut tn2, 1, EVENT_SPACING_US, &bad_journal)?;
    let Err(err_b) = run_projection_batch(
        &mut proj2,
        &tn2.session,
        &tn2.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    ) else {
        return Err("journal mismatch must fail".into());
    };
    assert_eq!(err_b, ProjectorError::JournalEntriesMismatch);
    assert_eq!(read_offset(&mut su2, &tn2)?, None);
    Ok(())
}

#[test]
#[ignore]
fn sale_reversal_after_partial_sales_return_flags_needs_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(9)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR, 5)?;
    seed_mac(&mut su, &tn, ITEM_A, 5, 5_000)?;
    let sale = build_sale_v2(
        tn.tag,
        1,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_A,
            units: 3,
            price: 2_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 1, EVENT_SPACING_US, &sale)?;
    project(&mut proj, &tn)?;
    let ret = build_sales_return(
        tn.tag,
        2,
        LOC_A,
        1,
        0,
        &[ReturnLineSpec {
            item: ITEM_A,
            units_scaled: UNIT,
            refund_minor: 2_000,
            restock: true,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn, 2, 2 * EVENT_SPACING_US, &ret)?;
    project(&mut proj, &tn)?;
    let rev = build_reversal(tn.tag, 3, 1, 6_000)?;
    append_event_full(
        &mut su,
        &mut tn,
        3,
        3 * EVENT_SPACING_US,
        &rev,
        Some(id_n(0x41, 1)),
    )?;
    project(&mut proj, &tn)?;
    let bal = read_bal(&mut su, &tn, ITEM_A, "B1", EXPIRY_NEAR)?.ok_or("missing balance")?;
    assert!(bal.1, "stock_balances.needs_review must be true");
    let mac = read_mac(&mut su, &tn, ITEM_A)?.ok_or("missing mac")?;
    assert!(mac.3, "stock_cost_balances.needs_review must be true");
    Ok(())
}

#[test]
#[ignore]
fn sales_return_lines_isolated_between_tenants() -> TestResult {
    let (mut su, mut tn_a, mut proj) = setup(10)?;
    let (_, tn_b, _) = setup(11)?;
    seed_catalog(&mut su, &tn_a, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn_a, ITEM_A, "B1", EXPIRY_NEAR, 3)?;
    seed_mac(&mut su, &tn_a, ITEM_A, 3, 3_000)?;
    let sale = build_sale_v2(
        tn_a.tag,
        1,
        LOC_A,
        "NONE",
        0,
        0,
        &[SaleLineSpec {
            item: ITEM_A,
            units: 2,
            price: 2_000,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn_a, 1, EVENT_SPACING_US, &sale)?;
    let ret = build_sales_return(
        tn_a.tag,
        2,
        LOC_A,
        1,
        0,
        &[ReturnLineSpec {
            item: ITEM_A,
            units_scaled: UNIT,
            refund_minor: 2_000,
            restock: true,
            serials: &[],
        }],
    )?;
    append_event(&mut su, &mut tn_a, 2, 2 * EVENT_SPACING_US, &ret)?;
    project(&mut proj, &tn_a)?;
    let mut owner_b = connect_as("atago_owner_reader")?;
    let mut tx = owner_b.transaction()?;
    let sid_b: &[u8] = &tn_b.session;
    tx.query_one(
        "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
        &[&sid_b],
    )?;
    let count: i64 = tx
        .query_one("SELECT COUNT(*) FROM atago.sales_return_lines", &[])?
        .get(0);
    assert_eq!(count, 0);
    tx.commit()?;
    Ok(())
}
