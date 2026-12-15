//! End-to-end PostgreSQL tests for Fase 12B-4 gamma 1b projector tables (`0050`):
//! `atago.sale_payment_legs`, `atago.sales_return_line_costs`, shift attribution (`E-247`),
//! and idempotent historical backfill (`E-260`). Run via `scripts/test_db_projector.sh`.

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
use atago_core::ids::{ActorId, LocationId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::pos_m1::POS_M1_SCHEMA_VERSION;
use atago_core::sale_journal_match::{
    ACCOUNT_CLEARING_DIGITAL_PAYMENT, ACCOUNT_CLEARING_EDC_DEBIT, ACCOUNT_SALES,
};
use atago_core::sales_return::EVENT_TYPE_SALES_RETURN;
use atago_core::sales_return_journal_match::ACCOUNT_SALES_RETURN;
use atago_core::shift_cash_common::{ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT};
use atago_core::shift_open::{encode_shift_open, ShiftOpenSpec};
use atago_projector::gamma1b_backfill::run_gamma1b_backfill;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];

const BASE_US: i64 = 1_798_600_000_000_000;
const UNIT: u64 = 10_000;
const LOC_A: u8 = 1;
const ITEM_A: u8 = 1;
const ACTOR_1: Bytes16 = [0x11; 16];
const ACTOR_2: Bytes16 = [0x22; 16];

fn id(scope: u8, tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x4c, 0x1b, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, scope, 0x00, tag, n,
    ]
}

fn event_id(no: u8, ev: u8) -> Bytes16 {
    id(no, 0xe1, ev)
}

fn entry_id(no: u8, ev: u8, k: u8) -> Bytes16 {
    let mut out = id(no, 0x99, k);
    out[13] = ev;
    out
}

fn loc_id(no: u8) -> Bytes16 {
    id(no, 0x20, LOC_A)
}

fn item_id(no: u8) -> Bytes16 {
    id(no, 0x10, ITEM_A)
}

struct Tenant {
    no: u8,
    id: Bytes16,
    device: Bytes16,
    session: Bytes16,
    counter: u8,
    last_hash: [u8; 32],
}

struct Prepared {
    payload: Vec<u8>,
    rows: Vec<JournalRow>,
}

fn connect_su() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")
        .map_err(|_| "ATAGO_TEST_DATABASE_URL tidak disetel; jalankan test_db_projector.sh")?;
    Ok(url.parse::<Config>()?.connect(NoTls)?)
}

fn connect_as(role: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_su()?;
    client.batch_execute(&format!("SET ROLE {role};"))?;
    Ok(client)
}

fn setup(no: u8) -> Result<(Client, Tenant, Client), Box<dyn std::error::Error>> {
    let mut su = connect_su()?;
    let tn = Tenant {
        no,
        id: id(no, 0x34, 1),
        device: id(no, 0xd4, 1),
        session: id(no, 0x54, 1),
        counter: 0,
        last_hash: [0u8; 32],
    };
    let pub32 = vec![0x11u8; 32];
    let (tb, db, ab, sb): (&[u8], &[u8], &[u8], &[u8]) =
        (&tn.id, &tn.device, &ACTOR_1, &tn.session);
    let name = format!("Warung G1B {no}");
    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2)",
        &[&tb, &name],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) \
         VALUES ('seal-proj-test', $1, true) ON CONFLICT DO NOTHING",
        &[&pub32],
    )?;
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days')",
        &[&tb, &db, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE')",
        &[&tb, &ab, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour')",
        &[&sb, &tb, &db, &ab],
    )?;
    let proj = connect_as("atago_projector")?;
    Ok((su, tn, proj))
}

fn append_at(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    occurred: i64,
    p: &Prepared,
    reversal_of: Option<Bytes16>,
) -> TestResult {
    tn.counter = tn.counter.saturating_add(1);
    let (no, counter) = (tn.no, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| match i {
        0 => 0x4c,
        1 => no,
        _ => counter,
    });
    let prev = tn.last_hash;
    tn.last_hash = next;
    let event = event_id(no, ev);
    let [tb, db, eb, pb, nb]: [&[u8]; 5] = [&tn.id, &tn.device, &event, &prev, &next];
    let rev: Option<&[u8]> = reversal_of.as_ref().map(|r| r.as_slice());
    let payload: &[u8] = &p.payload;
    let zero_sig = vec![0u8; 64];
    let mut tx = su.transaction()?;
    tx.execute(
        "INSERT INTO atago.append_only_ledger ( \
            tenant_id, event_id, device_id, prev_event_hash, event_hash, \
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy \
        ) VALUES ( \
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, \
            encode($9::bytea, 'hex')::uuid, 'seal-proj-test', $8, 'REQUIRED' \
        )",
        &[
            &tb, &eb, &db, &pb, &nb, &occurred, &payload, &zero_sig, &rev,
        ],
    )?;
    for (idx, row) in p.rows.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        let entry: &[u8] = &row.entry_id;
        tx.execute(
            "INSERT INTO atago.ledger_entries ( \
                tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor \
            ) VALUES ( \
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7 \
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
    tx.commit()?;
    Ok(())
}

fn project(proj: &mut Client, tn: &Tenant) -> TestResult {
    run_projection_batch(proj, &tn.session, &tn.id, DEFAULT_PROJECTION_BATCH_SIZE)?;
    Ok(())
}

fn cbor_map<'a>(mut entries: Vec<(&'a str, CborValue<'a>)>) -> CborValue<'a> {
    entries.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    CborValue::Map(entries)
}

fn cbor_map_list<'a>(mut rows: Vec<Vec<(&'a str, CborValue<'a>)>>) -> CborValue<'a> {
    for row in &mut rows {
        row.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    }
    CborValue::MapList(rows)
}

fn entry_list(rows: &[JournalRow]) -> CborValue<'_> {
    let list = rows
        .iter()
        .map(|r| {
            vec![
                ("entry_id", CborValue::Bytes(&r.entry_id)),
                ("account_code", CborValue::Text(&r.account_code)),
                ("direction", CborValue::Text(r.side.label())),
                (
                    "amount_minor",
                    CborValue::Uint(r.amount_minor.unsigned_abs()),
                ),
            ]
        })
        .collect();
    cbor_map_list(list)
}

fn build_shift_open_ev(
    no: u8,
    ev: u8,
    shift: Bytes16,
    actor: Bytes16,
    amt: i64,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let rows = vec![
        JournalRow {
            entry_id: entry_id(no, ev, 1),
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Debit,
            amount_minor: amt,
        },
        JournalRow {
            entry_id: entry_id(no, ev, 2),
            account_code: ACCOUNT_CASH_VAULT.to_owned(),
            side: JournalSide::Credit,
            amount_minor: amt,
        },
    ];
    let payload = encode_shift_open(&ShiftOpenSpec {
        actor_id: ActorId::from_bytes(actor),
        shift_id: shift,
        location_id: LocationId::from_bytes(loc_id(no)),
        opening_cash_minor: u64::try_from(amt)?,
        entries: rows.clone(),
    })
    .map_err(|e| format!("{e:?}"))?;
    Ok(Prepared { payload, rows })
}

struct LegSpec<'a> {
    method: &'a str,
    account: &'a str,
    amount: u64,
    reference: &'a str,
}

fn build_sale_split(
    no: u8,
    ev: u8,
    actor: &Bytes16,
    units: u64,
    unit_price: u64,
    legs: &[LegSpec<'_>],
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let total = units * unit_price;
    let (intent, location, item) = (id(no, 0x61, ev), loc_id(no), item_id(no));
    let mut rows = Vec::with_capacity(legs.len() + 1);
    let mut leg_maps = Vec::with_capacity(legs.len());
    for (idx, leg) in legs.iter().enumerate() {
        let k = u8::try_from(idx + 1)?;
        rows.push(JournalRow {
            entry_id: entry_id(no, ev, k),
            account_code: leg.account.to_owned(),
            side: JournalSide::Debit,
            amount_minor: i64::try_from(leg.amount)?,
        });
        leg_maps.push(vec![
            ("method_code", CborValue::Text(leg.method)),
            ("amount_minor", CborValue::Uint(leg.amount)),
            ("external_ref", CborValue::Text(leg.reference)),
        ]);
    }
    rows.push(JournalRow {
        entry_id: entry_id(no, ev, u8::try_from(legs.len() + 1)?),
        account_code: ACCOUNT_SALES.to_owned(),
        side: JournalSide::Credit,
        amount_minor: i64::try_from(total)?,
    });
    let line = vec![
        ("item_id", CborValue::Bytes(&item)),
        ("uom_code", CborValue::Text("PCS")),
        ("qty_scaled", CborValue::Uint(units * UNIT)),
        ("base_qty_scaled", CborValue::Uint(units * UNIT)),
        ("unit_price_minor", CborValue::Uint(unit_price)),
        ("line_subtotal_minor", CborValue::Uint(total)),
        ("line_discount_minor", CborValue::Uint(0)),
        ("line_net_minor", CborValue::Uint(total)),
        ("serial_numbers", CborValue::TextList(Vec::new())),
    ];
    let pack = cbor_map(vec![
        ("client_intent_id", CborValue::Bytes(&intent)),
        ("location_id", CborValue::Bytes(&location)),
        ("receipt_seq", CborValue::Uint(u64::from(ev))),
        ("order_label", CborValue::Text("")),
        ("policy_epoch", CborValue::Uint(1)),
        ("price_book_code", CborValue::Text("WALK_IN")),
        ("tax_mode", CborValue::Text("NONE")),
        ("service_charge_bps", CborValue::Uint(0)),
        ("service_charge_minor", CborValue::Uint(0)),
        ("tax_bps", CborValue::Uint(0)),
        ("tax_minor", CborValue::Uint(0)),
        ("lines", cbor_map_list(vec![line])),
        ("manual_discount_minor", CborValue::Uint(0)),
        ("rounding_direction", CborValue::Text("NONE")),
        ("rounding_minor", CborValue::Uint(0)),
        ("payment_legs", cbor_map_list(leg_maps)),
    ]);
    let body = cbor_map(vec![
        ("actor_id", CborValue::Bytes(actor)),
        ("ext", cbor_map(vec![("sembako_pack", pack)])),
        ("entries", entry_list(&rows)),
    ]);
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
        ("type", CborValue::Text("sale")),
        ("body", body),
    ]);
    Ok(Prepared {
        payload: encode(&root).map_err(|e| format!("{e:?}"))?,
        rows,
    })
}

fn build_reversal_of_sale(
    no: u8,
    ev: u8,
    parent: &Bytes16,
    parent_rows: &[JournalRow],
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let mut rows = Vec::with_capacity(parent_rows.len());
    for (idx, r) in parent_rows.iter().enumerate() {
        let side = match r.side {
            JournalSide::Debit => JournalSide::Credit,
            JournalSide::Credit => JournalSide::Debit,
        };
        rows.push(JournalRow {
            entry_id: entry_id(no, ev, u8::try_from(idx + 1)?),
            account_code: r.account_code.clone(),
            side,
            amount_minor: r.amount_minor,
        });
    }
    let body = cbor_map(vec![
        ("actor_id", CborValue::Bytes(&ACTOR_1)),
        ("reversal_of", CborValue::Bytes(parent)),
        ("entries", entry_list(&rows)),
    ]);
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        ("type", CborValue::Text("sale_reversal")),
        ("body", body),
    ]);
    Ok(Prepared {
        payload: encode(&root).map_err(|e| format!("{e:?}"))?,
        rows,
    })
}

fn build_sales_return_ev(
    no: u8,
    ev: u8,
    parent_ev: u8,
    lines: &[(u64, u64, bool)],
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let total_refund: u64 = lines.iter().map(|(_, r, _)| *r).sum();
    let item = item_id(no);
    let mut line_maps = Vec::with_capacity(lines.len());
    for &(units, refund, restock) in lines {
        line_maps.push(vec![
            ("item_id", CborValue::Bytes(&item)),
            ("uom_code", CborValue::Text("PCS")),
            ("qty_scaled", CborValue::Uint(units * UNIT)),
            ("base_qty_scaled", CborValue::Uint(units * UNIT)),
            ("refund_minor", CborValue::Uint(refund)),
            ("restock", CborValue::Uint(u64::from(restock))),
            ("serial_numbers", CborValue::TextList(Vec::new())),
        ]);
    }
    let (ret_id, loc, parent) = (id(no, 0x71, ev), loc_id(no), event_id(no, parent_ev));
    let returns_map = cbor_map(vec![
        ("return_id", CborValue::Bytes(&ret_id)),
        ("location_id", CborValue::Bytes(&loc)),
        ("original_sale_event_id", CborValue::Bytes(&parent)),
        ("refund_method_code", CborValue::Text("CASH")),
        ("lines", cbor_map_list(line_maps)),
    ]);
    let step_up = to_step_up_cbor(&StepUpEvidence {
        reason_code: StepUpReasonCode::SalesReturn,
        threshold_value: 0,
        observed_value: total_refund,
    })
    .map_err(|e| format!("{e:?}"))?;
    let rows = vec![
        JournalRow {
            entry_id: entry_id(no, ev, 1),
            account_code: ACCOUNT_SALES_RETURN.to_owned(),
            side: JournalSide::Debit,
            amount_minor: i64::try_from(total_refund)?,
        },
        JournalRow {
            entry_id: entry_id(no, ev, 2),
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Credit,
            amount_minor: i64::try_from(total_refund)?,
        },
    ];
    let body = cbor_map(vec![
        ("actor_id", CborValue::Bytes(&ACTOR_1)),
        ("entries", entry_list(&rows)),
        (
            "ext",
            cbor_map(vec![
                (EXT_NS_RETURNS, returns_map),
                (EXT_NS_STEP_UP, step_up),
            ]),
        ),
    ]);
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text(EVENT_TYPE_SALES_RETURN)),
        ("body", body),
    ]);
    Ok(Prepared {
        payload: encode(&root).map_err(|e| format!("{e:?}"))?,
        rows,
    })
}

fn seed_tracked_item(su: &mut Client, tn: &Tenant, units: u64, unit_cost: i64) -> TestResult {
    let (tb, lb, ib, ev): (&[u8], &[u8], &[u8], &[u8]) = (
        &tn.id,
        &loc_id(tn.no),
        &item_id(tn.no),
        &id(tn.no, 0x77, ITEM_A),
    );
    let qty = format!("{units}.0000");
    let total_cost = i64::try_from(units)? * unit_cost;
    su.execute(
        "INSERT INTO atago.catalog_uoms ( \
            tenant_id, item_id, location_id, base_uom_code, allow_open_price, min_unit_price_minor, \
            track_inventory, is_consignment, require_serial, tax_mode, tax_bps, \
            win_occurred_at_us, win_actor_id, win_event_id \
        ) VALUES ( \
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
            encode($3::bytea, 'hex')::uuid, 'PCS', false, 0, true, false, false, 'NONE', 0, 1, $1, $4 \
        )",
        &[&tb, &ib, &lb, &ev],
    )?;
    su.execute(
        "INSERT INTO atago.stock_balances ( \
            tenant_id, location_id, item_id, batch_code, expiry_date, qty, needs_review \
        ) VALUES ( \
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
            encode($3::bytea, 'hex')::uuid, 'B1', '2028-01-01'::date, $4::text::numeric(18,4), false \
        )",
        &[&tb, &lb, &ib, &qty],
    )?;
    su.execute(
        "INSERT INTO atago.stock_cost_balances ( \
            tenant_id, location_id, item_id, owned_qty, total_cost_minor, avg_unit_cost_minor, needs_review \
        ) VALUES ( \
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
            encode($3::bytea, 'hex')::uuid, $4::text::numeric(18,4), $5, $6, false \
        )",
        &[&tb, &lb, &ib, &qty, &total_cost, &unit_cost],
    )?;
    Ok(())
}

#[test]
#[ignore = "requires PostgreSQL 18 via scripts/test_db_projector.sh"]
fn sale_v2_projects_payment_legs_with_shift_attribution_and_reversal() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(1)?;
    let shift1 = id(1, 0x80, 1);
    let sh = build_shift_open_ev(1, 1, shift1, ACTOR_1, 100_000)?;
    append_at(&mut su, &mut tn, 1, BASE_US + 100, &sh, None)?;

    let sale1 = build_sale_split(
        1,
        2,
        &ACTOR_1,
        1,
        80_000,
        &[
            LegSpec {
                method: "CASH",
                account: ACCOUNT_CASH_DRAWER,
                amount: 30_000,
                reference: "",
            },
            LegSpec {
                method: "EDC_DEBIT",
                account: ACCOUNT_CLEARING_EDC_DEBIT,
                amount: 25_000,
                reference: "EDC-001",
            },
            LegSpec {
                method: "DIGITAL_CLEARING",
                account: ACCOUNT_CLEARING_DIGITAL_PAYMENT,
                amount: 25_000,
                reference: "QR-001",
            },
        ],
    )?;
    append_at(&mut su, &mut tn, 2, BASE_US + 200, &sale1, None)?;

    let sale2 = build_sale_split(
        1,
        3,
        &ACTOR_2,
        1,
        15_000,
        &[LegSpec {
            method: "CASH",
            account: ACCOUNT_CASH_DRAWER,
            amount: 15_000,
            reference: "",
        }],
    )?;
    append_at(&mut su, &mut tn, 3, BASE_US + 250, &sale2, None)?;
    project(&mut proj, &tn)?;

    let tid = tn.id;
    let tb: &[u8] = &tid;
    let s1_b: &[u8] = &event_id(1, 2);
    let s2_b: &[u8] = &event_id(1, 3);
    let rows = su.query(
        "SELECT leg_no, method_code, account_code, amount_minor, external_ref, status, \
                uuid_send(shift_id), needs_review \
         FROM atago.sale_payment_legs \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND sale_event_id = encode($2::bytea, 'hex')::uuid \
         ORDER BY leg_no ASC",
        &[&tb, &s1_b],
    )?;
    assert_eq!(rows.len(), 3);
    let Some(r1) = rows.get(1) else {
        return Err("missing leg 1".into());
    };
    assert_eq!(r1.get::<_, String>(1), "EDC_DEBIT");
    assert_eq!(r1.get::<_, String>(2), ACCOUNT_CLEARING_EDC_DEBIT);
    assert_eq!(r1.get::<_, i64>(3), 25_000);
    assert_eq!(r1.get::<_, String>(4), "EDC-001");
    assert_eq!(r1.get::<_, String>(5), "ACTIVE");
    assert_eq!(r1.get::<_, Option<Vec<u8>>>(6), Some(shift1.to_vec()));
    assert!(!r1.get::<_, bool>(7));

    let s2_row = su.query_one(
        "SELECT uuid_send(shift_id), needs_review FROM atago.sale_payment_legs \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND sale_event_id = encode($2::bytea, 'hex')::uuid AND leg_no = 0",
        &[&tb, &s2_b],
    )?;
    assert_eq!(s2_row.get::<_, Option<Vec<u8>>>(0), None);
    assert!(s2_row.get::<_, bool>(1));

    let rev = build_reversal_of_sale(1, 4, &event_id(1, 2), &sale1.rows)?;
    append_at(
        &mut su,
        &mut tn,
        4,
        BASE_US + 300,
        &rev,
        Some(event_id(1, 2)),
    )?;
    project(&mut proj, &tn)?;

    let rev_cnt: i64 = su
        .query_one(
            "SELECT COUNT(*) FROM atago.sale_payment_legs \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND sale_event_id = encode($2::bytea, 'hex')::uuid \
               AND status = 'REVERSED' \
               AND reversed_by_event_id = encode($3::bytea, 'hex')::uuid",
            &[&tb, &s1_b, &event_id(1, 4).as_slice()],
        )?
        .get(0);
    assert_eq!(rev_cnt, 3);
    Ok(())
}

#[test]
#[ignore = "requires PostgreSQL 18 via scripts/test_db_projector.sh"]
fn out_of_order_shift_open_and_overlap_reattribute_payment_legs() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(2)?;
    let sale1 = build_sale_split(
        2,
        1,
        &ACTOR_1,
        1,
        40_000,
        &[LegSpec {
            method: "BANK_QRIS",
            account: "BANK_QRIS",
            amount: 40_000,
            reference: "",
        }],
    )?;
    append_at(&mut su, &mut tn, 1, BASE_US + 500, &sale1, None)?;
    project(&mut proj, &tn)?;

    let tid = tn.id;
    let tb: &[u8] = &tid;
    let s1_b: &[u8] = &event_id(2, 1);
    type AttrState = (Option<Vec<u8>>, bool);
    let read_attr = |c: &mut Client| -> Result<AttrState, Box<dyn std::error::Error>> {
        let row = c.query_one(
            "SELECT uuid_send(shift_id), needs_review FROM atago.sale_payment_legs \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND sale_event_id = encode($2::bytea, 'hex')::uuid AND leg_no = 0",
            &[&tb, &s1_b],
        )?;
        Ok((row.get(0), row.get(1)))
    };
    assert_eq!(read_attr(&mut su)?, (None, true));

    let shift1 = id(2, 0x80, 1);
    let sh1 = build_shift_open_ev(2, 2, shift1, ACTOR_1, 50_000)?;
    append_at(&mut su, &mut tn, 2, BASE_US + 100, &sh1, None)?;
    project(&mut proj, &tn)?;
    assert_eq!(read_attr(&mut su)?, (Some(shift1.to_vec()), false));

    let shift2 = id(2, 0x80, 2);
    let sh2 = build_shift_open_ev(2, 3, shift2, ACTOR_1, 50_000)?;
    append_at(&mut su, &mut tn, 3, BASE_US + 200, &sh2, None)?;
    project(&mut proj, &tn)?;
    assert_eq!(read_attr(&mut su)?, (None, true));
    Ok(())
}

#[test]
#[ignore = "requires PostgreSQL 18 via scripts/test_db_projector.sh"]
fn sales_return_populates_sales_return_line_costs_restocked_and_unrestocked() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(3)?;
    seed_tracked_item(&mut su, &tn, 5, 6_000)?;

    let sale1 = build_sale_split(
        3,
        1,
        &ACTOR_1,
        2,
        10_000,
        &[LegSpec {
            method: "CASH",
            account: ACCOUNT_CASH_DRAWER,
            amount: 20_000,
            reference: "",
        }],
    )?;
    append_at(&mut su, &mut tn, 1, BASE_US + 100, &sale1, None)?;
    let ret = build_sales_return_ev(3, 2, 1, &[(1, 10_000, true), (1, 10_000, false)])?;
    append_at(&mut su, &mut tn, 2, BASE_US + 200, &ret, None)?;
    project(&mut proj, &tn)?;

    let tid = tn.id;
    let tb: &[u8] = &tid;
    let ret_b: &[u8] = &event_id(3, 2);
    let rows = su.query(
        "SELECT return_line_no, cost_minor, restocked, needs_review, occurred_at_us \
         FROM atago.sales_return_line_costs \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND return_event_id = encode($2::bytea, 'hex')::uuid \
         ORDER BY return_line_no ASC",
        &[&tb, &ret_b],
    )?;
    assert_eq!(rows.len(), 2);
    let (Some(r0), Some(r1)) = (rows.first(), rows.get(1)) else {
        return Err("missing return cost rows".into());
    };
    assert_eq!(
        (
            r0.get::<_, i32>(0),
            r0.get::<_, i64>(1),
            r0.get::<_, bool>(2),
            r0.get::<_, bool>(3)
        ),
        (0, 6_000, true, false)
    );
    assert_eq!(r0.get::<_, i64>(4), BASE_US + 200);
    assert_eq!(
        (
            r1.get::<_, i32>(0),
            r1.get::<_, i64>(1),
            r1.get::<_, bool>(2),
            r1.get::<_, bool>(3)
        ),
        (1, 0, false, false)
    );
    Ok(())
}

#[test]
#[ignore = "requires PostgreSQL 18 via scripts/test_db_projector.sh"]
fn gamma1b_backfill_is_idempotent_and_flags_unreconstructible_history() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(4)?;
    seed_tracked_item(&mut su, &tn, 5, 6_000)?;
    let shift1 = id(4, 0x80, 1);
    let sh1 = build_shift_open_ev(4, 1, shift1, ACTOR_1, 50_000)?;
    append_at(&mut su, &mut tn, 1, BASE_US + 50, &sh1, None)?;
    project(&mut proj, &tn)?;

    // Historical schema-2 sale + return seeded directly into pre-0050 tables (bypassing 0050 writers)
    let sale1 = build_sale_split(
        4,
        2,
        &ACTOR_1,
        2,
        10_000,
        &[LegSpec {
            method: "EDC_CREDIT",
            account: "CLEARING_EDC_CREDIT",
            amount: 20_000,
            reference: "HIST-EDC-1",
        }],
    )?;
    append_at(&mut su, &mut tn, 2, BASE_US + 100, &sale1, None)?;
    let ret1 = build_sales_return_ev(4, 3, 2, &[(1, 10_000, true)])?;
    append_at(&mut su, &mut tn, 3, BASE_US + 200, &ret1, None)?;
    let ret_orphan = build_sales_return_ev(4, 4, 99, &[(1, 10_000, true)])?;
    append_at(&mut su, &mut tn, 4, BASE_US + 250, &ret_orphan, None)?;

    let [tb, s1, r1, r2, par_missing, lb, ib]: [&[u8]; 7] = [
        &tn.id,
        &event_id(4, 2),
        &event_id(4, 3),
        &event_id(4, 4),
        &event_id(4, 99),
        &loc_id(4),
        &item_id(4),
    ];
    su.execute(
        "INSERT INTO atago.projected_events (tenant_id, event_id, event_type, status, reversed_by_event_id) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 'sale', 'ACTIVE', NULL), \
                (encode($1::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, 'sales_return', 'ACTIVE', NULL), \
                (encode($1::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'sales_return', 'ACTIVE', NULL)",
        &[&tb, &s1, &r1, &r2],
    )?;
    su.execute(
        "INSERT INTO atago.sale_stock_allocations ( \
            tenant_id, sale_event_id, line_no, location_id, item_id, batch_code, expiry_date, qty, cost_minor, costed, needs_review \
        ) VALUES ( \
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 0, \
            encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, \
            'B1', '2028-01-01'::date, 2.0000, 12000, true, false \
        )",
        &[&tb, &s1, &lb, &ib],
    )?;
    su.execute(
        "INSERT INTO atago.sales_return_lines ( \
            tenant_id, return_event_id, return_line_no, original_sale_event_id, item_id, location_id, \
            base_qty_scaled, refund_minor, restock, needs_review \
        ) VALUES \
            (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 0, encode($3::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 1.0000, 10000, true, false), \
            (encode($1::bytea, 'hex')::uuid, encode($6::bytea, 'hex')::uuid, 0, encode($7::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 1.0000, 10000, true, false)",
        &[&tb, &r1, &s1, &lb, &ib, &r2, &par_missing],
    )?;

    let first = run_gamma1b_backfill(&mut proj, &tn.session, &tn.id)?;
    assert_eq!(first.sale_legs_inserted, 1);
    assert_eq!(first.return_costs_inserted, 2);
    assert_eq!(first.return_costs_flagged_review, 1);

    let exact_row = su.query_one(
        "SELECT cost_minor, restocked, needs_review FROM atago.sales_return_line_costs \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND return_event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &r1],
    )?;
    assert_eq!(
        (
            exact_row.get::<_, i64>(0),
            exact_row.get::<_, bool>(1),
            exact_row.get::<_, bool>(2)
        ),
        (6_000, true, false)
    );

    let flagged_row = su.query_one(
        "SELECT cost_minor, restocked, needs_review FROM atago.sales_return_line_costs \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND return_event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &r2],
    )?;
    assert_eq!(
        (
            flagged_row.get::<_, i64>(0),
            flagged_row.get::<_, bool>(1),
            flagged_row.get::<_, bool>(2)
        ),
        (0, true, true)
    );

    let second = run_gamma1b_backfill(&mut proj, &tn.session, &tn.id)?;
    assert_eq!(second.sale_legs_inserted, 0);
    assert_eq!(second.return_costs_inserted, 0);
    assert_eq!(second.return_costs_flagged_review, 0);
    Ok(())
}
