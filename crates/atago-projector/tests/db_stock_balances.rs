//! End-to-end PostgreSQL tests for the stock-balance projection (Fase 12B-1A slice D2).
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
use atago_core::consignment_stock_in::encode_consignment_stock_in_payload;
use atago_core::constants::{
    KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES,
    KEY_ENTRY_ID, KEY_REVERSAL_OF, KEY_SCHEMA, KEY_TYPE, MIN_SCHEMA_VERSION,
};
use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::ids::{ActorId, LocationId};
use atago_core::initial_stock::encode_initial_stock;
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::journaled_movement::JournaledMovement;
use atago_core::payload::encode_validated_payload;
use atago_core::pos_m1::POS_M1_SCHEMA_VERSION;
use atago_core::purchase_return::encode_purchase_return;
use atago_core::stock_adjustment::{encode_stock_adjustment, REASON_OPNAME_VARIANCE};
use atago_core::stock_in::encode_stock_in;
use atago_core::stock_in_bonus::encode_stock_in_bonus_payload;
use atago_core::stock_journal_match::{
    ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY, ACCOUNT_INVENTORY_ADJUSTMENT, ACCOUNT_OPENING_EQUITY,
};
use atago_core::stock_movement_common::{MovementDirection, StockLineSpec, StockMovementSpec};
use atago_core::stock_transfer::{encode_stock_transfer, StockTransferLine, StockTransferSpec};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];

const LOW: Bytes16 = [0x11; 16];
/// One whole base unit at the contract's four-decimal quantity scale.
const UNIT: u64 = 10_000;
const UNIT_COST: u64 = 1_000;
const BASE_US: i64 = 1_793_491_200_000_000;
const STEP_UP_THRESHOLD: u64 = 1;
const STEP_UP_OBSERVED: u64 = 2;
const NO_EXPIRY: &str = "infinity";
const EXPIRY_JUNE: &str = "2027-06-30";
const EXPIRY_SEPT: &str = "2027-09-30";
const LOC_A: u8 = 1;
const LOC_B: u8 = 2;
const ITEM_A: u8 = 1;
const ITEM_B: u8 = 2;
/// Largest value of NUMERIC(18,4) minus one whole unit: adding 4 units overflows the column.
const NEAR_LIMIT_QTY: &str = "99999999999999.0000";
/// 10^18 scaled units = 10^14 units: one more than NUMERIC(18,4) can hold.
const QTY_ABOVE_COLUMN_SCALED: u64 = 1_000_000_000_000_000_000;
const TENANT_EQ: &str = "tenant_id = encode($1::bytea, 'hex')::uuid";

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

/// Journal entry id that is unique per tenant number, event number and row.
fn eid(no: u8, ev: u8, k: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, no, ev, 0x42, k,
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

fn seed_tenant(su: &mut Client, no: u8) -> Result<Tenant, Box<dyn std::error::Error>> {
    let tenant = id_n(0x33, no);
    let device = id_n(0xd3, no);
    let actor = id_n(0xa3, no);
    let session = id_n(0x53, no);
    let tb: &[u8] = &tenant;
    let db: &[u8] = &device;
    let ab: &[u8] = &actor;
    let sb: &[u8] = &session;
    let pub32 = vec![0x11u8; 32];
    let name = format!("Warung Stok {no}");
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
    Ok(Tenant {
        id: tenant,
        session,
        device,
        tag: no,
        counter: 0,
        last_hash: [0u8; 32], // genesis: first ledger event has an all-zero prev hash
    })
}

fn setup(no: u8) -> Result<(Client, Tenant, Client), Box<dyn std::error::Error>> {
    let mut su = connect_su()?;
    let tn = seed_tenant(&mut su, no)?;
    let proj = connect_as("atago_projector")?;
    Ok((su, tn, proj))
}

/// One ledger event ready to append: payload, journal policy, journal rows, optional parent.
struct Prepared {
    payload: Vec<u8>,
    policy: &'static str,
    rows: Vec<JournalRow>,
    reversal: Option<Bytes16>,
}

fn append_event(su: &mut Client, tn: &mut Tenant, ev: u8, at: i64, p: &Prepared) -> TestResult {
    tn.counter = tn.counter.saturating_add(1);
    let (tag, counter) = (tn.tag, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| if i == 0 { tag } else { counter });
    let prev = tn.last_hash;
    tn.last_hash = next;
    let event = id_n(0x40, ev);
    let occurred = BASE_US + at;
    let tb: &[u8] = &tn.id;
    let db: &[u8] = &tn.device;
    let eb: &[u8] = &event;
    let pb: &[u8] = &prev;
    let nb: &[u8] = &next;
    let payload: &[u8] = &p.payload;
    let rev: Option<&[u8]> = p.reversal.as_ref().map(|r| r.as_slice());
    let zero_sig = vec![0u8; 64];
    let sql = format!(
        "INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7,
            encode($8::bytea, 'hex')::uuid, 'seal-proj-test', $9, '{}'
        )",
        p.policy
    );
    let mut tx = su.transaction()?;
    tx.execute(
        sql.as_str(),
        &[
            &tb, &eb, &db, &pb, &nb, &occurred, &payload, &rev, &zero_sig,
        ],
    )?;
    for (idx, row) in p.rows.iter().enumerate() {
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
    tx.commit()?;
    Ok(())
}

/// Appends events numbered 1..=n in order, or from n down to 1 when `reversed`.
fn append_all(su: &mut Client, tn: &mut Tenant, events: &[Prepared], reversed: bool) -> TestResult {
    let mut numbered: Vec<(u8, &Prepared)> = Vec::with_capacity(events.len());
    for (idx, p) in events.iter().enumerate() {
        numbered.push((u8::try_from(idx + 1)?, p));
    }
    if reversed {
        numbered.reverse();
    }
    for (ev, p) in numbered {
        append_event(su, tn, ev, i64::from(ev) * 100, p)?;
    }
    Ok(())
}

fn project(proj: &mut Client, tn: &Tenant) -> Result<(), ProjectorError> {
    run_projection_batch(proj, &tn.session, &tn.id, DEFAULT_PROJECTION_BATCH_SIZE).map(|_| ())
}

fn scalar(su: &mut Client, tn: &Tenant, sql: &str) -> Result<String, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let row = su.query_opt(sql, &[&tb])?;
    Ok(match row {
        Some(r) => r.get::<_, Option<String>>(0).unwrap_or_default(),
        None => String::new(),
    })
}

fn count(su: &mut Client, tn: &Tenant, table: &str) -> Result<i64, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let sql = format!("SELECT count(*) FROM atago.{table} WHERE {TENANT_EQ}");
    Ok(su.query_one(sql.as_str(), &[&tb])?.get(0))
}

fn assert_count(su: &mut Client, tn: &Tenant, table: &str, expected: i64) -> TestResult {
    let got = count(su, tn, table)?;
    assert_eq!(got, expected, "jumlah baris di {table}");
    Ok(())
}

/// Reads one column of a balance row; an empty string means "no such row".
fn col(
    su: &mut Client,
    tn: &Tenant,
    loc: u8,
    item: u8,
    batch: &str,
    expiry: &str,
    column: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let sql = format!(
        "SELECT {column}::text FROM atago.stock_balances
         WHERE {TENANT_EQ}
           AND location_id = encode($2::bytea, 'hex')::uuid
           AND item_id = encode($3::bytea, 'hex')::uuid
           AND batch_code = $4 AND expiry_date = $5::text::date"
    );
    let tb: &[u8] = &tn.id;
    let lb = id_n(0x70, loc);
    let ib = id_n(0x50, item);
    let lb: &[u8] = &lb;
    let ib: &[u8] = &ib;
    let row = su.query_opt(sql.as_str(), &[&tb, &lb, &ib, &batch, &expiry])?;
    Ok(row.map(|r| r.get::<_, String>(0)).unwrap_or_default())
}

fn qty(
    su: &mut Client,
    tn: &Tenant,
    loc: u8,
    item: u8,
    batch: &str,
    expiry: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    col(su, tn, loc, item, batch, expiry, "qty")
}

fn snapshot(su: &mut Client, tn: &Tenant) -> Result<String, Box<dyn std::error::Error>> {
    scalar(
        su,
        tn,
        "SELECT string_agg(location_id::text || '|' || item_id::text || '|' || batch_code || '|'
                || expiry_date::text || '|' || qty::text || '|' || needs_review::text, ';'
                ORDER BY location_id, item_id, batch_code, expiry_date)
         FROM atago.stock_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
    )
}

fn offset_seq(su: &mut Client, tn: &Tenant) -> Result<String, Box<dyn std::error::Error>> {
    let sql =
        format!("SELECT last_ledger_seq::text FROM atago.projection_offsets WHERE {TENANT_EQ}");
    scalar(su, tn, &sql)
}

fn projected_status(
    su: &mut Client,
    tn: &Tenant,
    ev: u8,
) -> Result<String, Box<dyn std::error::Error>> {
    let event = id_n(0x40, ev);
    let sql = format!(
        "SELECT status FROM atago.projected_events WHERE {TENANT_EQ} AND event_id = encode('\\x{}'::bytea, 'hex')::uuid",
        event.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    scalar(su, tn, &sql)
}

// ---------------------------------------------------------------- document builders

fn line(item: u8, units: u64, unit_cost: u64, batch: &str, expiry: &str) -> StockLineSpec {
    StockLineSpec {
        item_id: id_n(0x50, item),
        base_qty_scaled: units * UNIT,
        unit_cost_minor: unit_cost,
        line_cost_minor: unit_cost * units,
        batch_code: batch.to_owned(),
        expiry_date_utc: expiry.to_owned(),
        serial_numbers: Vec::new(),
    }
}

fn tline(item: u8, units: u64, batch: &str) -> StockTransferLine {
    StockTransferLine {
        item_id: id_n(0x50, item),
        base_qty_scaled: units * UNIT,
        batch_code: batch.to_owned(),
        serial_numbers: Vec::new(),
    }
}

fn movement(
    loc: u8,
    direction: MovementDirection,
    reason: &str,
    supplier: bool,
    lines: Vec<StockLineSpec>,
) -> StockMovementSpec {
    StockMovementSpec {
        actor_id: ActorId::from_bytes(LOW),
        movement_id: id_n(0x60, 1),
        location_id: LocationId::from_bytes(id_n(0x70, loc)),
        direction,
        adjustment_reason: reason.to_owned(),
        supplier_id: supplier.then_some(id_n(0x80, 1)),
        supplier_ref: if supplier {
            "INV-1".to_owned()
        } else {
            String::new()
        },
        freight_minor: 0,
        lines,
    }
}

fn total_cost(lines: &[StockLineSpec]) -> Result<i64, Box<dyn std::error::Error>> {
    Ok(i64::try_from(
        lines.iter().map(|l| l.line_cost_minor).sum::<u64>(),
    )?)
}

/// Two-row journal: `INVENTORY` on `inventory_side` and `counter` on the opposite side.
fn journal_rows(
    no: u8,
    ev: u8,
    inventory_side: JournalSide,
    counter: &str,
    total: i64,
) -> Vec<JournalRow> {
    let counter_side = match inventory_side {
        JournalSide::Debit => JournalSide::Credit,
        JournalSide::Credit => JournalSide::Debit,
    };
    vec![
        JournalRow {
            entry_id: eid(no, ev, 1),
            account_code: ACCOUNT_INVENTORY.to_owned(),
            side: inventory_side,
            amount_minor: total,
        },
        JournalRow {
            entry_id: eid(no, ev, 2),
            account_code: counter.to_owned(),
            side: counter_side,
            amount_minor: total,
        },
    ]
}

fn journaled(
    (no, ev): (u8, u8),
    mv: StockMovementSpec,
    inventory_side: JournalSide,
    counter: &str,
    step_up: Option<StepUpReasonCode>,
) -> Result<JournaledMovement, Box<dyn std::error::Error>> {
    let total = total_cost(&mv.lines)?;
    Ok(JournaledMovement {
        entries: journal_rows(no, ev, inventory_side, counter, total),
        movement: mv,
        step_up: step_up.map(|reason_code| StepUpEvidence {
            reason_code,
            threshold_value: STEP_UP_THRESHOLD,
            observed_value: STEP_UP_OBSERVED,
        }),
    })
}

fn required(doc: JournaledMovement, payload: Vec<u8>) -> Prepared {
    Prepared {
        payload,
        policy: "REQUIRED",
        rows: doc.entries,
        reversal: None,
    }
}

fn unjournaled(payload: Vec<u8>) -> Prepared {
    Prepared {
        payload,
        policy: "FORBIDDEN",
        rows: Vec::new(),
        reversal: None,
    }
}

fn initial_stock(
    no: u8,
    ev: u8,
    loc: u8,
    lines: Vec<StockLineSpec>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let mv = movement(loc, MovementDirection::In, "", false, lines);
    let doc = journaled(
        (no, ev),
        mv,
        JournalSide::Debit,
        ACCOUNT_OPENING_EQUITY,
        Some(StepUpReasonCode::InitialStock),
    )?;
    let payload =
        encode_initial_stock(&doc).map_err(|_| "SETUP: pembuat initial_stock menolak data uji")?;
    Ok(required(doc, payload))
}

fn stock_in(
    no: u8,
    ev: u8,
    loc: u8,
    lines: Vec<StockLineSpec>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let mv = movement(loc, MovementDirection::In, "", false, lines);
    let doc = journaled((no, ev), mv, JournalSide::Debit, ACCOUNT_CASH_VAULT, None)?;
    let payload = encode_stock_in(&doc).map_err(|_| "SETUP: pembuat stock_in menolak data uji")?;
    Ok(required(doc, payload))
}

fn purchase_return(
    no: u8,
    ev: u8,
    loc: u8,
    lines: Vec<StockLineSpec>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let mv = movement(loc, MovementDirection::Out, "", true, lines);
    let doc = journaled(
        (no, ev),
        mv,
        JournalSide::Credit,
        ACCOUNT_CASH_VAULT,
        Some(StepUpReasonCode::PurchaseReturn),
    )?;
    let payload = encode_purchase_return(&doc)
        .map_err(|_| "SETUP: pembuat purchase_return menolak data uji")?;
    Ok(required(doc, payload))
}

fn adjustment(
    no: u8,
    ev: u8,
    loc: u8,
    direction: MovementDirection,
    lines: Vec<StockLineSpec>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let inventory_side = match direction {
        MovementDirection::In => JournalSide::Debit,
        MovementDirection::Out => JournalSide::Credit,
    };
    let mv = movement(loc, direction, REASON_OPNAME_VARIANCE, false, lines);
    let doc = journaled(
        (no, ev),
        mv,
        inventory_side,
        ACCOUNT_INVENTORY_ADJUSTMENT,
        Some(StepUpReasonCode::StockAdjustment),
    )?;
    let payload = encode_stock_adjustment(&doc)
        .map_err(|_| "SETUP: pembuat stock_adjustment menolak data uji")?;
    Ok(required(doc, payload))
}

fn bonus(loc: u8, lines: Vec<StockLineSpec>) -> Result<Prepared, Box<dyn std::error::Error>> {
    let mv = movement(loc, MovementDirection::In, "", false, lines);
    let payload = encode_stock_in_bonus_payload(&mv)
        .map_err(|_| "SETUP: pembuat stock_in_bonus menolak data uji")?;
    Ok(unjournaled(payload))
}

fn consignment(loc: u8, lines: Vec<StockLineSpec>) -> Result<Prepared, Box<dyn std::error::Error>> {
    let mv = movement(loc, MovementDirection::In, "", false, lines);
    let payload = encode_consignment_stock_in_payload(&mv)
        .map_err(|_| "SETUP: pembuat consignment_stock_in menolak data uji")?;
    Ok(unjournaled(payload))
}

fn transfer(
    from: u8,
    to: u8,
    lines: Vec<StockTransferLine>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let spec = StockTransferSpec {
        actor_id: ActorId::from_bytes(LOW),
        transfer_id: id_n(0x61, 1),
        from_location_id: LocationId::from_bytes(id_n(0x70, from)),
        to_location_id: LocationId::from_bytes(id_n(0x70, to)),
        lines,
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::StockTransfer,
            threshold_value: 0,
            observed_value: 1,
        },
    };
    let payload = encode_stock_transfer(&spec)
        .map_err(|_| "SETUP: pembuat stock_transfer menolak data uji")?;
    Ok(unjournaled(payload))
}

/// A generic journal payload (any event type) that optionally reverses a parent event.
fn general_payload(
    event_type: &str,
    reversal_of: Option<&Bytes16>,
    journal: &[JournalRow],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let actor = ActorId::from_bytes(LOW);
    let mut maps = Vec::with_capacity(journal.len());
    for row in journal {
        let amount = u64::try_from(row.amount_minor)?;
        maps.push(vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&row.entry_id)),
            (KEY_ACCOUNT_CODE, CborValue::Text(row.account_code.as_str())),
            (KEY_DIRECTION, CborValue::Text(row.side.label())),
            (KEY_AMOUNT_MINOR, CborValue::Uint(amount)),
        ]);
    }
    let mut body = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        (KEY_ENTRIES, CborValue::MapList(maps)),
    ];
    if let Some(parent) = reversal_of {
        body.push((KEY_REVERSAL_OF, CborValue::Bytes(parent)));
    }
    let body_cbor =
        encode(&CborValue::Map(body)).map_err(|_| "SETUP: gagal menyandi body jurnal")?;
    let payload = encode_validated_payload(MIN_SCHEMA_VERSION, event_type, &body_cbor, &actor)
        .map_err(|_| "SETUP: gagal menyandi payload jurnal")?;
    Ok(payload)
}

/// A `stock_in_bonus` envelope with an empty body: the parser must reject it.
fn malformed_bonus_payload() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text("stock_in_bonus")),
        (KEY_BODY, CborValue::Map(vec![])),
    ]))
    .map_err(|_| "SETUP: gagal menyandi payload rusak")?)
}

fn scenario(no: u8) -> Result<Vec<Prepared>, Box<dyn std::error::Error>> {
    let a = |units, cost| line(ITEM_A, units, cost, "B1", EXPIRY_JUNE);
    Ok(vec![
        stock_in(no, 1, LOC_A, vec![a(10, UNIT_COST)])?,
        purchase_return(no, 2, LOC_A, vec![a(3, UNIT_COST)])?,
        bonus(LOC_A, vec![a(2, 0)])?,
        adjustment(no, 4, LOC_A, MovementDirection::Out, vec![a(1, UNIT_COST)])?,
        stock_in(no, 5, LOC_B, vec![line(ITEM_B, 7, UNIT_COST, "", "")])?,
    ])
}

// ---------------------------------------------------------------- tests

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn initial_stock_creates_balance_and_keeps_its_journal() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(31)?;
    let ev = initial_stock(tn.tag, 1, LOC_A, vec![line(ITEM_A, 5, UNIT_COST, "", "")])?;
    append_event(&mut su, &mut tn, 1, 100, &ev)?;
    project(&mut proj, &tn)?;
    assert_eq!(qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?, "5.0000");
    assert_count(&mut su, &tn, "projected_events", 1)?;
    assert_count(&mut su, &tn, "ledger_entries", 2)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn receipts_with_and_without_journal_add_to_balances() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(32)?;
    let no = tn.tag;
    let events = [
        stock_in(
            no,
            1,
            LOC_A,
            vec![line(ITEM_A, 3, UNIT_COST, "B1", EXPIRY_JUNE)],
        )?,
        bonus(LOC_A, vec![line(ITEM_A, 2, 0, "B1", EXPIRY_JUNE)])?,
        consignment(LOC_A, vec![line(ITEM_B, 4, 0, "", "")])?,
    ];
    append_all(&mut su, &mut tn, &events, false)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        qty(&mut su, &tn, LOC_A, ITEM_A, "B1", EXPIRY_JUNE)?,
        "5.0000"
    );
    assert_eq!(qty(&mut su, &tn, LOC_A, ITEM_B, "", NO_EXPIRY)?, "4.0000");
    assert_count(&mut su, &tn, "projected_events", 3)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn batches_and_expiry_dates_make_separate_rows() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(33)?;
    let lines = vec![
        line(ITEM_A, 1, UNIT_COST, "B1", EXPIRY_JUNE),
        line(ITEM_A, 1, UNIT_COST, "B1", EXPIRY_SEPT),
        line(ITEM_A, 1, UNIT_COST, "B2", EXPIRY_JUNE),
        line(ITEM_A, 1, UNIT_COST, "", ""),
    ];
    let ev = stock_in(tn.tag, 1, LOC_A, lines)?;
    append_event(&mut su, &mut tn, 1, 100, &ev)?;
    project(&mut proj, &tn)?;
    assert_count(&mut su, &tn, "stock_balances", 4)?;
    assert_eq!(
        qty(&mut su, &tn, LOC_A, ITEM_A, "B1", EXPIRY_SEPT)?,
        "1.0000"
    );
    assert_eq!(qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?, "1.0000");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn outgoing_movements_subtract_and_incoming_adjustment_adds() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(34)?;
    let no = tn.tag;
    let one = |units| vec![line(ITEM_A, units, UNIT_COST, "", "")];
    let events = [
        stock_in(no, 1, LOC_A, one(10))?,
        purchase_return(no, 2, LOC_A, one(3))?,
        adjustment(no, 3, LOC_A, MovementDirection::Out, one(2))?,
        adjustment(no, 4, LOC_A, MovementDirection::In, one(1))?,
    ];
    append_all(&mut su, &mut tn, &events, false)?;
    project(&mut proj, &tn)?;
    assert_eq!(qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?, "6.0000");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn outgoing_before_incoming_goes_negative_then_recovers() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(35)?;
    let no = tn.tag;
    let first = purchase_return(no, 1, LOC_A, vec![line(ITEM_A, 4, UNIT_COST, "", "")])?;
    append_event(&mut su, &mut tn, 1, 100, &first)?;
    project(&mut proj, &tn)?;
    assert_eq!(qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?, "-4.0000");
    assert_eq!(
        col(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY, "oversell_flag")?,
        "true"
    );

    let second = stock_in(no, 2, LOC_A, vec![line(ITEM_A, 10, UNIT_COST, "", "")])?;
    append_event(&mut su, &mut tn, 2, 200, &second)?;
    project(&mut proj, &tn)?;
    assert_eq!(qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?, "6.0000");
    assert_eq!(
        col(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY, "oversell_flag")?,
        "false"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn final_balances_do_not_depend_on_arrival_order() -> TestResult {
    let (mut su_a, mut tn_a, mut proj_a) = setup(36)?;
    let (mut su_b, mut tn_b, mut proj_b) = setup(37)?;
    let ev_a = scenario(tn_a.tag)?;
    let ev_b = scenario(tn_b.tag)?;
    append_all(&mut su_a, &mut tn_a, &ev_a, false)?;
    append_all(&mut su_b, &mut tn_b, &ev_b, true)?;
    project(&mut proj_a, &tn_a)?;
    project(&mut proj_b, &tn_b)?;
    assert_eq!(
        qty(&mut su_b, &tn_b, LOC_A, ITEM_A, "B1", EXPIRY_JUNE)?,
        "8.0000"
    );
    let in_order = snapshot(&mut su_a, &tn_a)?;
    let reversed = snapshot(&mut su_b, &tn_b)?;
    assert!(!in_order.is_empty(), "tabel saldo tidak boleh kosong");
    assert_eq!(
        in_order, reversed,
        "urutan datang tidak boleh mengubah hasil akhir"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn replaying_from_zero_does_not_count_an_event_twice() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(38)?;
    let ev = stock_in(tn.tag, 1, LOC_A, vec![line(ITEM_A, 5, UNIT_COST, "", "")])?;
    append_event(&mut su, &mut tn, 1, 100, &ev)?;
    project(&mut proj, &tn)?;
    assert_eq!(qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?, "5.0000");
    let tb: &[u8] = &tn.id;
    su.execute(
        "DELETE FROM atago.projection_offsets WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;
    project(&mut proj, &tn)?;
    assert_eq!(qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?, "5.0000");
    assert_count(&mut su, &tn, "projected_events", 1)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn transfer_moves_stock_between_locations_and_copies_expiry() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(39)?;
    let receipt = stock_in(
        tn.tag,
        1,
        LOC_A,
        vec![line(ITEM_A, 10, UNIT_COST, "B1", EXPIRY_JUNE)],
    )?;
    append_event(&mut su, &mut tn, 1, 100, &receipt)?;
    project(&mut proj, &tn)?;
    let moved = transfer(LOC_A, LOC_B, vec![tline(ITEM_A, 4, "B1")])?;
    append_event(&mut su, &mut tn, 2, 200, &moved)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        qty(&mut su, &tn, LOC_A, ITEM_A, "B1", EXPIRY_JUNE)?,
        "6.0000"
    );
    assert_eq!(
        qty(&mut su, &tn, LOC_B, ITEM_A, "B1", EXPIRY_JUNE)?,
        "4.0000"
    );
    assert_eq!(
        col(
            &mut su,
            &tn,
            LOC_B,
            ITEM_A,
            "B1",
            EXPIRY_JUNE,
            "needs_review"
        )?,
        "false"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn transfer_from_unknown_batch_flags_both_sides() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(40)?;
    let moved = transfer(LOC_A, LOC_B, vec![tline(ITEM_A, 3, "B9")])?;
    append_event(&mut su, &mut tn, 1, 100, &moved)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        qty(&mut su, &tn, LOC_A, ITEM_A, "B9", NO_EXPIRY)?,
        "-3.0000"
    );
    assert_eq!(
        col(
            &mut su,
            &tn,
            LOC_A,
            ITEM_A,
            "B9",
            NO_EXPIRY,
            "oversell_flag"
        )?,
        "true"
    );
    assert_eq!(qty(&mut su, &tn, LOC_B, ITEM_A, "B9", NO_EXPIRY)?, "3.0000");
    assert_eq!(
        col(&mut su, &tn, LOC_B, ITEM_A, "B9", NO_EXPIRY, "needs_review")?,
        "true"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn transfer_of_batch_with_two_expiry_dates_fails_hard_and_writes_nothing() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(41)?;
    let lines = vec![
        line(ITEM_A, 5, UNIT_COST, "B1", EXPIRY_JUNE),
        line(ITEM_A, 5, UNIT_COST, "B1", EXPIRY_SEPT),
    ];
    let receipt = stock_in(tn.tag, 1, LOC_A, lines)?;
    append_event(&mut su, &mut tn, 1, 100, &receipt)?;
    project(&mut proj, &tn)?;
    let seq_before = offset_seq(&mut su, &tn)?;

    let moved = transfer(LOC_A, LOC_B, vec![tline(ITEM_A, 2, "B1")])?;
    append_event(&mut su, &mut tn, 2, 200, &moved)?;
    let err = project(&mut proj, &tn)
        .err()
        .ok_or("PERILAKU: transfer batch berkedaluwarsa ganda seharusnya menghentikan batch")?;
    assert_eq!(err, ProjectorError::MalformedEventPayload);
    assert_count(&mut su, &tn, "stock_balances", 2)?;
    assert_count(&mut su, &tn, "projected_events", 1)?;
    assert_eq!(offset_seq(&mut su, &tn)?, seq_before);
    assert_eq!(
        qty(&mut su, &tn, LOC_A, ITEM_A, "B1", EXPIRY_JUNE)?,
        "5.0000"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn failed_transfer_leaves_the_source_untouched() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(42)?;
    let receipt = stock_in(
        tn.tag,
        1,
        LOC_A,
        vec![line(ITEM_A, 10, UNIT_COST, "B1", EXPIRY_JUNE)],
    )?;
    append_event(&mut su, &mut tn, 1, 100, &receipt)?;
    project(&mut proj, &tn)?;
    let seq_before = offset_seq(&mut su, &tn)?;

    let tb: &[u8] = &tn.id;
    let (lb, ib) = (id_n(0x70, LOC_B), id_n(0x50, ITEM_A));
    let (lb, ib): (&[u8], &[u8]) = (&lb, &ib);
    su.execute(
        &format!(
            "INSERT INTO atago.stock_balances (tenant_id, location_id, item_id, batch_code, expiry_date, qty)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                     encode($3::bytea, 'hex')::uuid, 'B1', '{EXPIRY_JUNE}', {NEAR_LIMIT_QTY})"
        ),
        &[&tb, &lb, &ib],
    )?;

    let moved = transfer(LOC_A, LOC_B, vec![tline(ITEM_A, 4, "B1")])?;
    append_event(&mut su, &mut tn, 2, 200, &moved)?;
    let err = project(&mut proj, &tn)
        .err()
        .ok_or("PERILAKU: tujuan transfer yang meluap seharusnya menghentikan batch")?;
    assert_eq!(err, ProjectorError::NumericOverflow);
    assert_eq!(
        qty(&mut su, &tn, LOC_A, ITEM_A, "B1", EXPIRY_JUNE)?,
        "10.0000"
    );
    assert_eq!(
        qty(&mut su, &tn, LOC_B, ITEM_A, "B1", EXPIRY_JUNE)?,
        NEAR_LIMIT_QTY
    );
    assert_count(&mut su, &tn, "projected_events", 1)?;
    assert_eq!(offset_seq(&mut su, &tn)?, seq_before);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn quantity_above_column_limit_fails_hard_and_writes_nothing() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(43)?;
    let mut huge = line(ITEM_A, 1, 0, "", "");
    huge.base_qty_scaled = QTY_ABOVE_COLUMN_SCALED;
    let ev = bonus(LOC_A, vec![huge])?;
    append_event(&mut su, &mut tn, 1, 100, &ev)?;
    let err = project(&mut proj, &tn)
        .err()
        .ok_or("PERILAKU: jumlah di atas batas kolom seharusnya menghentikan batch")?;
    assert_eq!(err, ProjectorError::NumericOverflow);
    assert_count(&mut su, &tn, "stock_balances", 0)?;
    assert_count(&mut su, &tn, "projected_events", 0)?;
    assert_eq!(offset_seq(&mut su, &tn)?, "");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn wrong_journal_or_broken_payload_fails_hard_and_writes_nothing() -> TestResult {
    // (a) a journal-free type that arrives with journal rows
    let (mut su, mut tn, mut proj) = setup(44)?;
    let mut with_rows = bonus(LOC_A, vec![line(ITEM_A, 1, 0, "", "")])?;
    with_rows.policy = "REQUIRED";
    with_rows.rows = journal_rows(tn.tag, 1, JournalSide::Debit, ACCOUNT_CASH_VAULT, 1_000);
    append_event(&mut su, &mut tn, 1, 100, &with_rows)?;
    let err = project(&mut proj, &tn)
        .err()
        .ok_or("PERILAKU: tipe tanpa jurnal yang membawa jurnal seharusnya menghentikan batch")?;
    assert_eq!(err, ProjectorError::JournalEntriesMismatch);
    assert_count(&mut su, &tn, "stock_balances", 0)?;
    assert_count(&mut su, &tn, "projected_events", 0)?;
    assert_eq!(offset_seq(&mut su, &tn)?, "");

    // (b) a journaled type that arrives without journal rows
    let (mut su, mut tn, mut proj) = setup(45)?;
    let mut without_rows = stock_in(tn.tag, 1, LOC_A, vec![line(ITEM_A, 1, UNIT_COST, "", "")])?;
    without_rows.policy = "FORBIDDEN";
    without_rows.rows = Vec::new();
    append_event(&mut su, &mut tn, 1, 100, &without_rows)?;
    let err = project(&mut proj, &tn)
        .err()
        .ok_or("PERILAKU: tipe berjurnal tanpa jurnal seharusnya menghentikan batch")?;
    assert_eq!(err, ProjectorError::JournalEntriesMismatch);
    assert_count(&mut su, &tn, "stock_balances", 0)?;
    assert_eq!(offset_seq(&mut su, &tn)?, "");

    // (c) a payload the parser rejects
    let (mut su, mut tn, mut proj) = setup(46)?;
    let broken = unjournaled(malformed_bonus_payload()?);
    append_event(&mut su, &mut tn, 1, 100, &broken)?;
    let err = project(&mut proj, &tn)
        .err()
        .ok_or("PERILAKU: payload stok rusak seharusnya menghentikan batch")?;
    assert_eq!(err, ProjectorError::MalformedEventPayload);
    assert_count(&mut su, &tn, "stock_balances", 0)?;
    assert_count(&mut su, &tn, "projected_events", 0)?;
    assert_eq!(offset_seq(&mut su, &tn)?, "");

    // (d) a journaled type whose ledger rows do not match the payload entries
    let (mut su, mut tn, mut proj) = setup(50)?;
    let mut mismatched = stock_in(tn.tag, 1, LOC_A, vec![line(ITEM_A, 1, UNIT_COST, "", "")])?;
    mismatched.rows = journal_rows(tn.tag, 1, JournalSide::Debit, ACCOUNT_CASH_VAULT, 9_999);
    append_event(&mut su, &mut tn, 1, 100, &mismatched)?;
    let err = project(&mut proj, &tn).err().ok_or(
        "PERILAKU: jurnal ledger yang tidak cocok dengan payload seharusnya menghentikan batch",
    )?;
    assert_eq!(err, ProjectorError::JournalEntriesMismatch);
    assert_count(&mut su, &tn, "stock_balances", 0)?;
    assert_count(&mut su, &tn, "projected_events", 0)?;
    assert_eq!(offset_seq(&mut su, &tn)?, "");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn general_journal_cannot_reverse_a_stock_event() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(47)?;
    let receipt = stock_in(tn.tag, 1, LOC_A, vec![line(ITEM_A, 5, UNIT_COST, "", "")])?;
    append_event(&mut su, &mut tn, 1, 100, &receipt)?;
    project(&mut proj, &tn)?;
    assert_eq!(qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?, "5.0000");
    assert_eq!(projected_status(&mut su, &tn, 1)?, "ACTIVE");
    let seq_before = offset_seq(&mut su, &tn)?;

    let parent = id_n(0x40, 1);
    let mirrored = journal_rows(tn.tag, 2, JournalSide::Credit, ACCOUNT_CASH_VAULT, 5_000);
    let reversal = Prepared {
        payload: general_payload("expense_reversal", Some(&parent), &mirrored)?,
        policy: "REQUIRED",
        rows: mirrored,
        reversal: Some(parent),
    };
    append_event(&mut su, &mut tn, 2, 200, &reversal)?;
    let err = project(&mut proj, &tn)
        .err()
        .ok_or("PERILAKU: pembalikan jurnal umum atas event stok seharusnya ditolak")?;
    assert_eq!(err, ProjectorError::InvalidReversalTarget);
    assert_eq!(
        projected_status(&mut su, &tn, 1)?,
        "ACTIVE",
        "event induk tidak boleh berubah"
    );
    assert_eq!(qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?, "5.0000");
    assert_count(&mut su, &tn, "projected_events", 1)?;
    assert_eq!(
        offset_seq(&mut su, &tn)?,
        seq_before,
        "offset tidak boleh maju"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn stock_balances_are_isolated_between_tenants() -> TestResult {
    let (mut su_a, mut tn_a, mut proj_a) = setup(48)?;
    let (mut su_b, mut tn_b, mut proj_b) = setup(49)?;
    let ev_a = stock_in(tn_a.tag, 1, LOC_A, vec![line(ITEM_A, 3, UNIT_COST, "", "")])?;
    let ev_b = stock_in(tn_b.tag, 1, LOC_A, vec![line(ITEM_A, 8, UNIT_COST, "", "")])?;
    append_event(&mut su_a, &mut tn_a, 1, 100, &ev_a)?;
    append_event(&mut su_b, &mut tn_b, 1, 100, &ev_b)?;
    project(&mut proj_a, &tn_a)?;
    project(&mut proj_b, &tn_b)?;
    assert_eq!(
        qty(&mut su_a, &tn_a, LOC_A, ITEM_A, "", NO_EXPIRY)?,
        "3.0000"
    );
    assert_eq!(
        qty(&mut su_b, &tn_b, LOC_A, ITEM_A, "", NO_EXPIRY)?,
        "8.0000"
    );
    assert_count(&mut su_a, &tn_a, "stock_balances", 1)?;
    assert_count(&mut su_b, &tn_b, "stock_balances", 1)?;
    Ok(())
}
