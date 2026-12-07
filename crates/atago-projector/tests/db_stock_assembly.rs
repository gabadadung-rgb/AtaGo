//! End-to-end PostgreSQL tests for `stock_assembly` projection: physical deduction (`used + waste`),
//! FEFO batching, HPP MAC transfer into finished goods, catalog eligibility (`SPEC-12B1B-005`),
//! and journal/reversal guards (Fase 12B-1B slice E2).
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

use atago_core::catalog_uom_upsert::{
    encode_catalog_uom_upsert_payload, CatalogUomUpsertSpec, UomOptionSpec,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES,
    KEY_ENTRY_ID, KEY_SCHEMA, KEY_TYPE, MIN_SCHEMA_VERSION,
};
use atago_core::ids::{ActorId, LocationId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::journaled_movement::JournaledMovement;
use atago_core::location_upsert::TaxMode;
use atago_core::stock_assembly::{encode_stock_assembly, AssemblyInputLine, StockAssemblySpec};
use atago_core::stock_in::encode_stock_in;
use atago_core::stock_journal_match::{ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY};
use atago_core::stock_movement_common::{MovementDirection, StockLineSpec, StockMovementSpec};
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];
type MacSnapshot = (String, i64, i64, bool);

const UNIT: u64 = 10_000;
const BASE_US: i64 = 1_795_000_000_000_000;
const NO_EXPIRY: &str = "infinity";
const LOC_A: u8 = 1;
const NIL_ID: Bytes16 = [0u8; 16];

const ITEM_RAW_RICE: u8 = 10;
const ITEM_PACK_BAG: u8 = 11;
const ITEM_PACKED_RICE: u8 = 12;
const ITEM_SERVICE: u8 = 20;
const ITEM_CONSIGN: u8 = 21;
const ITEM_SERIAL: u8 = 22;

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x33, 0x02, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn eid(no: u8, ev: u8, k: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x33, 0x02, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, no, ev, 0x88, k,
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
    let tenant = id_n(0x35, no);
    let device = id_n(0xd5, no);
    let actor = id_n(0xa5, no);
    let session = id_n(0x55, no);
    let tb: &[u8] = &tenant;
    let db: &[u8] = &device;
    let ab: &[u8] = &actor;
    let sb: &[u8] = &session;
    let pub32 = vec![0x11u8; 32];
    let name = format!("Warung Assembly {no}");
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
    reversal_of: Option<Bytes16>,
}

fn append_event(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    at: i64,
    p: &Prepared,
) -> Result<Bytes16, Box<dyn std::error::Error>> {
    tn.counter = tn.counter.saturating_add(1);
    let (tag, counter) = (tn.tag, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| if i == 0 { tag } else { counter });
    let prev = tn.last_hash;
    tn.last_hash = next;
    let event = id_n(0x42, ev);
    let occurred = BASE_US + at;
    let tb: &[u8] = &tn.id;
    let db: &[u8] = &tn.device;
    let eb: &[u8] = &event;
    let pb: &[u8] = &prev;
    let nb: &[u8] = &next;
    let payload: &[u8] = &p.payload;
    let zero_sig = vec![0u8; 64];
    let rev_b: Option<&[u8]> = p.reversal_of.as_ref().map(|r| r.as_slice());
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
            &tb, &eb, &db, &pb, &nb, &occurred, &payload, &rev_b, &zero_sig,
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
                &(match row.side {
                    JournalSide::Debit => "DEBIT",
                    JournalSide::Credit => "CREDIT",
                }),
                &row.amount_minor,
            ],
        )?;
    }
    tx.commit()?;
    Ok(event)
}

fn project(proj: &mut Client, tn: &Tenant) -> Result<usize, Box<dyn std::error::Error>> {
    let report = run_projection_batch(proj, &tn.session, &tn.id, DEFAULT_PROJECTION_BATCH_SIZE)?;
    Ok(report.stock_events_projected)
}

fn row(no: u8, ev: u8, k: u8, code: &str, side: JournalSide, amount: i64) -> JournalRow {
    JournalRow {
        entry_id: eid(no, ev, k),
        account_code: code.to_owned(),
        side,
        amount_minor: amount,
    }
}

fn sline(item: u8, qty: u64, unit: i64, line: i64, batch: &str, exp: &str) -> StockLineSpec {
    StockLineSpec {
        item_id: id_n(0x11, item),
        base_qty_scaled: qty,
        unit_cost_minor: u64::try_from(unit).unwrap_or(0),
        line_cost_minor: u64::try_from(line).unwrap_or(0),
        batch_code: batch.to_owned(),
        expiry_date_utc: exp.to_owned(),
        serial_numbers: vec![],
    }
}

fn mv(
    no: u8,
    ev: u8,
    loc: u8,
    direction: MovementDirection,
    lines: Vec<StockLineSpec>,
) -> StockMovementSpec {
    StockMovementSpec {
        actor_id: ActorId::from_bytes(id_n(0xa5, no)),
        movement_id: id_n(0x61, ev),
        location_id: LocationId::from_bytes(id_n(0x71, loc)),
        direction,
        adjustment_reason: String::new(),
        supplier_id: None,
        supplier_ref: String::new(),
        freight_minor: 0,
        lines,
    }
}

fn stock_in_ev(
    no: u8,
    ev: u8,
    loc: u8,
    lines: Vec<StockLineSpec>,
    total: i64,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let entries = vec![
        row(no, ev, 1, ACCOUNT_INVENTORY, JournalSide::Debit, total),
        row(no, ev, 2, ACCOUNT_CASH_VAULT, JournalSide::Credit, total),
    ];
    let doc = JournaledMovement {
        movement: mv(no, ev, loc, MovementDirection::In, lines),
        entries: entries.clone(),
        step_up: None,
    };
    Ok(Prepared {
        payload: encode_stock_in(&doc)?,
        policy: "REQUIRED",
        rows: entries,
        reversal_of: None,
    })
}

fn catalog_ev(
    no: u8,
    item: u8,
    loc: Bytes16,
    track_inventory: bool,
    is_consignment: bool,
    require_serial: bool,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let spec = CatalogUomUpsertSpec {
        actor_id: ActorId::from_bytes(id_n(0xa5, no)),
        item_id: id_n(0x11, item),
        base_uom_code: "PCS".to_owned(),
        location_id: Some(LocationId::from_bytes(loc)),
        parent_product_id: None,
        variant_attributes: Vec::new(),
        allow_open_price: false,
        min_unit_price_minor: 0,
        track_inventory,
        is_consignment,
        require_serial,
        tax_mode: TaxMode::None,
        tax_bps: 0,
        uom_options: vec![UomOptionSpec {
            uom_code: "PCS".to_owned(),
            barcode: String::new(),
            base_units_per_unit_scaled: UNIT,
            is_fractional: false,
            min_step_scaled: UNIT,
            unit_price_minor: 1_000,
            auto_unpack: false,
            price_tiers: vec![],
        }],
        container_policy: None,
    };
    Ok(Prepared {
        payload: encode_catalog_uom_upsert_payload(&spec)?,
        policy: "FORBIDDEN",
        rows: vec![],
        reversal_of: None,
    })
}

fn assembly_ev(
    no: u8,
    ev: u8,
    loc: u8,
    out_item: u8,
    out_qty: u64,
    out_batch_expiry: (&str, &str),
    inputs: Vec<AssemblyInputLine>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let (out_batch, out_exp) = out_batch_expiry;
    let spec = StockAssemblySpec {
        actor_id: ActorId::from_bytes(id_n(0xa5, no)),
        assembly_id: id_n(0x88, ev),
        location_id: LocationId::from_bytes(id_n(0x71, loc)),
        output_item_id: id_n(0x11, out_item),
        output_base_qty_scaled: out_qty,
        output_batch_code: out_batch.to_owned(),
        output_expiry_date_utc: out_exp.to_owned(),
        inputs,
    };
    Ok(Prepared {
        payload: encode_stock_assembly(&spec)?,
        policy: "FORBIDDEN",
        rows: vec![],
        reversal_of: None,
    })
}

fn in_line(item: u8, used: u64, waste: u64, batch: &str) -> AssemblyInputLine {
    AssemblyInputLine {
        item_id: id_n(0x11, item),
        used_base_qty_scaled: used,
        waste_base_qty_scaled: waste,
        batch_code: batch.to_owned(),
    }
}

fn read_balance(
    su: &mut Client,
    tn: &Tenant,
    loc: u8,
    item: u8,
    batch: &str,
    exp: &str,
) -> Result<(String, bool, bool), Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let lb: &[u8] = &id_n(0x71, loc);
    let ib: &[u8] = &id_n(0x11, item);
    let row = su.query_one(
        "SELECT qty::text, oversell_flag, needs_review FROM atago.stock_balances
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND location_id = encode($2::bytea, 'hex')::uuid
           AND item_id = encode($3::bytea, 'hex')::uuid
           AND batch_code = $4
           AND expiry_date = $5::text::date",
        &[&tb, &lb, &ib, &batch, &exp],
    )?;
    Ok((row.get(0), row.get(1), row.get(2)))
}

fn read_mac(
    su: &mut Client,
    tn: &Tenant,
    loc: u8,
    item: u8,
) -> Result<MacSnapshot, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let lb: &[u8] = &id_n(0x71, loc);
    let ib: &[u8] = &id_n(0x11, item);
    let row = su.query_one(
        "SELECT owned_qty::text, total_cost_minor, avg_unit_cost_minor, needs_review
         FROM atago.stock_cost_balances
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND location_id = encode($2::bytea, 'hex')::uuid
           AND item_id = encode($3::bytea, 'hex')::uuid",
        &[&tb, &lb, &ib],
    )?;
    Ok((row.get(0), row.get(1), row.get(2), row.get(3)))
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn repacking_with_waste_moves_physical_stock_and_mac_cost() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(1)?;
    let loc_id = id_n(0x71, LOC_A);
    for item in [ITEM_RAW_RICE, ITEM_PACK_BAG, ITEM_PACKED_RICE] {
        let p = catalog_ev(1, item, loc_id, true, false, false)?;
        append_event(&mut su, &mut tn, item, i64::from(item), &p)?;
    }
    let buy_rice = stock_in_ev(
        1,
        30,
        LOC_A,
        vec![sline(
            ITEM_RAW_RICE,
            50 * UNIT,
            10_000,
            500_000,
            "KARUNG-1",
            "",
        )],
        500_000,
    )?;
    append_event(&mut su, &mut tn, 30, 100, &buy_rice)?;
    let buy_bag = stock_in_ev(
        1,
        31,
        LOC_A,
        vec![sline(ITEM_PACK_BAG, 100 * UNIT, 500, 50_000, "", "")],
        50_000,
    )?;
    append_event(&mut su, &mut tn, 31, 101, &buy_bag)?;

    let repack = assembly_ev(
        1,
        32,
        LOC_A,
        ITEM_PACKED_RICE,
        49 * UNIT,
        ("PACK-01", "2027-06-30"),
        vec![
            in_line(ITEM_RAW_RICE, 49 * UNIT, UNIT, "KARUNG-1"),
            in_line(ITEM_PACK_BAG, 49 * UNIT, 0, ""),
        ],
    )?;
    append_event(&mut su, &mut tn, 32, 102, &repack)?;
    assert_eq!(project(&mut proj, &tn)?, 3);

    assert_eq!(
        read_balance(&mut su, &tn, LOC_A, ITEM_RAW_RICE, "KARUNG-1", NO_EXPIRY)?,
        ("0.0000".into(), false, false)
    );
    assert_eq!(
        read_balance(&mut su, &tn, LOC_A, ITEM_PACK_BAG, "", NO_EXPIRY)?,
        ("51.0000".into(), false, false)
    );
    assert_eq!(
        read_balance(
            &mut su,
            &tn,
            LOC_A,
            ITEM_PACKED_RICE,
            "PACK-01",
            "2027-06-30"
        )?,
        ("49.0000".into(), false, false)
    );

    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_RAW_RICE)?,
        ("0.0000".into(), 0, 10_000, false)
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_PACK_BAG)?,
        ("51.0000".into(), 25_500, 500, false)
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_PACKED_RICE)?,
        ("49.0000".into(), 524_500, 10_704, false)
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn fefo_deduction_on_unbatched_assembly_input() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(2)?;
    let loc_id = id_n(0x71, LOC_A);
    for item in [ITEM_RAW_RICE, ITEM_PACKED_RICE] {
        let p = catalog_ev(2, item, loc_id, true, false, false)?;
        append_event(&mut su, &mut tn, item, i64::from(item), &p)?;
    }
    let buy = stock_in_ev(
        2,
        40,
        LOC_A,
        vec![
            sline(
                ITEM_RAW_RICE,
                2 * UNIT,
                10_000,
                20_000,
                "B-NEAR",
                "2027-02-15",
            ),
            sline(
                ITEM_RAW_RICE,
                3 * UNIT,
                10_000,
                30_000,
                "B-FAR",
                "2027-09-01",
            ),
        ],
        50_000,
    )?;
    append_event(&mut su, &mut tn, 40, 100, &buy)?;
    let asm = assembly_ev(
        2,
        41,
        LOC_A,
        ITEM_PACKED_RICE,
        4 * UNIT,
        ("", ""),
        vec![in_line(ITEM_RAW_RICE, 3 * UNIT, UNIT, "")],
    )?;
    append_event(&mut su, &mut tn, 41, 101, &asm)?;
    assert_eq!(project(&mut proj, &tn)?, 2);

    assert_eq!(
        read_balance(&mut su, &tn, LOC_A, ITEM_RAW_RICE, "B-NEAR", "2027-02-15")?,
        ("0.0000".into(), false, false)
    );
    assert_eq!(
        read_balance(&mut su, &tn, LOC_A, ITEM_RAW_RICE, "B-FAR", "2027-09-01")?,
        ("1.0000".into(), false, false)
    );
    assert_eq!(
        read_balance(&mut su, &tn, LOC_A, ITEM_PACKED_RICE, "", NO_EXPIRY)?,
        ("4.0000".into(), false, false)
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_PACKED_RICE)?,
        ("4.0000".into(), 40_000, 10_000, false)
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn short_or_missing_input_marks_oversell_and_output_needs_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(3)?;
    let loc_id = id_n(0x71, LOC_A);
    for item in [ITEM_RAW_RICE, ITEM_PACKED_RICE] {
        let p = catalog_ev(3, item, loc_id, true, false, false)?;
        append_event(&mut su, &mut tn, item, i64::from(item), &p)?;
    }
    let asm = assembly_ev(
        3,
        50,
        LOC_A,
        ITEM_PACKED_RICE,
        2 * UNIT,
        ("", ""),
        vec![in_line(ITEM_RAW_RICE, 2 * UNIT, 0, "")],
    )?;
    append_event(&mut su, &mut tn, 50, 100, &asm)?;
    assert_eq!(project(&mut proj, &tn)?, 1);

    assert_eq!(
        read_balance(&mut su, &tn, LOC_A, ITEM_RAW_RICE, "", NO_EXPIRY)?,
        ("-2.0000".into(), true, true)
    );
    assert_eq!(
        read_balance(&mut su, &tn, LOC_A, ITEM_PACKED_RICE, "", NO_EXPIRY)?,
        ("2.0000".into(), false, true)
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_RAW_RICE)?,
        ("-2.0000".into(), 0, 0, true)
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_PACKED_RICE)?,
        ("2.0000".into(), 0, 0, true)
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn missing_catalog_row_still_projects_with_needs_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(4)?;
    let asm = assembly_ev(
        4,
        60,
        LOC_A,
        ITEM_PACKED_RICE,
        UNIT,
        ("", ""),
        vec![in_line(ITEM_RAW_RICE, UNIT, 0, "")],
    )?;
    append_event(&mut su, &mut tn, 60, 100, &asm)?;
    assert_eq!(project(&mut proj, &tn)?, 1);

    assert_eq!(
        read_balance(&mut su, &tn, LOC_A, ITEM_PACKED_RICE, "", NO_EXPIRY)?,
        ("1.0000".into(), false, true)
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_PACKED_RICE)?,
        ("1.0000".into(), 0, 0, true)
    );
    Ok(())
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn rejects_service_consignment_and_serial_items_in_catalog() -> TestResult {
    let cases = [
        (5u8, ITEM_SERVICE, false, false, false),
        (6u8, ITEM_CONSIGN, true, true, false),
        (7u8, ITEM_SERIAL, true, false, true),
    ];
    for (no, bad_item, track, consign, serial) in cases {
        let (mut su, mut tn, mut proj) = setup(no)?;
        let ok_cat = catalog_ev(no, ITEM_PACKED_RICE, NIL_ID, true, false, false)?;
        append_event(&mut su, &mut tn, 1, 10, &ok_cat)?;
        let bad_cat = catalog_ev(no, bad_item, NIL_ID, track, consign, serial)?;
        append_event(&mut su, &mut tn, 2, 11, &bad_cat)?;
        project(&mut proj, &tn)?;

        let as_input = assembly_ev(
            no,
            3,
            LOC_A,
            ITEM_PACKED_RICE,
            UNIT,
            ("", ""),
            vec![in_line(bad_item, UNIT, 0, "")],
        )?;
        append_event(&mut su, &mut tn, 3, 12, &as_input)?;
        assert!(project(&mut proj, &tn).is_err());

        let (mut su2, mut tn2, mut proj2) = setup(no + 10)?;
        let ok_in = catalog_ev(no + 10, ITEM_RAW_RICE, NIL_ID, true, false, false)?;
        append_event(&mut su2, &mut tn2, 1, 10, &ok_in)?;
        let bad_out = catalog_ev(no + 10, bad_item, NIL_ID, track, consign, serial)?;
        append_event(&mut su2, &mut tn2, 2, 11, &bad_out)?;
        project(&mut proj2, &tn2)?;

        let as_output = assembly_ev(
            no + 10,
            3,
            LOC_A,
            bad_item,
            UNIT,
            ("", ""),
            vec![in_line(ITEM_RAW_RICE, UNIT, 0, "")],
        )?;
        append_event(&mut su2, &mut tn2, 3, 12, &as_output)?;
        assert!(project(&mut proj2, &tn2).is_err());
    }
    Ok(())
}

fn general_reversal_payload(
    parent: &Bytes16,
    journal: &[JournalRow],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let actor = ActorId::from_bytes(id_n(0xa5, 8));
    let mut maps = Vec::with_capacity(journal.len());
    for r in journal {
        let amount = u64::try_from(r.amount_minor)?;
        let side = match r.side {
            JournalSide::Debit => "DEBIT",
            JournalSide::Credit => "CREDIT",
        };
        maps.push(vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&r.entry_id)),
            (KEY_ACCOUNT_CODE, CborValue::Text(r.account_code.as_str())),
            (KEY_DIRECTION, CborValue::Text(side)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(amount)),
        ]);
    }
    let body = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        (KEY_ENTRIES, CborValue::MapList(maps)),
        ("reversal_of", CborValue::Bytes(parent)),
    ];
    let root = vec![
        (KEY_BODY, CborValue::Map(body)),
        (KEY_SCHEMA, CborValue::Uint(MIN_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text("expense_reversal")),
    ];
    Ok(encode(&CborValue::Map(root))?)
}

#[test]
#[ignore = "butuh klaster PostgreSQL 18 via scripts/test_db_projector.sh"]
fn rejects_journal_rows_and_reversal_of_stock_assembly() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(8)?;
    let valid = assembly_ev(
        8,
        70,
        LOC_A,
        ITEM_PACKED_RICE,
        UNIT,
        ("", ""),
        vec![in_line(ITEM_RAW_RICE, UNIT, 0, "")],
    )?;
    let parent_ev = append_event(&mut su, &mut tn, 70, 100, &valid)?;
    assert_eq!(project(&mut proj, &tn)?, 1);

    let rev_rows = vec![
        row(8, 71, 1, ACCOUNT_CASH_VAULT, JournalSide::Debit, 1_000),
        row(8, 71, 2, ACCOUNT_INVENTORY, JournalSide::Credit, 1_000),
    ];
    let rev = Prepared {
        payload: general_reversal_payload(&parent_ev, &rev_rows)?,
        policy: "REQUIRED",
        rows: rev_rows,
        reversal_of: Some(parent_ev),
    };
    append_event(&mut su, &mut tn, 71, 101, &rev)?;
    assert!(project(&mut proj, &tn).is_err());

    let (mut su2, mut tn2, mut proj2) = setup(9)?;
    let with_journal = Prepared {
        payload: valid.payload,
        policy: "REQUIRED",
        rows: vec![
            row(9, 72, 1, ACCOUNT_INVENTORY, JournalSide::Debit, 1_000),
            row(9, 72, 2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 1_000),
        ],
        reversal_of: None,
    };
    append_event(&mut su2, &mut tn2, 72, 100, &with_journal)?;
    assert!(project(&mut proj2, &tn2).is_err());
    Ok(())
}
