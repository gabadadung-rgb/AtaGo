//! End-to-end PostgreSQL tests for 1:1 serial number tracking (`atago.serial_numbers`) and
//! `catalog_uoms.require_serial` enforcement (Fase 12B-1B slice E3; `12B-0 v5` §10.3,
//! `SPEC-12B1A-020`, `SPEC-12B1B-004`, `SPEC-12B1B-006`).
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
use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::ids::{ActorId, LocationId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::journaled_movement::JournaledMovement;
use atago_core::location_upsert::TaxMode;
use atago_core::stock_adjustment::{
    encode_stock_adjustment, REASON_DAMAGED_EXPIRED, REASON_OPNAME_VARIANCE,
};
use atago_core::stock_in::encode_stock_in;
use atago_core::stock_in_bonus::EVENT_TYPE_STOCK_IN_BONUS;
use atago_core::stock_journal_match::{
    ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY, ACCOUNT_INVENTORY_ADJUSTMENT,
};
use atago_core::stock_movement_common::{
    encode_movement, MovementDirection, StockLineSpec, StockMovementSpec,
};
use atago_core::stock_transfer::{encode_stock_transfer, StockTransferLine, StockTransferSpec};
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];
type SerialRow = (Bytes16, String, String, bool);

const UNIT: u64 = 10_000;
const BASE_US: i64 = 1_796_000_000_000_000;
const NIL_ID: Bytes16 = [0u8; 16];

const LOC_A: u8 = 1;
const LOC_B: u8 = 2;
const LOC_C: u8 = 3;

const ITEM_SERIAL_A: u8 = 10;
const ITEM_SERIAL_B: u8 = 11;
const ITEM_NO_CAT: u8 = 12;
const ITEM_NON_SERIAL: u8 = 13;

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x33, 0x03, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn eid(no: u8, ev: u8, k: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x33, 0x03, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, no, ev, 0x99, k,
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
    let tenant = id_n(0x36, no);
    let device = id_n(0xd6, no);
    let actor = id_n(0xa6, no);
    let session = id_n(0x56, no);
    let tb: &[u8] = &tenant;
    let db: &[u8] = &device;
    let ab: &[u8] = &actor;
    let sb: &[u8] = &session;
    let pub32 = vec![0x11u8; 32];
    let name = format!("Warung Serial {no}");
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
    let event = id_n(0x43, ev);
    let occurred = BASE_US + at;
    let tb: &[u8] = &tn.id;
    let db: &[u8] = &tn.device;
    let eb: &[u8] = &event;
    let pb: &[u8] = &prev;
    let nb: &[u8] = &next;
    let payload: &[u8] = &p.payload;
    let zero_sig = vec![0u8; 64];
    let sql = format!(
        "INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7,
            NULL, 'seal-proj-test', $8, '{}'
        )",
        p.policy
    );
    let mut tx = su.transaction()?;
    tx.execute(
        sql.as_str(),
        &[&tb, &eb, &db, &pb, &nb, &occurred, &payload, &zero_sig],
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

fn sline(item: u8, units: u64, unit_cost: u64, batch: &str, serials: &[&str]) -> StockLineSpec {
    StockLineSpec {
        item_id: id_n(0x11, item),
        base_qty_scaled: units * UNIT,
        unit_cost_minor: unit_cost,
        line_cost_minor: units * unit_cost,
        batch_code: batch.to_owned(),
        expiry_date_utc: String::new(),
        serial_numbers: serials.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn mv(
    no: u8,
    ev: u8,
    loc: u8,
    direction: MovementDirection,
    reason: &str,
    lines: Vec<StockLineSpec>,
) -> StockMovementSpec {
    StockMovementSpec {
        actor_id: ActorId::from_bytes(id_n(0xa6, no)),
        movement_id: id_n(0x61, ev),
        location_id: LocationId::from_bytes(id_n(0x71, loc)),
        direction,
        adjustment_reason: reason.to_owned(),
        supplier_id: None,
        supplier_ref: String::new(),
        freight_minor: 0,
        lines,
    }
}

fn catalog_ev(
    no: u8,
    item: u8,
    require_serial: bool,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let spec = CatalogUomUpsertSpec {
        actor_id: ActorId::from_bytes(id_n(0xa6, no)),
        item_id: id_n(0x11, item),
        base_uom_code: "PCS".to_owned(),
        location_id: Some(LocationId::from_bytes(NIL_ID)),
        parent_product_id: None,
        variant_attributes: Vec::new(),
        allow_open_price: false,
        min_unit_price_minor: 0,
        track_inventory: true,
        is_consignment: false,
        require_serial,
        tax_mode: TaxMode::None,
        tax_bps: 0,
        uom_options: vec![UomOptionSpec {
            uom_code: "PCS".to_owned(),
            barcode: String::new(),
            base_units_per_unit_scaled: UNIT,
            is_fractional: false,
            min_step_scaled: UNIT,
            unit_price_minor: 100_000,
            auto_unpack: false,
            price_tiers: vec![],
        }],
        container_policy: None,
    };
    Ok(Prepared {
        payload: encode_catalog_uom_upsert_payload(&spec)?,
        policy: "FORBIDDEN",
        rows: vec![],
    })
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
        movement: mv(no, ev, loc, MovementDirection::In, "", lines),
        entries: entries.clone(),
        step_up: None,
    };
    Ok(Prepared {
        payload: encode_stock_in(&doc)?,
        policy: "REQUIRED",
        rows: entries,
    })
}

fn stock_bonus_ev(
    no: u8,
    ev: u8,
    loc: u8,
    lines: Vec<StockLineSpec>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let spec = mv(no, ev, loc, MovementDirection::In, "", lines);
    Ok(Prepared {
        payload: encode_movement(EVENT_TYPE_STOCK_IN_BONUS, &spec)?,
        policy: "FORBIDDEN",
        rows: vec![],
    })
}

fn stock_adj_ev(
    no: u8,
    ev: u8,
    loc: u8,
    direction: MovementDirection,
    reason: &str,
    lines: Vec<StockLineSpec>,
    total: i64,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let entries = match direction {
        MovementDirection::In => vec![
            row(no, ev, 1, ACCOUNT_INVENTORY, JournalSide::Debit, total),
            row(
                no,
                ev,
                2,
                ACCOUNT_INVENTORY_ADJUSTMENT,
                JournalSide::Credit,
                total,
            ),
        ],
        MovementDirection::Out => vec![
            row(
                no,
                ev,
                1,
                ACCOUNT_INVENTORY_ADJUSTMENT,
                JournalSide::Debit,
                total,
            ),
            row(no, ev, 2, ACCOUNT_INVENTORY, JournalSide::Credit, total),
        ],
    };
    let doc = JournaledMovement {
        movement: mv(no, ev, loc, direction, reason, lines),
        entries: entries.clone(),
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::StockAdjustment,
            threshold_value: 0,
            observed_value: 1,
        }),
    };
    Ok(Prepared {
        payload: encode_stock_adjustment(&doc)?,
        policy: "REQUIRED",
        rows: entries,
    })
}

fn transfer_ev(
    no: u8,
    ev: u8,
    locs: (u8, u8),
    item: u8,
    units: u64,
    batch: &str,
    serials: &[&str],
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let (from_loc, to_loc) = locs;
    let spec = StockTransferSpec {
        actor_id: ActorId::from_bytes(id_n(0xa6, no)),
        transfer_id: id_n(0x62, ev),
        from_location_id: LocationId::from_bytes(id_n(0x71, from_loc)),
        to_location_id: LocationId::from_bytes(id_n(0x71, to_loc)),
        lines: vec![StockTransferLine {
            item_id: id_n(0x11, item),
            base_qty_scaled: units * UNIT,
            batch_code: batch.to_owned(),
            serial_numbers: serials.iter().map(|s| (*s).to_owned()).collect(),
        }],
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::StockTransfer,
            threshold_value: 0,
            observed_value: 1,
        },
    };
    Ok(Prepared {
        payload: encode_stock_transfer(&spec)?,
        policy: "FORBIDDEN",
        rows: vec![],
    })
}

fn get_serial(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
    serial: &str,
) -> Result<Option<SerialRow>, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let ib: &[u8] = &id_n(0x11, item);
    let Some(r) = su.query_opt(
        "SELECT uuid_send(location_id), batch_code, status, needs_review
         FROM atago.serial_numbers
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND item_id = encode($2::bytea, 'hex')::uuid
           AND serial_number = $3",
        &[&tb, &ib, &serial],
    )?
    else {
        return Ok(None);
    };
    let loc_vec: Vec<u8> = r.try_get(0)?;
    let loc = Bytes16::try_from(loc_vec).map_err(|_| "invalid uuid len")?;
    Ok(Some((loc, r.try_get(1)?, r.try_get(2)?, r.try_get(3)?)))
}

fn get_balance_review(
    su: &mut Client,
    tn: &Tenant,
    loc: u8,
    item: u8,
) -> Result<bool, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let lb: &[u8] = &id_n(0x71, loc);
    let ib: &[u8] = &id_n(0x11, item);
    let r = su.query_one(
        "SELECT bool_or(needs_review)
         FROM atago.stock_balances
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND location_id = encode($2::bytea, 'hex')::uuid
           AND item_id = encode($3::bytea, 'hex')::uuid",
        &[&tb, &lb, &ib],
    )?;
    Ok(r.try_get(0)?)
}

#[test]
#[ignore]
fn e3_serial_lifecycle_in_transfer_out_and_opname_return() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(1)?;
    append_event(
        &mut su,
        &mut tn,
        1,
        100,
        &catalog_ev(1, ITEM_SERIAL_A, true)?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        2,
        200,
        &stock_in_ev(
            1,
            2,
            LOC_A,
            vec![sline(ITEM_SERIAL_A, 2, 10_000, "B1", &["SN-001", "SN-002"])],
            20_000,
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        3,
        300,
        &transfer_ev(1, 3, (LOC_A, LOC_B), ITEM_SERIAL_A, 1, "B1", &["SN-001"])?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        4,
        400,
        &stock_adj_ev(
            1,
            4,
            LOC_B,
            MovementDirection::Out,
            REASON_OPNAME_VARIANCE,
            vec![sline(ITEM_SERIAL_A, 1, 10_000, "B1", &["SN-001"])],
            10_000,
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        5,
        500,
        &stock_adj_ev(
            1,
            5,
            LOC_B,
            MovementDirection::In,
            REASON_OPNAME_VARIANCE,
            vec![sline(ITEM_SERIAL_A, 1, 10_000, "B1", &["SN-001"])],
            10_000,
        )?,
    )?;
    assert_eq!(project(&mut proj, &tn)?, 4);
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_A, "SN-001")?,
        Some((
            id_n(0x71, LOC_B),
            "B1".to_owned(),
            "IN_STOCK".to_owned(),
            false
        ))
    );
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_A, "SN-002")?,
        Some((
            id_n(0x71, LOC_A),
            "B1".to_owned(),
            "IN_STOCK".to_owned(),
            false
        ))
    );
    Ok(())
}

#[test]
#[ignore]
fn e3_missing_serials_when_required_flags_stock_balance_needs_review_opsi_a() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(2)?;
    append_event(
        &mut su,
        &mut tn,
        1,
        100,
        &catalog_ev(2, ITEM_SERIAL_A, true)?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        2,
        200,
        &stock_in_ev(
            2,
            2,
            LOC_A,
            vec![sline(ITEM_SERIAL_A, 1, 10_000, "B1", &[])],
            10_000,
        )?,
    )?;
    assert_eq!(project(&mut proj, &tn)?, 1);
    assert!(get_balance_review(&mut su, &tn, LOC_A, ITEM_SERIAL_A)?);
    Ok(())
}

#[test]
#[ignore]
fn e3_duplicate_inbound_across_events_and_lines_flags_needs_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(3)?;
    append_event(
        &mut su,
        &mut tn,
        1,
        100,
        &catalog_ev(3, ITEM_SERIAL_A, true)?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        2,
        200,
        &stock_in_ev(
            3,
            2,
            LOC_A,
            vec![sline(ITEM_SERIAL_A, 1, 10_000, "B1", &["SN-DUP"])],
            10_000,
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        3,
        300,
        &stock_bonus_ev(
            3,
            3,
            LOC_B,
            vec![sline(ITEM_SERIAL_A, 1, 0, "B2", &["SN-DUP"])],
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        4,
        400,
        &stock_bonus_ev(
            3,
            4,
            LOC_A,
            vec![
                sline(ITEM_SERIAL_A, 1, 0, "B1", &["SN-SAME-DOC"]),
                sline(ITEM_SERIAL_A, 1, 0, "B2", &["SN-SAME-DOC"]),
            ],
        )?,
    )?;
    assert_eq!(project(&mut proj, &tn)?, 3);
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_A, "SN-DUP")?,
        Some((
            id_n(0x71, LOC_B),
            "B2".to_owned(),
            "IN_STOCK".to_owned(),
            true
        ))
    );
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_A, "SN-SAME-DOC")?,
        Some((
            id_n(0x71, LOC_A),
            "B2".to_owned(),
            "IN_STOCK".to_owned(),
            true
        ))
    );
    Ok(())
}

#[test]
#[ignore]
fn e3_outbound_unknown_wrong_branch_and_double_out_flag_needs_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(4)?;
    append_event(
        &mut su,
        &mut tn,
        1,
        100,
        &catalog_ev(4, ITEM_SERIAL_A, true)?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        2,
        200,
        &stock_adj_ev(
            4,
            2,
            LOC_A,
            MovementDirection::Out,
            REASON_DAMAGED_EXPIRED,
            vec![sline(ITEM_SERIAL_A, 1, 10_000, "", &["SN-GHOST"])],
            10_000,
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        3,
        300,
        &stock_in_ev(
            4,
            3,
            LOC_A,
            vec![sline(ITEM_SERIAL_A, 1, 10_000, "B1", &["SN-BR"])],
            10_000,
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        4,
        400,
        &stock_adj_ev(
            4,
            4,
            LOC_B,
            MovementDirection::Out,
            REASON_DAMAGED_EXPIRED,
            vec![sline(ITEM_SERIAL_A, 1, 10_000, "", &["SN-BR"])],
            10_000,
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        5,
        500,
        &stock_adj_ev(
            4,
            5,
            LOC_B,
            MovementDirection::Out,
            REASON_DAMAGED_EXPIRED,
            vec![sline(ITEM_SERIAL_A, 1, 10_000, "", &["SN-BR"])],
            10_000,
        )?,
    )?;
    assert_eq!(project(&mut proj, &tn)?, 4);
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_A, "SN-GHOST")?,
        Some((id_n(0x71, LOC_A), String::new(), "OUT".to_owned(), true))
    );
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_A, "SN-BR")?,
        Some((id_n(0x71, LOC_B), "B1".to_owned(), "OUT".to_owned(), true))
    );
    Ok(())
}

#[test]
#[ignore]
fn e3_transfer_anomalies_unknown_wrong_source_or_already_out_flag_needs_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(5)?;
    append_event(
        &mut su,
        &mut tn,
        1,
        100,
        &catalog_ev(5, ITEM_SERIAL_A, true)?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        2,
        200,
        &transfer_ev(5, 2, (LOC_A, LOC_B), ITEM_SERIAL_A, 1, "", &["SN-TR-GHOST"])?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        3,
        300,
        &stock_in_ev(
            5,
            3,
            LOC_A,
            vec![sline(
                ITEM_SERIAL_A,
                2,
                10_000,
                "B1",
                &["SN-TR-WRONG", "SN-TR-OUT"],
            )],
            20_000,
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        4,
        400,
        &transfer_ev(
            5,
            4,
            (LOC_B, LOC_C),
            ITEM_SERIAL_A,
            1,
            "B1",
            &["SN-TR-WRONG"],
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        5,
        500,
        &stock_adj_ev(
            5,
            5,
            LOC_A,
            MovementDirection::Out,
            REASON_DAMAGED_EXPIRED,
            vec![sline(ITEM_SERIAL_A, 1, 10_000, "B1", &["SN-TR-OUT"])],
            10_000,
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        6,
        600,
        &transfer_ev(5, 6, (LOC_A, LOC_B), ITEM_SERIAL_A, 1, "B1", &["SN-TR-OUT"])?,
    )?;
    assert_eq!(project(&mut proj, &tn)?, 5);
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_A, "SN-TR-GHOST")?,
        Some((
            id_n(0x71, LOC_B),
            String::new(),
            "IN_STOCK".to_owned(),
            true
        ))
    );
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_A, "SN-TR-WRONG")?,
        Some((
            id_n(0x71, LOC_C),
            "B1".to_owned(),
            "IN_STOCK".to_owned(),
            true
        ))
    );
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_A, "SN-TR-OUT")?,
        Some((
            id_n(0x71, LOC_B),
            "B1".to_owned(),
            "IN_STOCK".to_owned(),
            true
        ))
    );
    Ok(())
}

#[test]
#[ignore]
fn e3_catalog_missing_non_serial_mismatch_and_shared_serial_across_items() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(6)?;
    append_event(
        &mut su,
        &mut tn,
        1,
        100,
        &catalog_ev(6, ITEM_NON_SERIAL, false)?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        2,
        200,
        &catalog_ev(6, ITEM_SERIAL_A, true)?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        3,
        300,
        &catalog_ev(6, ITEM_SERIAL_B, true)?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        4,
        400,
        &stock_bonus_ev(
            6,
            4,
            LOC_A,
            vec![sline(ITEM_NO_CAT, 1, 0, "", &["SN-NO-CAT"])],
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        5,
        500,
        &stock_bonus_ev(
            6,
            5,
            LOC_A,
            vec![sline(ITEM_NON_SERIAL, 1, 0, "", &["SN-NON-SER"])],
        )?,
    )?;
    append_event(
        &mut su,
        &mut tn,
        6,
        600,
        &stock_in_ev(
            6,
            6,
            LOC_A,
            vec![
                sline(ITEM_SERIAL_A, 1, 10_000, "B1", &["SN-SHARED"]),
                sline(ITEM_SERIAL_B, 1, 10_000, "B1", &["SN-SHARED"]),
            ],
            20_000,
        )?,
    )?;
    assert_eq!(project(&mut proj, &tn)?, 3);
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_NO_CAT, "SN-NO-CAT")?,
        Some((
            id_n(0x71, LOC_A),
            String::new(),
            "IN_STOCK".to_owned(),
            true
        ))
    );
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_NON_SERIAL, "SN-NON-SER")?,
        Some((
            id_n(0x71, LOC_A),
            String::new(),
            "IN_STOCK".to_owned(),
            true
        ))
    );
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_A, "SN-SHARED")?,
        Some((
            id_n(0x71, LOC_A),
            "B1".to_owned(),
            "IN_STOCK".to_owned(),
            false
        ))
    );
    assert_eq!(
        get_serial(&mut su, &tn, ITEM_SERIAL_B, "SN-SHARED")?,
        Some((
            id_n(0x71, LOC_A),
            "B1".to_owned(),
            "IN_STOCK".to_owned(),
            false
        ))
    );
    Ok(())
}
