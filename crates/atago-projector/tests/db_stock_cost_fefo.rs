//! End-to-end PostgreSQL tests for HPP MAC costing, proportional freight allocation,
//! and automatic FEFO deductions (Fase 12B-1A slice D3).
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

use atago_core::consignment_stock_in::encode_consignment_stock_in_payload;
use atago_core::constants::QUARANTINE_TTL_MICROS;
use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::ids::{ActorId, LocationId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::journaled_movement::JournaledMovement;
use atago_core::purchase_return::encode_purchase_return;
use atago_core::stock_adjustment::{encode_stock_adjustment, REASON_DAMAGED_EXPIRED};
use atago_core::stock_in::encode_stock_in;
use atago_core::stock_in_bonus::encode_stock_in_bonus_payload;
use atago_core::stock_journal_match::{
    ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY, ACCOUNT_INVENTORY_ADJUSTMENT,
};
use atago_core::stock_movement_common::{MovementDirection, StockLineSpec, StockMovementSpec};
use atago_core::stock_transfer::{encode_stock_transfer, StockTransferLine, StockTransferSpec};
use atago_projector::checkpoint::verify_checkpoint_v3_snapshot;
use atago_projector::worker::{
    load_latest_epoch_checkpoint_v3, run_projection_batch, seal_projection_epoch_checkpoint_v2,
    seal_projection_epoch_checkpoint_v3, DEFAULT_PROJECTION_BATCH_SIZE,
};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];
type MacSnapshot = (String, i64, i64, bool);

const LOW: Bytes16 = [0x11; 16];
const UNIT: u64 = 10_000;
const BASE_US: i64 = 1_794_000_000_000_000;
const DAY_US: i64 = 86_400_000_000;
const NO_EXPIRY: &str = "infinity";
const EXPIRY_PAST: &str = "2026-01-01";
const EXPIRY_NEAR: &str = "2027-02-15";
const LOC_A: u8 = 1;
const LOC_B: u8 = 2;
const ITEM_A: u8 = 1;
const ITEM_B: u8 = 2;
const ITEM_C: u8 = 3;

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x33, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn eid(no: u8, ev: u8, k: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x33, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, no, ev, 0x99, k,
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
    let tenant = id_n(0x34, no);
    let device = id_n(0xd4, no);
    let actor = id_n(0xa4, no);
    let session = id_n(0x54, no);
    let tb: &[u8] = &tenant;
    let db: &[u8] = &device;
    let ab: &[u8] = &actor;
    let sb: &[u8] = &session;
    let pub32 = vec![0x11u8; 32];
    let name = format!("Warung MAC {no}");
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

fn append_event(su: &mut Client, tn: &mut Tenant, ev: u8, at: i64, p: &Prepared) -> TestResult {
    tn.counter = tn.counter.saturating_add(1);
    let (tag, counter) = (tn.tag, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| if i == 0 { tag } else { counter });
    let prev = tn.last_hash;
    tn.last_hash = next;
    let event = id_n(0x41, ev);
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

fn stock_in_freight(
    no: u8,
    ev: u8,
    loc: u8,
    freight_minor: u64,
    lines: Vec<StockLineSpec>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let total_lines: u64 = lines.iter().map(|l| l.line_cost_minor).sum();
    let total = i64::try_from(total_lines + freight_minor)?;
    let mv = StockMovementSpec {
        actor_id: ActorId::from_bytes(LOW),
        movement_id: id_n(0x60, ev),
        location_id: LocationId::from_bytes(id_n(0x70, loc)),
        direction: MovementDirection::In,
        adjustment_reason: String::new(),
        supplier_id: Some(id_n(0x80, 1)),
        supplier_ref: "SUP-MAC".to_owned(),
        freight_minor,
        lines,
    };
    let doc = JournaledMovement {
        entries: journal_rows(no, ev, JournalSide::Debit, ACCOUNT_CASH_VAULT, total),
        movement: mv,
        step_up: None,
    };
    let payload = encode_stock_in(&doc).map_err(|_| "SETUP: encode_stock_in gagal")?;
    Ok(Prepared {
        payload,
        policy: "REQUIRED",
        rows: doc.entries,
    })
}

fn bonus(loc: u8, lines: Vec<StockLineSpec>) -> Result<Prepared, Box<dyn std::error::Error>> {
    let mv = StockMovementSpec {
        actor_id: ActorId::from_bytes(LOW),
        movement_id: id_n(0x62, 1),
        location_id: LocationId::from_bytes(id_n(0x70, loc)),
        direction: MovementDirection::In,
        adjustment_reason: String::new(),
        supplier_id: None,
        supplier_ref: String::new(),
        freight_minor: 0,
        lines,
    };
    let payload =
        encode_stock_in_bonus_payload(&mv).map_err(|_| "SETUP: encode_stock_in_bonus gagal")?;
    Ok(Prepared {
        payload,
        policy: "FORBIDDEN",
        rows: Vec::new(),
    })
}

fn consignment(loc: u8, lines: Vec<StockLineSpec>) -> Result<Prepared, Box<dyn std::error::Error>> {
    let mv = StockMovementSpec {
        actor_id: ActorId::from_bytes(LOW),
        movement_id: id_n(0x63, 1),
        location_id: LocationId::from_bytes(id_n(0x70, loc)),
        direction: MovementDirection::In,
        adjustment_reason: String::new(),
        supplier_id: None,
        supplier_ref: String::new(),
        freight_minor: 0,
        lines,
    };
    let payload = encode_consignment_stock_in_payload(&mv)
        .map_err(|_| "SETUP: encode_consignment_stock_in gagal")?;
    Ok(Prepared {
        payload,
        policy: "FORBIDDEN",
        rows: Vec::new(),
    })
}

fn adjustment_out(
    no: u8,
    ev: u8,
    loc: u8,
    lines: Vec<StockLineSpec>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let total = i64::try_from(lines.iter().map(|l| l.line_cost_minor).sum::<u64>())?;
    let mv = StockMovementSpec {
        actor_id: ActorId::from_bytes(LOW),
        movement_id: id_n(0x64, ev),
        location_id: LocationId::from_bytes(id_n(0x70, loc)),
        direction: MovementDirection::Out,
        adjustment_reason: REASON_DAMAGED_EXPIRED.to_owned(),
        supplier_id: None,
        supplier_ref: String::new(),
        freight_minor: 0,
        lines,
    };
    let doc = JournaledMovement {
        entries: journal_rows(
            no,
            ev,
            JournalSide::Credit,
            ACCOUNT_INVENTORY_ADJUSTMENT,
            total,
        ),
        movement: mv,
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::StockAdjustment,
            threshold_value: 0,
            observed_value: 1,
        }),
    };
    let payload =
        encode_stock_adjustment(&doc).map_err(|_| "SETUP: encode_stock_adjustment gagal")?;
    Ok(Prepared {
        payload,
        policy: "REQUIRED",
        rows: doc.entries,
    })
}

fn purchase_return_out(
    no: u8,
    ev: u8,
    loc: u8,
    lines: Vec<StockLineSpec>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let total = i64::try_from(lines.iter().map(|l| l.line_cost_minor).sum::<u64>())?;
    let mv = StockMovementSpec {
        actor_id: ActorId::from_bytes(LOW),
        movement_id: id_n(0x65, ev),
        location_id: LocationId::from_bytes(id_n(0x70, loc)),
        direction: MovementDirection::Out,
        adjustment_reason: String::new(),
        supplier_id: Some(id_n(0x80, 1)),
        supplier_ref: "RET-1".to_owned(),
        freight_minor: 0,
        lines,
    };
    let doc = JournaledMovement {
        entries: journal_rows(no, ev, JournalSide::Credit, ACCOUNT_CASH_VAULT, total),
        movement: mv,
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::PurchaseReturn,
            threshold_value: 0,
            observed_value: 1,
        }),
    };
    let payload =
        encode_purchase_return(&doc).map_err(|_| "SETUP: encode_purchase_return gagal")?;
    Ok(Prepared {
        payload,
        policy: "REQUIRED",
        rows: doc.entries,
    })
}

fn transfer(
    from: u8,
    to: u8,
    lines: Vec<StockTransferLine>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let spec = StockTransferSpec {
        actor_id: ActorId::from_bytes(LOW),
        transfer_id: id_n(0x66, 1),
        from_location_id: LocationId::from_bytes(id_n(0x70, from)),
        to_location_id: LocationId::from_bytes(id_n(0x70, to)),
        lines,
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::StockTransfer,
            threshold_value: 0,
            observed_value: 1,
        },
    };
    let payload = encode_stock_transfer(&spec).map_err(|_| "SETUP: encode_stock_transfer gagal")?;
    Ok(Prepared {
        payload,
        policy: "FORBIDDEN",
        rows: Vec::new(),
    })
}

fn read_mac(
    su: &mut Client,
    tn: &Tenant,
    loc: u8,
    item: u8,
) -> Result<Option<MacSnapshot>, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let lb = id_n(0x70, loc);
    let ib = id_n(0x50, item);
    let (lb, ib): (&[u8], &[u8]) = (&lb, &ib);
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

fn read_bal_qty(
    su: &mut Client,
    tn: &Tenant,
    loc: u8,
    item: u8,
    batch: &str,
    expiry: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let lb = id_n(0x70, loc);
    let ib = id_n(0x50, item);
    let (lb, ib): (&[u8], &[u8]) = (&lb, &ib);
    let row = su.query_opt(
        "SELECT qty::text FROM atago.stock_balances
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND location_id = encode($2::bytea, 'hex')::uuid
           AND item_id = encode($3::bytea, 'hex')::uuid
           AND batch_code = $4 AND expiry_date = $5::text::date",
        &[&tb, &lb, &ib, &batch, &expiry],
    )?;
    Ok(row.map(|r| r.get(0)).unwrap_or_default())
}

// ---------------------------------------------------------------- tests

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn freight_allocation_and_mac_bonus_consignment_work_end_to_end() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(71)?;
    let no = tn.tag;
    // Freight 100 split across 10_000, 30_000, 20_000 -> +16, +51 (largest line), +33.
    let ev1 = stock_in_freight(
        no,
        1,
        LOC_A,
        100,
        vec![
            line(ITEM_A, 10, 1_000, "B1", EXPIRY_NEAR), // 10_000 + 16 = 10_016 -> avg 1_002
            line(ITEM_B, 10, 3_000, "B1", EXPIRY_NEAR), // 30_000 + 51 = 30_051 -> avg 3_005
            line(ITEM_C, 10, 2_000, "B1", EXPIRY_NEAR), // 20_000 + 33 = 20_033 -> avg 2_003
        ],
    )?;
    append_event(&mut su, &mut tn, 1, 100, &ev1)?;
    project(&mut proj, &tn)?;

    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_A)?,
        Some(("10.0000".to_owned(), 10_016, 1_002, false))
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_B)?,
        Some(("10.0000".to_owned(), 30_051, 3_005, false))
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_C)?,
        Some(("10.0000".to_owned(), 20_033, 2_003, false))
    );

    // Bonus 10 units on ITEM_A dilutes avg cost: 10_016 / 20 = 500.8 -> 501.
    let ev2 = bonus(LOC_A, vec![line(ITEM_A, 10, 0, "B1", EXPIRY_NEAR)])?;
    append_event(&mut su, &mut tn, 2, 200, &ev2)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_A)?,
        Some(("20.0000".to_owned(), 10_016, 501, false))
    );

    // Consignment 5 units on ITEM_A increases physical balance to 25.0000 but MUST NOT touch MAC.
    let ev3 = consignment(LOC_A, vec![line(ITEM_A, 5, 0, "", "")])?;
    append_event(&mut su, &mut tn, 3, 300, &ev3)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        read_bal_qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?,
        "5.0000"
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_A)?,
        Some(("20.0000".to_owned(), 10_016, 501, false))
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn fefo_deducts_expired_and_earliest_batches_first_and_transfers_mac_across_branches() -> TestResult
{
    let (mut su, mut tn, mut proj) = setup(72)?;
    let no = tn.tag;
    // Seed 3 batches at LOC_A: already-expired 2 units, near-expiry 3 units, no-expiry 5 units.
    let ev1 = stock_in_freight(
        no,
        1,
        LOC_A,
        0,
        vec![
            line(ITEM_A, 5, 2_000, "", ""),
            line(ITEM_A, 3, 2_000, "B-NEAR", EXPIRY_NEAR),
            line(ITEM_A, 2, 2_000, "B-PAST", EXPIRY_PAST),
        ],
    )?;
    append_event(&mut su, &mut tn, 1, 100, &ev1)?;
    project(&mut proj, &tn)?;

    // Transfer 4 units with empty batch_code -> FEFO takes 2 from B-PAST + 2 from B-NEAR.
    let ev2 = transfer(LOC_A, LOC_B, vec![tline(ITEM_A, 4, "")])?;
    append_event(&mut su, &mut tn, 2, 200, &ev2)?;
    project(&mut proj, &tn)?;

    assert_eq!(
        read_bal_qty(&mut su, &tn, LOC_A, ITEM_A, "B-PAST", EXPIRY_PAST)?,
        "0.0000"
    );
    assert_eq!(
        read_bal_qty(&mut su, &tn, LOC_A, ITEM_A, "B-NEAR", EXPIRY_NEAR)?,
        "1.0000"
    );
    assert_eq!(
        read_bal_qty(&mut su, &tn, LOC_B, ITEM_A, "B-PAST", EXPIRY_PAST)?,
        "2.0000"
    );
    assert_eq!(
        read_bal_qty(&mut su, &tn, LOC_B, ITEM_A, "B-NEAR", EXPIRY_NEAR)?,
        "2.0000"
    );

    // MAC at LOC_A: 6 units left @ 2_000 = 12_000; LOC_B received 4 units @ 2_000 = 8_000.
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_A)?,
        Some(("6.0000".to_owned(), 12_000, 2_000, false))
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_B, ITEM_A)?,
        Some(("4.0000".to_owned(), 8_000, 2_000, false))
    );

    // Purchase return 2 units at LOC_A without batch_code -> takes remaining 1 B-NEAR + 1 infinity.
    let ev3 = purchase_return_out(no, 3, LOC_A, vec![line(ITEM_A, 2, 2_000, "", "")])?;
    append_event(&mut su, &mut tn, 3, 300, &ev3)?;
    project(&mut proj, &tn)?;

    assert_eq!(
        read_bal_qty(&mut su, &tn, LOC_A, ITEM_A, "B-NEAR", EXPIRY_NEAR)?,
        "0.0000"
    );
    assert_eq!(
        read_bal_qty(&mut su, &tn, LOC_A, ITEM_A, "", NO_EXPIRY)?,
        "4.0000"
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_A)?,
        Some(("4.0000".to_owned(), 8_000, 2_000, false))
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn out_of_order_transfer_and_dust_zeroing_set_needs_review_and_recover_cleanly() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(73)?;
    let no = tn.tag;

    // 1. Out-of-order transfer arrives before LOC_A has stock.
    let ev1 = transfer(LOC_A, LOC_B, vec![tline(ITEM_A, 3, "")])?;
    append_event(&mut su, &mut tn, 1, 100, &ev1)?;
    project(&mut proj, &tn)?;

    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_A)?,
        Some(("-3.0000".to_owned(), 0, 0, true))
    );
    assert_eq!(
        read_mac(&mut su, &tn, LOC_B, ITEM_A)?,
        Some(("3.0000".to_owned(), 0, 0, true))
    );

    // 2. Later stock_in of 6 units @ 3_333 + freight 1 arrives at LOC_A -> recovers to +3 units
    // valued at 3 * 3_333 + 1 = 10_000 (avg = 3_333).
    let ev2 = stock_in_freight(no, 2, LOC_A, 1, vec![line(ITEM_A, 6, 3_333, "", "")])?;
    append_event(&mut su, &mut tn, 2, 200, &ev2)?;
    project(&mut proj, &tn)?;

    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_A)?,
        Some(("3.0000".to_owned(), 9_999, 3_333, true))
    );

    // 3. Write off remaining 3 units @ 3_332 = 9_996 (leaving 3 minor rounding dust)
    // -> owned_qty becomes 0, total_cost_minor clears to 0 (no ghost dust), avg stays 3_333.
    let ev3 = adjustment_out(no, 3, LOC_A, vec![line(ITEM_A, 3, 3_332, "", "")])?;
    append_event(&mut su, &mut tn, 3, 300, &ev3)?;
    project(&mut proj, &tn)?;

    assert_eq!(
        read_mac(&mut su, &tn, LOC_A, ITEM_A)?,
        Some(("0.0000".to_owned(), 0, 3_333, true))
    );

    // 4. Cashier role cannot query stock_cost_balances at all.
    let mut cashier = connect_as("atago_cashier_reader")?;
    let err = cashier
        .query("SELECT * FROM atago.stock_cost_balances", &[])
        .err()
        .ok_or("PERILAKU: kasir tidak boleh membaca stock_cost_balances")?;
    assert_eq!(err.as_db_error().map(|e| e.code().code()), Some("42501"));

    let seal_time = BASE_US + QUARANTINE_TTL_MICROS + 10_000_000;
    let checkpoint_v2 =
        seal_projection_epoch_checkpoint_v2(&mut proj, &tn.session, &tn.id, seal_time, DAY_US)?
            .ok_or("checkpoint V2 seharusnya tersegel")?;
    let checkpoint_v3 = seal_projection_epoch_checkpoint_v3(
        &mut proj,
        &tn.session,
        &tn.id,
        seal_time + DAY_US,
        DAY_US,
    )?
    .ok_or("checkpoint V3 seharusnya tersegel dari checkpoint V2")?;
    assert_eq!(checkpoint_v2.base.epoch_seq, 1);
    assert_eq!(checkpoint_v3.v2.base.epoch_seq, 2);
    assert!(!checkpoint_v3.stock_balances.is_empty());
    assert_eq!(checkpoint_v3.stock_cost_balances.len(), 2);
    assert_eq!(
        load_latest_epoch_checkpoint_v3(&mut proj, &tn.session, &tn.id)?,
        Some(checkpoint_v3.clone())
    );

    let mut tampered = checkpoint_v3;
    let cost_row = tampered
        .stock_cost_balances
        .first_mut()
        .ok_or("checkpoint V3 seharusnya berisi HPP MAC")?;
    cost_row.total_cost_minor += 1;
    assert!(matches!(
        verify_checkpoint_v3_snapshot(&tampered),
        Err(atago_projector::error::ProjectorError::CheckpointIntegrityViolation { .. })
    ));
    Ok(())
}
