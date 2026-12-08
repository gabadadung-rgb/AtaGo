//! End-to-end PostgreSQL tests for the V4 epoch checkpoint (Fase 12B-1B slice E4;
//! `SPEC-12B1B-008`). Executed via `scripts/test_db_projector.sh`.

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
use atago_core::checkpoint_12b1b::{
    V4_TABLE_ITEM_BOMS, V4_TABLE_ITEM_BOM_COMPONENTS, V4_TABLE_SERIAL_NUMBERS,
};
use atago_core::constants::QUARANTINE_TTL_MICROS;
use atago_core::ids::{ActorId, LocationId};
use atago_core::item_bom_upsert::{encode_item_bom_upsert, BomComponent, ItemBomUpsertSpec};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::journaled_movement::JournaledMovement;
use atago_core::location_upsert::TaxMode;
use atago_core::stock_in::encode_stock_in;
use atago_core::stock_journal_match::{ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY};
use atago_core::stock_movement_common::{MovementDirection, StockLineSpec, StockMovementSpec};
use atago_projector::checkpoint_v4::SealedEpochCheckpointV4;
use atago_projector::checkpoint_v4_seal::{
    load_latest_epoch_checkpoint_v4, seal_projection_epoch_checkpoint_v4,
};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{
    load_latest_epoch_checkpoint_v3, run_projection_batch, seal_projection_epoch_checkpoint_v2,
    seal_projection_epoch_checkpoint_v3, DEFAULT_PROJECTION_BATCH_SIZE,
};
use postgres::{Client, Config, NoTls, Transaction};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];

const UNIT: u64 = 10_000;
const BASE_US: i64 = 1_797_000_000_000_000;
const DAY_US: i64 = 86_400_000_000;
const NIL_ID: Bytes16 = [0u8; 16];
/// Identifier tags reserved for this file (prefix bytes `0x9a, 0x44` are unique to it).
const TENANT_TAG: u8 = 0x3c;
const DEVICE_TAG: u8 = 0xdc;
const ACTOR_TAG: u8 = 0xac;
const SESSION_TAG: u8 = 0x5c;
const ITEM_TAG: u8 = 0x11;
const LOC_A: u8 = 1;
const ITEM_SERIAL: u8 = 10;
const ITEM_PLAIN: u8 = 13;
const BOM_PARENT: u8 = 20;
const BOM_COMP_A: u8 = 21;
const BOM_COMP_B: u8 = 22;

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x44, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn eid(no: u8, ev: u8, k: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x44, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, no, ev, 0x99, k,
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

fn insert_tenant_rows(su: &mut Client, ids: [&[u8]; 4], name: &str) -> TestResult {
    let [tb, db, ab, sb] = ids;
    let pub32 = vec![0x11u8; 32];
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
    Ok(())
}

fn seed_tenant(su: &mut Client, no: u8) -> Result<Tenant, Box<dyn std::error::Error>> {
    let tenant = id_n(TENANT_TAG, no);
    let device = id_n(DEVICE_TAG, no);
    let actor = id_n(ACTOR_TAG, no);
    let session = id_n(SESSION_TAG, no);
    let ids = [
        tenant.as_slice(),
        device.as_slice(),
        actor.as_slice(),
        session.as_slice(),
    ];
    insert_tenant_rows(su, ids, &format!("Warung Segel V4 {no}"))?;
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

fn insert_entries(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event: &[u8],
    rows: &[JournalRow],
) -> TestResult {
    for (idx, row) in rows.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        let entry: &[u8] = &row.entry_id;
        let side = match row.side {
            JournalSide::Debit => "DEBIT",
            JournalSide::Credit => "CREDIT",
        };
        tx.execute(
            "INSERT INTO atago.ledger_entries (
                tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor
            ) VALUES (
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7
            )",
            &[
                &tenant,
                &event,
                &entry,
                &line_no,
                &row.account_code,
                &side,
                &row.amount_minor,
            ],
        )?;
    }
    Ok(())
}

fn append_event(su: &mut Client, tn: &mut Tenant, ev: u8, at: i64, p: &Prepared) -> TestResult {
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
    insert_entries(&mut tx, tb, eb, &p.rows)?;
    tx.commit()?;
    Ok(())
}

fn project(proj: &mut Client, tn: &Tenant) -> TestResult {
    run_projection_batch(proj, &tn.session, &tn.id, DEFAULT_PROJECTION_BATCH_SIZE)?;
    Ok(())
}

fn catalog_ev(
    no: u8,
    item: u8,
    require_serial: bool,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let spec = CatalogUomUpsertSpec {
        actor_id: ActorId::from_bytes(id_n(ACTOR_TAG, no)),
        item_id: id_n(ITEM_TAG, item),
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

fn row(no: u8, ev: u8, k: u8, code: &str, side: JournalSide, amount: i64) -> JournalRow {
    JournalRow {
        entry_id: eid(no, ev, k),
        account_code: code.to_owned(),
        side,
        amount_minor: amount,
    }
}

fn serial_line(item: u8, units: u64, serials: &[&str]) -> StockLineSpec {
    StockLineSpec {
        item_id: id_n(ITEM_TAG, item),
        base_qty_scaled: units * UNIT,
        unit_cost_minor: 10_000,
        line_cost_minor: units * 10_000,
        batch_code: "B1".to_owned(),
        expiry_date_utc: String::new(),
        serial_numbers: serials.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn stock_in_ev(
    no: u8,
    ev: u8,
    line: StockLineSpec,
    total: i64,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let entries = vec![
        row(no, ev, 1, ACCOUNT_INVENTORY, JournalSide::Debit, total),
        row(no, ev, 2, ACCOUNT_CASH_VAULT, JournalSide::Credit, total),
    ];
    let movement = StockMovementSpec {
        actor_id: ActorId::from_bytes(id_n(ACTOR_TAG, no)),
        movement_id: id_n(0x61, ev),
        location_id: LocationId::from_bytes(id_n(0x71, LOC_A)),
        direction: MovementDirection::In,
        adjustment_reason: String::new(),
        supplier_id: None,
        supplier_ref: String::new(),
        freight_minor: 0,
        lines: vec![line],
    };
    let doc = JournaledMovement {
        movement,
        entries: entries.clone(),
        step_up: None,
    };
    Ok(Prepared {
        payload: encode_stock_in(&doc)?,
        policy: "REQUIRED",
        rows: entries,
    })
}

fn bom_ev(no: u8) -> Result<Prepared, Box<dyn std::error::Error>> {
    let component = |item: u8| BomComponent {
        component_item_id: id_n(ITEM_TAG, item),
        component_base_qty_scaled: UNIT,
    };
    let spec = ItemBomUpsertSpec {
        actor_id: ActorId::from_bytes(id_n(ACTOR_TAG, no)),
        parent_item_id: id_n(ITEM_TAG, BOM_PARENT),
        components: vec![component(BOM_COMP_A), component(BOM_COMP_B)],
    };
    Ok(Prepared {
        payload: encode_item_bom_upsert(&spec)
            .map_err(|_| "pembuat payload item_bom_upsert menolak data uji")?,
        policy: "FORBIDDEN",
        rows: vec![],
    })
}

/// One serial-tracked item with two serials in stock, plus one two-component recipe.
fn seed_world(su: &mut Client, tn: &mut Tenant, proj: &mut Client) -> TestResult {
    let no = tn.tag;
    append_event(su, tn, 1, 100, &catalog_ev(no, ITEM_SERIAL, true)?)?;
    let line = serial_line(ITEM_SERIAL, 2, &["SN-001", "SN-002"]);
    append_event(su, tn, 2, 200, &stock_in_ev(no, 2, line, 20_000)?)?;
    append_event(su, tn, 3, 300, &bom_ev(no)?)?;
    project(proj, tn)
}

fn seal_at(step: i64) -> i64 {
    BASE_US + QUARANTINE_TTL_MICROS + 10_000_000 + step * DAY_US
}

fn seal_v4(
    proj: &mut Client,
    tn: &Tenant,
    step: i64,
) -> Result<SealedEpochCheckpointV4, Box<dyn std::error::Error>> {
    Ok(
        seal_projection_epoch_checkpoint_v4(proj, &tn.session, &tn.id, seal_at(step), DAY_US)?
            .ok_or("checkpoint V4 seharusnya tersegel")?,
    )
}

fn load_v4(
    proj: &mut Client,
    tn: &Tenant,
) -> Result<Option<SealedEpochCheckpointV4>, ProjectorError> {
    load_latest_epoch_checkpoint_v4(proj, &tn.session, &tn.id)
}

fn pair_key(a: Bytes16, b: Bytes16) -> Vec<u8> {
    let mut key = a.to_vec();
    key.extend_from_slice(&b);
    key
}

fn serial_key(item: Bytes16, serial: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut key = item.to_vec();
    key.extend_from_slice(&u32::try_from(serial.len())?.to_be_bytes());
    key.extend_from_slice(serial.as_bytes());
    Ok(key)
}

fn keys_of(cp: &SealedEpochCheckpointV4, table: &str) -> Vec<Vec<u8>> {
    let rows = cp.rows.iter().filter(|r| r.table_name == table);
    rows.map(|r| r.key.clone()).collect()
}

fn assert_v4_keys(cp: &SealedEpochCheckpointV4) -> TestResult {
    let parent = id_n(ITEM_TAG, BOM_PARENT);
    let item = id_n(ITEM_TAG, ITEM_SERIAL);
    assert_eq!(keys_of(cp, V4_TABLE_ITEM_BOMS), vec![parent.to_vec()]);
    assert_eq!(
        keys_of(cp, V4_TABLE_ITEM_BOM_COMPONENTS),
        vec![
            pair_key(parent, id_n(ITEM_TAG, BOM_COMP_A)),
            pair_key(parent, id_n(ITEM_TAG, BOM_COMP_B))
        ]
    );
    assert_eq!(
        keys_of(cp, V4_TABLE_SERIAL_NUMBERS),
        vec![serial_key(item, "SN-001")?, serial_key(item, "SN-002")?]
    );
    Ok(())
}

fn assert_header_hash(
    su: &mut Client,
    tn: &Tenant,
    epoch: i64,
    cp: &SealedEpochCheckpointV4,
) -> TestResult {
    let tb: &[u8] = &tn.id;
    let got: Option<Vec<u8>> = su
        .query_one(
            "SELECT snapshot_hash_v4 FROM atago.projection_epoch_checkpoints \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND epoch_seq = $2",
            &[&tb, &epoch],
        )?
        .get(0);
    assert_eq!(
        got.as_deref(),
        Some(cp.snapshot_hash_v4.as_bytes().as_slice())
    );
    Ok(())
}

fn is_integrity_error<T>(result: &Result<T, ProjectorError>) -> bool {
    matches!(
        result,
        Err(ProjectorError::CheckpointIntegrityViolation { .. })
    )
}

#[test]
#[ignore]
fn e4_v4_seal_and_load_roundtrip_binds_recipe_and_serial_rows() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(1)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let cp = seal_v4(&mut proj, &tn, 0)?;
    assert_eq!(cp.v3.v2.base.epoch_seq, 1);
    assert_eq!(cp.rows.len(), 5);
    assert_v4_keys(&cp)?;
    assert_eq!(load_v4(&mut proj, &tn)?, Some(cp.clone()));
    let v3 = load_latest_epoch_checkpoint_v3(&mut proj, &tn.session, &tn.id)?;
    assert_eq!(v3, Some(cp.v3.clone()));
    assert_header_hash(&mut su, &tn, 1, &cp)
}

#[test]
#[ignore]
fn e4_v4_rows_ignore_the_wall_clock_updated_at_of_serials() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(2)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let first = seal_v4(&mut proj, &tn, 0)?;
    let tb: &[u8] = &tn.id;
    su.execute(
        "UPDATE atago.serial_numbers SET updated_at = updated_at + interval '1 day' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;
    let second = seal_v4(&mut proj, &tn, 1)?;
    assert_eq!(second.v3.v2.base.epoch_seq, 2);
    assert_eq!(first.rows, second.rows);
    Ok(())
}

#[test]
#[ignore]
fn e4_historical_v3_only_checkpoint_reads_as_none_for_v4() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(3)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let v3 =
        seal_projection_epoch_checkpoint_v3(&mut proj, &tn.session, &tn.id, seal_at(0), DAY_US)?
            .ok_or("checkpoint V3 seharusnya tersegel")?;
    assert_eq!(load_v4(&mut proj, &tn)?, None);
    let loaded = load_latest_epoch_checkpoint_v3(&mut proj, &tn.session, &tn.id)?;
    assert_eq!(loaded, Some(v3));
    Ok(())
}

#[test]
#[ignore]
fn e4_older_sealers_are_rejected_once_a_v4_checkpoint_exists() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(4)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    let first = seal_v4(&mut proj, &tn, 0)?;
    let later = seal_at(1);
    let v3_try = seal_projection_epoch_checkpoint_v3(&mut proj, &tn.session, &tn.id, later, DAY_US);
    assert!(
        is_integrity_error(&v3_try),
        "seal V3 harus ditolak setelah V4"
    );
    let v2_try = seal_projection_epoch_checkpoint_v2(&mut proj, &tn.session, &tn.id, later, DAY_US);
    assert!(
        is_integrity_error(&v2_try),
        "seal V2 harus ditolak setelah V4"
    );
    let next = seal_v4(&mut proj, &tn, 1)?;
    assert_eq!(next.v3.v2.base.epoch_seq, first.v3.v2.base.epoch_seq + 1);
    Ok(())
}

#[test]
#[ignore]
fn e4_empty_state_seals_and_other_tenants_rows_never_leak() -> TestResult {
    let (mut su, mut tn1, mut proj) = setup(5)?;
    seed_world(&mut su, &mut tn1, &mut proj)?;
    let mut tn2 = seed_tenant(&mut su, 6)?;
    let no = tn2.tag;
    append_event(
        &mut su,
        &mut tn2,
        1,
        100,
        &catalog_ev(no, ITEM_PLAIN, false)?,
    )?;
    project(&mut proj, &tn2)?;
    let cp1 = seal_v4(&mut proj, &tn1, 0)?;
    let cp2 = seal_v4(&mut proj, &tn2, 0)?;
    assert_eq!(cp1.rows.len(), 5);
    assert!(cp2.rows.is_empty());
    assert_eq!(load_v4(&mut proj, &tn2)?, Some(cp2));
    assert_eq!(load_v4(&mut proj, &tn1)?, Some(cp1));
    Ok(())
}

#[test]
#[ignore]
fn e4_v4_row_table_is_append_only() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(7)?;
    seed_world(&mut su, &mut tn, &mut proj)?;
    seal_v4(&mut proj, &tn, 0)?;
    let update = su.execute(
        "UPDATE atago.projection_epoch_checkpoint_v4_rows SET canonical_row = '\\x01'::bytea",
        &[],
    );
    assert!(update.is_err(), "UPDATE pada tabel V4 harus ditolak");
    let delete = su.execute("DELETE FROM atago.projection_epoch_checkpoint_v4_rows", &[]);
    assert!(delete.is_err(), "DELETE pada tabel V4 harus ditolak");
    Ok(())
}
