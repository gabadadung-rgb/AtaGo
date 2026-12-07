//! End-to-end PostgreSQL tests for the item BOM projection (Fase 12B-1B slice E1-b;
//! SPEC-12B1B-001..003, -010). Executed via `scripts/test_db_projector.sh`.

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
use atago_core::constants::{KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE};
use atago_core::ids::ActorId;
use atago_core::item_bom_upsert::{
    encode_item_bom_upsert, BomComponent, ItemBomUpsertSpec, EVENT_TYPE_ITEM_BOM_UPSERT,
};
use atago_core::pos_m1::POS_M1_SCHEMA_VERSION;
use atago_projector::error::ProjectorError;
use atago_projector::worker::{
    run_projection_batch, ProjectionBatchReport, DEFAULT_PROJECTION_BATCH_SIZE,
};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];

/// Two distinct writers: `HIGH` sorts after `LOW` when compared as raw bytes.
const LOW: Bytes16 = [0x11; 16];
const HIGH: Bytes16 = [0x22; 16];
/// One whole base unit at the contract's four-decimal quantity scale.
const UNIT: u64 = 10_000;
const BASE_US: i64 = 1_793_491_200_000_000;
const TENANT_EQ: &str = "tenant_id = encode($1::bytea, 'hex')::uuid";
/// Identifier tags reserved for this file (other DB test files use 0x33 and 0x34).
const TENANT_TAG: u8 = 0x35;
const DEVICE_TAG: u8 = 0xd5;
const ACTOR_TAG: u8 = 0xa5;
const SESSION_TAG: u8 = 0x55;
const ITEM_TAG: u8 = 0x60;
const EVENT_TAG: u8 = 0x40;

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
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

/// Inserts the tenant, seal key, device, actor and session rows; `ids` is tenant, device, actor, session.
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
    let name = format!("Warung Resep {no}");
    let ids = [
        tenant.as_slice(),
        device.as_slice(),
        actor.as_slice(),
        session.as_slice(),
    ];
    insert_tenant_rows(su, ids, &name)?;
    Ok(Tenant {
        id: tenant,
        session,
        device,
        tag: no,
        counter: 0,
        last_hash: [0u8; 32], // genesis: first ledger event has an all-zero prev hash
    })
}

/// Appends one `FORBIDDEN`, entry-less event to the ledger (as the superuser, like the master tests).
fn append(su: &mut Client, tn: &mut Tenant, ev: u8, at: i64, payload: &[u8]) -> TestResult {
    tn.counter = tn.counter.saturating_add(1);
    let (tag, counter) = (tn.tag, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| if i == 0 { tag } else { counter });
    let prev = tn.last_hash;
    tn.last_hash = next;
    let event = id_n(EVENT_TAG, ev);
    let occurred = BASE_US + at;
    let tb: &[u8] = &tn.id;
    let db: &[u8] = &tn.device;
    let eb: &[u8] = &event;
    let pb: &[u8] = &prev;
    let nb: &[u8] = &next;
    let zero_sig = vec![0u8; 64];
    su.execute(
        "INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, NULL, 'seal-proj-test', $8, 'FORBIDDEN'
        )",
        &[&tb, &eb, &db, &pb, &nb, &occurred, &payload, &zero_sig],
    )?;
    Ok(())
}

fn project(proj: &mut Client, tn: &Tenant) -> Result<ProjectionBatchReport, ProjectorError> {
    run_projection_batch(proj, &tn.session, &tn.id, DEFAULT_PROJECTION_BATCH_SIZE)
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

/// All components of the tenant as `parent>component=qty` (last id byte in hex), sorted by id.
fn bom_state(su: &mut Client, tn: &Tenant) -> Result<String, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let sql = format!(
        "SELECT COALESCE(string_agg(right(parent_item_id::text, 2) || '>' \
         || right(component_item_id::text, 2) || '=' || component_base_qty_scaled::text, ',' \
         ORDER BY parent_item_id, component_item_id), '') \
         FROM atago.item_bom_components WHERE {TENANT_EQ}"
    );
    Ok(su.query_one(sql.as_str(), &[&tb])?.get(0))
}

fn bom(
    actor: Bytes16,
    parent: u8,
    comps: &[(u8, u64)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let spec = ItemBomUpsertSpec {
        actor_id: ActorId::from_bytes(actor),
        parent_item_id: id_n(ITEM_TAG, parent),
        components: comps
            .iter()
            .map(|(item, qty)| BomComponent {
                component_item_id: id_n(ITEM_TAG, *item),
                component_base_qty_scaled: *qty,
            })
            .collect(),
    };
    Ok(encode_item_bom_upsert(&spec)
        .map_err(|_| "pembuat payload item_bom_upsert menolak data uji")?)
}

fn malformed_bom_payload() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_ITEM_BOM_UPSERT)),
        (
            KEY_BODY,
            CborValue::Map(vec![(KEY_ACTOR_ID, CborValue::Bytes(LOW.as_slice()))]),
        ),
    ]))
    .map_err(|_| "gagal menyandi payload rusak")?)
}

/// Fresh tenant `no`, one recipe for parent 1 written by `LOW` at the same instant, projected; returns the state.
fn recipe_state(
    su: &mut Client,
    proj: &mut Client,
    no: u8,
    comps: &[(u8, u64)],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut tn = seed_tenant(su, no)?;
    append(su, &mut tn, 1, 100, &bom(LOW, 1, comps)?)?;
    project(proj, &tn)?;
    bom_state(su, &tn)
}

/// Fresh tenant `no`, two writers send a recipe at the same instant in the given arrival order.
fn two_writers_state(
    su: &mut Client,
    proj: &mut Client,
    no: u8,
    order: [(Bytes16, u64); 2],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut tn = seed_tenant(su, no)?;
    for (ev, (actor, qty)) in (1u8..).zip(order) {
        append(su, &mut tn, ev, 100, &bom(actor, 1, &[(2, qty)])?)?;
    }
    project(proj, &tn)?;
    bom_state(su, &tn)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn bom_first_event_creates_parent_and_components_and_is_idempotent() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 201)?;
    let mut proj = connect_as("atago_projector")?;
    append(
        &mut su,
        &mut tn,
        1,
        100,
        &bom(LOW, 1, &[(2, UNIT), (3, 5 * UNIT)])?,
    )?;

    let rep = project(&mut proj, &tn)?;
    assert_eq!(rep.events_scanned, 1);
    assert_eq!(rep.master_events_projected, 1);
    assert_eq!(rep.events_skipped_or_ignored, 0);
    assert_count(&mut su, &tn, "item_boms", 1)?;
    assert_count(&mut su, &tn, "item_bom_components", 2)?;
    assert_count(&mut su, &tn, "projected_events", 1)?;
    assert_count(&mut su, &tn, "catalog_uoms", 0)?; // items need not exist in the catalog (SPEC-12B1B-010)
    let before = bom_state(&mut su, &tn)?;
    assert_eq!(before, "01>02=10000,01>03=50000");

    let again = project(&mut proj, &tn)?;
    assert_eq!(again.events_scanned, 0);
    assert_eq!(
        bom_state(&mut su, &tn)?,
        before,
        "batch kedua tidak boleh mengubah data"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn bom_newer_event_replaces_the_whole_recipe() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 202)?;
    let mut proj = connect_as("atago_projector")?;
    append(
        &mut su,
        &mut tn,
        1,
        100,
        &bom(LOW, 1, &[(2, UNIT), (3, UNIT)])?,
    )?;
    project(&mut proj, &tn)?;
    assert_eq!(bom_state(&mut su, &tn)?, "01>02=10000,01>03=10000");

    append(
        &mut su,
        &mut tn,
        2,
        200,
        &bom(LOW, 1, &[(3, 2 * UNIT), (4, UNIT)])?,
    )?;
    project(&mut proj, &tn)?;
    assert_eq!(
        bom_state(&mut su, &tn)?,
        "01>03=20000,01>04=10000",
        "bahan lama yang tidak ada di resep baru harus hilang"
    );
    assert_count(&mut su, &tn, "item_boms", 1)?;
    assert_count(&mut su, &tn, "projected_events", 2)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn bom_older_event_arriving_late_changes_nothing() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 203)?;
    let mut proj = connect_as("atago_projector")?;
    append(&mut su, &mut tn, 1, 200, &bom(LOW, 1, &[(3, 2 * UNIT)])?)?;
    append(&mut su, &mut tn, 2, 100, &bom(LOW, 1, &[(2, UNIT)])?)?;

    project(&mut proj, &tn)?;
    assert_eq!(bom_state(&mut su, &tn)?, "01>03=20000");
    assert_count(&mut su, &tn, "item_boms", 1)?;
    assert_count(&mut su, &tn, "projected_events", 2)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn bom_same_instant_winner_does_not_depend_on_arrival_order() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let low_first = two_writers_state(&mut su, &mut proj, 204, [(LOW, UNIT), (HIGH, 2 * UNIT)])?;
    let high_first = two_writers_state(&mut su, &mut proj, 205, [(HIGH, 2 * UNIT), (LOW, UNIT)])?;

    assert_eq!(
        low_first, high_first,
        "urutan kedatangan tidak boleh menentukan pemenang"
    );
    assert!(
        low_first == "01>02=10000" || low_first == "01>02=20000",
        "pemenang harus salah satu dari dua resep, bukan campuran: {low_first}"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn bom_component_order_does_not_change_the_stored_recipe() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;
    let forward = [(2, UNIT), (3, 2 * UNIT), (4, 3 * UNIT)];
    let backward = [(4, 3 * UNIT), (3, 2 * UNIT), (2, UNIT)];

    let a = recipe_state(&mut su, &mut proj, 206, &forward)?;
    let b = recipe_state(&mut su, &mut proj, 207, &backward)?;
    assert_eq!(a, "01>02=10000,01>03=20000,01>04=30000");
    assert_eq!(a, b, "urutan bahan tidak boleh mengubah isi database");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn bom_recipes_that_contain_each_other_are_stored_without_blocking() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 208)?;
    let mut proj = connect_as("atago_projector")?;
    append(&mut su, &mut tn, 1, 100, &bom(LOW, 1, &[(2, UNIT)])?)?;
    append(&mut su, &mut tn, 2, 101, &bom(LOW, 2, &[(1, UNIT)])?)?;

    project(&mut proj, &tn)?;
    assert_count(&mut su, &tn, "item_boms", 2)?;
    assert_count(&mut su, &tn, "item_bom_components", 2)?;
    assert_eq!(bom_state(&mut su, &tn)?, "01>02=10000,02>01=10000");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn bom_malformed_payload_fails_hard_and_writes_nothing() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 209)?;
    let mut proj = connect_as("atago_projector")?;
    append(&mut su, &mut tn, 1, 100, &bom(LOW, 1, &[(2, UNIT)])?)?;
    append(&mut su, &mut tn, 2, 200, &malformed_bom_payload()?)?;

    let err = project(&mut proj, &tn)
        .err()
        .ok_or("event resep rusak seharusnya menghentikan batch (E-055)")?;
    assert_eq!(err, ProjectorError::MalformedEventPayload);
    assert_count(&mut su, &tn, "item_boms", 0)?;
    assert_count(&mut su, &tn, "item_bom_components", 0)?;
    assert_count(&mut su, &tn, "projected_events", 0)?;
    assert_count(&mut su, &tn, "projection_offsets", 0)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn bom_projection_is_isolated_between_tenants() -> TestResult {
    let mut su = connect_su()?;
    let mut a = seed_tenant(&mut su, 210)?;
    let mut b = seed_tenant(&mut su, 211)?;
    let mut proj = connect_as("atago_projector")?;
    append(&mut su, &mut a, 1, 100, &bom(LOW, 1, &[(2, UNIT)])?)?;
    append(&mut su, &mut b, 1, 100, &bom(LOW, 1, &[(3, 2 * UNIT)])?)?;

    project(&mut proj, &a)?;
    assert_count(&mut su, &b, "item_boms", 0)?;
    project(&mut proj, &b)?;
    assert_eq!(bom_state(&mut su, &a)?, "01>02=10000");
    assert_eq!(bom_state(&mut su, &b)?, "01>03=20000");
    Ok(())
}
