//! End-to-end PostgreSQL tests for the master-data projection (Fase 12B-1A slice D1;
//! errata E-046, E-048, E-049, E-054, E-055). Executed via `scripts/test_db_projector.sh`.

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
    encode_catalog_uom_upsert_payload, CatalogUomUpsertSpec, PriceTierSpec, UomOptionSpec,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_AMOUNT_MINOR, KEY_DIRECTION,
    KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF, MIN_SCHEMA_VERSION,
};
use atago_core::constants::{KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE};
use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::ids::{ActorId, LocationId};
use atago_core::location_upsert::TaxMode;
use atago_core::location_upsert::{
    encode_location_upsert_payload, LocationType, LocationUpsertSpec,
};
use atago_core::payload::encode_validated_payload;
use atago_core::pos_m1::ACCOUNT_CASH;
use atago_core::pos_m1::POS_M1_SCHEMA_VERSION;
use atago_core::price_book_upsert::{
    encode_price_book_upsert_payload, PriceBookCode, PriceBookEntrySpec, PriceBookUpsertSpec,
};
use atago_core::promo_upsert::{
    encode_promo_upsert_payload, DiscountType, PromoTargetSpec, PromoUpsertSpec,
};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{
    run_projection_batch, ProjectionBatchReport, DEFAULT_PROJECTION_BATCH_SIZE,
};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];
/// One ledger event to append: (event number, occurred-at offset in microseconds, payload).
type MasterEvent = (u8, i64, Vec<u8>);

/// Two distinct actors: `HIGH` sorts after `LOW` when compared as raw bytes (E-046).
const LOW: Bytes16 = [0x11; 16];
const HIGH: Bytes16 = [0x22; 16];
/// One whole base unit at the contract's four-decimal quantity scale.
const UNIT: u64 = 10_000;
const BASE_US: i64 = 1_793_491_200_000_000;
const ZERO_UUID: &str = "00000000-0000-0000-0000-000000000000";
const TENANT_EQ: &str = "tenant_id = encode($1::bytea, 'hex')::uuid";
const D1_TABLES: [&str; 8] = [
    "locations",
    "catalog_uoms",
    "catalog_uom_options",
    "catalog_uom_price_tiers",
    "price_books",
    "price_book_entries",
    "promos",
    "promo_targets",
];

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x22, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn hex16(b: &Bytes16) -> String {
    let mut s = String::with_capacity(32);
    for byte in b {
        use std::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
    }
    s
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
    let name = format!("Warung Data Master {no}");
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

/// Appends one `FORBIDDEN`, entry-less event to the ledger (as the superuser, like the old tests).
fn append(su: &mut Client, tn: &mut Tenant, ev: u8, at: i64, payload: &[u8]) -> TestResult {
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

fn pcs_price(su: &mut Client, tn: &Tenant, item: u8) -> Result<String, Box<dyn std::error::Error>> {
    let sql = format!(
        "SELECT unit_price_minor::text FROM atago.catalog_uom_options
         WHERE {TENANT_EQ} AND item_id = '{}'::uuid AND uom_code = 'PCS'",
        hex16(&id_n(0x60, item))
    );
    scalar(su, tn, &sql)
}

fn book_price(
    su: &mut Client,
    tn: &Tenant,
    book_no: u8,
) -> Result<String, Box<dyn std::error::Error>> {
    let sql = format!(
        "SELECT unit_price_minor::text FROM atago.price_book_entries
         WHERE {TENANT_EQ} AND price_book_id = '{}'::uuid AND uom_code = 'PCS'",
        hex16(&id_n(0x80, book_no))
    );
    scalar(su, tn, &sql)
}

fn promo_value(
    su: &mut Client,
    tn: &Tenant,
    promo_no: u8,
) -> Result<String, Box<dyn std::error::Error>> {
    let sql = format!(
        "SELECT discount_value::text FROM atago.promos
         WHERE {TENANT_EQ} AND promo_id = '{}'::uuid",
        hex16(&id_n(0x90, promo_no))
    );
    scalar(su, tn, &sql)
}

fn flag(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
    loc: Option<u8>,
) -> Result<String, Box<dyn std::error::Error>> {
    let location = loc.map_or([0u8; 16], |n| id_n(0x70, n));
    let sql = format!(
        "SELECT duplicate_barcode_warning::text FROM atago.catalog_uom_options
         WHERE {TENANT_EQ} AND item_id = '{}'::uuid AND location_id = '{}'::uuid AND uom_code = 'PCS'",
        hex16(&id_n(0x60, item)),
        hex16(&location)
    );
    scalar(su, tn, &sql)
}

/// Tenant-neutral text image of all D1 tables plus `projected_events`, for order-independence checks.
fn snapshot(su: &mut Client, tn: &Tenant) -> Result<String, Box<dyn std::error::Error>> {
    let mut out = String::new();
    for table in D1_TABLES {
        let sql = format!(
            "SELECT COALESCE(string_agg((to_jsonb(x) - 'tenant_id')::text, ' '
                    ORDER BY (to_jsonb(x) - 'tenant_id')::text), '')
             FROM atago.{table} x WHERE x.{TENANT_EQ}"
        );
        out.push_str(&format!("{table}: {}\n", scalar(su, tn, &sql)?));
    }
    let sql = format!(
        "SELECT COALESCE(string_agg(event_id::text || ':' || event_type, ',' ORDER BY event_id::text), '')
         FROM atago.projected_events WHERE {TENANT_EQ}"
    );
    out.push_str(&format!("projected_events: {}\n", scalar(su, tn, &sql)?));
    Ok(out)
}

fn tier(code: &str, min_qty_scaled: u64, price: u64) -> PriceTierSpec {
    PriceTierSpec {
        customer_tier_code: code.to_owned(),
        min_qty_scaled,
        unit_price_minor: price,
    }
}

fn opt(
    code: &str,
    barcode: &str,
    units_scaled: u64,
    price: u64,
    tiers: Vec<PriceTierSpec>,
) -> UomOptionSpec {
    UomOptionSpec {
        uom_code: code.to_owned(),
        barcode: barcode.to_owned(),
        base_units_per_unit_scaled: units_scaled,
        is_fractional: false,
        min_step_scaled: UNIT,
        unit_price_minor: price,
        auto_unpack: false,
        price_tiers: tiers,
    }
}

fn cat_v(
    actor: Bytes16,
    item: u8,
    loc: Option<u8>,
    variant: Vec<(String, String)>,
    options: Vec<UomOptionSpec>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let spec = CatalogUomUpsertSpec {
        actor_id: ActorId::from_bytes(actor),
        item_id: id_n(0x60, item),
        base_uom_code: "PCS".to_owned(),
        location_id: loc.map(|n| LocationId::from_bytes(id_n(0x70, n))),
        parent_product_id: None,
        variant_attributes: variant,
        allow_open_price: false,
        min_unit_price_minor: 0,
        track_inventory: true,
        is_consignment: false,
        require_serial: false,
        tax_mode: TaxMode::None,
        tax_bps: 0,
        uom_options: options,
        container_policy: None,
    };
    Ok(encode_catalog_uom_upsert_payload(&spec)
        .map_err(|_| "pembuat payload catalog_uom_upsert menolak data uji")?)
}

fn cat(
    actor: Bytes16,
    item: u8,
    loc: Option<u8>,
    options: Vec<UomOptionSpec>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    cat_v(actor, item, loc, Vec::new(), options)
}

fn book(
    actor: Bytes16,
    book_no: u8,
    entries: &[(u8, &str, u64)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let spec = PriceBookUpsertSpec {
        actor_id: ActorId::from_bytes(actor),
        price_book_id: id_n(0x80, book_no),
        price_book_code: PriceBookCode::parse("WALK_IN").map_err(|_| "kode daftar harga uji")?,
        location_id: None,
        customer_id: None,
        is_active: true,
        entries: entries
            .iter()
            .map(|(item, uom, price)| PriceBookEntrySpec {
                item_id: id_n(0x60, *item),
                uom_code: (*uom).to_owned(),
                unit_price_minor: *price,
            })
            .collect(),
    };
    Ok(encode_price_book_upsert_payload(&spec)
        .map_err(|_| "pembuat payload price_book_upsert menolak data uji")?)
}

fn promo(
    actor: Bytes16,
    promo_no: u8,
    value: u64,
    targets: &[(u8, &str, u64)],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let spec = PromoUpsertSpec {
        actor_id: ActorId::from_bytes(actor),
        promo_id: id_n(0x90, promo_no),
        promo_code: "PROMO".to_owned(),
        location_id: None,
        start_at_utc: 1_000,
        end_at_utc: 2_000,
        discount_type: DiscountType::parse("PERCENT_BPS").map_err(|_| "jenis diskon uji")?,
        discount_value: value,
        stackable: false,
        is_active: true,
        target_items: targets
            .iter()
            .map(|(item, uom, min_qty)| PromoTargetSpec {
                item_id: id_n(0x60, *item),
                uom_code: (*uom).to_owned(),
                min_qty_scaled: *min_qty,
            })
            .collect(),
    };
    Ok(encode_promo_upsert_payload(&spec)
        .map_err(|_| "pembuat payload promo_upsert menolak data uji")?)
}

fn malformed_promo_payload() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text("promo_upsert")),
        (
            KEY_BODY,
            CborValue::Map(vec![(KEY_ACTOR_ID, CborValue::Bytes(LOW.as_slice()))]),
        ),
    ]))
    .map_err(|_| "gagal menyandi payload rusak")?)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_first_events_create_records_children_central_location_and_are_idempotent() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 1)?;
    let mut proj = connect_as("atago_projector")?;

    let variant = vec![("ukuran".to_owned(), "L".to_owned())];
    let options = vec![
        opt(
            "PCS",
            "111",
            UNIT,
            15_000,
            vec![tier("GROSIR", 10 * UNIT, 14_000)],
        ),
        opt("DUS", "", 12 * UNIT, 170_000, vec![]),
    ];
    append(
        &mut su,
        &mut tn,
        1,
        100,
        &cat_v(LOW, 1, None, variant, options)?,
    )?;
    append(
        &mut su,
        &mut tn,
        2,
        100,
        &book(LOW, 1, &[(1, "PCS", 15_000), (1, "DUS", 170_000)])?,
    )?;
    append(
        &mut su,
        &mut tn,
        3,
        100,
        &promo(LOW, 1, 1_000, &[(1, "PCS", 0), (1, "DUS", 0)])?,
    )?;

    let rep = project(&mut proj, &tn)?;
    assert_eq!(rep.events_scanned, 3);
    assert_eq!(rep.master_events_projected, 3);
    assert_eq!(rep.events_skipped_or_ignored, 0);

    assert_count(&mut su, &tn, "catalog_uoms", 1)?;
    assert_count(&mut su, &tn, "catalog_uom_options", 2)?;
    assert_count(&mut su, &tn, "catalog_uom_price_tiers", 1)?;
    assert_count(&mut su, &tn, "price_books", 1)?;
    assert_count(&mut su, &tn, "price_book_entries", 2)?;
    assert_count(&mut su, &tn, "promos", 1)?;
    assert_count(&mut su, &tn, "promo_targets", 2)?;
    assert_count(&mut su, &tn, "projected_events", 3)?;

    let central = scalar(
        &mut su,
        &tn,
        &format!("SELECT location_id::text FROM atago.catalog_uoms WHERE {TENANT_EQ}"),
    )?;
    assert_eq!(
        central, ZERO_UUID,
        "cabang kosong harus tersimpan sebagai uuid nol (E-049)"
    );
    let size = scalar(
        &mut su,
        &tn,
        &format!("SELECT variant_attributes->>'ukuran' FROM atago.catalog_uoms WHERE {TENANT_EQ}"),
    )?;
    assert_eq!(size, "L", "atribut varian harus masuk jsonb (E-052)");

    let before = snapshot(&mut su, &tn)?;
    let again = project(&mut proj, &tn)?;
    assert_eq!(again.events_scanned, 0);
    assert_eq!(
        snapshot(&mut su, &tn)?,
        before,
        "batch kedua tidak boleh mengubah data"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_newer_event_replaces_record_and_all_children() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 2)?;
    let mut proj = connect_as("atago_projector")?;

    let old_options = vec![
        opt("PCS", "", UNIT, 1_000, vec![tier("GROSIR", 10 * UNIT, 900)]),
        opt("DUS", "", 12 * UNIT, 12_000, vec![]),
    ];
    append(&mut su, &mut tn, 1, 100, &cat(LOW, 1, None, old_options)?)?;
    append(
        &mut su,
        &mut tn,
        2,
        100,
        &book(LOW, 1, &[(1, "PCS", 1_000), (1, "DUS", 12_000)])?,
    )?;
    append(
        &mut su,
        &mut tn,
        3,
        100,
        &promo(LOW, 1, 500, &[(1, "PCS", 0), (1, "DUS", 0)])?,
    )?;
    project(&mut proj, &tn)?;
    assert_count(&mut su, &tn, "catalog_uom_options", 2)?;
    assert_count(&mut su, &tn, "catalog_uom_price_tiers", 1)?;

    append(
        &mut su,
        &mut tn,
        4,
        200,
        &cat(LOW, 1, None, vec![opt("PCS", "", UNIT, 2_000, vec![])])?,
    )?;
    append(
        &mut su,
        &mut tn,
        5,
        200,
        &book(LOW, 1, &[(1, "PCS", 1_500)])?,
    )?;
    append(
        &mut su,
        &mut tn,
        6,
        200,
        &promo(LOW, 1, 800, &[(1, "PCS", 0)])?,
    )?;
    let rep = project(&mut proj, &tn)?;
    assert_eq!(rep.master_events_projected, 3);

    assert_count(&mut su, &tn, "catalog_uoms", 1)?;
    assert_count(&mut su, &tn, "catalog_uom_options", 1)?;
    assert_count(&mut su, &tn, "catalog_uom_price_tiers", 0)?;
    assert_eq!(pcs_price(&mut su, &tn, 1)?, "2000");
    assert_count(&mut su, &tn, "price_books", 1)?;
    assert_count(&mut su, &tn, "price_book_entries", 1)?;
    assert_eq!(book_price(&mut su, &tn, 1)?, "1500");
    assert_count(&mut su, &tn, "promos", 1)?;
    assert_count(&mut su, &tn, "promo_targets", 1)?;
    assert_eq!(promo_value(&mut su, &tn, 1)?, "800");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_older_event_does_not_overwrite_or_resurrect_children() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 3)?;
    let mut proj = connect_as("atago_projector")?;

    append(
        &mut su,
        &mut tn,
        1,
        200,
        &cat(LOW, 1, None, vec![opt("PCS", "", UNIT, 2_000, vec![])])?,
    )?;
    let stale = vec![
        opt("PCS", "", UNIT, 1_000, vec![]),
        opt("DUS", "", 12 * UNIT, 12_000, vec![]),
    ];
    append(&mut su, &mut tn, 2, 100, &cat(LOW, 1, None, stale)?)?;
    append(
        &mut su,
        &mut tn,
        3,
        300,
        &book(LOW, 1, &[(1, "PCS", 1_500)])?,
    )?;
    append(
        &mut su,
        &mut tn,
        4,
        100,
        &book(LOW, 1, &[(1, "PCS", 700), (1, "DUS", 8_000)])?,
    )?;

    let rep = project(&mut proj, &tn)?;
    assert_eq!(
        rep.master_events_projected, 4,
        "event kalah tetap dihitung sebagai diproses"
    );
    assert_count(&mut su, &tn, "catalog_uom_options", 1)?;
    assert_eq!(pcs_price(&mut su, &tn, 1)?, "2000");
    assert_count(&mut su, &tn, "price_book_entries", 1)?;
    assert_eq!(book_price(&mut su, &tn, 1)?, "1500");
    assert_count(&mut su, &tn, "projected_events", 4)?;
    Ok(())
}

fn conflict_events() -> Result<Vec<MasterEvent>, Box<dyn std::error::Error>> {
    let pcs = |price: u64| opt("PCS", "BC-1", UNIT, price, vec![]);
    let dus = |price: u64| opt("DUS", "", 12 * UNIT, price, vec![]);
    Ok(vec![
        (1, 100, cat(LOW, 1, None, vec![pcs(1_000), dus(12_000)])?),
        (2, 200, cat(LOW, 1, None, vec![pcs(2_000)])?),
        (3, 200, cat(HIGH, 1, None, vec![pcs(3_000)])?),
        (4, 200, cat(HIGH, 1, None, vec![pcs(4_000), dus(48_000)])?),
        (
            5,
            100,
            book(LOW, 1, &[(1, "PCS", 1_000), (1, "DUS", 12_000)])?,
        ),
        (6, 300, book(LOW, 1, &[(1, "PCS", 1_500)])?),
        (7, 250, book(HIGH, 1, &[(1, "PCS", 9_999)])?),
        (8, 100, promo(LOW, 1, 500, &[(1, "PCS", 0), (1, "DUS", 0)])?),
        (9, 150, promo(HIGH, 1, 700, &[(1, "PCS", 0)])?),
        (10, 100, cat(LOW, 2, None, vec![pcs(7_000)])?),
    ])
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_final_tables_do_not_depend_on_arrival_order() -> TestResult {
    let mut su = connect_su()?;
    let mut forward = seed_tenant(&mut su, 4)?;
    let mut backward = seed_tenant(&mut su, 5)?;
    let mut proj = connect_as("atago_projector")?;

    let events = conflict_events()?;
    for (ev, at, payload) in &events {
        append(&mut su, &mut forward, *ev, *at, payload)?;
    }
    for (ev, at, payload) in events.iter().rev() {
        append(&mut su, &mut backward, *ev, *at, payload)?;
    }
    assert_eq!(project(&mut proj, &forward)?.master_events_projected, 10);
    assert_eq!(project(&mut proj, &backward)?.master_events_projected, 10);

    assert_eq!(
        pcs_price(&mut su, &forward, 1)?,
        "4000",
        "waktu, aktor, lalu event menentukan pemenang katalog"
    );
    assert_eq!(
        book_price(&mut su, &forward, 1)?,
        "1500",
        "waktu paling baru menang atas aktor lebih besar"
    );
    assert_eq!(promo_value(&mut su, &forward, 1)?, "700");
    assert_count(&mut su, &forward, "price_book_entries", 1)?;
    assert_count(&mut su, &forward, "promo_targets", 1)?;
    let flagged = scalar(
        &mut su,
        &forward,
        &format!(
            "SELECT count(*)::text FROM atago.catalog_uom_options
             WHERE {TENANT_EQ} AND duplicate_barcode_warning"
        ),
    )?;
    assert_eq!(flagged, "2", "barang 1 dan 2 berbagi barcode BC-1");

    let snap_forward = snapshot(&mut su, &forward)?;
    let snap_backward = snapshot(&mut su, &backward)?;
    assert_eq!(
        snap_forward, snap_backward,
        "urutan datang tidak boleh memengaruhi hasil"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_tie_breaks_follow_time_then_actor_then_event() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 6)?;
    let mut proj = connect_as("atago_projector")?;
    let one = |price: u64| vec![opt("PCS", "", UNIT, price, vec![])];

    append(&mut su, &mut tn, 1, 100, &cat(HIGH, 1, None, one(1_000))?)?;
    let rep = project(&mut proj, &tn)?;
    assert_eq!(rep.master_events_projected, 1);
    assert_eq!(pcs_price(&mut su, &tn, 1)?, "1000");

    append(&mut su, &mut tn, 2, 100, &cat(LOW, 1, None, one(2_000))?)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        pcs_price(&mut su, &tn, 1)?,
        "1000",
        "waktu sama, aktor lebih kecil kalah"
    );

    append(&mut su, &mut tn, 3, 100, &cat(HIGH, 1, None, one(3_000))?)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        pcs_price(&mut su, &tn, 1)?,
        "3000",
        "waktu dan aktor sama, ID event lebih besar menang"
    );

    append(&mut su, &mut tn, 4, 99, &cat(HIGH, 1, None, one(4_000))?)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        pcs_price(&mut su, &tn, 1)?,
        "3000",
        "waktu lebih lama kalah"
    );

    append(&mut su, &mut tn, 5, 101, &cat(LOW, 1, None, one(5_000))?)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        pcs_price(&mut su, &tn, 1)?,
        "5000",
        "waktu mengalahkan aktor"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_duplicate_barcode_warning_sets_and_clears() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 7)?;
    let mut proj = connect_as("atago_projector")?;
    let (b1, b2) = ("8991234567890", "8990000000001");
    let one = |barcode: &str| vec![opt("PCS", barcode, UNIT, 1_000, vec![])];

    append(&mut su, &mut tn, 1, 100, &cat(LOW, 1, None, one(b1))?)?;
    project(&mut proj, &tn)?;
    assert_eq!(flag(&mut su, &tn, 1, None)?, "false");

    append(&mut su, &mut tn, 2, 200, &cat(LOW, 2, None, one(b1))?)?;
    project(&mut proj, &tn)?;
    assert_eq!(flag(&mut su, &tn, 1, None)?, "true");
    assert_eq!(flag(&mut su, &tn, 2, None)?, "true");

    append(&mut su, &mut tn, 3, 300, &cat(LOW, 1, Some(1), one(b1))?)?;
    project(&mut proj, &tn)?;
    assert_eq!(flag(&mut su, &tn, 1, None)?, "true");
    assert_eq!(flag(&mut su, &tn, 2, None)?, "true");
    assert_eq!(
        flag(&mut su, &tn, 1, Some(1))?,
        "true",
        "barang sama di cabang lain ikut ditandai karena barang 2 berbagi barcode"
    );

    append(&mut su, &mut tn, 4, 400, &cat(LOW, 2, None, one(b2))?)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        flag(&mut su, &tn, 1, None)?,
        "false",
        "peringatan padam setelah barang 2 berganti barcode"
    );
    assert_eq!(flag(&mut su, &tn, 1, Some(1))?, "false");
    assert_eq!(flag(&mut su, &tn, 2, None)?, "false");

    append(&mut su, &mut tn, 5, 500, &cat(LOW, 3, None, one(""))?)?;
    append(&mut su, &mut tn, 6, 500, &cat(LOW, 4, None, one(""))?)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        flag(&mut su, &tn, 3, None)?,
        "false",
        "barcode kosong tidak pernah ditandai"
    );
    assert_eq!(flag(&mut su, &tn, 4, None)?, "false");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_malformed_payload_fails_hard_and_writes_nothing() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 8)?;
    let mut proj = connect_as("atago_projector")?;

    append(
        &mut su,
        &mut tn,
        1,
        100,
        &promo(LOW, 1, 500, &[(1, "PCS", 0)])?,
    )?;
    append(&mut su, &mut tn, 2, 200, &malformed_promo_payload()?)?;

    let err = project(&mut proj, &tn)
        .err()
        .ok_or("event data master rusak seharusnya menghentikan batch (E-055)")?;
    assert_eq!(err, ProjectorError::MalformedEventPayload);
    assert_count(&mut su, &tn, "promos", 0)?;
    assert_count(&mut su, &tn, "projected_events", 0)?;
    assert_count(&mut su, &tn, "projection_offsets", 0)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_projection_is_isolated_between_tenants() -> TestResult {
    let mut su = connect_su()?;
    let mut a = seed_tenant(&mut su, 9)?;
    let mut b = seed_tenant(&mut su, 10)?;
    let mut proj = connect_as("atago_projector")?;

    append(
        &mut su,
        &mut a,
        1,
        100,
        &cat(LOW, 1, None, vec![opt("PCS", "", UNIT, 1_000, vec![])])?,
    )?;
    append(
        &mut su,
        &mut b,
        1,
        100,
        &cat(LOW, 1, None, vec![opt("PCS", "", UNIT, 2_000, vec![])])?,
    )?;
    project(&mut proj, &a)?;
    assert_count(&mut su, &b, "catalog_uoms", 0)?;
    project(&mut proj, &b)?;

    assert_count(&mut su, &a, "catalog_uoms", 1)?;
    assert_count(&mut su, &b, "catalog_uoms", 1)?;
    assert_eq!(pcs_price(&mut su, &a, 1)?, "1000");
    assert_eq!(pcs_price(&mut su, &b, 1)?, "2000");
    Ok(())
}

/// One journal line of a general-journal ledger event: (entry id, account, direction, amount).
type JLine<'a> = (Bytes16, &'a str, &'a str, u64);

const STEP_UP_THRESHOLD: u64 = 1;
const STEP_UP_OBSERVED: u64 = 2;
const JOURNAL_AMOUNT_MINOR: u64 = 5_000;

fn location_payload(
    actor: Bytes16,
    loc: u8,
    code: &str,
    name: &str,
    active: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let spec = LocationUpsertSpec {
        actor_id: ActorId::from_bytes(actor),
        location_id: LocationId::from_bytes(id_n(0x70, loc)),
        location_code: code.to_owned(),
        location_name: name.to_owned(),
        location_type: LocationType::Store,
        is_active: active,
        default_tax_mode: TaxMode::None,
        default_tax_bps: 0,
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::LocationPolicy,
            threshold_value: STEP_UP_THRESHOLD,
            observed_value: STEP_UP_OBSERVED,
        },
    };
    Ok(encode_location_upsert_payload(&spec)
        .map_err(|_| "pembuat payload location_upsert menolak data uji")?)
}

/// A `promo_upsert` envelope whose body also carries `reversal_of` (never valid for master data).
fn promo_with_reversal_payload(parent: &Bytes16) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text("promo_upsert")),
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(LOW.as_slice())),
                (KEY_REVERSAL_OF, CborValue::Bytes(parent.as_slice())),
            ]),
        ),
    ]))
    .map_err(|_| "gagal menyandi payload promo dengan reversal_of")?)
}

fn journal_payload(
    event_type: &str,
    reversal_of: Option<&Bytes16>,
    lines: &[JLine<'_>],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let actor = ActorId::from_bytes(LOW);
    let mut maps = Vec::with_capacity(lines.len());
    for (eid, acc, dir, amt) in lines {
        maps.push(vec![
            (KEY_ENTRY_ID, CborValue::Bytes(eid)),
            (KEY_ACCOUNT_CODE, CborValue::Text(acc)),
            (KEY_DIRECTION, CborValue::Text(dir)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(*amt)),
        ]);
    }
    let mut body = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        (KEY_ENTRIES, CborValue::MapList(maps)),
    ];
    if let Some(parent) = reversal_of {
        body.push((KEY_REVERSAL_OF, CborValue::Bytes(parent)));
    }
    let body_cbor = encode(&CborValue::Map(body)).map_err(|_| "gagal menyandi body jurnal")?;
    let payload = encode_validated_payload(MIN_SCHEMA_VERSION, event_type, &body_cbor, &actor)
        .map_err(|_| "gagal menyandi payload jurnal")?;
    Ok(payload)
}

/// Appends one `REQUIRED` event with its journal lines in a single transaction.
fn append_journaled(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    at: i64,
    payload: &[u8],
    reversal_of: Option<Bytes16>,
    lines: &[JLine<'_>],
) -> TestResult {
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
    let rev: Option<&[u8]> = reversal_of.as_ref().map(|r| r.as_slice());
    let zero_sig = vec![0u8; 64];

    let mut tx = su.transaction()?;
    tx.execute(
        "INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7,
            encode($8::bytea, 'hex')::uuid, 'seal-proj-test', $9, 'REQUIRED'
        )",
        &[
            &tb, &eb, &db, &pb, &nb, &occurred, &payload, &rev, &zero_sig,
        ],
    )?;
    for (idx, (entry, account, side, amount)) in lines.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        let entry_b: &[u8] = entry;
        let amount_minor = i64::try_from(*amount)?;
        tx.execute(
            "INSERT INTO atago.ledger_entries (
                tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor
            ) VALUES (
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7
            )",
            &[&tb, &eb, &entry_b, &line_no, account, side, &amount_minor],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn location_col(
    su: &mut Client,
    tn: &Tenant,
    loc: u8,
    column: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let sql = format!(
        "SELECT {column}::text FROM atago.locations WHERE {TENANT_EQ} AND location_id = '{}'::uuid",
        hex16(&id_n(0x70, loc))
    );
    scalar(su, tn, &sql)
}

fn projected_status(
    su: &mut Client,
    tn: &Tenant,
    ev: u8,
) -> Result<String, Box<dyn std::error::Error>> {
    let sql = format!(
        "SELECT status FROM atago.projected_events WHERE {TENANT_EQ} AND event_id = '{}'::uuid",
        hex16(&id_n(0x40, ev))
    );
    scalar(su, tn, &sql)
}

fn offset_seq(su: &mut Client, tn: &Tenant) -> Result<String, Box<dyn std::error::Error>> {
    let sql =
        format!("SELECT last_ledger_seq::text FROM atago.projection_offsets WHERE {TENANT_EQ}");
    scalar(su, tn, &sql)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_location_follows_latest_wins_with_actor_tie_break() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 11)?;
    let mut proj = connect_as("atago_projector")?;

    append(
        &mut su,
        &mut tn,
        1,
        100,
        &location_payload(LOW, 1, "TK-A", "Toko A", true)?,
    )?;
    let rep = project(&mut proj, &tn)?;
    assert_eq!(rep.master_events_projected, 1);
    assert_count(&mut su, &tn, "locations", 1)?;
    assert_count(&mut su, &tn, "projected_events", 1)?;
    assert_eq!(location_col(&mut su, &tn, 1, "location_name")?, "Toko A");
    assert_eq!(location_col(&mut su, &tn, 1, "location_type")?, "STORE");

    append(
        &mut su,
        &mut tn,
        2,
        200,
        &location_payload(LOW, 1, "TK-A", "Toko A Baru", false)?,
    )?;
    project(&mut proj, &tn)?;
    assert_eq!(
        location_col(&mut su, &tn, 1, "location_name")?,
        "Toko A Baru"
    );
    assert_eq!(location_col(&mut su, &tn, 1, "is_active")?, "false");

    append(
        &mut su,
        &mut tn,
        3,
        150,
        &location_payload(LOW, 1, "TK-A", "Terlalu Lama", true)?,
    )?;
    project(&mut proj, &tn)?;
    assert_eq!(
        location_col(&mut su, &tn, 1, "location_name")?,
        "Toko A Baru",
        "event lebih lama kalah"
    );

    append(
        &mut su,
        &mut tn,
        4,
        200,
        &location_payload(HIGH, 1, "TK-A", "Aktor Besar", true)?,
    )?;
    project(&mut proj, &tn)?;
    assert_eq!(
        location_col(&mut su, &tn, 1, "location_name")?,
        "Aktor Besar",
        "waktu sama, aktor lebih besar menang"
    );

    append(
        &mut su,
        &mut tn,
        5,
        200,
        &location_payload(LOW, 1, "TK-A", "Aktor Kecil", true)?,
    )?;
    project(&mut proj, &tn)?;
    assert_eq!(
        location_col(&mut su, &tn, 1, "location_name")?,
        "Aktor Besar",
        "waktu sama, aktor lebih kecil kalah"
    );

    assert_count(&mut su, &tn, "locations", 1)?;
    assert_count(&mut su, &tn, "projected_events", 5)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_event_carrying_reversal_of_fails_hard_and_writes_nothing() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 12)?;
    let mut proj = connect_as("atago_projector")?;

    append(
        &mut su,
        &mut tn,
        1,
        100,
        &promo(LOW, 1, 500, &[(1, "PCS", 0)])?,
    )?;
    append(
        &mut su,
        &mut tn,
        2,
        200,
        &promo_with_reversal_payload(&id_n(0x40, 1))?,
    )?;

    let err = project(&mut proj, &tn)
        .err()
        .ok_or("event data master ber-reversal_of seharusnya menghentikan batch (E-055)")?;
    assert_eq!(err, ProjectorError::MalformedEventPayload);
    assert_count(&mut su, &tn, "promos", 0)?;
    assert_count(&mut su, &tn, "projected_events", 0)?;
    assert_eq!(offset_seq(&mut su, &tn)?, "");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn master_event_with_required_journal_policy_fails_hard_and_writes_nothing() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 13)?;
    let mut proj = connect_as("atago_projector")?;

    let lines: [JLine<'_>; 2] = [
        (
            id_n(0x42, 1),
            "LISTRIK",
            DIRECTION_DEBIT,
            JOURNAL_AMOUNT_MINOR,
        ),
        (
            id_n(0x42, 2),
            ACCOUNT_CASH,
            DIRECTION_CREDIT,
            JOURNAL_AMOUNT_MINOR,
        ),
    ];
    let payload = promo(LOW, 1, 500, &[(1, "PCS", 0)])?;
    append_journaled(&mut su, &mut tn, 1, 100, &payload, None, &lines)?;

    let err = project(&mut proj, &tn)
        .err()
        .ok_or("event data master berjurnal seharusnya menghentikan batch (E-055)")?;
    assert_eq!(err, ProjectorError::JournalEntriesMismatch);
    assert_count(&mut su, &tn, "promos", 0)?;
    assert_count(&mut su, &tn, "projected_events", 0)?;
    assert_eq!(offset_seq(&mut su, &tn)?, "");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn general_journal_cannot_reverse_a_master_event() -> TestResult {
    let mut su = connect_su()?;
    let mut tn = seed_tenant(&mut su, 14)?;
    let mut proj = connect_as("atago_projector")?;

    let options = vec![opt("PCS", "", UNIT, 1_000, vec![])];
    append(&mut su, &mut tn, 1, 100, &cat(LOW, 1, None, options)?)?;
    assert_eq!(project(&mut proj, &tn)?.master_events_projected, 1);
    let seq_before = offset_seq(&mut su, &tn)?;
    assert_eq!(projected_status(&mut su, &tn, 1)?, "ACTIVE");

    let parent = id_n(0x40, 1);
    let lines: [JLine<'_>; 2] = [
        (
            id_n(0x42, 3),
            ACCOUNT_CASH,
            DIRECTION_DEBIT,
            JOURNAL_AMOUNT_MINOR,
        ),
        (
            id_n(0x42, 4),
            "LISTRIK",
            DIRECTION_CREDIT,
            JOURNAL_AMOUNT_MINOR,
        ),
    ];
    let payload = journal_payload("expense_reversal", Some(&parent), &lines)?;
    append_journaled(&mut su, &mut tn, 2, 200, &payload, Some(parent), &lines)?;

    let err = project(&mut proj, &tn)
        .err()
        .ok_or("pembalikan jurnal umum atas event data master seharusnya ditolak")?;
    assert_eq!(err, ProjectorError::InvalidReversalTarget);
    assert_eq!(
        projected_status(&mut su, &tn, 1)?,
        "ACTIVE",
        "event induk tidak boleh berubah"
    );
    assert_count(&mut su, &tn, "projected_events", 1)?;
    assert_eq!(
        offset_seq(&mut su, &tn)?,
        seq_before,
        "offset tidak boleh maju"
    );
    assert_eq!(pcs_price(&mut su, &tn, 1)?, "1000");
    Ok(())
}
