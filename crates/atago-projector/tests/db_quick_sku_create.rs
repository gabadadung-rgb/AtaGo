//! End-to-end PostgreSQL 18 tests for `quick_sku_create` (`H2-R1-gamma`):
//! - Create-only projection into `cashier_catalog_projections` and `item_cost_projections`
//!   (`cost_price_minor IS NULL`, `margin_minor IS NULL`, `payout_minor = 0`).
//! - Duplicate `item_id` is a total no-op (never overwrites name/SKU/price/`is_active`/HPP).
//! - General reversal targeting `quick_sku_create` is rejected with `InvalidReversalTarget`.
//! - Option A (`ADR-0176 D3d`): schema-2 `sale` referencing an unprojected quarantined quick SKU
//!   still projects and sets `needs_review = true`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::float_arithmetic,
    clippy::indexing_slicing
)]

use atago_core::catalog_lww::{encode_catalog_item_upsert_payload, CatalogItemUpsertSpec};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF, MIN_SCHEMA_VERSION,
    SALE_V2_SCHEMA_VERSION,
};
use atago_core::ids::{ActorId, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload::encode_validated_payload;
use atago_core::quick_sku_create::{
    encode_quick_sku_create_payload, format_quick_sku_code, QuickSkuCreateSpec,
};
use atago_core::sale_journal_match::{ACCOUNT_CASH_DRAWER, ACCOUNT_SALES};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];

const BASE_US: i64 = 1_795_000_000_000_000;
const UNIT: u64 = 10_000;
const QSKU_PRICE: i64 = 7_500;
const DUP_PRICE: i64 = 99_000;
const EXISTING_COST: i64 = 4_000;

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x4c, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn db_url() -> Result<String, Box<dyn std::error::Error>> {
    std::env::var("ATAGO_TEST_DATABASE_URL")
        .map_err(|_| "ATAGO_TEST_DATABASE_URL not set; run against PostgreSQL 18".into())
}

fn connect_as(role: Option<&str>) -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = db_url()?.parse::<Config>()?.connect(NoTls)?;
    if let Some(r) = role {
        client.batch_execute(&format!("SET ROLE {r};"))?;
    }
    Ok(client)
}

struct Seeded {
    tenant: Bytes16,
    device: Bytes16,
    actor: Bytes16,
    session: Bytes16,
    seq: u8,
    prev_hash: [u8; 32],
}

fn seed_tenant(su: &mut Client, no: u8) -> Result<Seeded, Box<dyn std::error::Error>> {
    let tenant = id_n(0x71, no);
    let device = id_n(0x72, no);
    let actor = id_n(0x73, no);
    let session = id_n(0x74, no);
    let pub32 = vec![0x11u8; 32];
    let (tb, db, ab, sb): (&[u8], &[u8], &[u8], &[u8]) = (&tenant, &device, &actor, &session);
    su.execute("INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, 'QSKU Test') ON CONFLICT DO NOTHING", &[&tb])?;
    su.execute("INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ('seal-proj-test', $1, true) ON CONFLICT DO NOTHING", &[&pub32])?;
    su.execute("INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days') ON CONFLICT DO NOTHING", &[&tb, &db, &pub32])?;
    su.execute("INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') ON CONFLICT DO NOTHING", &[&tb, &ab, &pub32])?;
    su.execute("INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour') ON CONFLICT DO NOTHING", &[&sb, &tb, &db, &ab])?;
    Ok(Seeded {
        tenant,
        device,
        actor,
        session,
        seq: 0,
        prev_hash: [0u8; 32],
    })
}

fn append_event(
    su: &mut Client,
    s: &mut Seeded,
    event_id: Bytes16,
    policy: &str,
    payload: &[u8],
    reversal_of: Option<Bytes16>,
    rows: &[JournalRow],
) -> TestResult {
    s.seq = s.seq.saturating_add(1);
    let mut next_hash = [s.seq; 32];
    next_hash[0] = event_id[15];
    let tb: &[u8] = &s.tenant;
    let db: &[u8] = &s.device;
    let eb: &[u8] = &event_id;
    let pb: &[u8] = &s.prev_hash;
    let nb: &[u8] = &next_hash;
    let rev: Option<&[u8]> = reversal_of.as_ref().map(|r| r.as_slice());
    let zero_sig = vec![0u8; 64];
    let occurred = BASE_US + i64::from(s.seq) * 100;
    let sql = format!(
        "INSERT INTO atago.append_only_ledger (tenant_id, event_id, device_id, prev_event_hash, event_hash, occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy) VALUES (encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, encode($3::bytea,'hex')::uuid, $4, $5, $6, $7, encode($9::bytea,'hex')::uuid, 'seal-proj-test', $8, '{policy}')"
    );
    let mut tx = su.transaction()?;
    tx.execute(
        sql.as_str(),
        &[
            &tb, &eb, &db, &pb, &nb, &occurred, &payload, &zero_sig, &rev,
        ],
    )?;
    for (idx, row) in rows.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        let eid_b: &[u8] = &row.entry_id;
        let dir = match row.side {
            JournalSide::Debit => DIRECTION_DEBIT,
            JournalSide::Credit => DIRECTION_CREDIT,
        };
        let amt = row.amount_minor;
        tx.execute("INSERT INTO atago.ledger_entries (tenant_id, entry_id, event_id, line_no, account_code, side, amount_minor) VALUES (encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, encode($3::bytea,'hex')::uuid, $4, $5, $6, $7)", &[&tb, &eid_b, &eb, &line_no, &row.account_code, &dir, &amt])?;
    }
    tx.commit()?;
    s.prev_hash = next_hash;
    Ok(())
}

fn qsku_payload(
    actor: Bytes16,
    item: Bytes16,
    name: &str,
    price: i64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let item_id = ItemId::from_bytes(item);
    Ok(encode_quick_sku_create_payload(&QuickSkuCreateSpec {
        actor_id: ActorId::from_bytes(actor),
        item_id,
        sku: format_quick_sku_code(&item_id),
        item_name: name.to_owned(),
        selling_price_minor: price,
    })?)
}

fn sort_map<'a>(entries: &mut [(&'a str, CborValue<'a>)]) {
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

fn sale_v2_payload(
    actor: Bytes16,
    item: Bytes16,
    loc: Bytes16,
    e_dr: Bytes16,
    e_cr: Bytes16,
) -> Result<(Vec<u8>, Vec<JournalRow>), Box<dyn std::error::Error>> {
    let total = u64::try_from(QSKU_PRICE)?;
    let intent = id_n(0x85, 1);
    let mut line = vec![
        ("item_id", CborValue::Bytes(&item)),
        ("uom_code", CborValue::Text("PCS")),
        ("qty_scaled", CborValue::Uint(UNIT)),
        ("base_qty_scaled", CborValue::Uint(UNIT)),
        ("unit_price_minor", CborValue::Uint(total)),
        ("line_subtotal_minor", CborValue::Uint(total)),
        ("line_discount_minor", CborValue::Uint(0)),
        ("line_net_minor", CborValue::Uint(total)),
        ("serial_numbers", CborValue::TextList(Vec::new())),
    ];
    sort_map(&mut line);
    let mut pay = vec![
        ("method_code", CborValue::Text("CASH")),
        ("amount_minor", CborValue::Uint(total)),
        ("external_ref", CborValue::Text("")),
    ];
    sort_map(&mut pay);
    let pack = cbor_map(vec![
        ("client_intent_id", CborValue::Bytes(&intent)),
        ("location_id", CborValue::Bytes(&loc)),
        ("receipt_seq", CborValue::Uint(1)),
        ("order_label", CborValue::Text("")),
        ("policy_epoch", CborValue::Uint(1)),
        ("price_book_code", CborValue::Text("WALK_IN")),
        ("tax_mode", CborValue::Text("NONE")),
        ("service_charge_bps", CborValue::Uint(0)),
        ("service_charge_minor", CborValue::Uint(0)),
        ("tax_bps", CborValue::Uint(0)),
        ("tax_minor", CborValue::Uint(0)),
        ("lines", CborValue::MapList(vec![line])),
        ("manual_discount_minor", CborValue::Uint(0)),
        ("rounding_direction", CborValue::Text("NONE")),
        ("rounding_minor", CborValue::Uint(0)),
        ("payment_legs", CborValue::MapList(vec![pay])),
    ]);
    let mut dr = vec![
        (KEY_ENTRY_ID, CborValue::Bytes(&e_dr)),
        (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_CASH_DRAWER)),
        (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(total)),
    ];
    let mut cr = vec![
        (KEY_ENTRY_ID, CborValue::Bytes(&e_cr)),
        (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_SALES)),
        (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(total)),
    ];
    sort_map(&mut dr);
    sort_map(&mut cr);
    let body = encode(&cbor_map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&actor)),
        ("ext", cbor_map(vec![("sembako_pack", pack)])),
        (KEY_ENTRIES, CborValue::MapList(vec![dr, cr])),
    ]))?;
    let payload = encode_validated_payload(
        SALE_V2_SCHEMA_VERSION,
        "sale",
        &body,
        &ActorId::from_bytes(actor),
    )?;
    let rows = vec![
        JournalRow {
            entry_id: e_dr,
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Debit,
            amount_minor: QSKU_PRICE,
        },
        JournalRow {
            entry_id: e_cr,
            account_code: ACCOUNT_SALES.to_owned(),
            side: JournalSide::Credit,
            amount_minor: QSKU_PRICE,
        },
    ];
    Ok((payload, rows))
}

#[test]
#[ignore]
fn db_quick_sku_create_is_create_only_and_preserves_existing_hpp() -> TestResult {
    let mut su = connect_as(None)?;
    let mut s = seed_tenant(&mut su, 1)?;
    let mut proj = connect_as(Some("atago_projector"))?;
    let item_new = id_n(0x81, 1);
    let item_exist = id_n(0x81, 2);

    let p_new = qsku_payload(s.actor, item_new, "Air Mineral", QSKU_PRICE)?;
    let p_new_dup = qsku_payload(s.actor, item_new, "Tidak Boleh Timpa", DUP_PRICE)?;
    let p_exist = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: ActorId::from_bytes(s.actor),
        item_id: ItemId::from_bytes(item_exist),
        sku: Some("REAL-SKU".to_owned()),
        item_name: Some("Barang Asli".to_owned()),
        selling_price_minor: Some(10_000),
        cost_price_minor: Some(EXISTING_COST),
        payout_minor: Some(0),
        is_active: Some(true),
    })?;
    let p_exist_qsku = qsku_payload(s.actor, item_exist, "Jangan Timpa Asli", DUP_PRICE)?;

    append_event(
        &mut su,
        &mut s,
        id_n(0x91, 1),
        "FORBIDDEN",
        &p_new,
        None,
        &[],
    )?;
    append_event(
        &mut su,
        &mut s,
        id_n(0x91, 2),
        "FORBIDDEN",
        &p_new_dup,
        None,
        &[],
    )?;
    append_event(
        &mut su,
        &mut s,
        id_n(0x91, 3),
        "FORBIDDEN",
        &p_exist,
        None,
        &[],
    )?;
    append_event(
        &mut su,
        &mut s,
        id_n(0x91, 4),
        "FORBIDDEN",
        &p_exist_qsku,
        None,
        &[],
    )?;

    let report = run_projection_batch(
        &mut proj,
        &s.session,
        &s.tenant,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(report.catalog_events_projected, 4);

    let (tb, nb, eb): (&[u8], &[u8], &[u8]) = (&s.tenant, &item_new, &item_exist);
    let r_new = su.query_one("SELECT item_name, selling_price_minor, is_active FROM atago.cashier_catalog_projections WHERE tenant_id = encode($1::bytea,'hex')::uuid AND item_id = encode($2::bytea,'hex')::uuid", &[&tb, &nb])?;
    assert_eq!(r_new.get::<_, String>(0), "Air Mineral");
    assert_eq!(r_new.get::<_, i64>(1), QSKU_PRICE);
    assert!(r_new.get::<_, bool>(2));
    let c_new = su.query_one("SELECT cost_price_minor, selling_price_minor, margin_minor, payout_minor FROM atago.item_cost_projections WHERE tenant_id = encode($1::bytea,'hex')::uuid AND item_id = encode($2::bytea,'hex')::uuid", &[&tb, &nb])?;
    assert_eq!(c_new.get::<_, Option<i64>>(0), None);
    assert_eq!(c_new.get::<_, Option<i64>>(1), Some(QSKU_PRICE));
    assert_eq!(c_new.get::<_, Option<i64>>(2), None);
    assert_eq!(c_new.get::<_, i64>(3), 0);

    let r_ex = su.query_one("SELECT sku, item_name, selling_price_minor FROM atago.cashier_catalog_projections WHERE tenant_id = encode($1::bytea,'hex')::uuid AND item_id = encode($2::bytea,'hex')::uuid", &[&tb, &eb])?;
    assert_eq!(r_ex.get::<_, String>(0), "REAL-SKU");
    assert_eq!(r_ex.get::<_, String>(1), "Barang Asli");
    assert_eq!(r_ex.get::<_, i64>(2), 10_000);
    let c_ex = su.query_one("SELECT cost_price_minor FROM atago.item_cost_projections WHERE tenant_id = encode($1::bytea,'hex')::uuid AND item_id = encode($2::bytea,'hex')::uuid", &[&tb, &eb])?;
    assert_eq!(c_ex.get::<_, Option<i64>>(0), Some(EXISTING_COST));
    Ok(())
}

#[test]
#[ignore]
fn db_quick_sku_create_rejects_general_reversal() -> TestResult {
    let mut su = connect_as(None)?;
    let mut s = seed_tenant(&mut su, 2)?;
    let mut proj = connect_as(Some("atago_projector"))?;
    let parent_ev = id_n(0x92, 1);
    let rev_ev = id_n(0x92, 2);
    let p_new = qsku_payload(s.actor, id_n(0x82, 1), "Kerupuk", QSKU_PRICE)?;
    append_event(&mut su, &mut s, parent_ev, "FORBIDDEN", &p_new, None, &[])?;
    let _ = run_projection_batch(
        &mut proj,
        &s.session,
        &s.tenant,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;

    let e1 = id_n(0xe2, 1);
    let e2 = id_n(0xe2, 2);
    let body = encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&s.actor)),
        (KEY_REVERSAL_OF, CborValue::Bytes(&parent_ev)),
        (
            KEY_ENTRIES,
            CborValue::MapList(vec![
                vec![
                    (KEY_ENTRY_ID, CborValue::Bytes(&e1)),
                    (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
                    (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                    (KEY_AMOUNT_MINOR, CborValue::Uint(1_000)),
                ],
                vec![
                    (KEY_ENTRY_ID, CborValue::Bytes(&e2)),
                    (KEY_ACCOUNT_CODE, CborValue::Text("SALES")),
                    (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                    (KEY_AMOUNT_MINOR, CborValue::Uint(1_000)),
                ],
            ]),
        ),
    ]))?;
    let rev_payload = encode_validated_payload(
        MIN_SCHEMA_VERSION,
        "expense_reversal",
        &body,
        &ActorId::from_bytes(s.actor),
    )?;
    let rev_rows = vec![
        JournalRow {
            entry_id: e1,
            account_code: "CASH".to_owned(),
            side: JournalSide::Debit,
            amount_minor: 1_000,
        },
        JournalRow {
            entry_id: e2,
            account_code: "SALES".to_owned(),
            side: JournalSide::Credit,
            amount_minor: 1_000,
        },
    ];
    append_event(
        &mut su,
        &mut s,
        rev_ev,
        "REQUIRED",
        &rev_payload,
        Some(parent_ev),
        &rev_rows,
    )?;
    let err = run_projection_batch(
        &mut proj,
        &s.session,
        &s.tenant,
        DEFAULT_PROJECTION_BATCH_SIZE,
    );
    assert!(matches!(err, Err(ProjectorError::InvalidReversalTarget)));
    Ok(())
}

#[test]
#[ignore]
fn db_option_a_sale_v2_for_missing_quick_sku_sets_needs_review() -> TestResult {
    let mut su = connect_as(None)?;
    let mut s = seed_tenant(&mut su, 3)?;
    let mut proj = connect_as(Some("atago_projector"))?;
    let item = id_n(0x83, 1);
    let loc = id_n(0x84, 1);
    let (sale_payload, sale_rows) =
        sale_v2_payload(s.actor, item, loc, id_n(0xe3, 1), id_n(0xe3, 2))?;
    append_event(
        &mut su,
        &mut s,
        id_n(0x93, 1),
        "REQUIRED",
        &sale_payload,
        None,
        &sale_rows,
    )?;
    let report = run_projection_batch(
        &mut proj,
        &s.session,
        &s.tenant,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(report.sales_projected, 1);

    let (tb, ib): (&[u8], &[u8]) = (&s.tenant, &item);
    let bal_review: bool = su.query_one("SELECT needs_review FROM atago.stock_balances WHERE tenant_id = encode($1::bytea,'hex')::uuid AND item_id = encode($2::bytea,'hex')::uuid", &[&tb, &ib])?.get(0);
    assert!(bal_review);
    Ok(())
}
