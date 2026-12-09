//! End-to-end PostgreSQL tests for schema-2 `sale` stock projection: FEFO deduction, HPP MAC,
//! recipe (BOM) component deduction, and serial `SOLD` marking (Fase 12B-3, irisan 3C;
//! SPEC-12B1B-002/-004/-010). Executed via `scripts/test_db_projector.sh`.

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
use atago_core::constants::{EXT_NS_STEP_UP, SALE_V2_SCHEMA_VERSION};
use atago_core::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::pos_m1::POS_M1_SCHEMA_VERSION;
use atago_core::sale_journal_match::{ACCOUNT_CASH_DRAWER, ACCOUNT_SALES};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls, Transaction};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];
type MacSnapshot = (String, i64, i64, bool);
type CatalogFlags = (bool, bool, bool);

const LOW: Bytes16 = [0x11; 16];
const UNIT: u64 = 10_000;
const BASE_US: i64 = 1_794_000_000_000_000;
const EVENT_SPACING_US: i64 = 10;
const NO_EXPIRY: &str = "infinity";
const EXPIRY_NEAR: &str = "2027-02-15";
const EXPIRY_FAR: &str = "2027-06-01";
const UNSUPPORTED_SALE_SCHEMA: u64 = 3;
const LOC_A: u8 = 1;
const ITEM_A: u8 = 1;
const ITEM_B: u8 = 2;
const ITEM_P: u8 = 4;
const ITEM_C1: u8 = 5;
const ITEM_C2: u8 = 6;
const ITEM_S: u8 = 7;
const ITEM_W: u8 = 8;
/// Track inventory, not consignment, no serial.
const CAT_PLAIN: CatalogFlags = (true, false, false);
/// Track inventory, not consignment, serial required.
const CAT_SERIAL: CatalogFlags = (true, false, true);
/// Track inventory, consignment (owner's stock cost is not ours).
const CAT_CONSIGN: CatalogFlags = (true, true, false);
/// Service item: no inventory tracking.
const CAT_SERVICE: CatalogFlags = (false, false, false);

fn id_n(tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x3c, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn eid(no: u8, ev: u8, k: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x3c, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, no, ev, 0x99, k,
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
    let name = format!("Warung Sale Stock {no}");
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

fn seed_tenant(su: &mut Client, no: u8) -> Result<Tenant, Box<dyn std::error::Error>> {
    let tenant = id_n(0x34, no);
    let device = id_n(0xd4, no);
    let actor = id_n(0xa4, no);
    let session = id_n(0x54, no);
    insert_tenant_and_device(su, &tenant, &device, no)?;
    insert_actor_and_session(su, &tenant, &device, (&actor, &session))?;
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

// ------------------------------------------------------- schema-2 sale payload builder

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
    let sorted = rows
        .into_iter()
        .map(|mut row| {
            sort_map(&mut row);
            row
        })
        .collect();
    CborValue::MapList(sorted)
}

struct SaleLine<'a> {
    item: u8,
    units: u64,
    price: u64,
    serials: Vec<&'a str>,
}

struct SalePlan<'a> {
    no: u8,
    ev: u8,
    lines: &'a [SaleLine<'a>],
    container_item: Option<u8>,
    ledger_skew: i64,
    schema: u64,
    authorized: bool,
}

struct SaleIds {
    intent: Bytes16,
    location: Bytes16,
    container: Bytes16,
    items: Vec<Bytes16>,
    entry_debit: Bytes16,
    entry_credit: Bytes16,
}

fn plan<'a>(tn: &Tenant, ev: u8, lines: &'a [SaleLine<'a>]) -> SalePlan<'a> {
    SalePlan {
        no: tn.tag,
        ev,
        lines,
        container_item: None,
        ledger_skew: 0,
        schema: SALE_V2_SCHEMA_VERSION,
        authorized: false,
    }
}

fn sale_total(lines: &[SaleLine<'_>]) -> u64 {
    lines.iter().map(|l| l.units * l.price).sum()
}

fn sale_ids(p: &SalePlan<'_>) -> SaleIds {
    SaleIds {
        intent: id_n(0x61, p.ev),
        location: id_n(0x70, LOC_A),
        container: id_n(0x50, p.container_item.unwrap_or(0)),
        items: p.lines.iter().map(|l| id_n(0x50, l.item)).collect(),
        entry_debit: eid(p.no, p.ev, 1),
        entry_credit: eid(p.no, p.ev, 2),
    }
}

fn line_rows<'a>(lines: &'a [SaleLine<'a>], ids: &'a SaleIds) -> CborValue<'a> {
    let rows: Vec<Vec<(&str, CborValue<'_>)>> = lines
        .iter()
        .zip(ids.items.iter())
        .map(|(line, item_id)| {
            let subtotal = line.units * line.price;
            vec![
                ("item_id", CborValue::Bytes(item_id)),
                ("uom_code", CborValue::Text("PCS")),
                ("qty_scaled", CborValue::Uint(line.units * UNIT)),
                ("base_qty_scaled", CborValue::Uint(line.units * UNIT)),
                ("unit_price_minor", CborValue::Uint(line.price)),
                ("line_subtotal_minor", CborValue::Uint(subtotal)),
                ("line_discount_minor", CborValue::Uint(0)),
                ("line_net_minor", CborValue::Uint(subtotal)),
                ("serial_numbers", CborValue::TextList(line.serials.clone())),
            ]
        })
        .collect();
    cbor_map_list(rows)
}

fn payment_rows<'a>(total: u64) -> CborValue<'a> {
    cbor_map_list(vec![vec![
        ("method_code", CborValue::Text("CASH")),
        ("amount_minor", CborValue::Uint(total)),
        ("external_ref", CborValue::Text("")),
    ]])
}

fn sembako_pack<'a>(lines: &'a [SaleLine<'a>], ids: &'a SaleIds, total: u64) -> CborValue<'a> {
    cbor_map(vec![
        ("client_intent_id", CborValue::Bytes(&ids.intent)),
        ("location_id", CborValue::Bytes(&ids.location)),
        ("receipt_seq", CborValue::Uint(1)),
        ("order_label", CborValue::Text("")),
        ("policy_epoch", CborValue::Uint(1)),
        ("price_book_code", CborValue::Text("WALK_IN")),
        ("tax_mode", CborValue::Text("NONE")),
        ("service_charge_bps", CborValue::Uint(0)),
        ("service_charge_minor", CborValue::Uint(0)),
        ("tax_bps", CborValue::Uint(0)),
        ("tax_minor", CborValue::Uint(0)),
        ("lines", line_rows(lines, ids)),
        ("manual_discount_minor", CborValue::Uint(0)),
        ("rounding_direction", CborValue::Text("NONE")),
        ("rounding_minor", CborValue::Uint(0)),
        ("payment_legs", payment_rows(total)),
    ])
}

fn container_ext<'a>(ids: &'a SaleIds) -> CborValue<'a> {
    let rows = vec![vec![
        ("container_item_id", CborValue::Bytes(&ids.container)),
        ("sold_full_qty_scaled", CborValue::Uint(UNIT)),
        ("empty_returned_qty_scaled", CborValue::Uint(UNIT)),
        ("bought_or_deposit_qty_scaled", CborValue::Uint(0)),
        ("loan_qty_scaled", CborValue::Uint(0)),
    ]];
    cbor_map(vec![
        ("location_id", CborValue::Bytes(&ids.location)),
        ("containers", cbor_map_list(rows)),
    ])
}

fn entry_rows<'a>(ids: &'a SaleIds, total: u64) -> CborValue<'a> {
    cbor_map_list(vec![
        vec![
            ("entry_id", CborValue::Bytes(&ids.entry_debit)),
            ("account_code", CborValue::Text(ACCOUNT_CASH_DRAWER)),
            ("direction", CborValue::Text("DEBIT")),
            ("amount_minor", CborValue::Uint(total)),
        ],
        vec![
            ("entry_id", CborValue::Bytes(&ids.entry_credit)),
            ("account_code", CborValue::Text(ACCOUNT_SALES)),
            ("direction", CborValue::Text("CREDIT")),
            ("amount_minor", CborValue::Uint(total)),
        ],
    ])
}

fn ledger_rows(ids: &SaleIds, amount: i64) -> Vec<JournalRow> {
    vec![
        JournalRow {
            entry_id: ids.entry_debit,
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Debit,
            amount_minor: amount,
        },
        JournalRow {
            entry_id: ids.entry_credit,
            account_code: ACCOUNT_SALES.to_owned(),
            side: JournalSide::Credit,
            amount_minor: amount,
        },
    ]
}

fn build_sale(p: &SalePlan<'_>) -> Result<Prepared, Box<dyn std::error::Error>> {
    let total = sale_total(p.lines);
    let ids = sale_ids(p);
    let mut ext = vec![("sembako_pack", sembako_pack(p.lines, &ids, total))];
    if p.authorized {
        let evidence = StepUpEvidence {
            reason_code: StepUpReasonCode::NegativeStockOverride,
            threshold_value: 0,
            observed_value: 1,
        };
        let cbor = to_step_up_cbor(&evidence).map_err(|_| "SETUP: step_up gagal")?;
        ext.push((EXT_NS_STEP_UP, cbor));
    }
    if p.container_item.is_some() {
        ext.push(("container", container_ext(&ids)));
    }
    let body = vec![
        ("actor_id", CborValue::Bytes(&LOW)),
        ("ext", cbor_map(ext)),
        ("entries", entry_rows(&ids, total)),
    ];
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(p.schema)),
        (
            "type",
            CborValue::Text(if p.authorized {
                "sale_authorized"
            } else {
                "sale"
            }),
        ),
        ("body", cbor_map(body)),
    ]);
    let payload = encode(&root).map_err(|_| "SETUP: encode sale gagal")?;
    let amount = i64::try_from(total)? + p.ledger_skew;
    Ok(Prepared {
        payload,
        policy: "REQUIRED",
        rows: ledger_rows(&ids, amount),
    })
}

/// Hand-built `sale_reversal` (schema 1) pointing at event `1`; the official encoder cannot
/// build one for a schema-2 parent because it parses the parent as schema 1.
fn build_reversal(no: u8, ev: u8, amount: u64) -> Result<Prepared, Box<dyn std::error::Error>> {
    let (r1, r2) = (eid(no, ev, 1), eid(no, ev, 2));
    let parent = id_n(0x41, 1);
    let entries = cbor_map_list(vec![
        vec![
            ("entry_id", CborValue::Bytes(&r1)),
            ("account_code", CborValue::Text(ACCOUNT_SALES)),
            ("direction", CborValue::Text("DEBIT")),
            ("amount_minor", CborValue::Uint(amount)),
        ],
        vec![
            ("entry_id", CborValue::Bytes(&r2)),
            ("account_code", CborValue::Text(ACCOUNT_CASH_DRAWER)),
            ("direction", CborValue::Text("CREDIT")),
            ("amount_minor", CborValue::Uint(amount)),
        ],
    ]);
    let body = vec![
        ("actor_id", CborValue::Bytes(&LOW)),
        ("reversal_of", CborValue::Bytes(&parent)),
        ("entries", entries),
    ];
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        ("type", CborValue::Text("sale_reversal")),
        ("body", cbor_map(body)),
    ]);
    let payload = encode(&root).map_err(|_| "SETUP: encode sale_reversal gagal")?;
    let signed = i64::try_from(amount)?;
    let rows = vec![
        JournalRow {
            entry_id: r1,
            account_code: ACCOUNT_SALES.to_owned(),
            side: JournalSide::Debit,
            amount_minor: signed,
        },
        JournalRow {
            entry_id: r2,
            account_code: ACCOUNT_CASH_DRAWER.to_owned(),
            side: JournalSide::Credit,
            amount_minor: signed,
        },
    ];
    Ok(Prepared {
        payload,
        policy: "REQUIRED",
        rows,
    })
}

fn append_sale(su: &mut Client, tn: &mut Tenant, p: &SalePlan<'_>) -> TestResult {
    let prepared = build_sale(p)?;
    let at = i64::from(p.ev) * EVENT_SPACING_US;
    append_event(su, tn, p.ev, at, &prepared)
}

fn sell(su: &mut Client, tn: &mut Tenant, proj: &mut Client, p: &SalePlan<'_>) -> TestResult {
    append_sale(su, tn, p)?;
    project(proj, tn)
}

fn one_line_sale(item: u8, units: u64, price: u64) -> Vec<SaleLine<'static>> {
    vec![SaleLine {
        item,
        units,
        price,
        serials: Vec::new(),
    }]
}

// ------------------------------------------------------------------- seeding (superuser)

fn seed_catalog(su: &mut Client, tn: &Tenant, item: u8, flags: CatalogFlags) -> TestResult {
    let tb: &[u8] = &tn.id;
    let ib = id_n(0x50, item);
    let lb = id_n(0x70, LOC_A);
    let (ib, lb): (&[u8], &[u8]) = (&ib, &lb);
    let actor: &[u8] = &LOW;
    let (track, consignment, serial) = flags;
    su.execute(
        "INSERT INTO atago.catalog_uoms (
            tenant_id, item_id, location_id, base_uom_code, allow_open_price, min_unit_price_minor,
            track_inventory, is_consignment, require_serial, tax_mode, tax_bps,
            win_occurred_at_us, win_actor_id, win_event_id
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, 'PCS', false, 0, $4, $5, $6, 'NONE', 0, 0, $7, $7
        )",
        &[&tb, &ib, &lb, &track, &consignment, &serial, &actor],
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
    let tb: &[u8] = &tn.id;
    let ib = id_n(0x50, item);
    let lb = id_n(0x70, LOC_A);
    let (ib, lb): (&[u8], &[u8]) = (&ib, &lb);
    let qty = format!("{units}.0000");
    su.execute(
        "INSERT INTO atago.stock_balances (
            tenant_id, location_id, item_id, batch_code, expiry_date, qty
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5::text::date, $6::text::numeric(18,4)
        )",
        &[&tb, &lb, &ib, &batch, &expiry, &qty],
    )?;
    Ok(())
}

fn seed_mac(su: &mut Client, tn: &Tenant, item: u8, units: u64, total_cost: i64) -> TestResult {
    let tb: &[u8] = &tn.id;
    let ib = id_n(0x50, item);
    let lb = id_n(0x70, LOC_A);
    let (ib, lb): (&[u8], &[u8]) = (&ib, &lb);
    let qty = format!("{units}.0000");
    let avg = total_cost / i64::try_from(units)?;
    su.execute(
        "INSERT INTO atago.stock_cost_balances (
            tenant_id, location_id, item_id, owned_qty, total_cost_minor, avg_unit_cost_minor
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4::text::numeric(18,4), $5, $6
        )",
        &[&tb, &lb, &ib, &qty, &total_cost, &avg],
    )?;
    Ok(())
}

fn seed_bom(su: &mut Client, tn: &Tenant, parent: u8, parts: &[(u8, i64)]) -> TestResult {
    let tb: &[u8] = &tn.id;
    let pb = id_n(0x50, parent);
    let pb: &[u8] = &pb;
    let actor: &[u8] = &LOW;
    su.execute(
        "INSERT INTO atago.item_boms (
            tenant_id, parent_item_id, win_occurred_at_us, win_actor_id, win_event_id
        ) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 0, $3, $3)",
        &[&tb, &pb, &actor],
    )?;
    for (component, qty_scaled) in parts {
        let cb = id_n(0x50, *component);
        let cb: &[u8] = &cb;
        su.execute(
            "INSERT INTO atago.item_bom_components (
                tenant_id, parent_item_id, component_item_id, component_base_qty_scaled
            ) VALUES (
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid, $4
            )",
            &[&tb, &pb, &cb, qty_scaled],
        )?;
    }
    Ok(())
}

fn seed_serial(su: &mut Client, tn: &Tenant, item: u8, serial: &str) -> TestResult {
    let tb: &[u8] = &tn.id;
    let ib = id_n(0x50, item);
    let lb = id_n(0x70, LOC_A);
    let seed_event = id_n(0x41, 0);
    let (ib, lb, sb): (&[u8], &[u8], &[u8]) = (&ib, &lb, &seed_event);
    su.execute(
        "INSERT INTO atago.serial_numbers (
            tenant_id, item_id, serial_number, location_id, status, last_event_id
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3,
            encode($4::bytea, 'hex')::uuid, 'IN_STOCK', encode($5::bytea, 'hex')::uuid
        )",
        &[&tb, &ib, &serial, &lb, &sb],
    )?;
    Ok(())
}

fn seed_recipe_world(su: &mut Client, tn: &Tenant) -> TestResult {
    for item in [ITEM_P, ITEM_C1, ITEM_C2] {
        seed_catalog(su, tn, item, CAT_PLAIN)?;
    }
    seed_bom(su, tn, ITEM_P, &[(ITEM_C1, 5_000), (ITEM_C2, 20_000)])?;
    seed_stock(su, tn, ITEM_P, "", NO_EXPIRY, 7)?;
    seed_stock(su, tn, ITEM_C1, "", NO_EXPIRY, 10)?;
    seed_stock(su, tn, ITEM_C2, "", NO_EXPIRY, 10)?;
    seed_mac(su, tn, ITEM_C1, 10, 5_000)?;
    seed_mac(su, tn, ITEM_C2, 10, 20_000)
}

// --------------------------------------------------------------------------- reading

fn read_mac(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
) -> Result<Option<MacSnapshot>, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let lb = id_n(0x70, LOC_A);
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

fn read_bal(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
    batch: &str,
    expiry: &str,
) -> Result<Option<(String, bool)>, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let lb = id_n(0x70, LOC_A);
    let ib = id_n(0x50, item);
    let (lb, ib): (&[u8], &[u8]) = (&lb, &ib);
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

fn read_serial(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
    serial: &str,
) -> Result<Option<(String, bool)>, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let ib = id_n(0x50, item);
    let ib: &[u8] = &ib;
    let row = su.query_opt(
        "SELECT status, needs_review FROM atago.serial_numbers
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND item_id = encode($2::bytea, 'hex')::uuid AND serial_number = $3",
        &[&tb, &ib, &serial],
    )?;
    Ok(row.map(|r| (r.get(0), r.get(1))))
}

fn read_event_status(
    su: &mut Client,
    tn: &Tenant,
    ev: u8,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let eb = id_n(0x41, ev);
    let eb: &[u8] = &eb;
    let row = su.query_opt(
        "SELECT status FROM atago.projected_events
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb],
    )?;
    Ok(row.map(|r| r.get(0)))
}

fn qty_review(qty: &str, review: bool) -> Option<(String, bool)> {
    Some((qty.to_owned(), review))
}

fn mac(qty: &str, total: i64, avg: i64, review: bool) -> Option<MacSnapshot> {
    Some((qty.to_owned(), total, avg, review))
}

fn expect_bal(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
    batch: &str,
    expiry: &str,
    expected: (&str, bool),
) -> TestResult {
    let actual = read_bal(su, tn, item, batch, expiry)?;
    assert_eq!(actual, qty_review(expected.0, expected.1));
    Ok(())
}

fn expect_mac(su: &mut Client, tn: &Tenant, item: u8, expected: Option<MacSnapshot>) -> TestResult {
    assert_eq!(read_mac(su, tn, item)?, expected);
    Ok(())
}

fn expect_serial(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
    serial: &str,
    expected: (&str, bool),
) -> TestResult {
    let actual = read_serial(su, tn, item, serial)?;
    assert_eq!(actual, qty_review(expected.0, expected.1));
    Ok(())
}

fn expect_status(su: &mut Client, tn: &Tenant, ev: u8, expected: Option<&str>) -> TestResult {
    let actual = read_event_status(su, tn, ev)?;
    assert_eq!(actual.as_deref(), expected);
    Ok(())
}

fn sell_serials(
    su: &mut Client,
    tn: &mut Tenant,
    proj: &mut Client,
    ev: u8,
    sold: (u64, Vec<&'static str>),
) -> TestResult {
    let lines = [SaleLine {
        item: ITEM_S,
        units: sold.0,
        price: 3_000,
        serials: sold.1,
    }];
    let p = plan(tn, ev, &lines);
    sell(su, tn, proj, &p)
}

fn project_result(proj: &mut Client, tn: &Tenant) -> Result<(), ProjectorError> {
    run_projection_batch(proj, &tn.session, &tn.id, DEFAULT_PROJECTION_BATCH_SIZE).map(|_| ())
}

fn expect_reversal_rejected(proj: &mut Client, tn: &Tenant) {
    assert!(matches!(
        project_result(proj, tn),
        Err(ProjectorError::InvalidReversalTarget)
    ));
}

// ----------------------------------------------------------------------------- tests

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_deducts_fefo_batches_and_mac_cost_idempotently() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(1)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "B-NEAR", EXPIRY_NEAR, 3)?;
    seed_stock(&mut su, &tn, ITEM_A, "B-FAR", EXPIRY_FAR, 7)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 4, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_bal(
        &mut su,
        &tn,
        ITEM_A,
        "B-NEAR",
        EXPIRY_NEAR,
        ("0.0000", false),
    )?;
    expect_bal(&mut su, &tn, ITEM_A, "B-FAR", EXPIRY_FAR, ("6.0000", false))?;
    expect_mac(&mut su, &tn, ITEM_A, mac("6.0000", 6_000, 1_000, false))?;
    expect_status(&mut su, &tn, 1, Some("ACTIVE"))?;
    project(&mut proj, &tn)?;
    expect_bal(&mut su, &tn, ITEM_A, "B-FAR", EXPIRY_FAR, ("6.0000", false))?;
    expect_mac(&mut su, &tn, ITEM_A, mac("6.0000", 6_000, 1_000, false))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_oversell_goes_negative_and_is_flagged_not_rejected() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(2)?;
    seed_catalog(&mut su, &tn, ITEM_B, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_B, "B1", EXPIRY_NEAR, 2)?;
    seed_mac(&mut su, &tn, ITEM_B, 2, 2_000)?;
    let lines = one_line_sale(ITEM_B, 5, 1_000);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_bal(&mut su, &tn, ITEM_B, "B1", EXPIRY_NEAR, ("0.0000", false))?;
    expect_bal(&mut su, &tn, ITEM_B, "", NO_EXPIRY, ("-3.0000", true))?;
    let cost = read_mac(&mut su, &tn, ITEM_B)?.ok_or("baris HPP hilang")?;
    assert_eq!(cost.0, "-3.0000");
    assert!(cost.3);
    expect_status(&mut su, &tn, 1, Some("ACTIVE"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_of_recipe_item_deducts_components_only() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(3)?;
    seed_recipe_world(&mut su, &tn)?;
    let lines = one_line_sale(ITEM_P, 3, 1_000);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_bal(&mut su, &tn, ITEM_P, "", NO_EXPIRY, ("7.0000", false))?;
    expect_bal(&mut su, &tn, ITEM_C1, "", NO_EXPIRY, ("8.5000", false))?;
    expect_bal(&mut su, &tn, ITEM_C2, "", NO_EXPIRY, ("4.0000", false))?;
    expect_mac(&mut su, &tn, ITEM_C1, mac("8.5000", 4_250, 500, false))?;
    expect_mac(&mut su, &tn, ITEM_C2, mac("4.0000", 8_000, 2_000, false))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_marks_serials_sold_and_flags_duplicate_serial_without_rejecting() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(4)?;
    seed_catalog(&mut su, &tn, ITEM_S, CAT_SERIAL)?;
    seed_stock(&mut su, &tn, ITEM_S, "", NO_EXPIRY, 5)?;
    seed_mac(&mut su, &tn, ITEM_S, 5, 5_000)?;
    seed_serial(&mut su, &tn, ITEM_S, "SN-A")?;
    seed_serial(&mut su, &tn, ITEM_S, "SN-B")?;
    let first = (2, vec!["SN-A", "SN-B"]);
    sell_serials(&mut su, &mut tn, &mut proj, 1, first)?;
    expect_serial(&mut su, &tn, ITEM_S, "SN-A", ("SOLD", false))?;
    expect_serial(&mut su, &tn, ITEM_S, "SN-B", ("SOLD", false))?;
    sell_serials(&mut su, &mut tn, &mut proj, 2, (1, vec!["SN-A"]))?;
    expect_serial(&mut su, &tn, ITEM_S, "SN-A", ("SOLD", true))?;
    expect_status(&mut su, &tn, 2, Some("ACTIVE"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_with_container_ext_is_accepted_and_leaves_container_stock_untouched() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(5)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_catalog(&mut su, &tn, ITEM_W, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_stock(&mut su, &tn, ITEM_W, "", NO_EXPIRY, 5)?;
    let lines = one_line_sale(ITEM_A, 2, 4_000);
    let p = SalePlan {
        container_item: Some(ITEM_W),
        ..plan(&tn, 1, &lines)
    };
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("8.0000", false))?;
    expect_bal(&mut su, &tn, ITEM_W, "", NO_EXPIRY, ("5.0000", false))?;
    expect_status(&mut su, &tn, 1, Some("ACTIVE"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_with_ledger_journal_mismatch_is_rejected_and_changes_nothing() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(6)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 2, 4_000);
    let p = SalePlan {
        ledger_skew: 1,
        ..plan(&tn, 1, &lines)
    };
    append_sale(&mut su, &mut tn, &p)?;
    let result = project_result(&mut proj, &tn);
    assert!(matches!(
        result,
        Err(ProjectorError::JournalEntriesMismatch)
    ));
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("10.0000", false))?;
    expect_status(&mut su, &tn, 1, None)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_of_consignment_item_deducts_physical_stock_but_not_hpp() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(7)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_CONSIGN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 4, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("6.0000", false))?;
    expect_mac(&mut su, &tn, ITEM_A, mac("10.0000", 10_000, 1_000, false))?;
    expect_status(&mut su, &tn, 1, Some("ACTIVE"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_of_service_item_touches_neither_stock_nor_hpp() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(8)?;
    seed_catalog(&mut su, &tn, ITEM_B, CAT_SERVICE)?;
    let lines = one_line_sale(ITEM_B, 3, 1_000);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    assert_eq!(read_bal(&mut su, &tn, ITEM_B, "", NO_EXPIRY)?, None);
    expect_mac(&mut su, &tn, ITEM_B, None)?;
    expect_status(&mut su, &tn, 1, Some("ACTIVE"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_with_unsupported_schema_is_rejected_and_changes_nothing() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(9)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    let lines = one_line_sale(ITEM_A, 2, 4_000);
    let p = SalePlan {
        schema: UNSUPPORTED_SALE_SCHEMA,
        ..plan(&tn, 1, &lines)
    };
    append_sale(&mut su, &mut tn, &p)?;
    let result = project_result(&mut proj, &tn);
    assert!(matches!(result, Err(ProjectorError::MalformedEventPayload)));
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("10.0000", false))?;
    expect_status(&mut su, &tn, 1, None)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn reversal_of_schema_two_sale_restores_stock_and_no_longer_blocks_queue() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(10)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 4, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    let reversal = build_reversal(tn.tag, 2, sale_total(&lines))?;
    let at = 2 * EVENT_SPACING_US;
    append_event_full(&mut su, &mut tn, 2, at, &reversal, Some(id_n(0x41, 1)))?;
    project(&mut proj, &tn)?;
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("10.0000", false))?;
    expect_status(&mut su, &tn, 1, Some("REVERSED"))?;
    expect_status(&mut su, &tn, 2, Some("ACTIVE"))
}

fn seed_cashier_projection(su: &mut Client, tn: &Tenant, item: u8, stock_qty: &str) -> TestResult {
    let tb: &[u8] = &tn.id;
    let ib = id_n(0x50, item);
    let ib: &[u8] = &ib;
    su.execute(
        "INSERT INTO atago.cashier_catalog_projections (
            tenant_id, item_id, sku, item_name, selling_price_minor, stock_qty
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            'SKU-3C', 'Barang 3C', 0, $3::text::numeric(18,4)
        )",
        &[&tb, &ib, &stock_qty],
    )?;
    Ok(())
}

fn read_cashier_qty(
    su: &mut Client,
    tn: &Tenant,
    item: u8,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let ib = id_n(0x50, item);
    let ib: &[u8] = &ib;
    let row = su.query_opt(
        "SELECT stock_qty::text FROM atago.cashier_catalog_projections
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND item_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &ib],
    )?;
    Ok(row.map(|r| r.get(0)))
}

fn count_ledger_entries(su: &mut Client, tn: &Tenant) -> Result<i64, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let row = su.query_one(
        "SELECT count(*) FROM atago.ledger_entries
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;
    Ok(row.get(0))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_does_not_touch_cashier_catalog_projections() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(11)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_cashier_projection(&mut su, &tn, ITEM_A, "10.0000")?;
    let lines = one_line_sale(ITEM_A, 3, 4_000);
    let plan = SalePlan {
        no: tn.tag,
        ev: 1,
        lines: &lines,
        container_item: None,
        ledger_skew: 0,
        schema: SALE_V2_SCHEMA_VERSION,
        authorized: false,
    };
    append_event(&mut su, &mut tn, 1, 10, &build_sale(&plan)?)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        read_cashier_qty(&mut su, &tn, ITEM_A)?,
        Some("10.0000".to_owned()),
        "penjualan schema 2 tidak boleh menyentuh cashier_catalog_projections"
    );
    assert_eq!(
        read_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY)?,
        qty_review("7.0000", false),
        "namun stock_balances harus turun 3"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_adds_no_hpp_ledger_entries() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(12)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 2, 4_000);
    let plan = SalePlan {
        no: tn.tag,
        ev: 1,
        lines: &lines,
        container_item: None,
        ledger_skew: 0,
        schema: SALE_V2_SCHEMA_VERSION,
        authorized: false,
    };
    append_event(&mut su, &mut tn, 1, 10, &build_sale(&plan)?)?;
    let before = count_ledger_entries(&mut su, &tn)?;
    assert_eq!(before, 2, "setup: jurnal awal harus 2 baris (DEBIT/CREDIT)");
    project(&mut proj, &tn)?;
    let after = count_ledger_entries(&mut su, &tn)?;
    assert_eq!(
        after, before,
        "proyeksi schema 2 tidak boleh menambah baris ledger_entries untuk HPP"
    );
    Ok(())
}

// ------------------------------------------- 3E-1a: alokasi stok dan HPP per penjualan

#[derive(Debug, PartialEq, Eq)]
struct AllocRow {
    line_no: i32,
    item: Vec<u8>,
    batch: String,
    expiry: String,
    qty: String,
    cost_minor: i64,
    costed: bool,
    needs_review: bool,
}

fn alloc(
    key: (i32, u8),
    slot: (&str, &str),
    amounts: (&str, i64),
    flags: (bool, bool),
) -> AllocRow {
    AllocRow {
        line_no: key.0,
        item: id_n(0x50, key.1).to_vec(),
        batch: slot.0.to_owned(),
        expiry: slot.1.to_owned(),
        qty: amounts.0.to_owned(),
        cost_minor: amounts.1,
        costed: flags.0,
        needs_review: flags.1,
    }
}

fn read_allocs(
    su: &mut Client,
    tn: &Tenant,
    ev: u8,
) -> Result<Vec<AllocRow>, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let eb = id_n(0x41, ev);
    let eb: &[u8] = &eb;
    let rows = su.query(
        "SELECT line_no, uuid_send(item_id), batch_code, expiry_date::text, qty::text,
                cost_minor, costed, needs_review
         FROM atago.sale_stock_allocations
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND sale_event_id = encode($2::bytea, 'hex')::uuid
         ORDER BY line_no, item_id, expiry_date, batch_code",
        &[&tb, &eb],
    )?;
    Ok(rows
        .iter()
        .map(|r| AllocRow {
            line_no: r.get(0),
            item: r.get(1),
            batch: r.get(2),
            expiry: r.get(3),
            qty: r.get(4),
            cost_minor: r.get(5),
            costed: r.get(6),
            needs_review: r.get(7),
        })
        .collect())
}

fn expect_allocs(su: &mut Client, tn: &Tenant, ev: u8, expected: Vec<AllocRow>) -> TestResult {
    assert_eq!(read_allocs(su, tn, ev)?, expected);
    Ok(())
}

fn seed_two_batches(su: &mut Client, tn: &Tenant, units: (u64, u64)) -> TestResult {
    seed_stock(su, tn, ITEM_A, "N1", EXPIRY_NEAR, units.0)?;
    seed_stock(su, tn, ITEM_A, "F1", EXPIRY_FAR, units.1)
}

fn allocated_cost_total(rows: &[AllocRow]) -> i64 {
    rows.iter().map(|r| r.cost_minor).sum()
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_records_one_row_per_fefo_slice_with_exact_cost_total() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(21)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_two_batches(&mut su, &tn, (3, 7))?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 5, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    let rows = read_allocs(&mut su, &tn, 1)?;
    let after = read_mac(&mut su, &tn, ITEM_A)?.map(|m| m.1);
    assert_eq!(after.map(|t| t + allocated_cost_total(&rows)), Some(10_000));
    let expected = || {
        vec![
            alloc(
                (0, ITEM_A),
                ("N1", EXPIRY_NEAR),
                ("3.0000", 3_000),
                (true, false),
            ),
            alloc(
                (0, ITEM_A),
                ("F1", EXPIRY_FAR),
                ("2.0000", 2_000),
                (true, false),
            ),
        ]
    };
    expect_allocs(&mut su, &tn, 1, expected())?;
    project(&mut proj, &tn)?;
    expect_allocs(&mut su, &tn, 1, expected())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_of_recipe_item_covers_components_only() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(22)?;
    seed_recipe_world(&mut su, &tn)?;
    let lines = one_line_sale(ITEM_P, 4, 9_000);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_allocs(
        &mut su,
        &tn,
        1,
        vec![
            alloc(
                (0, ITEM_C1),
                ("", NO_EXPIRY),
                ("2.0000", 1_000),
                (true, false),
            ),
            alloc(
                (0, ITEM_C2),
                ("", NO_EXPIRY),
                ("8.0000", 16_000),
                (true, false),
            ),
        ],
    )
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_of_consignment_item_is_uncosted_with_zero_cost() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(23)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_CONSIGN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    let lines = one_line_sale(ITEM_A, 3, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_allocs(
        &mut su,
        &tn,
        1,
        vec![alloc(
            (0, ITEM_A),
            ("", NO_EXPIRY),
            ("3.0000", 0),
            (false, false),
        )],
    )?;
    expect_mac(&mut su, &tn, ITEM_A, None)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_skips_service_items() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(24)?;
    seed_catalog(&mut su, &tn, ITEM_W, CAT_SERVICE)?;
    let lines = one_line_sale(ITEM_W, 2, 1_000);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_allocs(&mut su, &tn, 1, Vec::new())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_with_missing_catalog_is_costed_and_flagged() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(25)?;
    seed_stock(&mut su, &tn, ITEM_B, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_B, 10, 10_000)?;
    let lines = one_line_sale(ITEM_B, 2, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_allocs(
        &mut su,
        &tn,
        1,
        vec![alloc(
            (0, ITEM_B),
            ("", NO_EXPIRY),
            ("2.0000", 2_000),
            (true, true),
        )],
    )
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_keeps_repeated_item_lines_apart_by_line_no() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(26)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_two_batches(&mut su, &tn, (3, 7))?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = [
        SaleLine {
            item: ITEM_A,
            units: 2,
            price: 2_500,
            serials: Vec::new(),
        },
        SaleLine {
            item: ITEM_A,
            units: 3,
            price: 2_500,
            serials: Vec::new(),
        },
    ];
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_allocs(
        &mut su,
        &tn,
        1,
        vec![
            alloc(
                (0, ITEM_A),
                ("N1", EXPIRY_NEAR),
                ("2.0000", 2_000),
                (true, false),
            ),
            alloc(
                (1, ITEM_A),
                ("N1", EXPIRY_NEAR),
                ("1.0000", 1_000),
                (true, false),
            ),
            alloc(
                (1, ITEM_A),
                ("F1", EXPIRY_FAR),
                ("2.0000", 2_000),
                (true, false),
            ),
        ],
    )
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_gives_the_rounding_remainder_to_the_last_slice() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(27)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_two_batches(&mut su, &tn, (1, 2))?;
    seed_mac(&mut su, &tn, ITEM_A, 3, 1_000)?;
    let lines = one_line_sale(ITEM_A, 3, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_allocs(
        &mut su,
        &tn,
        1,
        vec![
            alloc(
                (0, ITEM_A),
                ("N1", EXPIRY_NEAR),
                ("1.0000", 333),
                (true, false),
            ),
            alloc(
                (0, ITEM_A),
                ("F1", EXPIRY_FAR),
                ("2.0000", 667),
                (true, false),
            ),
        ],
    )
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_never_leaks_across_tenants() -> TestResult {
    let (mut su_a, mut tn_a, mut proj_a) = setup(28)?;
    let (mut su_b, mut tn_b, mut proj_b) = setup(29)?;
    seed_catalog(&mut su_a, &tn_a, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su_a, &tn_a, ITEM_A, "N1", EXPIRY_NEAR, 5)?;
    seed_mac(&mut su_a, &tn_a, ITEM_A, 5, 5_000)?;
    seed_catalog(&mut su_b, &tn_b, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su_b, &tn_b, ITEM_A, "F1", EXPIRY_FAR, 5)?;
    seed_mac(&mut su_b, &tn_b, ITEM_A, 5, 10_000)?;
    let lines = one_line_sale(ITEM_A, 2, 2_500);
    let pa = plan(&tn_a, 1, &lines);
    sell(&mut su_a, &mut tn_a, &mut proj_a, &pa)?;
    let lines_b = one_line_sale(ITEM_A, 1, 2_500);
    let pb = plan(&tn_b, 1, &lines_b);
    sell(&mut su_b, &mut tn_b, &mut proj_b, &pb)?;
    expect_allocs(
        &mut su_a,
        &tn_a,
        1,
        vec![alloc(
            (0, ITEM_A),
            ("N1", EXPIRY_NEAR),
            ("2.0000", 2_000),
            (true, false),
        )],
    )?;
    expect_allocs(
        &mut su_b,
        &tn_b,
        1,
        vec![alloc(
            (0, ITEM_A),
            ("F1", EXPIRY_FAR),
            ("1.0000", 2_000),
            (true, false),
        )],
    )
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_merges_oversell_slice_with_existing_synthetic_slot() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(30)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 4)?;
    seed_mac(&mut su, &tn, ITEM_A, 4, 4_000)?;
    let lines = one_line_sale(ITEM_A, 10, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_allocs(
        &mut su,
        &tn,
        1,
        vec![alloc(
            (0, ITEM_A),
            ("", NO_EXPIRY),
            ("10.0000", 4_000),
            (true, true),
        )],
    )
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_oversell_splits_cost_between_batch_and_shortfall_slice() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(20)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "N1", EXPIRY_NEAR, 2)?;
    seed_mac(&mut su, &tn, ITEM_A, 2, 2_000)?;
    let lines = one_line_sale(ITEM_A, 5, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_allocs(
        &mut su,
        &tn,
        1,
        vec![
            alloc(
                (0, ITEM_A),
                ("N1", EXPIRY_NEAR),
                ("2.0000", 800),
                (true, false),
            ),
            alloc(
                (0, ITEM_A),
                ("", NO_EXPIRY),
                ("3.0000", 1_200),
                (true, true),
            ),
        ],
    )
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_marks_hpp_row_for_review_when_stock_is_short() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(19)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 4)?;
    seed_mac(&mut su, &tn, ITEM_A, 4, 4_000)?;
    let lines = one_line_sale(ITEM_A, 10, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    let review = read_mac(&mut su, &tn, ITEM_A)?.map(|m| m.3);
    assert_eq!(review, Some(true));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_marks_hpp_row_clean_when_stock_is_enough() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(18)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 3, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    let review = read_mac(&mut su, &tn, ITEM_A)?.map(|m| m.3);
    assert_eq!(review, Some(false));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_hpp_review_is_set_when_catalog_is_missing() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(17)?;
    seed_stock(&mut su, &tn, ITEM_B, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_B, 10, 10_000)?;
    let lines = one_line_sale(ITEM_B, 2, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    let review = read_mac(&mut su, &tn, ITEM_B)?.map(|m| m.3);
    assert_eq!(review, Some(true));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_allocation_hpp_review_is_set_when_physical_stock_is_short_but_hpp_is_enough(
) -> TestResult {
    let (mut su, mut tn, mut proj) = setup(16)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "N1", EXPIRY_NEAR, 2)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 5, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    let review = read_mac(&mut su, &tn, ITEM_A)?.map(|m| m.3);
    assert_eq!(review, Some(true));
    Ok(())
}

// ------------------------------------------- 3E-1b: pembatalan penjualan schema 2

fn reverse_sale(
    su: &mut Client,
    tn: &mut Tenant,
    proj: &mut Client,
    ev: u8,
    lines: &[SaleLine<'_>],
) -> TestResult {
    let reversal = build_reversal(tn.tag, ev, sale_total(lines))?;
    let at = i64::from(ev) * EVENT_SPACING_US;
    append_event_full(su, tn, ev, at, &reversal, Some(id_n(0x41, 1)))?;
    project(proj, tn)
}

fn mac_snapshot(units: &str, total: i64, avg: i64, review: bool) -> Option<MacSnapshot> {
    Some((units.to_owned(), total, avg, review))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_restores_each_batch_and_cost_exactly_and_only_once() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(51)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_two_batches(&mut su, &tn, (3, 7))?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 5, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &lines)?;
    project(&mut proj, &tn)?;
    expect_bal(&mut su, &tn, ITEM_A, "N1", EXPIRY_NEAR, ("3.0000", false))?;
    expect_bal(&mut su, &tn, ITEM_A, "F1", EXPIRY_FAR, ("7.0000", false))?;
    expect_mac(
        &mut su,
        &tn,
        ITEM_A,
        mac_snapshot("10.0000", 10_000, 1_000, false),
    )?;
    expect_status(&mut su, &tn, 1, Some("REVERSED"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_after_oversell_restores_stock_and_keeps_review_flag() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(52)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 4)?;
    seed_mac(&mut su, &tn, ITEM_A, 4, 4_000)?;
    let lines = one_line_sale(ITEM_A, 10, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &lines)?;
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("4.0000", true))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_of_consignment_restores_physical_stock_only() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(53)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_CONSIGN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    let lines = one_line_sale(ITEM_A, 3, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &lines)?;
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("10.0000", false))?;
    expect_mac(&mut su, &tn, ITEM_A, None)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_of_service_only_sale_completes_without_stock_change() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(54)?;
    seed_catalog(&mut su, &tn, ITEM_W, CAT_SERVICE)?;
    let lines = one_line_sale(ITEM_W, 2, 1_000);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &lines)?;
    expect_status(&mut su, &tn, 1, Some("REVERSED"))?;
    expect_allocs(&mut su, &tn, 1, Vec::new())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_leaves_cashier_catalog_projection_untouched() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(55)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_cashier_projection(&mut su, &tn, ITEM_A, "7.0000")?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 4, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &lines)?;
    assert_eq!(
        read_cashier_qty(&mut su, &tn, ITEM_A)?,
        Some("7.0000".to_owned())
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_without_allocations_falls_back_to_synthetic_slot_with_review() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(56)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_two_batches(&mut su, &tn, (3, 7))?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 5, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    su.batch_execute(
        "ALTER TABLE atago.sale_stock_allocations DISABLE TRIGGER trg_sale_stock_allocations_immutable;
         DELETE FROM atago.sale_stock_allocations;
         ALTER TABLE atago.sale_stock_allocations ENABLE TRIGGER trg_sale_stock_allocations_immutable;",
    )?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &lines)?;
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("5.0000", true))?;
    expect_mac(
        &mut su,
        &tn,
        ITEM_A,
        mac_snapshot("10.0000", 10_000, 1_000, true),
    )
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_ledger_rejects_a_second_reversal_and_state_stays_restored() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(57)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 4, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &lines)?;
    let again = build_reversal(tn.tag, 3, sale_total(&lines))?;
    let second = append_event_full(
        &mut su,
        &mut tn,
        3,
        3 * EVENT_SPACING_US,
        &again,
        Some(id_n(0x41, 1)),
    );
    let text = format!("{:?}", second.err());
    assert!(
        text.contains("uq_ledger_single_reversal_per_parent"),
        "{text}"
    );
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("10.0000", false))?;
    expect_status(&mut su, &tn, 1, Some("REVERSED"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_of_missing_parent_is_rejected() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(58)?;
    let lines = one_line_sale(ITEM_A, 1, 2_500);
    let reversal = build_reversal(tn.tag, 2, sale_total(&lines))?;
    append_event_full(
        &mut su,
        &mut tn,
        2,
        2 * EVENT_SPACING_US,
        &reversal,
        Some(id_n(0x41, 1)),
    )?;
    expect_reversal_rejected(&mut proj, &tn);
    expect_status(&mut su, &tn, 2, None)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_with_wrong_amount_is_rejected_and_changes_nothing() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(59)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 4, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    let wrong = build_reversal(tn.tag, 2, sale_total(&lines) + 1)?;
    append_event_full(
        &mut su,
        &mut tn,
        2,
        2 * EVENT_SPACING_US,
        &wrong,
        Some(id_n(0x41, 1)),
    )?;
    assert!(matches!(
        project_result(&mut proj, &tn),
        Err(ProjectorError::JournalEntriesMismatch)
    ));
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("6.0000", false))?;
    expect_status(&mut su, &tn, 1, Some("ACTIVE"))
}

fn serial_sale_lines() -> Vec<SaleLine<'static>> {
    vec![SaleLine {
        item: ITEM_S,
        units: 2,
        price: 3_000,
        serials: vec!["SN-A", "SN-B"],
    }]
}

fn setup_sold_serials(no: u8) -> Result<(Client, Tenant, Client), Box<dyn std::error::Error>> {
    let (mut su, mut tn, mut proj) = setup(no)?;
    seed_catalog(&mut su, &tn, ITEM_S, CAT_SERIAL)?;
    seed_stock(&mut su, &tn, ITEM_S, "", NO_EXPIRY, 5)?;
    seed_mac(&mut su, &tn, ITEM_S, 5, 5_000)?;
    seed_serial(&mut su, &tn, ITEM_S, "SN-A")?;
    seed_serial(&mut su, &tn, ITEM_S, "SN-B")?;
    sell_serials(&mut su, &mut tn, &mut proj, 1, (2, vec!["SN-A", "SN-B"]))?;
    expect_serial(&mut su, &tn, ITEM_S, "SN-A", ("SOLD", false))?;
    expect_serial(&mut su, &tn, ITEM_S, "SN-B", ("SOLD", false))?;
    Ok((su, tn, proj))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_returns_sold_serials_to_in_stock() -> TestResult {
    let (mut su, mut tn, mut proj) = setup_sold_serials(60)?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &serial_sale_lines())?;
    expect_serial(&mut su, &tn, ITEM_S, "SN-A", ("IN_STOCK", false))?;
    expect_serial(&mut su, &tn, ITEM_S, "SN-B", ("IN_STOCK", false))?;
    expect_bal(&mut su, &tn, ITEM_S, "", NO_EXPIRY, ("5.0000", false))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_flags_a_serial_that_is_no_longer_sold() -> TestResult {
    let (mut su, mut tn, mut proj) = setup_sold_serials(61)?;
    let tb: &[u8] = &tn.id;
    let ib = id_n(0x50, ITEM_S);
    let ib: &[u8] = &ib;
    su.execute(
        "UPDATE atago.serial_numbers SET status = 'IN_STOCK'
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND item_id = encode($2::bytea, 'hex')::uuid AND serial_number = 'SN-A'",
        &[&tb, &ib],
    )?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &serial_sale_lines())?;
    expect_serial(&mut su, &tn, ITEM_S, "SN-A", ("IN_STOCK", true))?;
    expect_serial(&mut su, &tn, ITEM_S, "SN-B", ("IN_STOCK", false))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_skips_a_serial_without_a_row() -> TestResult {
    let (mut su, mut tn, mut proj) = setup_sold_serials(62)?;
    let tb: &[u8] = &tn.id;
    let ib = id_n(0x50, ITEM_S);
    let ib: &[u8] = &ib;
    su.execute(
        "DELETE FROM atago.serial_numbers
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND item_id = encode($2::bytea, 'hex')::uuid AND serial_number = 'SN-B'",
        &[&tb, &ib],
    )?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &serial_sale_lines())?;
    assert_eq!(read_serial(&mut su, &tn, ITEM_S, "SN-B")?, None);
    expect_serial(&mut su, &tn, ITEM_S, "SN-A", ("IN_STOCK", false))?;
    expect_status(&mut su, &tn, 1, Some("REVERSED"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_of_sale_authorized_restores_stock_and_cost() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(63)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_two_batches(&mut su, &tn, (3, 7))?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 5, 2_500);
    let p = SalePlan {
        authorized: true,
        ..plan(&tn, 1, &lines)
    };
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_status(&mut su, &tn, 1, Some("ACTIVE"))?;
    expect_bal(&mut su, &tn, ITEM_A, "N1", EXPIRY_NEAR, ("0.0000", false))?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &lines)?;
    expect_bal(&mut su, &tn, ITEM_A, "N1", EXPIRY_NEAR, ("3.0000", false))?;
    expect_bal(&mut su, &tn, ITEM_A, "F1", EXPIRY_FAR, ("7.0000", false))?;
    expect_mac(
        &mut su,
        &tn,
        ITEM_A,
        mac_snapshot("10.0000", 10_000, 1_000, false),
    )?;
    expect_status(&mut su, &tn, 1, Some("REVERSED"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_never_touches_another_tenant() -> TestResult {
    let (mut su_a, mut tn_a, mut proj_a) = setup(64)?;
    let (mut su_b, mut tn_b, mut proj_b) = setup(65)?;
    seed_catalog(&mut su_a, &tn_a, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su_a, &tn_a, ITEM_A, "N1", EXPIRY_NEAR, 5)?;
    seed_mac(&mut su_a, &tn_a, ITEM_A, 5, 5_000)?;
    seed_catalog(&mut su_b, &tn_b, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su_b, &tn_b, ITEM_A, "F1", EXPIRY_FAR, 5)?;
    seed_mac(&mut su_b, &tn_b, ITEM_A, 5, 10_000)?;
    let lines = one_line_sale(ITEM_A, 2, 2_500);
    let pa = plan(&tn_a, 1, &lines);
    sell(&mut su_a, &mut tn_a, &mut proj_a, &pa)?;
    let pb = plan(&tn_b, 1, &lines);
    sell(&mut su_b, &mut tn_b, &mut proj_b, &pb)?;
    let mac_b_before = read_mac(&mut su_b, &tn_b, ITEM_A)?;
    reverse_sale(&mut su_a, &mut tn_a, &mut proj_a, 2, &lines)?;
    expect_bal(
        &mut su_a,
        &tn_a,
        ITEM_A,
        "N1",
        EXPIRY_NEAR,
        ("5.0000", false),
    )?;
    expect_status(&mut su_a, &tn_a, 1, Some("REVERSED"))?;
    expect_bal(
        &mut su_b,
        &tn_b,
        ITEM_A,
        "F1",
        EXPIRY_FAR,
        ("3.0000", false),
    )?;
    expect_status(&mut su_b, &tn_b, 1, Some("ACTIVE"))?;
    assert_eq!(read_mac(&mut su_b, &tn_b, ITEM_A)?, mac_b_before);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_of_service_item_creates_no_stock_row() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(66)?;
    seed_catalog(&mut su, &tn, ITEM_W, CAT_SERVICE)?;
    let lines = one_line_sale(ITEM_W, 2, 1_000);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &lines)?;
    let tb: &[u8] = &tn.id;
    let ib = id_n(0x50, ITEM_W);
    let ib: &[u8] = &ib;
    let row = su.query_one(
        "SELECT count(*) FROM atago.stock_balances
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND item_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &ib],
    )?;
    let rows: i64 = row.get(0);
    assert_eq!(rows, 0);
    expect_status(&mut su, &tn, 1, Some("REVERSED"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_rejects_payload_that_differs_from_its_own_journal() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(67)?;
    seed_catalog(&mut su, &tn, ITEM_A, CAT_PLAIN)?;
    seed_stock(&mut su, &tn, ITEM_A, "", NO_EXPIRY, 10)?;
    seed_mac(&mut su, &tn, ITEM_A, 10, 10_000)?;
    let lines = one_line_sale(ITEM_A, 4, 2_500);
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    let mut reversal = build_reversal(tn.tag, 2, sale_total(&lines) + 1)?;
    for row in &mut reversal.rows {
        row.amount_minor -= 1;
    }
    append_event_full(
        &mut su,
        &mut tn,
        2,
        2 * EVENT_SPACING_US,
        &reversal,
        Some(id_n(0x41, 1)),
    )?;
    assert!(matches!(
        project_result(&mut proj, &tn),
        Err(ProjectorError::JournalEntriesMismatch)
    ));
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("6.0000", false))?;
    expect_status(&mut su, &tn, 1, Some("ACTIVE"))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_v2_reversal_restores_each_line_by_its_own_line_no() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(68)?;
    for item in [ITEM_A, ITEM_B] {
        seed_catalog(&mut su, &tn, item, CAT_PLAIN)?;
        seed_stock(&mut su, &tn, item, "", NO_EXPIRY, 10)?;
        seed_mac(&mut su, &tn, item, 10, 10_000)?;
    }
    let lines = vec![
        SaleLine {
            item: ITEM_A,
            units: 3,
            price: 2_500,
            serials: Vec::new(),
        },
        SaleLine {
            item: ITEM_B,
            units: 4,
            price: 2_500,
            serials: Vec::new(),
        },
    ];
    let p = plan(&tn, 1, &lines);
    sell(&mut su, &mut tn, &mut proj, &p)?;
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("7.0000", false))?;
    expect_bal(&mut su, &tn, ITEM_B, "", NO_EXPIRY, ("6.0000", false))?;
    reverse_sale(&mut su, &mut tn, &mut proj, 2, &lines)?;
    expect_bal(&mut su, &tn, ITEM_A, "", NO_EXPIRY, ("10.0000", false))?;
    expect_bal(&mut su, &tn, ITEM_B, "", NO_EXPIRY, ("10.0000", false))?;
    expect_mac(
        &mut su,
        &tn,
        ITEM_A,
        mac_snapshot("10.0000", 10_000, 1_000, false),
    )?;
    expect_mac(
        &mut su,
        &tn,
        ITEM_B,
        mac_snapshot("10.0000", 10_000, 1_000, false),
    )
}
