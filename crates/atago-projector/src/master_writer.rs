//! Master-data projection writer (Fase 12B-1A slice D1; errata E-046, E-048, E-049, E-054, E-055).
//!
//! All SQL for the eight master-data tables lives here so `worker.rs` stays small. A parent row
//! carries its winner key; a winning event replaces the parent and all of its children inside the
//! caller's transaction. A zero uuid in `location_id` means "central / all locations".

use std::collections::BTreeSet;

use atago_core::catalog_uom_upsert::{
    parse_catalog_uom_upsert_payload, CatalogUomUpsertSpec, PriceTierSpec, UomOptionSpec,
    EVENT_TYPE_CATALOG_UOM_UPSERT,
};
use atago_core::constants::UUID_LEN;
use atago_core::ids::{ActorId, EventId, LocationId};
use atago_core::location_upsert::{
    parse_location_upsert_payload, LocationUpsertSpec, EVENT_TYPE_LOCATION_UPSERT,
};
use atago_core::price_book_upsert::{
    parse_price_book_upsert_payload, PriceBookEntrySpec, PriceBookUpsertSpec,
    EVENT_TYPE_PRICE_BOOK_UPSERT,
};
use atago_core::promo_upsert::{
    parse_promo_upsert_payload, PromoTargetSpec, PromoUpsertSpec, EVENT_TYPE_PROMO_UPSERT,
};
use postgres::types::ToSql;
use postgres::Transaction;

use crate::barcode_warning::{duplicate_barcode_keys, BarcodeKey, BarcodeRow};
use crate::error::{map_pg_error, ProjectorError};
use crate::master_lww::{compare_master_lww, MasterLwwOutcome, MasterWatermark};
use crate::worker::push_json_escaped;

pub(crate) type Param<'a> = &'a (dyn ToSql + Sync);

const KEY_LOCATION: &str = "location_id = encode($2::bytea, 'hex')::uuid";
const KEY_CATALOG: &str = "item_id = encode($2::bytea, 'hex')::uuid \
     AND location_id = encode($3::bytea, 'hex')::uuid";
const KEY_BOOK: &str = "price_book_id = encode($2::bytea, 'hex')::uuid";
const KEY_PROMO: &str = "promo_id = encode($2::bytea, 'hex')::uuid";

const SQL_LOCATION: &str = "INSERT INTO atago.locations ( \
     tenant_id, location_id, location_code, location_name, location_type, is_active, \
     default_tax_mode, default_tax_bps, win_occurred_at_us, win_actor_id, win_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, $5, $6, $7, $8, \
     $9, $10, $11 \
 ) ON CONFLICT (tenant_id, location_id) DO UPDATE SET \
     location_code = EXCLUDED.location_code, location_name = EXCLUDED.location_name, \
     location_type = EXCLUDED.location_type, is_active = EXCLUDED.is_active, \
     default_tax_mode = EXCLUDED.default_tax_mode, default_tax_bps = EXCLUDED.default_tax_bps, \
     win_occurred_at_us = EXCLUDED.win_occurred_at_us, win_actor_id = EXCLUDED.win_actor_id, \
     win_event_id = EXCLUDED.win_event_id";

const SQL_CATALOG_PARENT: &str = "INSERT INTO atago.catalog_uoms ( \
     tenant_id, item_id, location_id, base_uom_code, parent_product_id, variant_attributes, \
     allow_open_price, min_unit_price_minor, track_inventory, is_consignment, require_serial, \
     tax_mode, tax_bps, container_is_returnable, container_deposit_minor, \
     container_sale_price_minor, win_occurred_at_us, win_actor_id, win_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4, encode($5::bytea, 'hex')::uuid, $6::text::jsonb, \
     $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19 \
 ) ON CONFLICT (tenant_id, item_id, location_id) DO UPDATE SET \
     base_uom_code = EXCLUDED.base_uom_code, parent_product_id = EXCLUDED.parent_product_id, \
     variant_attributes = EXCLUDED.variant_attributes, \
     allow_open_price = EXCLUDED.allow_open_price, \
     min_unit_price_minor = EXCLUDED.min_unit_price_minor, \
     track_inventory = EXCLUDED.track_inventory, is_consignment = EXCLUDED.is_consignment, \
     require_serial = EXCLUDED.require_serial, tax_mode = EXCLUDED.tax_mode, \
     tax_bps = EXCLUDED.tax_bps, container_is_returnable = EXCLUDED.container_is_returnable, \
     container_deposit_minor = EXCLUDED.container_deposit_minor, \
     container_sale_price_minor = EXCLUDED.container_sale_price_minor, \
     win_occurred_at_us = EXCLUDED.win_occurred_at_us, win_actor_id = EXCLUDED.win_actor_id, \
     win_event_id = EXCLUDED.win_event_id";

const SQL_OPTION: &str = "INSERT INTO atago.catalog_uom_options ( \
     tenant_id, item_id, location_id, uom_code, barcode, base_units_per_unit_scaled, \
     is_fractional, min_step_scaled, unit_price_minor, auto_unpack \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $9, $10 \
 )";

const SQL_TIER: &str = "INSERT INTO atago.catalog_uom_price_tiers ( \
     tenant_id, item_id, location_id, uom_code, customer_tier_code, min_qty_scaled, \
     unit_price_minor \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7 \
 )";

const SQL_OLD_BARCODES: &str = "SELECT barcode FROM atago.catalog_uom_options \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND item_id = encode($2::bytea, 'hex')::uuid \
   AND location_id = encode($3::bytea, 'hex')::uuid AND barcode <> ''";

const SQL_DEL_TIERS: &str = "DELETE FROM atago.catalog_uom_price_tiers \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND item_id = encode($2::bytea, 'hex')::uuid \
   AND location_id = encode($3::bytea, 'hex')::uuid";

const SQL_DEL_OPTIONS: &str = "DELETE FROM atago.catalog_uom_options \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND item_id = encode($2::bytea, 'hex')::uuid \
   AND location_id = encode($3::bytea, 'hex')::uuid";

const SQL_BARCODE_ROWS: &str = "SELECT uuid_send(item_id), uuid_send(location_id), uom_code \
 FROM atago.catalog_uom_options \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND barcode = $2";

const SQL_SET_WARNING: &str =
    "UPDATE atago.catalog_uom_options SET duplicate_barcode_warning = $5 \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND item_id = encode($2::bytea, 'hex')::uuid \
   AND location_id = encode($3::bytea, 'hex')::uuid AND uom_code = $4 \
   AND duplicate_barcode_warning <> $5";

const SQL_BOOK_PARENT: &str = "INSERT INTO atago.price_books ( \
     tenant_id, price_book_id, price_book_code, location_id, customer_id, is_active, \
     win_occurred_at_us, win_actor_id, win_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, $6, $7, $8, $9 \
 ) ON CONFLICT (tenant_id, price_book_id) DO UPDATE SET \
     price_book_code = EXCLUDED.price_book_code, location_id = EXCLUDED.location_id, \
     customer_id = EXCLUDED.customer_id, is_active = EXCLUDED.is_active, \
     win_occurred_at_us = EXCLUDED.win_occurred_at_us, win_actor_id = EXCLUDED.win_actor_id, \
     win_event_id = EXCLUDED.win_event_id";

const SQL_DEL_BOOK_ENTRIES: &str = "DELETE FROM atago.price_book_entries \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND price_book_id = encode($2::bytea, 'hex')::uuid";

const SQL_BOOK_ENTRY: &str = "INSERT INTO atago.price_book_entries ( \
     tenant_id, price_book_id, item_id, uom_code, unit_price_minor \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4, $5 \
 )";

const SQL_PROMO_PARENT: &str = "INSERT INTO atago.promos ( \
     tenant_id, promo_id, promo_code, location_id, start_at_utc, end_at_utc, discount_type, \
     discount_value, stackable, is_active, win_occurred_at_us, win_actor_id, win_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, $5, $6, $7, $8, $9, $10, $11, $12, $13 \
 ) ON CONFLICT (tenant_id, promo_id) DO UPDATE SET \
     promo_code = EXCLUDED.promo_code, location_id = EXCLUDED.location_id, \
     start_at_utc = EXCLUDED.start_at_utc, end_at_utc = EXCLUDED.end_at_utc, \
     discount_type = EXCLUDED.discount_type, discount_value = EXCLUDED.discount_value, \
     stackable = EXCLUDED.stackable, is_active = EXCLUDED.is_active, \
     win_occurred_at_us = EXCLUDED.win_occurred_at_us, win_actor_id = EXCLUDED.win_actor_id, \
     win_event_id = EXCLUDED.win_event_id";

const SQL_DEL_PROMO_TARGETS: &str = "DELETE FROM atago.promo_targets \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND promo_id = encode($2::bytea, 'hex')::uuid";

const SQL_PROMO_TARGET: &str = "INSERT INTO atago.promo_targets ( \
     tenant_id, promo_id, item_id, uom_code, min_qty_scaled \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4, $5 \
 )";

const SQL_PROJECTED: &str = "INSERT INTO atago.projected_events ( \
     tenant_id, event_id, event_type, status, reversed_by_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
 )";

/// Tenant plus the winner key of the incoming event.
pub(crate) struct Ctx<'a> {
    pub(crate) tenant: &'a [u8],
    pub(crate) mark: MasterWatermark,
}

impl Ctx<'_> {
    pub(crate) fn actor(&self) -> &[u8] {
        self.mark.actor_id.as_bytes()
    }

    pub(crate) fn event(&self) -> &[u8] {
        self.mark.event_id.as_bytes()
    }
}

pub(crate) enum Plan {
    Insert,
    Replace,
    Ignore,
}

pub(crate) fn make_ctx<'a>(
    tenant: &'a [u8],
    occurred_at_us: i64,
    event_id: &EventId,
    actor: &ActorId,
) -> Ctx<'a> {
    Ctx {
        tenant,
        mark: MasterWatermark {
            occurred_at_us,
            actor_id: *actor,
            event_id: *event_id,
        },
    }
}

pub(crate) fn malformed<E>(_: E) -> ProjectorError {
    ProjectorError::MalformedEventPayload
}

fn invalid_db<E>(_: E) -> ProjectorError {
    ProjectorError::InvalidDatabaseValue
}

fn db_err(err: postgres::Error) -> ProjectorError {
    map_pg_error(&err)
}

pub(crate) fn to_i64(value: u64) -> Result<i64, ProjectorError> {
    i64::try_from(value).map_err(|_| ProjectorError::NumericOverflow)
}

fn to_uuid_bytes(raw: Vec<u8>) -> Result<[u8; UUID_LEN], ProjectorError> {
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ProjectorError::InvalidDatabaseValue)
}

/// Empty location in an event means "central / all locations", stored as the zero uuid.
fn central_or(location: Option<&LocationId>) -> [u8; UUID_LEN] {
    location.map_or([0u8; UUID_LEN], |l| *l.as_bytes())
}

/// True for the four master-data event types handled by this module.
pub fn is_master_event_type(event_type: &str) -> bool {
    matches!(
        event_type,
        EVENT_TYPE_LOCATION_UPSERT
            | EVENT_TYPE_CATALOG_UOM_UPSERT
            | EVENT_TYPE_PRICE_BOOK_UPSERT
            | EVENT_TYPE_PROMO_UPSERT
    )
}

fn variant_json(attrs: &[(String, String)]) -> String {
    let mut out = String::from("{");
    for (idx, (key, value)) in attrs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, key);
        out.push(':');
        push_json_escaped(&mut out, value);
    }
    out.push('}');
    out
}

pub(crate) fn exec(
    tx: &mut Transaction<'_>,
    sql: &str,
    params: &[Param<'_>],
) -> Result<(), ProjectorError> {
    tx.execute(sql, params).map(|_| ()).map_err(db_err)
}

fn read_winner(
    tx: &mut Transaction<'_>,
    table: &str,
    key_clause: &str,
    params: &[Param<'_>],
) -> Result<Option<MasterWatermark>, ProjectorError> {
    let sql = format!(
        "SELECT win_occurred_at_us, win_actor_id, win_event_id FROM atago.{table} \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND {key_clause} FOR UPDATE"
    );
    let Some(row) = tx.query_opt(sql.as_str(), params).map_err(db_err)? else {
        return Ok(None);
    };
    let occurred_at_us: i64 = row.try_get(0).map_err(invalid_db)?;
    let actor: Vec<u8> = row.try_get(1).map_err(invalid_db)?;
    let event: Vec<u8> = row.try_get(2).map_err(invalid_db)?;
    Ok(Some(MasterWatermark {
        occurred_at_us,
        actor_id: ActorId::from_bytes(to_uuid_bytes(actor)?),
        event_id: EventId::from_bytes(to_uuid_bytes(event)?),
    }))
}

/// A missing row is always inserted; the comparison only runs against an existing winner.
pub(crate) fn plan(
    tx: &mut Transaction<'_>,
    table: &str,
    key_clause: &str,
    params: &[Param<'_>],
    incoming: &MasterWatermark,
) -> Result<Plan, ProjectorError> {
    let Some(current) = read_winner(tx, table, key_clause, params)? else {
        return Ok(Plan::Insert);
    };
    Ok(match compare_master_lww(incoming, &current) {
        MasterLwwOutcome::Replace => Plan::Replace,
        MasterLwwOutcome::AlreadyApplied | MasterLwwOutcome::Stale => Plan::Ignore,
    })
}

fn old_barcodes(
    tx: &mut Transaction<'_>,
    key: &[Param<'_>],
) -> Result<BTreeSet<String>, ProjectorError> {
    let rows = tx.query(SQL_OLD_BARCODES, key).map_err(db_err)?;
    rows.iter()
        .map(|row| row.try_get::<_, String>(0).map_err(invalid_db))
        .collect()
}

fn load_barcode_rows(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    barcode: &str,
) -> Result<Vec<BarcodeRow>, ProjectorError> {
    let rows = tx
        .query(SQL_BARCODE_ROWS, &[&tenant, &barcode])
        .map_err(db_err)?;
    rows.iter()
        .map(|row| -> Result<BarcodeRow, ProjectorError> {
            let item: Vec<u8> = row.try_get(0).map_err(invalid_db)?;
            let location: Vec<u8> = row.try_get(1).map_err(invalid_db)?;
            let uom_code: String = row.try_get(2).map_err(invalid_db)?;
            Ok(BarcodeRow {
                item_id: to_uuid_bytes(item)?,
                location_id: to_uuid_bytes(location)?,
                uom_code,
                barcode: barcode.to_owned(),
            })
        })
        .collect()
}

fn refresh_one_barcode(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    barcode: &str,
) -> Result<(), ProjectorError> {
    let rows = load_barcode_rows(tx, tenant, barcode)?;
    let flagged = duplicate_barcode_keys(&rows);
    for row in &rows {
        let key = BarcodeKey {
            item_id: row.item_id,
            location_id: row.location_id,
            uom_code: row.uom_code.clone(),
        };
        let warn = flagged.contains(&key);
        let (item, loc): (&[u8], &[u8]) = (&row.item_id, &row.location_id);
        exec(
            tx,
            SQL_SET_WARNING,
            &[&tenant, &item, &loc, &row.uom_code, &warn],
        )?;
    }
    Ok(())
}

/// Recomputes `duplicate_barcode_warning` for every non-empty barcode touched by the event (E-048).
fn refresh_barcodes(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    barcodes: &BTreeSet<String>,
) -> Result<(), ProjectorError> {
    for barcode in barcodes.iter().filter(|b| !b.is_empty()) {
        refresh_one_barcode(tx, tenant, barcode)?;
    }
    Ok(())
}

fn write_location(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    spec: &LocationUpsertSpec,
) -> Result<(), ProjectorError> {
    let loc: &[u8] = spec.location_id.as_bytes();
    let key: [Param<'_>; 2] = [&ctx.tenant, &loc];
    if matches!(
        plan(tx, "locations", KEY_LOCATION, &key, &ctx.mark)?,
        Plan::Ignore
    ) {
        return Ok(());
    }
    let bps = to_i64(spec.default_tax_bps)?;
    let kind: &str = spec.location_type.as_str();
    let tax: &str = spec.default_tax_mode.as_str();
    exec(
        tx,
        SQL_LOCATION,
        &[
            &ctx.tenant,
            &loc,
            &spec.location_code,
            &spec.location_name,
            &kind,
            &spec.is_active,
            &tax,
            &bps,
            &ctx.mark.occurred_at_us,
            &ctx.actor(),
            &ctx.event(),
        ],
    )
}

/// Scalar columns of a catalog parent row, converted once before the INSERT.
struct CatalogScalars {
    variant: String,
    min_price: i64,
    bps: i64,
    returnable: bool,
    deposit: i64,
    sale: i64,
}

fn catalog_scalars(spec: &CatalogUomUpsertSpec) -> Result<CatalogScalars, ProjectorError> {
    let (returnable, deposit, sale) = match &spec.container_policy {
        Some(c) => (
            c.is_returnable,
            to_i64(c.deposit_minor)?,
            to_i64(c.sale_price_minor)?,
        ),
        None => (false, 0, 0),
    };
    Ok(CatalogScalars {
        variant: variant_json(&spec.variant_attributes),
        min_price: to_i64(spec.min_unit_price_minor)?,
        bps: to_i64(spec.tax_bps)?,
        returnable,
        deposit,
        sale,
    })
}

fn upsert_catalog_parent(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    spec: &CatalogUomUpsertSpec,
    item: &[u8],
    loc: &[u8],
) -> Result<(), ProjectorError> {
    let parent: Option<&[u8]> = spec.parent_product_id.as_ref().map(|p| p.as_slice());
    let sc = catalog_scalars(spec)?;
    let tax: &str = spec.tax_mode.as_str();
    exec(
        tx,
        SQL_CATALOG_PARENT,
        &[
            &ctx.tenant,
            &item,
            &loc,
            &spec.base_uom_code,
            &parent,
            &sc.variant,
            &spec.allow_open_price,
            &sc.min_price,
            &spec.track_inventory,
            &spec.is_consignment,
            &spec.require_serial,
            &tax,
            &sc.bps,
            &sc.returnable,
            &sc.deposit,
            &sc.sale,
            &ctx.mark.occurred_at_us,
            &ctx.actor(),
            &ctx.event(),
        ],
    )
}

fn insert_tier(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    item: &[u8],
    loc: &[u8],
    uom_code: &str,
    tier: &PriceTierSpec,
) -> Result<(), ProjectorError> {
    let min_qty = to_i64(tier.min_qty_scaled)?;
    let price = to_i64(tier.unit_price_minor)?;
    exec(
        tx,
        SQL_TIER,
        &[
            &ctx.tenant,
            &item,
            &loc,
            &uom_code,
            &tier.customer_tier_code,
            &min_qty,
            &price,
        ],
    )
}

fn insert_option(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    item: &[u8],
    loc: &[u8],
    opt: &UomOptionSpec,
) -> Result<(), ProjectorError> {
    let units = to_i64(opt.base_units_per_unit_scaled)?;
    let step = to_i64(opt.min_step_scaled)?;
    let price = to_i64(opt.unit_price_minor)?;
    exec(
        tx,
        SQL_OPTION,
        &[
            &ctx.tenant,
            &item,
            &loc,
            &opt.uom_code,
            &opt.barcode,
            &units,
            &opt.is_fractional,
            &step,
            &price,
            &opt.auto_unpack,
        ],
    )?;
    for tier in &opt.price_tiers {
        insert_tier(tx, ctx, item, loc, &opt.uom_code, tier)?;
    }
    Ok(())
}

fn insert_catalog_children(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    spec: &CatalogUomUpsertSpec,
    item: &[u8],
    loc: &[u8],
) -> Result<BTreeSet<String>, ProjectorError> {
    let mut barcodes = BTreeSet::new();
    for opt in &spec.uom_options {
        insert_option(tx, ctx, item, loc, opt)?;
        barcodes.insert(opt.barcode.clone());
    }
    Ok(barcodes)
}

/// Removes the old children (deepest first) and returns the barcodes they used.
fn replace_catalog_children(
    tx: &mut Transaction<'_>,
    key: &[Param<'_>],
) -> Result<BTreeSet<String>, ProjectorError> {
    let old = old_barcodes(tx, key)?;
    exec(tx, SQL_DEL_TIERS, key)?;
    exec(tx, SQL_DEL_OPTIONS, key)?;
    Ok(old)
}

fn write_catalog(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    spec: &CatalogUomUpsertSpec,
) -> Result<(), ProjectorError> {
    let item: &[u8] = &spec.item_id;
    let loc_arr = central_or(spec.location_id.as_ref());
    let loc: &[u8] = &loc_arr;
    let key: [Param<'_>; 3] = [&ctx.tenant, &item, &loc];
    let mut affected = BTreeSet::new();
    match plan(tx, "catalog_uoms", KEY_CATALOG, &key, &ctx.mark)? {
        Plan::Ignore => return Ok(()),
        Plan::Replace => affected = replace_catalog_children(tx, &key)?,
        Plan::Insert => {}
    }
    upsert_catalog_parent(tx, ctx, spec, item, loc)?;
    affected.extend(insert_catalog_children(tx, ctx, spec, item, loc)?);
    refresh_barcodes(tx, ctx.tenant, &affected)
}

fn upsert_book_parent(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    spec: &PriceBookUpsertSpec,
    id: &[u8],
) -> Result<(), ProjectorError> {
    let loc_arr = central_or(spec.location_id.as_ref());
    let loc: &[u8] = &loc_arr;
    let customer: Option<&[u8]> = spec.customer_id.as_ref().map(|c| c.as_slice());
    let code: &str = spec.price_book_code.as_str();
    exec(
        tx,
        SQL_BOOK_PARENT,
        &[
            &ctx.tenant,
            &id,
            &code,
            &loc,
            &customer,
            &spec.is_active,
            &ctx.mark.occurred_at_us,
            &ctx.actor(),
            &ctx.event(),
        ],
    )
}

fn insert_book_entry(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    id: &[u8],
    entry: &PriceBookEntrySpec,
) -> Result<(), ProjectorError> {
    let item: &[u8] = &entry.item_id;
    let price = to_i64(entry.unit_price_minor)?;
    exec(
        tx,
        SQL_BOOK_ENTRY,
        &[&ctx.tenant, &id, &item, &entry.uom_code, &price],
    )
}

fn write_price_book(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    spec: &PriceBookUpsertSpec,
) -> Result<(), ProjectorError> {
    let id: &[u8] = &spec.price_book_id;
    let key: [Param<'_>; 2] = [&ctx.tenant, &id];
    let decision = plan(tx, "price_books", KEY_BOOK, &key, &ctx.mark)?;
    if matches!(decision, Plan::Ignore) {
        return Ok(());
    }
    if matches!(decision, Plan::Replace) {
        exec(tx, SQL_DEL_BOOK_ENTRIES, &key)?;
    }
    upsert_book_parent(tx, ctx, spec, id)?;
    for entry in &spec.entries {
        insert_book_entry(tx, ctx, id, entry)?;
    }
    Ok(())
}

fn upsert_promo_parent(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    spec: &PromoUpsertSpec,
    id: &[u8],
) -> Result<(), ProjectorError> {
    let loc_arr = central_or(spec.location_id.as_ref());
    let loc: &[u8] = &loc_arr;
    let start = to_i64(spec.start_at_utc)?;
    let end = to_i64(spec.end_at_utc)?;
    let value = to_i64(spec.discount_value)?;
    let kind: &str = spec.discount_type.as_str();
    exec(
        tx,
        SQL_PROMO_PARENT,
        &[
            &ctx.tenant,
            &id,
            &spec.promo_code,
            &loc,
            &start,
            &end,
            &kind,
            &value,
            &spec.stackable,
            &spec.is_active,
            &ctx.mark.occurred_at_us,
            &ctx.actor(),
            &ctx.event(),
        ],
    )
}

fn insert_promo_target(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    id: &[u8],
    target: &PromoTargetSpec,
) -> Result<(), ProjectorError> {
    let item: &[u8] = &target.item_id;
    let min_qty = to_i64(target.min_qty_scaled)?;
    exec(
        tx,
        SQL_PROMO_TARGET,
        &[&ctx.tenant, &id, &item, &target.uom_code, &min_qty],
    )
}

fn write_promo(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    spec: &PromoUpsertSpec,
) -> Result<(), ProjectorError> {
    let id: &[u8] = &spec.promo_id;
    let key: [Param<'_>; 2] = [&ctx.tenant, &id];
    let decision = plan(tx, "promos", KEY_PROMO, &key, &ctx.mark)?;
    if matches!(decision, Plan::Ignore) {
        return Ok(());
    }
    if matches!(decision, Plan::Replace) {
        exec(tx, SQL_DEL_PROMO_TARGETS, &key)?;
    }
    upsert_promo_parent(tx, ctx, spec, id)?;
    for target in &spec.target_items {
        insert_promo_target(tx, ctx, id, target)?;
    }
    Ok(())
}

pub(crate) fn record_projected(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_id: &EventId,
    event_type: &str,
) -> Result<(), ProjectorError> {
    let event: &[u8] = event_id.as_bytes();
    exec(tx, SQL_PROJECTED, &[&tenant, &event, &event_type])
}

/// Projects one master-data event. Any parse failure is a hard error (E-055); an event that loses
/// the latest-wins comparison changes no data but is still recorded in `projected_events`.
pub fn project_master_event(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    occurred_at_us: i64,
    event_id: &EventId,
    event_type: &str,
    payload: &[u8],
) -> Result<(), ProjectorError> {
    if occurred_at_us < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    match event_type {
        EVENT_TYPE_LOCATION_UPSERT => {
            let spec = parse_location_upsert_payload(payload).map_err(malformed)?;
            let ctx = make_ctx(tenant, occurred_at_us, event_id, &spec.actor_id);
            write_location(tx, &ctx, &spec)?;
        }
        EVENT_TYPE_CATALOG_UOM_UPSERT => {
            let spec = parse_catalog_uom_upsert_payload(payload).map_err(malformed)?;
            let ctx = make_ctx(tenant, occurred_at_us, event_id, &spec.actor_id);
            write_catalog(tx, &ctx, &spec)?;
        }
        EVENT_TYPE_PRICE_BOOK_UPSERT => {
            let spec = parse_price_book_upsert_payload(payload).map_err(malformed)?;
            let ctx = make_ctx(tenant, occurred_at_us, event_id, &spec.actor_id);
            write_price_book(tx, &ctx, &spec)?;
        }
        EVENT_TYPE_PROMO_UPSERT => {
            let spec = parse_promo_upsert_payload(payload).map_err(malformed)?;
            let ctx = make_ctx(tenant, occurred_at_us, event_id, &spec.actor_id);
            write_promo(tx, &ctx, &spec)?;
        }
        _ => return Err(ProjectorError::MalformedEventPayload),
    }
    record_projected(tx, tenant, event_id, event_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variant_json_is_empty_object_without_attributes() {
        assert_eq!(variant_json(&[]), "{}");
    }

    #[test]
    fn variant_json_escapes_quotes_and_keeps_order() {
        let attrs = vec![
            ("warna".to_owned(), "hitam \"pekat\"".to_owned()),
            ("ukuran".to_owned(), "L".to_owned()),
        ];
        assert_eq!(
            variant_json(&attrs),
            "{\"warna\":\"hitam \\\"pekat\\\"\",\"ukuran\":\"L\"}"
        );
    }

    #[test]
    fn master_event_types_are_exactly_the_four_d1_types() {
        assert!(is_master_event_type("location_upsert"));
        assert!(is_master_event_type("catalog_uom_upsert"));
        assert!(is_master_event_type("price_book_upsert"));
        assert!(is_master_event_type("promo_upsert"));
        assert!(!is_master_event_type("catalog_item_upsert"));
        assert!(!is_master_event_type("sale"));
    }
}
