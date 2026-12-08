//! Capture live Fase 12B-1A projection tables into V3 checkpoint rows.

use atago_core::cbor::{encode, CborValue};
use atago_core::checkpoint_12b1a::{
    EpochCheckpointMasterRow, EpochCheckpointStockBalance, EpochCheckpointStockCostBalance,
};
use atago_core::constants::UUID_LEN;
use atago_core::ids::ItemId;
use postgres::{Row, Transaction};

use crate::error::{map_pg_error, ProjectorError};

type CapturedV3State = (
    Vec<EpochCheckpointMasterRow>,
    Vec<EpochCheckpointStockBalance>,
    Vec<EpochCheckpointStockCostBalance>,
);

pub(crate) fn uuid16(row: &Row, idx: usize) -> Result<[u8; UUID_LEN], ProjectorError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn opt_uuid16(row: &Row, idx: usize) -> Result<Option<[u8; UUID_LEN]>, ProjectorError> {
    let raw: Option<Vec<u8>> = row
        .try_get(idx)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    match raw {
        None => Ok(None),
        Some(bytes) => Ok(Some(
            <[u8; UUID_LEN]>::try_from(bytes).map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        )),
    }
}

pub(crate) fn push_bytes_field<'a>(
    fields: &mut Vec<(&'a str, CborValue<'a>)>,
    key: &'a str,
    value: &'a [u8],
) {
    fields.push((key, CborValue::Bytes(value)));
}

pub(crate) fn push_text_field<'a>(
    fields: &mut Vec<(&'a str, CborValue<'a>)>,
    key: &'a str,
    value: &'a str,
) {
    fields.push((key, CborValue::Text(value)));
}

pub(crate) fn push_flag_field<'a>(
    fields: &mut Vec<(&'a str, CborValue<'a>)>,
    key: &'a str,
    value: bool,
) {
    fields.push((key, CborValue::Uint(u64::from(value))));
}

pub(crate) fn push_u64_field<'a>(
    fields: &mut Vec<(&'a str, CborValue<'a>)>,
    key: &'a str,
    value: u64,
) {
    fields.push((key, CborValue::Uint(value)));
}

pub(crate) fn encode_fields(fields: Vec<(&str, CborValue<'_>)>) -> Result<Vec<u8>, ProjectorError> {
    encode(&CborValue::Map(fields)).map_err(|_| ProjectorError::InvalidDatabaseValue)
}

pub(crate) fn i64_as_u64(value: i64) -> Result<u64, ProjectorError> {
    u64::try_from(value).map_err(|_| ProjectorError::InvalidDatabaseValue)
}

pub(crate) fn append_key(parts: &mut Vec<u8>, chunk: &[u8]) {
    parts.extend_from_slice(chunk);
}

pub(crate) fn append_length_prefixed_key(
    parts: &mut Vec<u8>,
    chunk: &[u8],
) -> Result<(), ProjectorError> {
    let len = u32::try_from(chunk.len()).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    append_key(parts, &len.to_be_bytes());
    append_key(parts, chunk);
    Ok(())
}

fn catalog_uom_price_tier_key(
    item_id: &[u8; UUID_LEN],
    location_id: &[u8; UUID_LEN],
    uom_code: &str,
    tier_code: &str,
    min_qty: i64,
) -> Result<Vec<u8>, ProjectorError> {
    let mut key = Vec::new();
    append_key(&mut key, item_id);
    append_key(&mut key, location_id);
    append_length_prefixed_key(&mut key, uom_code.as_bytes())?;
    append_length_prefixed_key(&mut key, tier_code.as_bytes())?;
    append_key(&mut key, &min_qty.to_be_bytes());
    Ok(key)
}

fn capture_locations(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(location_id), location_code, location_name, location_type, \
                    is_active, default_tax_mode, default_tax_bps, win_occurred_at_us, \
                    win_actor_id, win_event_id \
             FROM atago.locations \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY location_id",
            &[&tenant],
        )
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let location_id = uuid16(row, 0)?;
        let code: String = row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let name: String = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let loc_type: String = row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let is_active: bool = row
            .try_get(4)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let tax_mode: String = row
            .try_get(5)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let tax_bps: i64 = row
            .try_get(6)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let win_us: i64 = row
            .try_get(7)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let win_actor: Vec<u8> = row
            .try_get(8)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let win_event: Vec<u8> = row
            .try_get(9)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let mut fields = Vec::new();
        push_flag_field(&mut fields, "is_active", is_active);
        push_u64_field(&mut fields, "default_tax_bps", i64_as_u64(tax_bps)?);
        push_text_field(&mut fields, "default_tax_mode", &tax_mode);
        push_bytes_field(&mut fields, "location_id", &location_id);
        push_text_field(&mut fields, "location_code", &code);
        push_text_field(&mut fields, "location_name", &name);
        push_text_field(&mut fields, "location_type", &loc_type);
        push_bytes_field(&mut fields, "win_actor_id", &win_actor);
        push_bytes_field(&mut fields, "win_event_id", &win_event);
        push_u64_field(&mut fields, "win_occurred_at_us", i64_as_u64(win_us)?);
        out.push(EpochCheckpointMasterRow {
            table_name: "locations".to_owned(),
            key: location_id.to_vec(),
            canonical_row: encode_fields(fields)?,
        });
    }
    Ok(out)
}

fn capture_catalog_uoms(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(item_id), uuid_send(location_id), base_uom_code, \
                    uuid_send(parent_product_id), \
                    COALESCE((SELECT array_agg(e.key ORDER BY e.key) \
                              FROM jsonb_each_text(variant_attributes) e), ARRAY[]::text[]), \
                    COALESCE((SELECT array_agg(e.value ORDER BY e.key) \
                              FROM jsonb_each_text(variant_attributes) e), ARRAY[]::text[]), \
                    allow_open_price, min_unit_price_minor, track_inventory, is_consignment, \
                    require_serial, tax_mode, tax_bps, container_is_returnable, \
                    container_deposit_minor, container_sale_price_minor, win_occurred_at_us, \
                    win_actor_id, win_event_id \
             FROM atago.catalog_uoms \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY item_id, location_id",
            &[&tenant],
        )
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(encode_catalog_uom_row(row)?);
    }
    Ok(out)
}

fn encode_catalog_uom_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let item_id = uuid16(row, 0)?;
    let location_id = uuid16(row, 1)?;
    let base_uom: String = row
        .try_get(2)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let parent = opt_uuid16(row, 3)?;
    let attr_keys: Vec<String> = row
        .try_get(4)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let attr_vals: Vec<String> = row
        .try_get(5)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    if attr_keys.len() != attr_vals.len() {
        return Err(ProjectorError::InvalidDatabaseValue);
    }
    let allow_open: bool = row
        .try_get(6)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let min_price: i64 = row
        .try_get(7)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let track: bool = row
        .try_get(8)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let consignment: bool = row
        .try_get(9)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let require_serial: bool = row
        .try_get(10)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let tax_mode: String = row
        .try_get(11)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let tax_bps: i64 = row
        .try_get(12)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let returnable: bool = row
        .try_get(13)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let deposit: i64 = row
        .try_get(14)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let sale_price: i64 = row
        .try_get(15)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let win_us: i64 = row
        .try_get(16)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let win_actor: Vec<u8> = row
        .try_get(17)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let win_event: Vec<u8> = row
        .try_get(18)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let attr_pairs: Vec<(&str, CborValue<'_>)> = attr_keys
        .iter()
        .zip(attr_vals.iter())
        .map(|(k, v)| (k.as_str(), CborValue::Text(v.as_str())))
        .collect();
    let mut fields = Vec::new();
    push_flag_field(&mut fields, "allow_open_price", allow_open);
    push_text_field(&mut fields, "base_uom_code", &base_uom);
    push_u64_field(&mut fields, "container_deposit_minor", i64_as_u64(deposit)?);
    push_flag_field(&mut fields, "container_is_returnable", returnable);
    push_u64_field(
        &mut fields,
        "container_sale_price_minor",
        i64_as_u64(sale_price)?,
    );
    push_flag_field(&mut fields, "is_consignment", consignment);
    push_bytes_field(&mut fields, "item_id", &item_id);
    push_bytes_field(&mut fields, "location_id", &location_id);
    push_u64_field(&mut fields, "min_unit_price_minor", i64_as_u64(min_price)?);
    if let Some(parent_id) = &parent {
        push_bytes_field(&mut fields, "parent_product_id", parent_id);
    }
    push_flag_field(&mut fields, "require_serial", require_serial);
    push_u64_field(&mut fields, "tax_bps", i64_as_u64(tax_bps)?);
    push_text_field(&mut fields, "tax_mode", &tax_mode);
    push_flag_field(&mut fields, "track_inventory", track);
    fields.push(("variant_attributes", CborValue::Map(attr_pairs)));
    push_bytes_field(&mut fields, "win_actor_id", &win_actor);
    push_bytes_field(&mut fields, "win_event_id", &win_event);
    push_u64_field(&mut fields, "win_occurred_at_us", i64_as_u64(win_us)?);
    let mut key = Vec::with_capacity(UUID_LEN * 2);
    append_key(&mut key, &item_id);
    append_key(&mut key, &location_id);
    Ok(EpochCheckpointMasterRow {
        table_name: "catalog_uoms".to_owned(),
        key,
        canonical_row: encode_fields(fields)?,
    })
}

fn capture_catalog_uom_options(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(item_id), uuid_send(location_id), uom_code, barcode, \
                    base_units_per_unit_scaled, is_fractional, min_step_scaled, \
                    unit_price_minor, auto_unpack, duplicate_barcode_warning \
             FROM atago.catalog_uom_options \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY item_id, location_id, uom_code",
            &[&tenant],
        )
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let item_id = uuid16(row, 0)?;
        let location_id = uuid16(row, 1)?;
        let uom_code: String = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let barcode: String = row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let base_units: i64 = row
            .try_get(4)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let fractional: bool = row
            .try_get(5)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let min_step: i64 = row
            .try_get(6)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let unit_price: i64 = row
            .try_get(7)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let auto_unpack: bool = row
            .try_get(8)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let dup_warn: bool = row
            .try_get(9)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let mut fields = Vec::new();
        push_flag_field(&mut fields, "auto_unpack", auto_unpack);
        push_text_field(&mut fields, "barcode", &barcode);
        push_u64_field(
            &mut fields,
            "base_units_per_unit_scaled",
            i64_as_u64(base_units)?,
        );
        push_flag_field(&mut fields, "duplicate_barcode_warning", dup_warn);
        push_flag_field(&mut fields, "is_fractional", fractional);
        push_bytes_field(&mut fields, "item_id", &item_id);
        push_bytes_field(&mut fields, "location_id", &location_id);
        push_u64_field(&mut fields, "min_step_scaled", i64_as_u64(min_step)?);
        push_u64_field(&mut fields, "unit_price_minor", i64_as_u64(unit_price)?);
        push_text_field(&mut fields, "uom_code", &uom_code);
        let mut key = Vec::new();
        append_key(&mut key, &item_id);
        append_key(&mut key, &location_id);
        append_key(&mut key, uom_code.as_bytes());
        out.push(EpochCheckpointMasterRow {
            table_name: "catalog_uom_options".to_owned(),
            key,
            canonical_row: encode_fields(fields)?,
        });
    }
    Ok(out)
}

fn capture_catalog_uom_price_tiers(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(item_id), uuid_send(location_id), uom_code, customer_tier_code, \
                    min_qty_scaled, unit_price_minor \
             FROM atago.catalog_uom_price_tiers \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY item_id, location_id, uom_code, customer_tier_code, min_qty_scaled",
            &[&tenant],
        )
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let item_id = uuid16(row, 0)?;
        let location_id = uuid16(row, 1)?;
        let uom_code: String = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let tier: String = row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let min_qty: i64 = row
            .try_get(4)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let unit_price: i64 = row
            .try_get(5)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let mut fields = Vec::new();
        push_text_field(&mut fields, "customer_tier_code", &tier);
        push_bytes_field(&mut fields, "item_id", &item_id);
        push_bytes_field(&mut fields, "location_id", &location_id);
        push_u64_field(&mut fields, "min_qty_scaled", i64_as_u64(min_qty)?);
        push_u64_field(&mut fields, "unit_price_minor", i64_as_u64(unit_price)?);
        push_text_field(&mut fields, "uom_code", &uom_code);
        let key = catalog_uom_price_tier_key(&item_id, &location_id, &uom_code, &tier, min_qty)?;
        out.push(EpochCheckpointMasterRow {
            table_name: "catalog_uom_price_tiers".to_owned(),
            key,
            canonical_row: encode_fields(fields)?,
        });
    }
    Ok(out)
}

fn capture_price_books(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(price_book_id), price_book_code, uuid_send(location_id), \
                    uuid_send(customer_id), is_active, win_occurred_at_us, win_actor_id, win_event_id \
             FROM atago.price_books \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY price_book_id",
            &[&tenant],
        )
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let book_id = uuid16(row, 0)?;
        let code: String = row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let location_id = uuid16(row, 2)?;
        let customer = opt_uuid16(row, 3)?;
        let is_active: bool = row
            .try_get(4)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let win_us: i64 = row
            .try_get(5)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let win_actor: Vec<u8> = row
            .try_get(6)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let win_event: Vec<u8> = row
            .try_get(7)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let mut fields = Vec::new();
        if let Some(customer_id) = &customer {
            push_bytes_field(&mut fields, "customer_id", customer_id);
        }
        push_flag_field(&mut fields, "is_active", is_active);
        push_bytes_field(&mut fields, "location_id", &location_id);
        push_text_field(&mut fields, "price_book_code", &code);
        push_bytes_field(&mut fields, "price_book_id", &book_id);
        push_bytes_field(&mut fields, "win_actor_id", &win_actor);
        push_bytes_field(&mut fields, "win_event_id", &win_event);
        push_u64_field(&mut fields, "win_occurred_at_us", i64_as_u64(win_us)?);
        out.push(EpochCheckpointMasterRow {
            table_name: "price_books".to_owned(),
            key: book_id.to_vec(),
            canonical_row: encode_fields(fields)?,
        });
    }
    Ok(out)
}

fn capture_price_book_entries(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(price_book_id), uuid_send(item_id), uom_code, unit_price_minor \
             FROM atago.price_book_entries \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY price_book_id, item_id, uom_code",
            &[&tenant],
        )
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let book_id = uuid16(row, 0)?;
        let item_id = uuid16(row, 1)?;
        let uom_code: String = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let unit_price: i64 = row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let mut fields = Vec::new();
        push_bytes_field(&mut fields, "item_id", &item_id);
        push_bytes_field(&mut fields, "price_book_id", &book_id);
        push_u64_field(&mut fields, "unit_price_minor", i64_as_u64(unit_price)?);
        push_text_field(&mut fields, "uom_code", &uom_code);
        let mut key = Vec::new();
        append_key(&mut key, &book_id);
        append_key(&mut key, &item_id);
        append_key(&mut key, uom_code.as_bytes());
        out.push(EpochCheckpointMasterRow {
            table_name: "price_book_entries".to_owned(),
            key,
            canonical_row: encode_fields(fields)?,
        });
    }
    Ok(out)
}

fn capture_promos(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(promo_id), promo_code, uuid_send(location_id), start_at_utc, \
                    end_at_utc, discount_type, discount_value, stackable, is_active, \
                    win_occurred_at_us, win_actor_id, win_event_id \
             FROM atago.promos \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY promo_id",
            &[&tenant],
        )
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let promo_id = uuid16(row, 0)?;
        let code: String = row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let location_id = uuid16(row, 2)?;
        let start_at: i64 = row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let end_at: i64 = row
            .try_get(4)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let discount_type: String = row
            .try_get(5)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let discount_value: i64 = row
            .try_get(6)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let stackable: bool = row
            .try_get(7)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let is_active: bool = row
            .try_get(8)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let win_us: i64 = row
            .try_get(9)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let win_actor: Vec<u8> = row
            .try_get(10)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let win_event: Vec<u8> = row
            .try_get(11)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let mut fields = Vec::new();
        push_text_field(&mut fields, "discount_type", &discount_type);
        push_u64_field(&mut fields, "discount_value", i64_as_u64(discount_value)?);
        push_u64_field(&mut fields, "end_at_utc", i64_as_u64(end_at)?);
        push_flag_field(&mut fields, "is_active", is_active);
        push_bytes_field(&mut fields, "location_id", &location_id);
        push_text_field(&mut fields, "promo_code", &code);
        push_bytes_field(&mut fields, "promo_id", &promo_id);
        push_flag_field(&mut fields, "stackable", stackable);
        push_u64_field(&mut fields, "start_at_utc", i64_as_u64(start_at)?);
        push_bytes_field(&mut fields, "win_actor_id", &win_actor);
        push_bytes_field(&mut fields, "win_event_id", &win_event);
        push_u64_field(&mut fields, "win_occurred_at_us", i64_as_u64(win_us)?);
        out.push(EpochCheckpointMasterRow {
            table_name: "promos".to_owned(),
            key: promo_id.to_vec(),
            canonical_row: encode_fields(fields)?,
        });
    }
    Ok(out)
}

fn capture_promo_targets(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(promo_id), uuid_send(item_id), uom_code, min_qty_scaled \
             FROM atago.promo_targets \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY promo_id, item_id, uom_code",
            &[&tenant],
        )
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let promo_id = uuid16(row, 0)?;
        let item_id = uuid16(row, 1)?;
        let uom_code: String = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let min_qty: i64 = row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let mut fields = Vec::new();
        push_bytes_field(&mut fields, "item_id", &item_id);
        push_u64_field(&mut fields, "min_qty_scaled", i64_as_u64(min_qty)?);
        push_bytes_field(&mut fields, "promo_id", &promo_id);
        push_text_field(&mut fields, "uom_code", &uom_code);
        let mut key = Vec::new();
        append_key(&mut key, &promo_id);
        append_key(&mut key, &item_id);
        append_key(&mut key, uom_code.as_bytes());
        out.push(EpochCheckpointMasterRow {
            table_name: "promo_targets".to_owned(),
            key,
            canonical_row: encode_fields(fields)?,
        });
    }
    Ok(out)
}

fn capture_stock_balances(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointStockBalance>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(location_id), uuid_send(item_id), batch_code, \
                    expiry_date::text, qty::text, needs_review \
             FROM atago.stock_balances \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY location_id, item_id, batch_code, expiry_date",
            &[&tenant],
        )
        .map_err(|e| map_pg_error(&e))?;
    rows.iter()
        .map(|row| {
            Ok(EpochCheckpointStockBalance {
                location_id: uuid16(row, 0)?,
                item_id: ItemId::from_bytes(uuid16(row, 1)?),
                batch_code: row
                    .try_get(2)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                expiry_date: row
                    .try_get(3)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                qty: row
                    .try_get(4)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                needs_review: row
                    .try_get(5)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            })
        })
        .collect()
}

fn capture_stock_cost_balances(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointStockCostBalance>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(location_id), uuid_send(item_id), owned_qty::text, \
                    total_cost_minor, avg_unit_cost_minor, needs_review \
             FROM atago.stock_cost_balances \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY location_id, item_id",
            &[&tenant],
        )
        .map_err(|e| map_pg_error(&e))?;
    rows.iter()
        .map(|row| {
            Ok(EpochCheckpointStockCostBalance {
                location_id: uuid16(row, 0)?,
                item_id: ItemId::from_bytes(uuid16(row, 1)?),
                owned_qty: row
                    .try_get(2)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                total_cost_minor: row
                    .try_get(3)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                avg_unit_cost_minor: row
                    .try_get(4)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                needs_review: row
                    .try_get(5)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            })
        })
        .collect()
}

/// Snapshots all live Fase 12B-1A projection tables for a V3 epoch seal.
pub(crate) fn capture_live_v3_state(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<CapturedV3State, ProjectorError> {
    let mut master = capture_locations(tx, tenant)?;
    master.extend(capture_catalog_uoms(tx, tenant)?);
    master.extend(capture_catalog_uom_options(tx, tenant)?);
    master.extend(capture_catalog_uom_price_tiers(tx, tenant)?);
    master.extend(capture_price_books(tx, tenant)?);
    master.extend(capture_price_book_entries(tx, tenant)?);
    master.extend(capture_promos(tx, tenant)?);
    master.extend(capture_promo_targets(tx, tenant)?);
    master.sort_by(|a, b| {
        (a.table_name.as_str(), a.key.as_slice()).cmp(&(b.table_name.as_str(), b.key.as_slice()))
    });
    Ok((
        master,
        capture_stock_balances(tx, tenant)?,
        capture_stock_cost_balances(tx, tenant)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_uom_price_tier_key_preserves_text_component_boundaries() -> Result<(), ProjectorError>
    {
        let item_id = [1; UUID_LEN];
        let location_id = [2; UUID_LEN];
        let first = catalog_uom_price_tier_key(&item_id, &location_id, "A", "BC", 1)?;
        let second = catalog_uom_price_tier_key(&item_id, &location_id, "AB", "C", 1)?;

        assert_ne!(first, second);
        Ok(())
    }
}
