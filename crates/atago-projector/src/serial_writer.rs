//! 1:1 serial number tracking and `catalog_uoms.require_serial` enforcement
//! (Fase 12B-1B slice E3; `12B-0 v5` §10.3, `SPEC-12B1A-020`, `SPEC-12B1B-006`).

use atago_core::constants::UUID_LEN;
use atago_core::ids::EventId;
use atago_core::stock_movement_common::{MovementDirection, StockLineSpec};
use atago_core::stock_transfer::StockTransferSpec;
use postgres::Transaction;

use crate::error::{map_pg_error, ProjectorError};

const STATUS_IN_STOCK: &str = "IN_STOCK";
const STATUS_OUT: &str = "OUT";
const STATUS_SOLD: &str = "SOLD";

const SQL_LOOKUP_SERIAL_CATALOG: &str = "SELECT require_serial \
 FROM atago.catalog_uoms \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND item_id = encode($2::bytea, 'hex')::uuid \
   AND location_id IN ( \
       encode($3::bytea, 'hex')::uuid, \
       '00000000-0000-0000-0000-000000000000'::uuid \
   ) \
 ORDER BY (location_id = encode($3::bytea, 'hex')::uuid) DESC \
 LIMIT 1";

const SQL_LOCK_SERIAL: &str = "SELECT uuid_send(location_id), batch_code, status, needs_review \
 FROM atago.serial_numbers \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND item_id = encode($2::bytea, 'hex')::uuid \
   AND serial_number = $3 \
 FOR UPDATE";

const SQL_INSERT_SERIAL: &str = "INSERT INTO atago.serial_numbers ( \
     tenant_id, item_id, serial_number, location_id, batch_code, status, needs_review, last_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, $5, $6, $7, encode($8::bytea, 'hex')::uuid \
 )";

const SQL_UPDATE_SERIAL: &str = "UPDATE atago.serial_numbers \
 SET location_id = encode($4::bytea, 'hex')::uuid, \
     batch_code = $5, \
     status = $6, \
     needs_review = $7, \
     last_event_id = encode($8::bytea, 'hex')::uuid, \
     updated_at = now() \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND item_id = encode($2::bytea, 'hex')::uuid \
   AND serial_number = $3";

const SQL_FLAG_BALANCE_REVIEW: &str = "UPDATE atago.stock_balances \
 SET needs_review = true \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND location_id = encode($2::bytea, 'hex')::uuid \
   AND item_id = encode($3::bytea, 'hex')::uuid";

#[derive(Clone, Copy, PartialEq, Eq)]
enum SerialCatalogState {
    Missing,
    NonSerial,
    Required,
}

struct ExistingSerial {
    location_id: [u8; UUID_LEN],
    batch_code: String,
    status: String,
    needs_review: bool,
}

struct SerialRowWrite<'a> {
    tenant: &'a [u8],
    item_id: &'a [u8; UUID_LEN],
    serial: &'a str,
    location_id: &'a [u8; UUID_LEN],
    batch_code: &'a str,
    status: &'a str,
    needs_review: bool,
    event_id: &'a EventId,
}

struct SerialRecordParams<'a> {
    event_id: &'a EventId,
    from_location_id: &'a [u8; UUID_LEN],
    to_location_id: &'a [u8; UUID_LEN],
    item_id: &'a [u8; UUID_LEN],
    batch_code: &'a str,
    serial: &'a str,
    catalog_mismatch: bool,
}

/// Parameters for projecting serial numbers on a standard stock movement.
pub struct SerialMoveInput<'a> {
    pub event_id: &'a EventId,
    pub location_id: &'a [u8; UUID_LEN],
    pub direction: MovementDirection,
    pub lines: &'a [StockLineSpec],
}

fn lookup_serial_catalog(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    location_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
) -> Result<SerialCatalogState, ProjectorError> {
    let loc_b: &[u8] = location_id;
    let item_b: &[u8] = item_id;
    let Some(row) = tx
        .query_opt(SQL_LOOKUP_SERIAL_CATALOG, &[&tenant, &item_b, &loc_b])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(SerialCatalogState::Missing);
    };
    let require_serial: bool = row
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    Ok(if require_serial {
        SerialCatalogState::Required
    } else {
        SerialCatalogState::NonSerial
    })
}

fn lock_existing_serial(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    item_id: &[u8; UUID_LEN],
    serial: &str,
) -> Result<Option<ExistingSerial>, ProjectorError> {
    let item_b: &[u8] = item_id;
    let Some(row) = tx
        .query_opt(SQL_LOCK_SERIAL, &[&tenant, &item_b, &serial])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };
    let loc_vec: Vec<u8> = row
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let location_id =
        <[u8; UUID_LEN]>::try_from(loc_vec).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    Ok(Some(ExistingSerial {
        location_id,
        batch_code: row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        status: row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        needs_review: row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
    }))
}

fn write_serial_row(
    tx: &mut Transaction<'_>,
    sql: &str,
    row: &SerialRowWrite<'_>,
) -> Result<(), ProjectorError> {
    let item_b: &[u8] = row.item_id;
    let loc_b: &[u8] = row.location_id;
    let ev_b: &[u8] = row.event_id.as_bytes();
    tx.execute(
        sql,
        &[
            &row.tenant,
            &item_b,
            &row.serial,
            &loc_b,
            &row.batch_code,
            &row.status,
            &row.needs_review,
            &ev_b,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn flag_balance_needs_review(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    location_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
) -> Result<(), ProjectorError> {
    let loc_b: &[u8] = location_id;
    let item_b: &[u8] = item_id;
    tx.execute(SQL_FLAG_BALANCE_REVIEW, &[&tenant, &loc_b, &item_b])
        .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn record_inbound_serial(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    p: &SerialRecordParams<'_>,
) -> Result<(), ProjectorError> {
    let Some(existing) = lock_existing_serial(tx, tenant, p.item_id, p.serial)? else {
        return write_serial_row(
            tx,
            SQL_INSERT_SERIAL,
            &SerialRowWrite {
                tenant,
                item_id: p.item_id,
                serial: p.serial,
                location_id: p.to_location_id,
                batch_code: p.batch_code,
                status: STATUS_IN_STOCK,
                needs_review: p.catalog_mismatch,
                event_id: p.event_id,
            },
        );
    };
    let duplicate_in = existing.status == STATUS_IN_STOCK;
    let needs_review = existing.needs_review || duplicate_in || p.catalog_mismatch;
    write_serial_row(
        tx,
        SQL_UPDATE_SERIAL,
        &SerialRowWrite {
            tenant,
            item_id: p.item_id,
            serial: p.serial,
            location_id: p.to_location_id,
            batch_code: p.batch_code,
            status: STATUS_IN_STOCK,
            needs_review,
            event_id: p.event_id,
        },
    )
}

fn record_outbound_serial(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    p: &SerialRecordParams<'_>,
) -> Result<(), ProjectorError> {
    let Some(existing) = lock_existing_serial(tx, tenant, p.item_id, p.serial)? else {
        return write_serial_row(
            tx,
            SQL_INSERT_SERIAL,
            &SerialRowWrite {
                tenant,
                item_id: p.item_id,
                serial: p.serial,
                location_id: p.to_location_id,
                batch_code: p.batch_code,
                status: STATUS_OUT,
                needs_review: true,
                event_id: p.event_id,
            },
        );
    };
    let anomaly = existing.status != STATUS_IN_STOCK || &existing.location_id != p.to_location_id;
    let needs_review = existing.needs_review || anomaly || p.catalog_mismatch;
    let next_batch = if p.batch_code.is_empty() {
        existing.batch_code.as_str()
    } else {
        p.batch_code
    };
    write_serial_row(
        tx,
        SQL_UPDATE_SERIAL,
        &SerialRowWrite {
            tenant,
            item_id: p.item_id,
            serial: p.serial,
            location_id: p.to_location_id,
            batch_code: next_batch,
            status: STATUS_OUT,
            needs_review,
            event_id: p.event_id,
        },
    )
}

fn record_transfer_serial(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    p: &SerialRecordParams<'_>,
) -> Result<(), ProjectorError> {
    let Some(existing) = lock_existing_serial(tx, tenant, p.item_id, p.serial)? else {
        return write_serial_row(
            tx,
            SQL_INSERT_SERIAL,
            &SerialRowWrite {
                tenant,
                item_id: p.item_id,
                serial: p.serial,
                location_id: p.to_location_id,
                batch_code: p.batch_code,
                status: STATUS_IN_STOCK,
                needs_review: true,
                event_id: p.event_id,
            },
        );
    };
    let anomaly = existing.status != STATUS_IN_STOCK || &existing.location_id != p.from_location_id;
    let needs_review = existing.needs_review || anomaly || p.catalog_mismatch;
    let next_batch = if p.batch_code.is_empty() {
        existing.batch_code.as_str()
    } else {
        p.batch_code
    };
    write_serial_row(
        tx,
        SQL_UPDATE_SERIAL,
        &SerialRowWrite {
            tenant,
            item_id: p.item_id,
            serial: p.serial,
            location_id: p.to_location_id,
            batch_code: next_batch,
            status: STATUS_IN_STOCK,
            needs_review,
            event_id: p.event_id,
        },
    )
}

/// Projects 1:1 serial numbers and `require_serial` checks for a standard stock movement.
pub fn project_movement_serials(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SerialMoveInput<'_>,
) -> Result<(), ProjectorError> {
    for line in input.lines {
        let cat = lookup_serial_catalog(tx, tenant, input.location_id, &line.item_id)?;
        if line.serial_numbers.is_empty() {
            if cat == SerialCatalogState::Required {
                flag_balance_needs_review(tx, tenant, input.location_id, &line.item_id)?;
            }
            continue;
        }
        let catalog_mismatch = cat != SerialCatalogState::Required;
        for serial in &line.serial_numbers {
            let params = SerialRecordParams {
                event_id: input.event_id,
                from_location_id: input.location_id,
                to_location_id: input.location_id,
                item_id: &line.item_id,
                batch_code: &line.batch_code,
                serial,
                catalog_mismatch,
            };
            match input.direction {
                MovementDirection::In => record_inbound_serial(tx, tenant, &params)?,
                MovementDirection::Out => record_outbound_serial(tx, tenant, &params)?,
            }
        }
    }
    Ok(())
}

/// Projects 1:1 serial numbers and `require_serial` checks for `stock_transfer`.
pub fn project_transfer_serials(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_id: &EventId,
    spec: &StockTransferSpec,
) -> Result<(), ProjectorError> {
    let from_loc = spec.from_location_id.as_bytes();
    let to_loc = spec.to_location_id.as_bytes();
    for line in &spec.lines {
        let cat = lookup_serial_catalog(tx, tenant, from_loc, &line.item_id)?;
        if line.serial_numbers.is_empty() {
            if cat == SerialCatalogState::Required {
                flag_balance_needs_review(tx, tenant, from_loc, &line.item_id)?;
                flag_balance_needs_review(tx, tenant, to_loc, &line.item_id)?;
            }
            continue;
        }
        let catalog_mismatch = cat != SerialCatalogState::Required;
        for serial in &line.serial_numbers {
            let params = SerialRecordParams {
                event_id,
                from_location_id: from_loc,
                to_location_id: to_loc,
                item_id: &line.item_id,
                batch_code: &line.batch_code,
                serial,
                catalog_mismatch,
            };
            record_transfer_serial(tx, tenant, &params)?;
        }
    }
    Ok(())
}

fn record_sold_serial(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    p: &SerialRecordParams<'_>,
) -> Result<(), ProjectorError> {
    let Some(existing) = lock_existing_serial(tx, tenant, p.item_id, p.serial)? else {
        return write_serial_row(
            tx,
            SQL_INSERT_SERIAL,
            &SerialRowWrite {
                tenant,
                item_id: p.item_id,
                serial: p.serial,
                location_id: p.to_location_id,
                batch_code: p.batch_code,
                status: STATUS_SOLD,
                needs_review: true,
                event_id: p.event_id,
            },
        );
    };
    let anomaly = existing.status != STATUS_IN_STOCK || &existing.location_id != p.to_location_id;
    let needs_review = existing.needs_review || anomaly || p.catalog_mismatch;
    write_serial_row(
        tx,
        SQL_UPDATE_SERIAL,
        &SerialRowWrite {
            tenant,
            item_id: p.item_id,
            serial: p.serial,
            location_id: p.to_location_id,
            batch_code: existing.batch_code.as_str(),
            status: STATUS_SOLD,
            needs_review,
            event_id: p.event_id,
        },
    )
}

/// Restores the serial numbers of a voided sale line: `SOLD` goes back to `IN_STOCK` at the sale
/// branch. A serial with another status or branch is restored but flagged `needs_review`; a serial
/// with no row is skipped because there is nothing to restore.
pub fn project_sale_reversal_serials(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SaleSerialInput<'_>,
) -> Result<(), ProjectorError> {
    for serial in input.serials {
        let Some(existing) = lock_existing_serial(tx, tenant, input.item_id, serial)? else {
            continue;
        };
        let anomaly = existing.status != STATUS_SOLD || &existing.location_id != input.location_id;
        let row = SerialRowWrite {
            tenant,
            item_id: input.item_id,
            serial: serial.as_str(),
            location_id: input.location_id,
            batch_code: existing.batch_code.as_str(),
            status: STATUS_IN_STOCK,
            needs_review: existing.needs_review || anomaly,
            event_id: input.event_id,
        };
        write_serial_row(tx, SQL_UPDATE_SERIAL, &row)?;
    }
    Ok(())
}

/// Parameters for marking the serial numbers of one sale line as `SOLD`.
pub struct SaleSerialInput<'a> {
    pub event_id: &'a EventId,
    pub location_id: &'a [u8; UUID_LEN],
    pub item_id: &'a [u8; UUID_LEN],
    pub serials: &'a [String],
}

/// Marks sold serial numbers `SOLD` (`SPEC-12B1B-004`). Unknown, repeated, or wrong-branch serials
/// only set `needs_review` (`SPEC-12B1B-006`); they never reject the admitted ledger event.
pub fn project_sale_serials(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SaleSerialInput<'_>,
) -> Result<(), ProjectorError> {
    let cat = lookup_serial_catalog(tx, tenant, input.location_id, input.item_id)?;
    if input.serials.is_empty() {
        if cat == SerialCatalogState::Required {
            flag_balance_needs_review(tx, tenant, input.location_id, input.item_id)?;
        }
        return Ok(());
    }
    let catalog_mismatch = cat != SerialCatalogState::Required;
    for serial in input.serials {
        let params = SerialRecordParams {
            event_id: input.event_id,
            from_location_id: input.location_id,
            to_location_id: input.location_id,
            item_id: input.item_id,
            batch_code: "",
            serial,
            catalog_mismatch,
        };
        record_sold_serial(tx, tenant, &params)?;
    }
    Ok(())
}

struct ReturnSerialPolicy<'a> {
    target_status: &'a str,
    catalog_mismatch: bool,
    force_review: bool,
}

fn update_existing_returned_serial(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SaleSerialInput<'_>,
    serial: &str,
    existing: &ExistingSerial,
    policy: &ReturnSerialPolicy<'_>,
) -> Result<(), ProjectorError> {
    let anomaly = existing.status != STATUS_SOLD || &existing.location_id != input.location_id;
    let flagged = anomaly || policy.catalog_mismatch || policy.force_review;
    let needs_review = existing.needs_review || flagged;
    write_serial_row(
        tx,
        SQL_UPDATE_SERIAL,
        &SerialRowWrite {
            tenant,
            item_id: input.item_id,
            serial,
            location_id: input.location_id,
            batch_code: existing.batch_code.as_str(),
            status: policy.target_status,
            needs_review,
            event_id: input.event_id,
        },
    )
}

fn record_returned_serial(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SaleSerialInput<'_>,
    serial: &str,
    policy: &ReturnSerialPolicy<'_>,
) -> Result<(), ProjectorError> {
    let Some(existing) = lock_existing_serial(tx, tenant, input.item_id, serial)? else {
        return write_serial_row(
            tx,
            SQL_INSERT_SERIAL,
            &SerialRowWrite {
                tenant,
                item_id: input.item_id,
                serial,
                location_id: input.location_id,
                batch_code: "",
                status: policy.target_status,
                needs_review: true,
                event_id: input.event_id,
            },
        );
    };
    update_existing_returned_serial(tx, tenant, input, serial, &existing, policy)
}

/// Projects serial numbers of a `sales_return` line: `restock = true` restores to `IN_STOCK`,
/// `restock = false` transitions to `OUT`. Unknown, non-`SOLD`, wrong-branch serials, or
/// forced-review returns are recorded with `needs_review = true` (`E-164`..`E-174`).
pub fn project_sales_return_serials(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SaleSerialInput<'_>,
    restock: bool,
    force_review: bool,
) -> Result<(), ProjectorError> {
    let cat = lookup_serial_catalog(tx, tenant, input.location_id, input.item_id)?;
    if input.serials.is_empty() {
        if cat == SerialCatalogState::Required {
            flag_balance_needs_review(tx, tenant, input.location_id, input.item_id)?;
        }
        return Ok(());
    }
    let target_status = if restock { STATUS_IN_STOCK } else { STATUS_OUT };
    let policy = ReturnSerialPolicy {
        target_status,
        catalog_mismatch: cat != SerialCatalogState::Required,
        force_review,
    };
    for serial in input.serials {
        record_returned_serial(tx, tenant, input, serial, &policy)?;
    }
    Ok(())
}
