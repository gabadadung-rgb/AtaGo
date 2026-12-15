//! Full void (`sale_reversal`) of a schema-2 `sale` / `sale_authorized` parent (Fase 12B-3,
//! irisan 3E-1b; closes `E-145`). The parent's stock, HPP and serials are restored by
//! `sale_restore`; `cashier_catalog_projections` is not touched (`E-143`).

use atago_core::constants::UUID_LEN;
use atago_core::ids::EventId;
use atago_core::journal_rows::JournalRow;
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{parse_sale_reversal_payload, EVENT_TYPE_SALE_REVERSAL};
use atago_core::sale_journal_match::parse_and_validate_sale_v2_with_journal;
use atago_core::sale_v2::{SaleV2, EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};
use postgres::Transaction;

use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::{verify_ledger_entries_match, verify_ledger_reversal_entries};
use crate::sale_allocation::AllocationScope;
use crate::sale_restore::restore_sale_line;
use crate::sale_stock_writer::is_sale_v2_event;
use crate::worker::load_event_journal_rows;

const STATUS_ACTIVE: &str = "ACTIVE";
const STATUS_REVERSED: &str = "REVERSED";

const SQL_LOCK_PARENT: &str = "SELECT event_type, status \
 FROM atago.projected_events \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND event_id = encode($2::bytea, 'hex')::uuid \
 FOR UPDATE";

const SQL_PARENT_PAYLOAD: &str = "SELECT payload \
 FROM atago.append_only_ledger \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND event_id = encode($2::bytea, 'hex')::uuid";

const SQL_MARK_REVERSED: &str = "UPDATE atago.projected_events \
 SET status = 'REVERSED', reversed_by_event_id = encode($3::bytea, 'hex')::uuid \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND event_id = encode($2::bytea, 'hex')::uuid \
   AND status = 'ACTIVE'";

const SQL_HAS_PRIOR_RETURNS: &str = "SELECT EXISTS ( \
     SELECT 1 FROM atago.sales_return_lines \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
       AND original_sale_event_id = encode($2::bytea, 'hex')::uuid \
 )";

const SQL_RECORD_REVERSAL: &str = "INSERT INTO atago.projected_events ( \
     tenant_id, event_id, event_type, status, reversed_by_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
 )";

fn load_parent_payload(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
) -> Result<Option<Vec<u8>>, ProjectorError> {
    let row = tx
        .query_opt(SQL_PARENT_PAYLOAD, &[&tenant, &parent])
        .map_err(|e| map_pg_error(&e))?;
    row.map(|r| {
        r.try_get(0)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)
    })
    .transpose()
}

/// `true` when the reversal's parent is a schema-2 `sale` or a `sale_authorized`. A missing or
/// undecodable parent is `false`, so the schema-1 path rejects it exactly as before.
pub(crate) fn parent_is_schema_two(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    reversal_payload: &[u8],
) -> Result<bool, ProjectorError> {
    let reversal = parse_sale_reversal_payload(reversal_payload)
        .map_err(|_| ProjectorError::MalformedEventPayload)?;
    let Some(parent_payload) = load_parent_payload(tx, tenant, reversal.reversal_of.as_bytes())?
    else {
        return Ok(false);
    };
    Ok(match decode_payload(&parent_payload) {
        Ok((_, view)) => is_sale_v2_event(view.event_type, view.schema),
        Err(_) => false,
    })
}

fn lock_parent(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
) -> Result<String, ProjectorError> {
    let row = tx
        .query_opt(SQL_LOCK_PARENT, &[&tenant, &parent])
        .map_err(|e| map_pg_error(&e))?
        .ok_or(ProjectorError::InvalidReversalTarget)?;
    let parent_type: String = row
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let status: String = row
        .try_get(1)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    if parent_type != EVENT_TYPE_SALE_V2 && parent_type != EVENT_TYPE_SALE_AUTHORIZED {
        return Err(ProjectorError::InvalidReversalTarget);
    }
    if status == STATUS_REVERSED {
        return Err(ProjectorError::DuplicateReversal);
    }
    if status != STATUS_ACTIVE {
        return Err(ProjectorError::InvalidReversalTarget);
    }
    Ok(parent_type)
}

fn has_prior_returns(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
) -> Result<bool, ProjectorError> {
    let row = tx
        .query_one(SQL_HAS_PRIOR_RETURNS, &[&tenant, &parent])
        .map_err(|e| map_pg_error(&e))?;
    row.try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn restore_lines(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    event_id: &EventId,
    parent: &[u8],
    sale: &SaleV2,
    force_review: bool,
) -> Result<(), ProjectorError> {
    let loc = *sale.location_id.as_bytes();
    for (idx, line) in sale.lines.iter().enumerate() {
        let line_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;
        let scope = AllocationScope {
            tenant,
            sale_event: parent,
            location: &loc,
            line_no,
        };
        restore_sale_line(tx, &scope, event_id, line, force_review)?;
    }
    Ok(())
}

fn mark_reversed(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    parent: &[u8],
    event_id: &EventId,
) -> Result<(), ProjectorError> {
    let event_bytes: &[u8] = event_id.as_bytes();
    let updated = tx
        .execute(SQL_MARK_REVERSED, &[&tenant, &parent, &event_bytes])
        .map_err(|e| map_pg_error(&e))?;
    if updated != 1 {
        return Err(ProjectorError::DuplicateReversal);
    }
    tx.execute(
        SQL_RECORD_REVERSAL,
        &[&tenant, &event_bytes, &EVENT_TYPE_SALE_REVERSAL],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

/// Projects a `sale_reversal` whose parent is a schema-2 sale: checks both journals, restores
/// every line, then marks the parent `REVERSED` and records the reversal as projected.
pub(crate) fn project_sale_reversal_v2(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    occurred_at_us: i64,
    event_id: &EventId,
    payload: &[u8],
    ledger_entries: &[JournalRow],
) -> Result<[u8; UUID_LEN], ProjectorError> {
    let reversal =
        parse_sale_reversal_payload(payload).map_err(|_| ProjectorError::MalformedEventPayload)?;
    verify_ledger_entries_match(&reversal.entries, ledger_entries)?;
    let parent: &[u8] = reversal.reversal_of.as_bytes();
    let parent_type = lock_parent(tx, tenant, parent)?;
    let parent_payload =
        load_parent_payload(tx, tenant, parent)?.ok_or(ProjectorError::InvalidReversalTarget)?;
    let (sale, _totals, _rows) =
        parse_and_validate_sale_v2_with_journal(&parent_type, &parent_payload)
            .map_err(|_| ProjectorError::InvalidReversalTarget)?;
    let parent_entries = load_event_journal_rows(tx, tenant, parent)?;
    verify_ledger_reversal_entries(&parent_entries, ledger_entries)?;
    let prior_returns = has_prior_returns(tx, tenant, parent)?;
    restore_lines(tx, tenant, event_id, parent, &sale, prior_returns)?;
    crate::ar_invoice_writer::apply_sale_reversal_ar_and_advance_hooks(
        tx,
        tenant,
        &crate::ar_invoice_writer::SaleReversalArInput {
            occurred_at_us,
            event_id,
            parent_sale_id: &reversal.reversal_of,
            sale: &sale,
            prior_returns,
        },
    )?;
    crate::container_writer::apply_sale_reversal_container_hooks(
        tx,
        tenant,
        &crate::container_writer::SaleReversalContainerInput {
            occurred_at_us,
            event_id,
            parent_sale_id: &reversal.reversal_of,
            prior_returns,
        },
    )?;
    crate::digital_payment_writer::flag_reversal_after_settlement(tx, tenant, &sale.payment_legs)?;
    crate::sale_payment_leg_writer::reverse_sale_payment_legs(tx, tenant, parent, event_id)?;
    mark_reversed(tx, tenant, parent, event_id)?;
    Ok(*sale.location_id.as_bytes())
}
