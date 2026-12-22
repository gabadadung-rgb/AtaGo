//! Bounded read queries over `fulfillment_tickets` (`ADR-0174` P4, `RFC 12B-5` P4).
//!
//! Strictly Zero-HPP and zero PII: no price, cost, margin, or customer name/phone columns.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::fulfillment::FulfillmentStatus;
use rusqlite::{params, Connection};

use crate::fulfillment_store::{build_stored_ticket, decode_ticket_row, RawTicketRow};
use crate::fulfillment_types::StoredFulfillmentTicket;
use crate::local_ids::blob_to_id;
use crate::map_statement_error;

/// Maximum rows returned by one status-filtered ticket listing call.
pub const MAX_FULFILLMENT_TICKETS_LIST: usize = 500;

/// Lists fulfillment tickets matching `status`, oldest `updated_at_us` first (bounded).
pub fn list_fulfillment_tickets_by_status_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    status: FulfillmentStatus,
    limit: usize,
) -> Result<Vec<StoredFulfillmentTicket>, DomainError> {
    let bounded = limit.clamp(1, MAX_FULFILLMENT_TICKETS_LIST);
    let limit_i64 = i64::try_from(bounded).map_err(|_| DomainError::DatabaseCorrupt)?;
    let mut stmt = conn
        .prepare(
            "SELECT ticket_id, sale_id, parked_cart_id, status, qty_ordered_scaled, over_collected,
                    print_copy_counts, release_owner_actor_id, release_approved_at_us,
                    release_sig_ed25519, created_at_us, updated_at_us
             FROM fulfillment_tickets
             WHERE tenant_id = ?1 AND status = ?2
             ORDER BY updated_at_us ASC, ticket_id ASC
             LIMIT ?3",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map(
            params![tenant_id.as_slice(), status.as_db_str(), limit_i64],
            decode_ticket_row_with_id,
        )
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        let (ticket_id_blob, rest) = raw.map_err(map_statement_error)?;
        let ticket_id = blob_to_id(ticket_id_blob)?;
        out.push(build_stored_ticket(*tenant_id, ticket_id, rest)?);
    }
    Ok(out)
}

fn decode_ticket_row_with_id(row: &rusqlite::Row<'_>) -> rusqlite::Result<(Vec<u8>, RawTicketRow)> {
    let ticket_id: Vec<u8> = row.get(0)?;
    let rest = decode_ticket_row(row, 1)?;
    Ok((ticket_id, rest))
}
