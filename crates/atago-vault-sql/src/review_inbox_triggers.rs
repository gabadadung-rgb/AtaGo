//! Generic Cashier-safe review inbox trigger queue (`review_inbox_triggers` in `vault.db`).

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use rusqlite::{params, Connection};

use crate::local_ids::blob_to_id;
use crate::map_statement_error;
use crate::review_resolutions::{ReviewQueueKind, MAX_REVIEW_ITEM_KEY_BYTES};

/// Upper bound on trigger rows returned by one list call.
pub const MAX_REVIEW_INBOX_TRIGGERS_LIST: usize = 2_000;

const SQL_UPSERT: &str = "INSERT INTO review_inbox_triggers
        (tenant_id, queue, item_key, source_event_id, trigger_at)
    VALUES (?1, ?2, ?3, ?4, ?5)
    ON CONFLICT(tenant_id, queue, item_key) DO UPDATE SET
        source_event_id = excluded.source_event_id,
        trigger_at = CASE
            WHEN excluded.trigger_at > review_inbox_triggers.trigger_at
                THEN excluded.trigger_at
            ELSE review_inbox_triggers.trigger_at
        END";

const SQL_LIST: &str = "SELECT item_key, source_event_id, trigger_at
    FROM review_inbox_triggers
    WHERE tenant_id = ?1 AND queue = ?2
    ORDER BY trigger_at ASC, item_key ASC LIMIT ?3";

const SQL_DELETE: &str = "DELETE FROM review_inbox_triggers
    WHERE tenant_id = ?1 AND queue = ?2 AND item_key = ?3";

/// Input for inserting or updating one trigger row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewReviewInboxTrigger<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub queue: ReviewQueueKind,
    pub item_key: &'a [u8],
    pub source_event_id: &'a [u8; UUID_LEN],
    pub trigger_at_micros: i64,
}

/// Persisted trigger row. Carries no HPP data and no event type names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReviewInboxTrigger {
    pub queue: ReviewQueueKind,
    pub item_key: Vec<u8>,
    pub source_event_id: [u8; UUID_LEN],
    pub trigger_at_micros: i64,
}

fn queue_str(queue: ReviewQueueKind) -> &'static str {
    match queue {
        ReviewQueueKind::QuickSku => "QUICK_SKU",
        ReviewQueueKind::Oversell => "OVERSELL",
        ReviewQueueKind::SerialAnomaly => "SERIAL_ANOMALY",
    }
}

fn validate_item_key(item_key: &[u8]) -> Result<(), DomainError> {
    if item_key.is_empty() || item_key.len() > MAX_REVIEW_ITEM_KEY_BYTES {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

/// Upserts one trigger row idempotently per `(tenant_id, queue, item_key)`.
pub fn upsert_review_inbox_trigger_in_conn(
    conn: &Connection,
    input: &NewReviewInboxTrigger<'_>,
) -> Result<(), DomainError> {
    validate_item_key(input.item_key)?;
    if input.trigger_at_micros < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    conn.execute(
        SQL_UPSERT,
        params![
            input.tenant_id.as_slice(),
            queue_str(input.queue),
            input.item_key,
            input.source_event_id.as_slice(),
            input.trigger_at_micros,
        ],
    )
    .map_err(map_statement_error)?;
    Ok(())
}

/// Lists trigger rows for `(tenant_id, queue)`, oldest first.
pub fn list_review_inbox_triggers_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    queue: ReviewQueueKind,
) -> Result<Vec<StoredReviewInboxTrigger>, DomainError> {
    let limit =
        i64::try_from(MAX_REVIEW_INBOX_TRIGGERS_LIST).map_err(|_| DomainError::DatabaseCorrupt)?;
    let mut stmt = conn.prepare(SQL_LIST).map_err(map_statement_error)?;
    let rows = stmt
        .query_map(
            params![tenant_id.as_slice(), queue_str(queue), limit],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        let (item_key, source_blob, trigger_at_micros) = raw.map_err(map_statement_error)?;
        out.push(StoredReviewInboxTrigger {
            queue,
            item_key,
            source_event_id: blob_to_id(source_blob)?,
            trigger_at_micros,
        });
    }
    Ok(out)
}

/// Deletes one trigger row; returns `true` if a row was removed.
pub fn delete_review_inbox_trigger_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    queue: ReviewQueueKind,
    item_key: &[u8],
) -> Result<bool, DomainError> {
    validate_item_key(item_key)?;
    let changed = conn
        .execute(
            SQL_DELETE,
            params![tenant_id.as_slice(), queue_str(queue), item_key],
        )
        .map_err(map_statement_error)?;
    Ok(changed > 0)
}
