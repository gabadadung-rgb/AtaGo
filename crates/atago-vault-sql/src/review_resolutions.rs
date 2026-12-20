//! Encrypted local `owner_review_resolutions`: append-only history of Owner decisions over the
//! `OwnerReviewInbox` queues (`RFC 12B-5 P2`, `SPEC-12B1B-006`). Rows are never updated or deleted.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::ids::ActorId;
use rusqlite::{params, Connection, OptionalExtension};

use crate::local_ids::blob_to_id;
use crate::{map_statement_error, LocalDb};

/// Maximum byte length of an inbox item key (serial number, item id, ...).
pub const MAX_REVIEW_ITEM_KEY_BYTES: usize = 64;
/// Upper bound on rows returned by one resolution listing.
pub const MAX_REVIEW_RESOLUTIONS_LIST: usize = 2_000;

/// The three Owner review queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewQueueKind {
    QuickSku,
    Oversell,
    SerialAnomaly,
}

impl ReviewQueueKind {
    fn as_db_str(self) -> &'static str {
        match self {
            Self::QuickSku => "QUICK_SKU",
            Self::Oversell => "OVERSELL",
            Self::SerialAnomaly => "SERIAL_ANOMALY",
        }
    }
}

/// What the Owner decided for one queue item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewResolutionKind {
    Reviewed,
    Dismissed,
}

impl ReviewResolutionKind {
    fn as_db_str(self) -> &'static str {
        match self {
            Self::Reviewed => "REVIEWED",
            Self::Dismissed => "DISMISSED",
        }
    }

    fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "REVIEWED" => Ok(Self::Reviewed),
            "DISMISSED" => Ok(Self::Dismissed),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }
}

/// Input for appending one Owner decision.
pub struct NewReviewResolution<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub queue: ReviewQueueKind,
    pub item_key: &'a [u8],
    pub resolution: ReviewResolutionKind,
    pub resolved_by: &'a ActorId,
    pub resolved_at_micros: i64,
}

/// One stored Owner decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReviewResolution {
    pub item_key: Vec<u8>,
    pub resolution: ReviewResolutionKind,
    pub resolved_by: [u8; UUID_LEN],
    pub resolved_at_micros: i64,
}

/// Appends one decision inside an open connection or transaction.
pub(crate) fn append_review_resolution_in_conn(
    conn: &Connection,
    input: &NewReviewResolution<'_>,
) -> Result<(), DomainError> {
    let key_len = input.item_key.len();
    if key_len == 0 || key_len > MAX_REVIEW_ITEM_KEY_BYTES || input.resolved_at_micros < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    conn.execute(
        "INSERT OR IGNORE INTO owner_review_resolutions
            (tenant_id, queue, item_key, resolution, resolved_by, resolved_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            input.tenant_id.as_slice(),
            input.queue.as_db_str(),
            input.item_key,
            input.resolution.as_db_str(),
            input.resolved_by.as_bytes().as_slice(),
            input.resolved_at_micros,
        ],
    )
    .map_err(map_statement_error)?;
    Ok(())
}

/// Appends one decision; an identical repeat (same key and timestamp) is ignored idempotently.
pub(crate) fn append_review_resolution(
    db: &mut LocalDb,
    input: &NewReviewResolution<'_>,
) -> Result<(), DomainError> {
    append_review_resolution_in_conn(&db.conn, input)
}

/// Indexed point lookup checking whether `(tenant_id, queue, item_key)` has any resolution.
pub(crate) fn has_review_resolution_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    queue: ReviewQueueKind,
    item_key: &[u8],
) -> Result<bool, DomainError> {
    if item_key.is_empty() || item_key.len() > MAX_REVIEW_ITEM_KEY_BYTES {
        return Err(DomainError::InvalidPosPayload);
    }
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM owner_review_resolutions
             WHERE tenant_id = ?1 AND queue = ?2 AND item_key = ?3
             LIMIT 1",
            params![tenant_id.as_slice(), queue.as_db_str(), item_key],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_statement_error)?;
    Ok(found.is_some())
}

pub(crate) fn has_review_resolution(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    queue: ReviewQueueKind,
    item_key: &[u8],
) -> Result<bool, DomainError> {
    has_review_resolution_in_conn(&db.conn, tenant_id, queue, item_key)
}

/// Lists decisions of one queue oldest first, bounded by [`MAX_REVIEW_RESOLUTIONS_LIST`].
pub(crate) fn list_review_resolutions_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    queue: ReviewQueueKind,
) -> Result<Vec<StoredReviewResolution>, DomainError> {
    let limit =
        i64::try_from(MAX_REVIEW_RESOLUTIONS_LIST).map_err(|_| DomainError::DatabaseCorrupt)?;
    let mut stmt = conn
        .prepare(
            "SELECT item_key, resolution, resolved_by, resolved_at
             FROM owner_review_resolutions
             WHERE tenant_id = ?1 AND queue = ?2
             ORDER BY resolved_at ASC, item_key ASC LIMIT ?3",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map(
            params![tenant_id.as_slice(), queue.as_db_str(), limit],
            extract_resolution_row,
        )
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        out.push(decode_resolution_row(raw.map_err(map_statement_error)?)?);
    }
    Ok(out)
}

pub(crate) fn list_review_resolutions(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    queue: ReviewQueueKind,
) -> Result<Vec<StoredReviewResolution>, DomainError> {
    list_review_resolutions_in_conn(&db.conn, tenant_id, queue)
}

type RawResolution = (Vec<u8>, String, Vec<u8>, i64);

fn extract_resolution_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawResolution> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn decode_resolution_row(raw: RawResolution) -> Result<StoredReviewResolution, DomainError> {
    let (key, resolution, by, at) = raw;
    Ok(StoredReviewResolution {
        item_key: key,
        resolution: ReviewResolutionKind::from_db_str(&resolution)?,
        resolved_by: blob_to_id(by)?,
        resolved_at_micros: at,
    })
}
