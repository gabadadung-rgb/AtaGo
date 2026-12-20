//! Encrypted local `provisional_skus` persistence (`RFC 12B-5 P2`, quick/provisional SKU queue).
//!
//! The ledger never learns about provisional state: a provisional SKU is an ordinary `ItemId`
//! plus a local-only row here. The daily quota is keyed by `(tenant_id, actor_id, utc_day_bucket)`
//! and the bucket can never move backwards, so rewinding the device clock cannot refill it.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::ids::ActorId;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::local_ids::{blob_to_id, opt_blob_to_id};
use crate::{map_statement_error, LocalDb};

/// Microseconds in one UTC day (the quota bucket width).
pub const MICROS_PER_UTC_DAY: i64 = 86_400_000_000;
/// Upper bound on rows returned by one pending-queue listing.
pub const MAX_PENDING_PROVISIONAL_LIST: usize = 500;

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];
const STATUS_PENDING_MERGE: &str = "PENDING_MERGE";
const STATUS_MERGED: &str = "MERGED";
const STATUS_DISMISSED: &str = "DISMISSED";

/// Lifecycle of a provisional SKU. Only `PendingMerge` can change, and only forwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionalSkuStatus {
    PendingMerge,
    Merged,
    Dismissed,
}

impl ProvisionalSkuStatus {
    fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        match raw {
            STATUS_PENDING_MERGE => Ok(Self::PendingMerge),
            STATUS_MERGED => Ok(Self::Merged),
            STATUS_DISMISSED => Ok(Self::Dismissed),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }
}

/// Decoded `provisional_skus` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredProvisionalSku {
    pub item_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub utc_day_bucket: i64,
    pub status: ProvisionalSkuStatus,
    pub merged_into_item_id: Option<[u8; UUID_LEN]>,
    pub created_at_micros: i64,
    pub resolved_at_micros: Option<i64>,
}

/// Input for registering a new provisional SKU under the per-actor daily quota.
pub struct NewProvisionalSku<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub item_id: [u8; UUID_LEN],
    pub actor_id: &'a ActorId,
    pub now_unix_micros: i64,
    pub daily_quota: u32,
}

/// Result of an insert attempt. A full quota is a normal outcome, not a storage error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionalInsertOutcome {
    Inserted {
        utc_day_bucket: i64,
        used_today: u32,
    },
    AlreadyExists,
    QuotaExceeded {
        utc_day_bucket: i64,
        quota: u32,
    },
}

/// Quota consumption of one actor in the effective UTC day bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvisionalQuotaUsage {
    pub utc_day_bucket: i64,
    pub used_today: u32,
}

/// How an Owner resolves a pending provisional SKU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionalResolution {
    MergedInto([u8; UUID_LEN]),
    Dismissed,
}

/// Input for resolving one pending provisional SKU.
pub struct ResolveProvisionalInput<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub item_id: [u8; UUID_LEN],
    pub resolution: ProvisionalResolution,
    pub resolved_at_micros: i64,
}

/// Result of a resolution attempt (idempotent for an identical repeat).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveProvisionalOutcome {
    Resolved,
    AlreadyResolved,
    NotFound,
}

/// Floor of `now_unix_micros` in whole UTC days; negative clocks are rejected.
pub fn utc_day_bucket(now_unix_micros: i64) -> Result<i64, DomainError> {
    if now_unix_micros < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(now_unix_micros / MICROS_PER_UTC_DAY)
}

/// The bucket used for quota accounting: never earlier than any bucket already recorded.
pub fn effective_day_bucket(clock_bucket: i64, last_recorded: Option<i64>) -> i64 {
    last_recorded.map_or(clock_bucket, |last| clock_bucket.max(last))
}

fn row_exists(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
) -> Result<bool, DomainError> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM provisional_skus WHERE tenant_id = ?1 AND item_id = ?2",
            params![tenant_id.as_slice(), item_id.as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_statement_error)?;
    Ok(found.is_some())
}

fn last_bucket(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
) -> Result<Option<i64>, DomainError> {
    conn.query_row(
        "SELECT MAX(utc_day_bucket) FROM provisional_skus WHERE tenant_id = ?1 AND actor_id = ?2",
        params![tenant_id.as_slice(), actor_id.as_bytes().as_slice()],
        |r| r.get::<_, Option<i64>>(0),
    )
    .map_err(map_statement_error)
}

fn count_in_bucket(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
    bucket: i64,
) -> Result<u32, DomainError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM provisional_skus
             WHERE tenant_id = ?1 AND actor_id = ?2 AND utc_day_bucket = ?3",
            params![tenant_id.as_slice(), actor_id.as_bytes().as_slice(), bucket],
            |r| r.get(0),
        )
        .map_err(map_statement_error)?;
    u32::try_from(count).map_err(|_| DomainError::DatabaseCorrupt)
}

/// Registers a provisional SKU inside an open transaction.
pub(crate) fn insert_provisional_sku_in_conn(
    conn: &Connection,
    input: &NewProvisionalSku<'_>,
) -> Result<ProvisionalInsertOutcome, DomainError> {
    if input.item_id == NIL_ID {
        return Err(DomainError::InvalidPosPayload);
    }
    let clock_bucket = utc_day_bucket(input.now_unix_micros)?;
    if row_exists(conn, input.tenant_id, &input.item_id)? {
        return Ok(ProvisionalInsertOutcome::AlreadyExists);
    }
    let last = last_bucket(conn, input.tenant_id, input.actor_id)?;
    let bucket = effective_day_bucket(clock_bucket, last);
    let used = count_in_bucket(conn, input.tenant_id, input.actor_id, bucket)?;
    if used >= input.daily_quota {
        return Ok(ProvisionalInsertOutcome::QuotaExceeded {
            utc_day_bucket: bucket,
            quota: input.daily_quota,
        });
    }
    insert_row(conn, input, bucket)?;
    Ok(ProvisionalInsertOutcome::Inserted {
        utc_day_bucket: bucket,
        used_today: used.saturating_add(1),
    })
}

/// Registers a provisional SKU unless the actor's daily quota is already used up.
pub(crate) fn insert_provisional_sku(
    db: &mut LocalDb,
    input: &NewProvisionalSku<'_>,
) -> Result<ProvisionalInsertOutcome, DomainError> {
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let outcome = insert_provisional_sku_in_conn(&tx, input)?;
    if matches!(outcome, ProvisionalInsertOutcome::Inserted { .. }) {
        tx.commit().map_err(map_statement_error)?;
    }
    Ok(outcome)
}

fn insert_row(
    conn: &Connection,
    input: &NewProvisionalSku<'_>,
    bucket: i64,
) -> Result<(), DomainError> {
    conn.execute(
        "INSERT INTO provisional_skus
            (tenant_id, item_id, actor_id, utc_day_bucket, status, created_at)
         VALUES (?1, ?2, ?3, ?4, 'PENDING_MERGE', ?5)",
        params![
            input.tenant_id.as_slice(),
            input.item_id.as_slice(),
            input.actor_id.as_bytes().as_slice(),
            bucket,
            input.now_unix_micros,
        ],
    )
    .map_err(map_statement_error)?;
    Ok(())
}

/// Reports how much of today's quota `actor_id` has already used.
pub(crate) fn provisional_usage_today(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
    now_unix_micros: i64,
) -> Result<ProvisionalQuotaUsage, DomainError> {
    let clock_bucket = utc_day_bucket(now_unix_micros)?;
    let last = last_bucket(&db.conn, tenant_id, actor_id)?;
    let bucket = effective_day_bucket(clock_bucket, last);
    let used_today = count_in_bucket(&db.conn, tenant_id, actor_id, bucket)?;
    Ok(ProvisionalQuotaUsage {
        utc_day_bucket: bucket,
        used_today,
    })
}

type RawRow = (
    Vec<u8>,
    Vec<u8>,
    i64,
    String,
    Option<Vec<u8>>,
    i64,
    Option<i64>,
);

fn extract_raw_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

fn decode_row(raw: RawRow) -> Result<StoredProvisionalSku, DomainError> {
    let (item, actor, bucket, status, merged, created, resolved) = raw;
    Ok(StoredProvisionalSku {
        item_id: blob_to_id(item)?,
        actor_id: blob_to_id(actor)?,
        utc_day_bucket: bucket,
        status: ProvisionalSkuStatus::from_db_str(&status)?,
        merged_into_item_id: opt_blob_to_id(merged)?,
        created_at_micros: created,
        resolved_at_micros: resolved,
    })
}

const SELECT_ONE: &str = "SELECT item_id, actor_id, utc_day_bucket, status, merged_into_item_id,
        created_at, resolved_at FROM provisional_skus WHERE tenant_id = ?1 AND item_id = ?2";

fn load_in(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
) -> Result<Option<StoredProvisionalSku>, DomainError> {
    let raw = conn
        .query_row(
            SELECT_ONE,
            params![tenant_id.as_slice(), item_id.as_slice()],
            extract_raw_row,
        )
        .optional()
        .map_err(map_statement_error)?;
    raw.map(decode_row).transpose()
}

/// Loads one provisional SKU row, if present.
pub(crate) fn load_provisional_sku(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
) -> Result<Option<StoredProvisionalSku>, DomainError> {
    load_in(&db.conn, tenant_id, item_id)
}

/// Lists pending provisional SKUs oldest first, bounded by [`MAX_PENDING_PROVISIONAL_LIST`].
pub(crate) fn list_pending_provisional_skus(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Vec<StoredProvisionalSku>, DomainError> {
    let limit =
        i64::try_from(MAX_PENDING_PROVISIONAL_LIST).map_err(|_| DomainError::DatabaseCorrupt)?;
    let mut stmt = db
        .conn
        .prepare(
            "SELECT item_id, actor_id, utc_day_bucket, status, merged_into_item_id,
                    created_at, resolved_at
             FROM provisional_skus
             WHERE tenant_id = ?1 AND status = 'PENDING_MERGE'
             ORDER BY created_at ASC, item_id ASC LIMIT ?2",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map(params![tenant_id.as_slice(), limit], extract_raw_row)
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        out.push(decode_row(raw.map_err(map_statement_error)?)?);
    }
    Ok(out)
}

fn validate_resolution(input: &ResolveProvisionalInput<'_>) -> Result<(), DomainError> {
    if input.item_id == NIL_ID || input.resolved_at_micros < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    if let ProvisionalResolution::MergedInto(target) = input.resolution {
        if target == NIL_ID || target == input.item_id {
            return Err(DomainError::InvalidPosPayload);
        }
    }
    Ok(())
}

fn is_same_resolution(row: &StoredProvisionalSku, resolution: ProvisionalResolution) -> bool {
    match (row.status, resolution) {
        (ProvisionalSkuStatus::Merged, ProvisionalResolution::MergedInto(target)) => {
            row.merged_into_item_id == Some(target)
        }
        (ProvisionalSkuStatus::Dismissed, ProvisionalResolution::Dismissed) => true,
        _ => false,
    }
}

/// Resolves one pending provisional SKU forwards inside an open transaction.
pub(crate) fn resolve_provisional_sku_in_conn(
    conn: &Connection,
    input: &ResolveProvisionalInput<'_>,
) -> Result<ResolveProvisionalOutcome, DomainError> {
    validate_resolution(input)?;
    let Some(row) = load_in(conn, input.tenant_id, &input.item_id)? else {
        return Ok(ResolveProvisionalOutcome::NotFound);
    };
    if row.status != ProvisionalSkuStatus::PendingMerge {
        return if is_same_resolution(&row, input.resolution) {
            Ok(ResolveProvisionalOutcome::AlreadyResolved)
        } else {
            Err(DomainError::InvalidPosPayload)
        };
    }
    let (status, merged) = match input.resolution {
        ProvisionalResolution::MergedInto(target) => (STATUS_MERGED, Some(target)),
        ProvisionalResolution::Dismissed => (STATUS_DISMISSED, None),
    };
    conn.execute(
        "UPDATE provisional_skus
         SET status = ?3, merged_into_item_id = ?4, resolved_at = ?5
         WHERE tenant_id = ?1 AND item_id = ?2 AND status = 'PENDING_MERGE'",
        params![
            input.tenant_id.as_slice(),
            input.item_id.as_slice(),
            status,
            merged.as_ref().map(|id| id.as_slice()),
            input.resolved_at_micros,
        ],
    )
    .map_err(map_statement_error)?;
    Ok(ResolveProvisionalOutcome::Resolved)
}

/// Lists resolved (non-pending) provisional SKUs oldest first, bounded by
/// [`MAX_PENDING_PROVISIONAL_LIST`].
pub(crate) fn list_resolved_provisional_skus(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Vec<StoredProvisionalSku>, DomainError> {
    let limit =
        i64::try_from(MAX_PENDING_PROVISIONAL_LIST).map_err(|_| DomainError::DatabaseCorrupt)?;
    let mut stmt = db
        .conn
        .prepare(
            "SELECT item_id, actor_id, utc_day_bucket, status, merged_into_item_id,
                    created_at, resolved_at
             FROM provisional_skus
             WHERE tenant_id = ?1 AND status != 'PENDING_MERGE'
             ORDER BY created_at ASC, item_id ASC LIMIT ?2",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map(params![tenant_id.as_slice(), limit], extract_raw_row)
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        out.push(decode_row(raw.map_err(map_statement_error)?)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_is_floor_of_whole_utc_days_and_rejects_negative_clock() {
        assert_eq!(utc_day_bucket(0), Ok(0));
        assert_eq!(utc_day_bucket(MICROS_PER_UTC_DAY - 1), Ok(0));
        assert_eq!(utc_day_bucket(MICROS_PER_UTC_DAY), Ok(1));
        assert_eq!(utc_day_bucket(-1), Err(DomainError::InvalidPosPayload));
    }

    #[test]
    fn effective_bucket_never_moves_backwards() {
        assert_eq!(effective_day_bucket(5, None), 5);
        assert_eq!(effective_day_bucket(5, Some(9)), 9);
        assert_eq!(effective_day_bucket(9, Some(5)), 9);
    }
}
