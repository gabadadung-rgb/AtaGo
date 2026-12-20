//! Encrypted local `owner_audit_queue` persistence (`RFC 12B-5 S5`, `ADR-0175`).
//!
//! Stores the Owner-only daily 30-second rolling audit queue (at most 5 items per UTC day).
//! Callers in `atago-client-engine` MUST gate every call behind a `Session<Owner>` witness.

use std::fmt;

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use rusqlite::{params, Connection};

use crate::local_ids::blob_to_id;
use crate::{map_statement_error, LocalDb};

/// Maximum number of items persisted in one daily rolling audit queue.
pub const MAX_DAILY_OWNER_AUDIT_ITEMS: usize = 5;
const MAX_DAILY_OWNER_AUDIT_RANK: u8 = 5;
const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Deterministic priority tier assigned to a rolling audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredAuditPriorityTier {
    Oversell,
    LowWater,
    StaleHighValue,
}

impl StoredAuditPriorityTier {
    fn as_db_str(self) -> &'static str {
        match self {
            Self::Oversell => "OVERSELL",
            Self::LowWater => "LOW_WATER",
            Self::StaleHighValue => "STALE_HIGH_VALUE",
        }
    }

    fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "OVERSELL" => Ok(Self::Oversell),
            "LOW_WATER" => Ok(Self::LowWater),
            "STALE_HIGH_VALUE" => Ok(Self::StaleHighValue),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }
}

/// Dual-mode UoM handling guidance shown on an Owner rolling audit card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredAuditUomMode {
    AutoUnpack,
    StockAssemblyWaste,
}

impl StoredAuditUomMode {
    fn as_db_str(self) -> &'static str {
        match self {
            Self::AutoUnpack => "AUTO_UNPACK",
            Self::StockAssemblyWaste => "STOCK_ASSEMBLY_WASTE",
        }
    }

    fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "AUTO_UNPACK" => Ok(Self::AutoUnpack),
            "STOCK_ASSEMBLY_WASTE" => Ok(Self::StockAssemblyWaste),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }
}

/// Workflow state of one daily rolling audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredAuditStatus {
    Pending,
    Done,
    Skipped,
}

impl StoredAuditStatus {
    fn as_db_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Done => "DONE",
            Self::Skipped => "SKIPPED",
        }
    }

    fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "PENDING" => Ok(Self::Pending),
            "DONE" => Ok(Self::Done),
            "SKIPPED" => Ok(Self::Skipped),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }
}

/// Parameters for updating one rolling audit entry's workflow status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerAuditStatusUpdate {
    pub utc_day_bucket: i64,
    pub item_id: [u8; UUID_LEN],
    pub status: StoredAuditStatus,
    pub updated_at_micros: i64,
}

/// Persisted Owner-only rolling audit item.
/// `Debug` redacts `stock_value_minor` so valuation data never leaks into logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StoredOwnerAuditQueueItem {
    pub utc_day_bucket: i64,
    pub item_id: [u8; UUID_LEN],
    pub rank_order: u8,
    pub priority_tier: StoredAuditPriorityTier,
    pub uom_mode: StoredAuditUomMode,
    pub stock_qty_scaled: i64,
    pub stock_value_minor: i64,
    pub last_audited_at_micros: Option<i64>,
    pub status: StoredAuditStatus,
    pub created_at_micros: i64,
    pub updated_at_micros: i64,
}

impl fmt::Debug for StoredOwnerAuditQueueItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredOwnerAuditQueueItem")
            .field("utc_day_bucket", &self.utc_day_bucket)
            .field("item_id", &self.item_id)
            .field("rank_order", &self.rank_order)
            .field("priority_tier", &self.priority_tier)
            .field("uom_mode", &self.uom_mode)
            .field("stock_qty_scaled", &self.stock_qty_scaled)
            .field("stock_value_minor", &"[REDACTED]")
            .field("last_audited_at_micros", &self.last_audited_at_micros)
            .field("status", &self.status)
            .field("created_at_micros", &self.created_at_micros)
            .field("updated_at_micros", &self.updated_at_micros)
            .finish()
    }
}

const SQL_DELETE_DAY: &str =
    "DELETE FROM owner_audit_queue WHERE tenant_id = ?1 AND utc_day_bucket = ?2";

const SQL_INSERT_ITEM: &str = "INSERT INTO owner_audit_queue (
        tenant_id, utc_day_bucket, item_id, rank_order, priority_tier, uom_mode,
        stock_qty_scaled, stock_value_minor, last_audited_at, status, created_at, updated_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";

const SQL_SELECT_DAY: &str = "SELECT utc_day_bucket, item_id, rank_order, priority_tier,
        uom_mode, stock_qty_scaled, stock_value_minor, last_audited_at, status,
        created_at, updated_at
    FROM owner_audit_queue
    WHERE tenant_id = ?1 AND utc_day_bucket = ?2
    ORDER BY rank_order ASC, item_id ASC LIMIT ?3";

const SQL_UPDATE_STATUS: &str = "UPDATE owner_audit_queue
    SET status = ?4,
        updated_at = CASE WHEN ?5 > updated_at THEN ?5 ELSE updated_at END
    WHERE tenant_id = ?1 AND utc_day_bucket = ?2 AND item_id = ?3";

fn validate_item(item: &StoredOwnerAuditQueueItem) -> Result<(), DomainError> {
    let last_ok = !matches!(item.last_audited_at_micros, Some(t) if t < 0);
    if item.item_id == NIL_ID
        || item.utc_day_bucket < 0
        || item.rank_order >= MAX_DAILY_OWNER_AUDIT_RANK
        || item.stock_value_minor < 0
        || !last_ok
        || item.created_at_micros < 0
        || item.updated_at_micros < item.created_at_micros
    {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn validate_batch(
    utc_day_bucket: i64,
    items: &[StoredOwnerAuditQueueItem],
) -> Result<(), DomainError> {
    if utc_day_bucket < 0 || items.len() > MAX_DAILY_OWNER_AUDIT_ITEMS {
        return Err(DomainError::InvalidPosPayload);
    }
    for (i, item) in items.iter().enumerate() {
        validate_item(item)?;
        if item.utc_day_bucket != utc_day_bucket {
            return Err(DomainError::InvalidPosPayload);
        }
        for other in items.iter().skip(i + 1) {
            if other.item_id == item.item_id || other.rank_order == item.rank_order {
                return Err(DomainError::InvalidPosPayload);
            }
        }
    }
    Ok(())
}

type RawAuditRow = (
    i64,
    Vec<u8>,
    i64,
    String,
    String,
    i64,
    i64,
    Option<i64>,
    String,
    i64,
    i64,
);

fn extract_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawAuditRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
    ))
}

fn decode_row(raw: RawAuditRow) -> Result<StoredOwnerAuditQueueItem, DomainError> {
    let (
        utc_day_bucket,
        item_blob,
        rank_raw,
        tier_raw,
        uom_raw,
        stock_qty_scaled,
        stock_value_minor,
        last_audited_at_micros,
        status_raw,
        created_at_micros,
        updated_at_micros,
    ) = raw;
    let rank_order = u8::try_from(rank_raw).map_err(|_| DomainError::DatabaseCorrupt)?;
    let item = StoredOwnerAuditQueueItem {
        utc_day_bucket,
        item_id: blob_to_id(item_blob)?,
        rank_order,
        priority_tier: StoredAuditPriorityTier::from_db_str(&tier_raw)?,
        uom_mode: StoredAuditUomMode::from_db_str(&uom_raw)?,
        stock_qty_scaled,
        stock_value_minor,
        last_audited_at_micros,
        status: StoredAuditStatus::from_db_str(&status_raw)?,
        created_at_micros,
        updated_at_micros,
    };
    validate_item(&item).map_err(|_| DomainError::DatabaseCorrupt)?;
    Ok(item)
}

/// Atomically replaces the rolling audit queue for `(tenant_id, utc_day_bucket)`.
pub(crate) fn replace_owner_audit_queue_in_conn(
    conn: &mut Connection,
    tenant_id: &[u8; UUID_LEN],
    utc_day_bucket: i64,
    items: &[StoredOwnerAuditQueueItem],
) -> Result<(), DomainError> {
    validate_batch(utc_day_bucket, items)?;
    let tx = conn.transaction().map_err(map_statement_error)?;
    tx.execute(
        SQL_DELETE_DAY,
        params![tenant_id.as_slice(), utc_day_bucket],
    )
    .map_err(map_statement_error)?;
    for item in items {
        tx.execute(
            SQL_INSERT_ITEM,
            params![
                tenant_id.as_slice(),
                item.utc_day_bucket,
                item.item_id.as_slice(),
                i64::from(item.rank_order),
                item.priority_tier.as_db_str(),
                item.uom_mode.as_db_str(),
                item.stock_qty_scaled,
                item.stock_value_minor,
                item.last_audited_at_micros,
                item.status.as_db_str(),
                item.created_at_micros,
                item.updated_at_micros,
            ],
        )
        .map_err(map_statement_error)?;
    }
    tx.commit().map_err(map_statement_error)?;
    Ok(())
}

pub(crate) fn replace_owner_audit_queue(
    db: &mut LocalDb,
    tenant_id: &[u8; UUID_LEN],
    utc_day_bucket: i64,
    items: &[StoredOwnerAuditQueueItem],
) -> Result<(), DomainError> {
    replace_owner_audit_queue_in_conn(&mut db.conn, tenant_id, utc_day_bucket, items)
}

/// Lists the rolling audit queue for `(tenant_id, utc_day_bucket)` in rank order.
pub(crate) fn list_owner_audit_queue_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    utc_day_bucket: i64,
) -> Result<Vec<StoredOwnerAuditQueueItem>, DomainError> {
    if utc_day_bucket < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let limit =
        i64::try_from(MAX_DAILY_OWNER_AUDIT_ITEMS).map_err(|_| DomainError::DatabaseCorrupt)?;
    let mut stmt = conn.prepare(SQL_SELECT_DAY).map_err(map_statement_error)?;
    let rows = stmt
        .query_map(
            params![tenant_id.as_slice(), utc_day_bucket, limit],
            extract_row,
        )
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        out.push(decode_row(raw.map_err(map_statement_error)?)?);
    }
    Ok(out)
}

pub(crate) fn list_owner_audit_queue(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    utc_day_bucket: i64,
) -> Result<Vec<StoredOwnerAuditQueueItem>, DomainError> {
    list_owner_audit_queue_in_conn(&db.conn, tenant_id, utc_day_bucket)
}

/// Updates the workflow status of one rolling audit entry; returns `true` if a row existed.
pub(crate) fn update_owner_audit_item_status_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    update: &OwnerAuditStatusUpdate,
) -> Result<bool, DomainError> {
    if update.utc_day_bucket < 0 || update.item_id == NIL_ID || update.updated_at_micros < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let changed = conn
        .execute(
            SQL_UPDATE_STATUS,
            params![
                tenant_id.as_slice(),
                update.utc_day_bucket,
                update.item_id.as_slice(),
                update.status.as_db_str(),
                update.updated_at_micros,
            ],
        )
        .map_err(map_statement_error)?;
    Ok(changed > 0)
}

pub(crate) fn update_owner_audit_item_status(
    db: &mut LocalDb,
    tenant_id: &[u8; UUID_LEN],
    update: &OwnerAuditStatusUpdate,
) -> Result<bool, DomainError> {
    update_owner_audit_item_status_in_conn(&db.conn, tenant_id, update)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDbGuard(PathBuf);

    impl Drop for TempDbGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let wal = self.0.with_extension("db-wal");
            let shm = self.0.with_extension("db-shm");
            let _ = std::fs::remove_file(wal);
            let _ = std::fs::remove_file(shm);
        }
    }

    fn temp_path(tag: &str) -> Result<TempDbGuard, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let pid = std::process::id();
        Ok(TempDbGuard(
            std::env::temp_dir().join(format!("atago_b5b3_{tag}_{pid}_{nanos}.db")),
        ))
    }

    fn sample_item(
        day: i64,
        id_byte: u8,
        rank: u8,
        tier: StoredAuditPriorityTier,
        value: i64,
    ) -> StoredOwnerAuditQueueItem {
        StoredOwnerAuditQueueItem {
            utc_day_bucket: day,
            item_id: [id_byte; UUID_LEN],
            rank_order: rank,
            priority_tier: tier,
            uom_mode: StoredAuditUomMode::AutoUnpack,
            stock_qty_scaled: 20_000,
            stock_value_minor: value,
            last_audited_at_micros: Some(1_000),
            status: StoredAuditStatus::Pending,
            created_at_micros: 100,
            updated_at_micros: 100,
        }
    }

    #[test]
    fn audit_queue_validates_roundtrips_redacts_and_updates_monotonically(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let guard = temp_path("audit")?;
        let dek = [0x43u8; atago_core::constants::VAULT_DEK_LEN];
        let tenant = [0x11u8; UUID_LEN];
        let other_tenant = [0x99u8; UUID_LEN];
        let day = 20_440i64;
        let mut db = LocalDb::open(&guard.0, &dek)?;

        let item_a = sample_item(day, 0x21, 0, StoredAuditPriorityTier::Oversell, 987_654);
        let mut item_b = sample_item(day, 0x22, 1, StoredAuditPriorityTier::LowWater, 50_000);
        item_b.uom_mode = StoredAuditUomMode::StockAssemblyWaste;
        item_b.last_audited_at_micros = None;

        // Debug redacts stock_value_minor.
        assert!(!format!("{item_a:?}").contains("987654"));

        // Rejects invalid rank, nil id, duplicate item/rank, wrong day, and >5 items.
        let mut bad_rank = item_a;
        bad_rank.rank_order = 5;
        assert_eq!(
            replace_owner_audit_queue(&mut db, &tenant, day, &[bad_rank]),
            Err(DomainError::InvalidPosPayload)
        );
        let mut dup_rank = item_b;
        dup_rank.rank_order = 0;
        assert_eq!(
            replace_owner_audit_queue(&mut db, &tenant, day, &[item_a, dup_rank]),
            Err(DomainError::InvalidPosPayload)
        );
        assert_eq!(
            replace_owner_audit_queue(&mut db, &tenant, day + 1, &[item_a]),
            Err(DomainError::InvalidPosPayload)
        );
        let six: Vec<StoredOwnerAuditQueueItem> = (0u8..6)
            .map(|i| sample_item(day, i + 1, i % 5, StoredAuditPriorityTier::LowWater, 10))
            .collect();
        assert_eq!(
            replace_owner_audit_queue(&mut db, &tenant, day, &six),
            Err(DomainError::InvalidPosPayload)
        );

        // Insert out of rank order -> query returns sorted by rank_order ASC.
        replace_owner_audit_queue(&mut db, &tenant, day, &[item_b, item_a])?;
        let listed = list_owner_audit_queue(&db, &tenant, day)?;
        assert_eq!(listed, vec![item_a, item_b]);
        assert!(list_owner_audit_queue(&db, &other_tenant, day)?.is_empty());

        // Status update keeps updated_at monotonic even on older timestamp.
        let upd_done = OwnerAuditStatusUpdate {
            utc_day_bucket: day,
            item_id: item_a.item_id,
            status: StoredAuditStatus::Done,
            updated_at_micros: 250,
        };
        assert!(update_owner_audit_item_status(&mut db, &tenant, &upd_done)?);
        let upd_stale = OwnerAuditStatusUpdate {
            status: StoredAuditStatus::Skipped,
            updated_at_micros: 120,
            ..upd_done
        };
        assert!(update_owner_audit_item_status(
            &mut db, &tenant, &upd_stale
        )?);
        let upd_missing = OwnerAuditStatusUpdate {
            item_id: [0xEEu8; UUID_LEN],
            ..upd_done
        };
        assert!(!update_owner_audit_item_status(
            &mut db,
            &tenant,
            &upd_missing
        )?);

        let after_upd = list_owner_audit_queue(&db, &tenant, day)?;
        assert_eq!(
            after_upd.first().map(|r| r.status),
            Some(StoredAuditStatus::Skipped)
        );
        assert_eq!(after_upd.first().map(|r| r.updated_at_micros), Some(250));

        // Atomic day replace removes previous entries.
        let replacement = sample_item(
            day,
            0x33,
            0,
            StoredAuditPriorityTier::StaleHighValue,
            700_000,
        );
        replace_owner_audit_queue(&mut db, &tenant, day, &[replacement])?;
        assert_eq!(
            list_owner_audit_queue(&db, &tenant, day)?,
            vec![replacement]
        );
        Ok(())
    }
}
