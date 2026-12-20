//! Encrypted local `owner_margin_policies` persistence (`RFC 12B-5 S2`, `ADR-0175`).
//!
//! Stores Owner-only per-SKU margin rules (`min_margin_bps`, rounding step, volatility,
//! loss-leader flag). Callers MUST enforce `Session<Owner>` gating.

use std::fmt;

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use rusqlite::{params, Connection, OptionalExtension};

use crate::local_ids::blob_to_id;
use crate::{map_statement_error, LocalDb};

/// Exclusive upper bound for `min_margin_bps` (100% margin on selling price is impossible).
pub const MAX_EXCLUSIVE_MIN_MARGIN_BPS: u16 = 10_000;
/// Default upward rounding step (IDR: Rp 100).
pub const MARGIN_ROUNDING_STEP_DEFAULT: i64 = 100;
/// Wide upward rounding step (IDR: Rp 500).
pub const MARGIN_ROUNDING_STEP_WIDE: i64 = 500;
/// Upper bound on rows returned by one policy listing.
pub const MAX_OWNER_MARGIN_POLICIES_LIST: usize = 5_000;
const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Persisted Owner-only margin rule for one catalog item.
/// `Debug` redacts `min_margin_bps` so sensitive thresholds never leak to logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StoredOwnerMarginPolicy {
    pub item_id: [u8; UUID_LEN],
    pub min_margin_bps: u16,
    pub rounding_step_minor: i64,
    pub volatile_commodity: bool,
    pub allow_loss_leader: bool,
    pub updated_at_micros: i64,
}

impl fmt::Debug for StoredOwnerMarginPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredOwnerMarginPolicy")
            .field("item_id", &self.item_id)
            .field("min_margin_bps", &"[REDACTED]")
            .field("rounding_step_minor", &self.rounding_step_minor)
            .field("volatile_commodity", &self.volatile_commodity)
            .field("allow_loss_leader", &self.allow_loss_leader)
            .field("updated_at_micros", &self.updated_at_micros)
            .finish()
    }
}

const SQL_UPSERT: &str = "INSERT INTO owner_margin_policies (
        tenant_id, item_id, min_margin_bps, rounding_step_minor,
        volatile_commodity, allow_loss_leader, updated_at)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
    ON CONFLICT(tenant_id, item_id) DO UPDATE SET
        min_margin_bps = excluded.min_margin_bps,
        rounding_step_minor = excluded.rounding_step_minor,
        volatile_commodity = excluded.volatile_commodity,
        allow_loss_leader = excluded.allow_loss_leader,
        updated_at = excluded.updated_at";

const SQL_SELECT_ONE: &str = "SELECT item_id, min_margin_bps, rounding_step_minor,
        volatile_commodity, allow_loss_leader, updated_at
    FROM owner_margin_policies
    WHERE tenant_id = ?1 AND item_id = ?2";

const SQL_SELECT_ALL: &str = "SELECT item_id, min_margin_bps, rounding_step_minor,
        volatile_commodity, allow_loss_leader, updated_at
    FROM owner_margin_policies
    WHERE tenant_id = ?1
    ORDER BY item_id ASC LIMIT ?2";

fn validate_policy(policy: &StoredOwnerMarginPolicy) -> Result<(), DomainError> {
    let step_ok = policy.rounding_step_minor == MARGIN_ROUNDING_STEP_DEFAULT
        || policy.rounding_step_minor == MARGIN_ROUNDING_STEP_WIDE;
    if policy.item_id == NIL_ID
        || policy.min_margin_bps >= MAX_EXCLUSIVE_MIN_MARGIN_BPS
        || !step_ok
        || policy.updated_at_micros < 0
    {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn bool_col(value: i64) -> Result<bool, DomainError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(DomainError::DatabaseCorrupt),
    }
}

type RawPolicyRow = (Vec<u8>, i64, i64, i64, i64, i64);

fn extract_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawPolicyRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn decode_row(raw: RawPolicyRow) -> Result<StoredOwnerMarginPolicy, DomainError> {
    let (item_blob, bps_raw, rounding, volatile, loss_leader, updated_at) = raw;
    let bps = u16::try_from(bps_raw).map_err(|_| DomainError::DatabaseCorrupt)?;
    let policy = StoredOwnerMarginPolicy {
        item_id: blob_to_id(item_blob)?,
        min_margin_bps: bps,
        rounding_step_minor: rounding,
        volatile_commodity: bool_col(volatile)?,
        allow_loss_leader: bool_col(loss_leader)?,
        updated_at_micros: updated_at,
    };
    validate_policy(&policy).map_err(|_| DomainError::DatabaseCorrupt)?;
    Ok(policy)
}

/// Inserts or updates the margin policy of `(tenant_id, policy.item_id)`.
pub(crate) fn save_owner_margin_policy_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    policy: &StoredOwnerMarginPolicy,
) -> Result<(), DomainError> {
    validate_policy(policy)?;
    conn.execute(
        SQL_UPSERT,
        params![
            tenant_id.as_slice(),
            policy.item_id.as_slice(),
            i64::from(policy.min_margin_bps),
            policy.rounding_step_minor,
            i64::from(policy.volatile_commodity),
            i64::from(policy.allow_loss_leader),
            policy.updated_at_micros,
        ],
    )
    .map_err(map_statement_error)?;
    Ok(())
}

pub(crate) fn save_owner_margin_policy(
    db: &mut LocalDb,
    tenant_id: &[u8; UUID_LEN],
    policy: &StoredOwnerMarginPolicy,
) -> Result<(), DomainError> {
    save_owner_margin_policy_in_conn(&db.conn, tenant_id, policy)
}

/// Loads the margin policy of `(tenant_id, item_id)`, if present.
pub(crate) fn load_owner_margin_policy_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
) -> Result<Option<StoredOwnerMarginPolicy>, DomainError> {
    let raw = conn
        .query_row(
            SQL_SELECT_ONE,
            params![tenant_id.as_slice(), item_id.as_slice()],
            extract_row,
        )
        .optional()
        .map_err(map_statement_error)?;
    raw.map(decode_row).transpose()
}

pub(crate) fn load_owner_margin_policy(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    item_id: &[u8; UUID_LEN],
) -> Result<Option<StoredOwnerMarginPolicy>, DomainError> {
    load_owner_margin_policy_in_conn(&db.conn, tenant_id, item_id)
}

/// Lists all margin policies for `tenant_id`, bounded by [`MAX_OWNER_MARGIN_POLICIES_LIST`].
pub(crate) fn list_owner_margin_policies_in_conn(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Vec<StoredOwnerMarginPolicy>, DomainError> {
    let limit =
        i64::try_from(MAX_OWNER_MARGIN_POLICIES_LIST).map_err(|_| DomainError::DatabaseCorrupt)?;
    let mut stmt = conn.prepare(SQL_SELECT_ALL).map_err(map_statement_error)?;
    let rows = stmt
        .query_map(params![tenant_id.as_slice(), limit], extract_row)
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        out.push(decode_row(raw.map_err(map_statement_error)?)?);
    }
    Ok(out)
}

pub(crate) fn list_owner_margin_policies(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Vec<StoredOwnerMarginPolicy>, DomainError> {
    list_owner_margin_policies_in_conn(&db.conn, tenant_id)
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
            std::env::temp_dir().join(format!("atago_b5b1_{tag}_{pid}_{nanos}.db")),
        ))
    }

    #[test]
    fn margin_policy_roundtrip_and_redaction() -> Result<(), Box<dyn std::error::Error>> {
        let guard = temp_path("policy")?;
        let dek = [0x42u8; atago_core::constants::VAULT_DEK_LEN];
        let tenant = [0x11u8; UUID_LEN];
        let item = [0x22u8; UUID_LEN];
        let mut db = LocalDb::open(&guard.0, &dek)?;

        let bad_bps = StoredOwnerMarginPolicy {
            item_id: item,
            min_margin_bps: MAX_EXCLUSIVE_MIN_MARGIN_BPS,
            rounding_step_minor: MARGIN_ROUNDING_STEP_DEFAULT,
            volatile_commodity: false,
            allow_loss_leader: false,
            updated_at_micros: 1,
        };
        assert_eq!(
            save_owner_margin_policy(&mut db, &tenant, &bad_bps),
            Err(DomainError::InvalidPosPayload)
        );

        let policy = StoredOwnerMarginPolicy {
            item_id: item,
            min_margin_bps: 350,
            rounding_step_minor: MARGIN_ROUNDING_STEP_WIDE,
            volatile_commodity: true,
            allow_loss_leader: false,
            updated_at_micros: 100,
        };
        save_owner_margin_policy(&mut db, &tenant, &policy)?;
        let dbg = format!("{policy:?}");
        assert!(!dbg.contains("350"));

        assert_eq!(load_owner_margin_policy(&db, &tenant, &item)?, Some(policy));
        assert_eq!(list_owner_margin_policies(&db, &tenant)?.len(), 1);

        let updated = StoredOwnerMarginPolicy {
            min_margin_bps: 450,
            allow_loss_leader: true,
            updated_at_micros: 200,
            ..policy
        };
        save_owner_margin_policy(&mut db, &tenant, &updated)?;
        assert_eq!(
            load_owner_margin_policy(&db, &tenant, &item)?,
            Some(updated)
        );
        assert_eq!(
            load_owner_margin_policy(&db, &[0x99u8; UUID_LEN], &item)?,
            None
        );
        Ok(())
    }
}
