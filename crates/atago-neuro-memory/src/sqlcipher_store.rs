//! Physically separated role-scoped SQLCipher stores (`cashier` vs `owner`, ADR-0172, ADR-0173).
//!
//! `CashierMemoryStore` only ever opens the cashier SQLCipher file and creates zero cost/prior
//! or deferred VLM tables; `OwnerMemoryStore` opens its own separate SQLCipher file (`schema v3`).

use std::fmt;
use std::path::Path;

use atago_neuro_core::constants::UUID_BYTES;
use atago_neuro_core::{NeuroRoleKind, SessionEpochToken};
use rusqlite::{params, Connection};
use zeroize::Zeroizing;

use crate::error::NeuroMemoryError;
use crate::path_guard::{verify_post_open_identity, AppNeuroPaths, OpenedFileIdentity};
use crate::NEURO_MEMORY_SCHEMA_VERSION;

pub use crate::path_guard::{ensure_distinct_role_paths, validate_db_path};

/// Length in bytes of the master key material used to derive role-scoped SQLCipher keys.
pub const NEURO_MASTER_KEY_LEN: usize = 32;

/// `PRAGMA auto_vacuum` numeric value for `INCREMENTAL`.
pub const AUTO_VACUUM_INCREMENTAL_MODE: i64 = 2;

/// `PRAGMA temp_store` numeric value for `MEMORY`.
pub const TEMP_STORE_MEMORY_MODE: i64 = 2;

/// `PRAGMA secure_delete` numeric value for `ON`.
pub const SECURE_DELETE_ON_MODE: i64 = 1;

const CASHIER_KEY_DOMAIN: &str = "ATAGO_NEURO_CASHIER_SQLCIPHER_V1";
const OWNER_KEY_DOMAIN: &str = "ATAGO_NEURO_OWNER_SQLCIPHER_V1";
const PRAGMA_KEY_PREFIX: &str = "PRAGMA key = \"x'";
const PRAGMA_KEY_SUFFIX: &str = "'\";";
const HEX_LUT: &[u8; 16] = b"0123456789abcdef";

const CASHIER_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS neuro_meta (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cashier_alias_edges (
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    alias_norm TEXT NOT NULL,
    alias_display TEXT NOT NULL,
    item_id BLOB NOT NULL CHECK(length(item_id) = 16),
    weight_bps INTEGER NOT NULL CHECK(weight_bps >= 0 AND weight_bps <= 10000),
    updated_epoch_gen INTEGER NOT NULL CHECK(updated_epoch_gen >= 1),
    PRIMARY KEY (tenant_id, alias_norm)
);
CREATE TABLE IF NOT EXISTS cashier_dag_rules (
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    rule_id BLOB NOT NULL CHECK(length(rule_id) = 16),
    layout_signature BLOB NOT NULL CHECK(length(layout_signature) = 32),
    status TEXT NOT NULL CHECK(status IN ('ACTIVE', 'SUSPECT')),
    blob BLOB NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0 CHECK(hit_count >= 0),
    miss_count INTEGER NOT NULL DEFAULT 0 CHECK(miss_count >= 0),
    created_epoch_gen INTEGER NOT NULL CHECK(created_epoch_gen >= 1),
    PRIMARY KEY (tenant_id, rule_id)
);
";

const OWNER_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS neuro_meta (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_alias_edges (
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    alias_norm TEXT NOT NULL,
    alias_display TEXT NOT NULL,
    item_id BLOB NOT NULL CHECK(length(item_id) = 16),
    weight_bps INTEGER NOT NULL CHECK(weight_bps >= 0 AND weight_bps <= 10000),
    updated_epoch_gen INTEGER NOT NULL CHECK(updated_epoch_gen >= 1),
    PRIMARY KEY (tenant_id, alias_norm)
);
CREATE TABLE IF NOT EXISTS owner_supplier_priors (
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    layout_signature BLOB NOT NULL CHECK(length(layout_signature) = 32),
    supplier_label TEXT NOT NULL,
    item_x_max INTEGER NOT NULL,
    qty_x_min INTEGER NOT NULL,
    qty_x_max INTEGER NOT NULL,
    price_x_min INTEGER NOT NULL,
    price_x_max INTEGER NOT NULL,
    total_x_min INTEGER NOT NULL,
    default_tax_bps INTEGER NOT NULL CHECK(default_tax_bps >= 0 AND default_tax_bps <= 10000),
    updated_epoch_gen INTEGER NOT NULL CHECK(updated_epoch_gen >= 1),
    PRIMARY KEY (tenant_id, layout_signature)
);
CREATE TABLE IF NOT EXISTS owner_dag_rules (
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    rule_id BLOB NOT NULL CHECK(length(rule_id) = 16),
    layout_signature BLOB NOT NULL CHECK(length(layout_signature) = 32),
    status TEXT NOT NULL CHECK(status IN ('ACTIVE', 'SUSPECT')),
    blob BLOB NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0 CHECK(hit_count >= 0),
    miss_count INTEGER NOT NULL DEFAULT 0 CHECK(miss_count >= 0),
    created_epoch_gen INTEGER NOT NULL CHECK(created_epoch_gen >= 1),
    PRIMARY KEY (tenant_id, rule_id)
);
CREATE TABLE IF NOT EXISTS owner_deferred_vlm_inbox (
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    queue_id BLOB NOT NULL CHECK(length(queue_id) = 16),
    epoch_session_gen INTEGER NOT NULL CHECK(epoch_session_gen >= 1),
    created_at_us INTEGER NOT NULL CHECK(created_at_us >= 0),
    request_blake3 BLOB NOT NULL CHECK(length(request_blake3) = 32),
    preview_digest BLOB NOT NULL CHECK(length(preview_digest) = 32),
    status TEXT NOT NULL CHECK(status IN ('QUEUED', 'READY_FOR_REVIEW', 'FAILED')),
    sealed_payload BLOB NOT NULL,
    result_blob BLOB,
    PRIMARY KEY (tenant_id, queue_id)
);
CREATE TABLE IF NOT EXISTS owner_supplier_receipts (
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    stock_in_event_id BLOB NOT NULL CHECK(length(stock_in_event_id) = 16),
    supplier_id BLOB NOT NULL CHECK(length(supplier_id) = 16),
    receipt_blake3 BLOB NOT NULL CHECK(length(receipt_blake3) = 32),
    recorded_at_us INTEGER NOT NULL CHECK(recorded_at_us >= 0),
    PRIMARY KEY (tenant_id, stock_in_event_id)
);
CREATE TABLE IF NOT EXISTS owner_supplier_price_history (
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    stock_in_event_id BLOB NOT NULL CHECK(length(stock_in_event_id) = 16),
    item_id BLOB NOT NULL CHECK(length(item_id) = 16),
    supplier_id BLOB NOT NULL CHECK(length(supplier_id) = 16),
    cost_per_base_minor INTEGER NOT NULL CHECK(cost_per_base_minor >= 0),
    bonus_qty_scaled INTEGER NOT NULL CHECK(bonus_qty_scaled >= 0),
    observed_at_us INTEGER NOT NULL CHECK(observed_at_us >= 0),
    PRIMARY KEY (tenant_id, stock_in_event_id, item_id)
);
CREATE INDEX IF NOT EXISTS idx_owner_supplier_price_item_time
    ON owner_supplier_price_history (tenant_id, item_id, observed_at_us);
CREATE INDEX IF NOT EXISTS idx_owner_supplier_price_sup_item_time
    ON owner_supplier_price_history (tenant_id, supplier_id, item_id, observed_at_us);
CREATE TABLE IF NOT EXISTS owner_supplier_bonus_guards (
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    supplier_id BLOB NOT NULL CHECK(length(supplier_id) = 16),
    item_id BLOB NOT NULL CHECK(length(item_id) = 16),
    promo_dismissed_at_us INTEGER CHECK(promo_dismissed_at_us IS NULL OR promo_dismissed_at_us >= 0),
    updated_at_us INTEGER NOT NULL CHECK(updated_at_us >= 0),
    PRIMARY KEY (tenant_id, supplier_id, item_id)
);
";

fn derive_role_key(
    master_key: &[u8; NEURO_MASTER_KEY_LEN],
    role: NeuroRoleKind,
) -> Zeroizing<[u8; NEURO_MASTER_KEY_LEN]> {
    let domain = match role {
        NeuroRoleKind::Cashier => CASHIER_KEY_DOMAIN,
        NeuroRoleKind::Owner => OWNER_KEY_DOMAIN,
    };
    Zeroizing::new(blake3::derive_key(domain, master_key))
}

fn build_pragma_key(dek: &[u8; NEURO_MASTER_KEY_LEN]) -> Zeroizing<String> {
    let cap = PRAGMA_KEY_PREFIX.len() + NEURO_MASTER_KEY_LEN * 2 + PRAGMA_KEY_SUFFIX.len();
    let mut sql = Zeroizing::new(String::with_capacity(cap));
    sql.push_str(PRAGMA_KEY_PREFIX);
    for &byte in dek {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let Some(&c) = HEX_LUT.get(hi) {
            sql.push(char::from(c));
        }
        if let Some(&c) = HEX_LUT.get(lo) {
            sql.push(char::from(c));
        }
    }
    sql.push_str(PRAGMA_KEY_SUFFIX);
    sql
}

fn open_encrypted_role_connection(
    path: &Path,
    master_key: &[u8; NEURO_MASTER_KEY_LEN],
    role: NeuroRoleKind,
    schema_sql: &str,
) -> Result<(Connection, OpenedFileIdentity), NeuroMemoryError> {
    validate_db_path(path)?;
    let conn = Connection::open(path).map_err(|_| NeuroMemoryError::DatabaseOpenFailed)?;
    let role_key = derive_role_key(master_key, role);
    let pragma_key = build_pragma_key(&role_key);
    conn.execute_batch(pragma_key.as_str())
        .map_err(|_| NeuroMemoryError::DatabaseOpenFailed)?;
    drop(pragma_key);
    drop(role_key);

    let table_count: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_master;", [], |row| row.get(0))
        .map_err(|_| NeuroMemoryError::DatabaseWrongKey)?;

    if table_count == 0 {
        conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")
            .map_err(|_| NeuroMemoryError::DatabaseOpenFailed)?;
    }
    enforce_memory_pragmas(&conn)?;
    conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")
        .map_err(|_| NeuroMemoryError::DatabaseOpenFailed)?;
    conn.execute_batch(schema_sql)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    conn.execute(
        "INSERT INTO neuro_meta (key, value) VALUES ('schema_version', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        params![NEURO_MEMORY_SCHEMA_VERSION.to_string()],
    )
    .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let opened_identity = verify_post_open_identity(path)?;
    Ok((conn, opened_identity))
}

fn read_i64_pragma(conn: &Connection, sql: &str) -> Result<i64, NeuroMemoryError> {
    conn.query_row(sql, [], |row| row.get(0))
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)
}

fn enforce_memory_pragmas(conn: &Connection) -> Result<(), NeuroMemoryError> {
    conn.execute_batch("PRAGMA temp_store = MEMORY; PRAGMA secure_delete = ON;")
        .map_err(|_| NeuroMemoryError::DatabaseOpenFailed)?;
    let temp_store = read_i64_pragma(conn, "PRAGMA temp_store;")
        .map_err(|_| NeuroMemoryError::DatabaseOpenFailed)?;
    let secure_delete = read_i64_pragma(conn, "PRAGMA secure_delete;")
        .map_err(|_| NeuroMemoryError::DatabaseOpenFailed)?;
    if temp_store != TEMP_STORE_MEMORY_MODE || secure_delete != SECURE_DELETE_ON_MODE {
        return Err(NeuroMemoryError::DatabaseOpenFailed);
    }
    Ok(())
}

fn run_wal_checkpoint_truncate(conn: &Connection) -> Result<(), NeuroMemoryError> {
    let busy: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| row.get(0))
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    if busy != 0 {
        return Err(NeuroMemoryError::DatabaseQueryFailed);
    }
    Ok(())
}

fn require_tenant_and_role(
    token: &SessionEpochToken,
    expected_tenant: &[u8; UUID_BYTES],
    expected_role: NeuroRoleKind,
) -> Result<(), NeuroMemoryError> {
    if token.role() != expected_role {
        return Err(NeuroMemoryError::RoleViolation);
    }
    if token.tenant_id() != expected_tenant {
        return Err(NeuroMemoryError::TenantMismatch);
    }
    Ok(())
}

fn read_schema_version(conn: &Connection) -> Result<i64, NeuroMemoryError> {
    let raw: String = conn
        .query_row(
            "SELECT value FROM neuro_meta WHERE key = 'schema_version';",
            [],
            |row| row.get(0),
        )
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    raw.parse::<i64>()
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)
}

fn check_table_exists(conn: &Connection, table_name: &str) -> Result<bool, NeuroMemoryError> {
    let cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1;",
            params![table_name],
            |row| row.get(0),
        )
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    Ok(cnt > 0)
}

/// Verifies post-open that an opened cashier store and owner store refer to distinct physical files.
pub fn verify_distinct_stores(
    cashier: &CashierMemoryStore,
    owner: &OwnerMemoryStore,
) -> Result<(), NeuroMemoryError> {
    if !cashier
        .opened_identity
        .is_distinct_from(&owner.opened_identity)
    {
        return Err(NeuroMemoryError::SamePathForbidden);
    }
    Ok(())
}

/// Physically isolated SQLCipher memory store for `Cashier` sessions (Zero-HPP, zero owner tables).
pub struct CashierMemoryStore {
    conn: Connection,
    tenant_id: [u8; UUID_BYTES],
    opened_identity: OpenedFileIdentity,
}

impl CashierMemoryStore {
    /// Opens or initializes the cashier-only SQLCipher file.
    pub fn open(
        cashier_db_path: &Path,
        master_key: &[u8; NEURO_MASTER_KEY_LEN],
        tenant_id: [u8; UUID_BYTES],
    ) -> Result<Self, NeuroMemoryError> {
        if tenant_id.iter().all(|b| *b == 0) {
            return Err(NeuroMemoryError::TenantMismatch);
        }
        let (conn, opened_identity) = open_encrypted_role_connection(
            cashier_db_path,
            master_key,
            NeuroRoleKind::Cashier,
            CASHIER_SCHEMA_SQL,
        )?;
        Ok(Self {
            conn,
            tenant_id,
            opened_identity,
        })
    }

    /// Opens the cashier SQLCipher file from validated canonical app paths.
    pub fn open_in_app_dir(
        paths: &AppNeuroPaths,
        master_key: &[u8; NEURO_MASTER_KEY_LEN],
        tenant_id: [u8; UUID_BYTES],
    ) -> Result<Self, NeuroMemoryError> {
        Self::open(paths.cashier_db(), master_key, tenant_id)
    }

    pub fn auto_vacuum_mode(&self) -> Result<i64, NeuroMemoryError> {
        read_i64_pragma(&self.conn, "PRAGMA auto_vacuum;")
    }

    pub fn secure_delete_mode(&self) -> Result<i64, NeuroMemoryError> {
        read_i64_pragma(&self.conn, "PRAGMA secure_delete;")
    }

    pub fn temp_store_mode(&self) -> Result<i64, NeuroMemoryError> {
        read_i64_pragma(&self.conn, "PRAGMA temp_store;")
    }

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE);` fail-closed (errors when `busy != 0`).
    pub fn checkpoint_truncate(&self) -> Result<(), NeuroMemoryError> {
        run_wal_checkpoint_truncate(&self.conn)
    }

    pub fn schema_version(&self) -> Result<i64, NeuroMemoryError> {
        read_schema_version(&self.conn)
    }

    pub fn has_table(&self, table_name: &str) -> Result<bool, NeuroMemoryError> {
        check_table_exists(&self.conn, table_name)
    }

    pub(crate) fn conn_for(
        &self,
        token: &SessionEpochToken,
    ) -> Result<&Connection, NeuroMemoryError> {
        require_tenant_and_role(token, &self.tenant_id, NeuroRoleKind::Cashier)?;
        Ok(&self.conn)
    }
}

impl Drop for CashierMemoryStore {
    fn drop(&mut self) {
        let _ = run_wal_checkpoint_truncate(&self.conn);
    }
}

impl fmt::Debug for CashierMemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CashierMemoryStore")
            .field("tenant_id", &self.tenant_id)
            .finish_non_exhaustive()
    }
}

/// Physically isolated SQLCipher memory store for `Owner` sessions (aliases, priors, DAGs, VLM inbox).
pub struct OwnerMemoryStore {
    conn: Connection,
    tenant_id: [u8; UUID_BYTES],
    opened_identity: OpenedFileIdentity,
}

impl OwnerMemoryStore {
    /// Opens or initializes the owner-only SQLCipher file with a domain-separated key.
    pub fn open(
        owner_db_path: &Path,
        master_key: &[u8; NEURO_MASTER_KEY_LEN],
        tenant_id: [u8; UUID_BYTES],
    ) -> Result<Self, NeuroMemoryError> {
        if tenant_id.iter().all(|b| *b == 0) {
            return Err(NeuroMemoryError::TenantMismatch);
        }
        let (conn, opened_identity) = open_encrypted_role_connection(
            owner_db_path,
            master_key,
            NeuroRoleKind::Owner,
            OWNER_SCHEMA_SQL,
        )?;
        Ok(Self {
            conn,
            tenant_id,
            opened_identity,
        })
    }

    /// Opens the owner SQLCipher file from validated canonical app paths.
    pub fn open_in_app_dir(
        paths: &AppNeuroPaths,
        master_key: &[u8; NEURO_MASTER_KEY_LEN],
        tenant_id: [u8; UUID_BYTES],
    ) -> Result<Self, NeuroMemoryError> {
        Self::open(paths.owner_db(), master_key, tenant_id)
    }

    pub fn auto_vacuum_mode(&self) -> Result<i64, NeuroMemoryError> {
        read_i64_pragma(&self.conn, "PRAGMA auto_vacuum;")
    }

    pub fn secure_delete_mode(&self) -> Result<i64, NeuroMemoryError> {
        read_i64_pragma(&self.conn, "PRAGMA secure_delete;")
    }

    pub fn temp_store_mode(&self) -> Result<i64, NeuroMemoryError> {
        read_i64_pragma(&self.conn, "PRAGMA temp_store;")
    }

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE);` fail-closed (errors when `busy != 0`).
    pub fn checkpoint_truncate(&self) -> Result<(), NeuroMemoryError> {
        run_wal_checkpoint_truncate(&self.conn)
    }

    pub fn schema_version(&self) -> Result<i64, NeuroMemoryError> {
        read_schema_version(&self.conn)
    }

    pub fn has_table(&self, table_name: &str) -> Result<bool, NeuroMemoryError> {
        check_table_exists(&self.conn, table_name)
    }

    pub(crate) fn conn_for(
        &self,
        token: &SessionEpochToken,
    ) -> Result<&Connection, NeuroMemoryError> {
        require_tenant_and_role(token, &self.tenant_id, NeuroRoleKind::Owner)?;
        Ok(&self.conn)
    }
}

impl Drop for OwnerMemoryStore {
    fn drop(&mut self) {
        let _ = run_wal_checkpoint_truncate(&self.conn);
    }
}

impl fmt::Debug for OwnerMemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerMemoryStore")
            .field("tenant_id", &self.tenant_id)
            .finish_non_exhaustive()
    }
}
