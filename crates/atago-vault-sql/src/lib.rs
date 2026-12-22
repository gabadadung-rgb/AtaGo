//! AtaGO local SQLCipher database (SAD section 6, ADR-0070, Irisan 4E-3).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

pub(crate) mod catalog_read;
pub mod fulfillment_queries;
pub mod fulfillment_store;
pub mod fulfillment_types;
pub mod guarded;
pub mod hpp_guard;
pub mod lan_bucket_rows;
pub(crate) mod legacy_catalog_migration;
pub(crate) mod local_ids;
pub mod onboarding_steps;
pub mod owner_audit_queue;
pub mod owner_margin_policy;
pub mod owner_vault;
pub mod parked_carts;
pub mod peer_roster;
pub mod peer_store;
pub mod pii_store;
pub mod preset_state;
pub mod projection;
pub mod provisional_sku;
pub mod record;
pub mod recovery;
pub mod review_inbox_triggers;
pub mod review_resolutions;
pub mod schema;
pub mod snapshot;
pub mod tender_sagas;
pub(crate) mod tender_sagas_codec;
pub mod vacuum;
pub mod vault_recovery_sql;

use atago_core::constants::VAULT_DEK_LEN;
use atago_core::error::DomainError;
use rusqlite::{Connection, OptionalExtension};
use std::path::Path;
use zeroize::Zeroizing;

const DEK_HEX_CHARS: usize = VAULT_DEK_LEN * 2;
const PRAGMA_KEY_PREFIX: &str = "PRAGMA key = \"x'";
const PRAGMA_KEY_SUFFIX: &str = "'\";";
const NIBBLE_BITS: u32 = 4;
const NIBBLE_MASK: u8 = 0x0f;
const SQLITE_PRIMARY_CODE_MASK: i32 = 0xff;
const SQLITE_CORRUPT: i32 = 11;
const SQLITE_NOTADB: i32 = 26;

const LEGACY_OWNER_TABLES: [&str; 4] = [
    "owner_snapshot_blob",
    "owner_review_resolutions",
    "owner_margin_policies",
    "owner_audit_queue",
];

/// Local SQLCipher handle. Restricted to `pub(crate)` so production callers can only open
/// the database through `GuardedDb` with an active `VaultSession` and actor key.
/// Ephemeral isolated SQLCipher handle used exclusively by Sandbox Training Mode (`P5`).
pub struct SandboxVaultDb(LocalDb);

impl SandboxVaultDb {
    /// Opens an isolated SQLCipher database inside the sandbox directory with an ephemeral DEK.
    pub fn open(path: &Path, ephemeral_dek: &[u8; VAULT_DEK_LEN]) -> Result<Self, DomainError> {
        let db = LocalDb::open(path, ephemeral_dek)?;
        Ok(Self(db))
    }

    /// Confirms the isolated sandbox SQLCipher handle remains readable.
    pub fn verify_readable(&self) -> Result<(), DomainError> {
        verify_readable(&self.0.conn)
    }
}

pub(crate) struct LocalDb {
    pub(crate) conn: Connection,
    pub(crate) auto_vacuum: vacuum::AutoVacuumOutcome,
}

impl Drop for LocalDb {
    fn drop(&mut self) {
        // `Connection`'s own Drop closes the handle and lets SQLCipher wipe its key.
    }
}

impl LocalDb {
    pub(crate) fn open(path: &Path, dek: &[u8; VAULT_DEK_LEN]) -> Result<Self, DomainError> {
        let conn = Connection::open(path).map_err(map_open_error)?;
        apply_raw_key(&conn, dek)?;
        verify_readable(&conn)?;
        reject_legacy_owner_tables(&conn)?;
        vacuum::enforce_memory_temp_store(&conn)?;
        vacuum::enforce_secure_delete_on(&conn)?;
        let was_new = vacuum::prepare_new_file_auto_vacuum(&conn)?;
        apply_schema(&conn)?;
        let auto_vacuum = vacuum::settle_auto_vacuum(&conn, was_new)?;
        Ok(Self { conn, auto_vacuum })
    }

    pub(crate) fn secure_delete_mode(&self) -> Result<i64, DomainError> {
        vacuum::read_secure_delete_mode(&self.conn)
    }

    pub(crate) fn temp_store_mode(&self) -> Result<i64, DomainError> {
        vacuum::read_temp_store_mode(&self.conn)
    }

    pub(crate) fn journal_mode(&self) -> Result<String, DomainError> {
        vacuum::read_journal_mode(&self.conn)
    }

    pub(crate) fn query_optional_text(&self, sql: &str) -> Result<Option<String>, DomainError> {
        self.conn
            .query_row(sql, [], |row| row.get(0))
            .optional()
            .map_err(map_statement_error)
    }

    pub(crate) fn query_optional_blob(&self, sql: &str) -> Result<Option<Vec<u8>>, DomainError> {
        self.conn
            .query_row(sql, [], |row| row.get(0))
            .optional()
            .map_err(map_statement_error)
    }
}

/// Test-only read inspection helper; not part of the stable API.
#[doc(hidden)]
pub fn inspect_query_text(
    path: &Path,
    dek: &[u8; VAULT_DEK_LEN],
    sql: &str,
) -> Result<Option<String>, DomainError> {
    let db = LocalDb::open(path, dek)?;
    db.query_optional_text(sql)
}

/// Test-only read inspection helper for BLOB columns; not part of the stable API.
#[doc(hidden)]
pub fn inspect_query_blob(
    path: &Path,
    dek: &[u8; VAULT_DEK_LEN],
    sql: &str,
) -> Result<Option<Vec<u8>>, DomainError> {
    let db = LocalDb::open(path, dek)?;
    db.query_optional_blob(sql)
}

/// Test-only read inspection helper for active SQLCipher PRAGMA state.
#[doc(hidden)]
pub fn inspect_pragma_state(
    path: &Path,
    dek: &[u8; VAULT_DEK_LEN],
) -> Result<(i64, i64, String), DomainError> {
    let db = LocalDb::open(path, dek)?;
    Ok((
        db.secure_delete_mode()?,
        db.temp_store_mode()?,
        db.journal_mode()?,
    ))
}

/// Test-only raw SQL execution helper for fault/lock injection; not part of the stable API.
#[doc(hidden)]
pub fn inspect_execute_sql(
    path: &Path,
    dek: &[u8; VAULT_DEK_LEN],
    sql: &str,
) -> Result<(), DomainError> {
    let db = LocalDb::open(path, dek)?;
    db.conn.execute_batch(sql).map_err(map_statement_error)
}

pub(crate) fn apply_raw_key(
    conn: &Connection,
    dek: &[u8; VAULT_DEK_LEN],
) -> Result<(), DomainError> {
    let pragma = build_pragma_key(dek);
    conn.execute_batch(pragma.as_str())
        .map_err(map_open_error)?;
    Ok(())
}

pub(crate) fn verify_readable(conn: &Connection) -> Result<(), DomainError> {
    let count = conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    });
    count.map(|_| ()).map_err(map_open_error)
}

fn reject_legacy_owner_tables(conn: &Connection) -> Result<(), DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT 1 FROM sqlite_master \
             WHERE type = 'table' AND name IN (?1, ?2, ?3, ?4) LIMIT 1",
        )
        .map_err(map_statement_error)?;
    let found: Option<i64> = stmt
        .query_row(LEGACY_OWNER_TABLES, |row| row.get(0))
        .optional()
        .map_err(map_statement_error)?;
    if found.is_some() {
        return Err(DomainError::DatabaseCorrupt);
    }
    Ok(())
}

fn apply_schema(conn: &Connection) -> Result<(), DomainError> {
    for statement in [
        schema::CREATE_META,
        schema::CREATE_EVENTS,
        schema::CREATE_OUTBOX,
        schema::CREATE_CACHE,
        schema::CREATE_PEER_EVENTS,
        schema::INDEX_PEER_EVENTS_OCCURRED_AT,
        schema::INDEX_EVENTS_CREATED_AT,
        schema::TRIGGER_NO_UPDATE,
        schema::TRIGGER_NO_DELETE,
        schema::TRIGGER_PEER_NO_UPDATE,
        schema::TRIGGER_PEER_NO_DELETE,
        schema::CREATE_STORE_ROSTER_CACHE,
        schema::CREATE_PEER_DEVICE_HEADS,
        schema::CREATE_PEER_KNOWN_CHAIN_HEADS,
        schema::CREATE_CATALOG_SNAPSHOT_BLOB,
        schema::CREATE_PARKED_CARTS,
        schema::INDEX_PARKED_CARTS_ACTOR_SLOT,
        schema::CREATE_TENDER_SAGAS,
        schema::INDEX_TENDER_SAGAS_TENANT_OWNER_STATUS,
        schema::CREATE_TENANT_PRESET_STATE,
        schema::CREATE_PROVISIONAL_SKUS,
        schema::INDEX_PROVISIONAL_SKUS_QUOTA,
        schema::INDEX_PROVISIONAL_SKUS_PENDING,
        schema::TRIGGER_PROVISIONAL_SKUS_GUARD_UPDATE,
        schema::TRIGGER_PROVISIONAL_SKUS_NO_DELETE,
        schema::CREATE_ONBOARDING_STEPS,
        schema::TRIGGER_ONBOARDING_STEPS_DONE_IS_FINAL,
        schema::TRIGGER_ONBOARDING_STEPS_NO_DELETE,
        schema::CREATE_REVIEW_INBOX_TRIGGERS,
        schema::CREATE_LOCAL_PARTY_PII,
        schema::CREATE_LOCAL_PARTY_TOMBSTONES,
        schema::CREATE_PII_OUTBOX,
        schema::INDEX_PII_OUTBOX_TENANT_STATUS,
        schema::INDEX_PII_OUTBOX_TENANT_PARTY,
        schema::CREATE_LOCAL_PII_VERIFY_KEYS,
        schema::CREATE_FULFILLMENT_TICKETS,
        schema::INDEX_FULFILLMENT_TICKETS_STATUS,
        schema::CREATE_FULFILLMENT_HANDOVER_EVENTS,
        schema::INDEX_FULFILLMENT_HANDOVER_TICKET,
        schema::TRIGGER_FULFILLMENT_HANDOVER_NO_UPDATE,
        schema::TRIGGER_FULFILLMENT_HANDOVER_NO_DELETE,
    ] {
        conn.execute_batch(statement).map_err(map_statement_error)?;
    }
    migrate_outbox_columns(conn)?;
    legacy_catalog_migration::drop_legacy_catalog_cache(conn)
}

fn migrate_outbox_columns(conn: &Connection) -> Result<(), DomainError> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(sync_outbox)")
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(map_statement_error)?;
    let mut has_reject_code = false;
    let mut has_superseded_by = false;
    for col_res in rows {
        let name = col_res.map_err(map_statement_error)?;
        if name == "reject_code" {
            has_reject_code = true;
        } else if name == "superseded_by" {
            has_superseded_by = true;
        }
    }
    if !has_reject_code {
        conn.execute_batch("ALTER TABLE sync_outbox ADD COLUMN reject_code TEXT;")
            .map_err(map_statement_error)?;
    }
    if !has_superseded_by {
        conn.execute_batch("ALTER TABLE sync_outbox ADD COLUMN superseded_by BLOB;")
            .map_err(map_statement_error)?;
    }
    Ok(())
}

/// Builds `PRAGMA key = "x'<64-hex>'";` directly inside a pre-sized `Zeroizing<String>`
/// with zero `format!` calls and zero buffer reallocation (`ADR-0116`).
pub(crate) fn build_pragma_key(dek: &[u8; VAULT_DEK_LEN]) -> Zeroizing<String> {
    let total_len = PRAGMA_KEY_PREFIX.len() + DEK_HEX_CHARS + PRAGMA_KEY_SUFFIX.len();
    let mut pragma = Zeroizing::new(String::with_capacity(total_len));
    pragma.push_str(PRAGMA_KEY_PREFIX);
    for byte in dek {
        push_hex_digit(&mut pragma, byte >> NIBBLE_BITS);
        push_hex_digit(&mut pragma, byte & NIBBLE_MASK);
    }
    pragma.push_str(PRAGMA_KEY_SUFFIX);
    pragma
}

pub(crate) fn push_hex_digit(out: &mut String, nibble: u8) {
    const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";
    let index = usize::from(nibble & NIBBLE_MASK);
    if let Some(digit) = HEX_DIGITS.get(index) {
        out.push(char::from(*digit));
    }
}

fn primary_sqlite_code(err: &rusqlite::Error) -> Option<i32> {
    match err {
        rusqlite::Error::SqliteFailure(sqlite_err, _) => {
            Some(sqlite_err.extended_code & SQLITE_PRIMARY_CODE_MASK)
        }
        _ => None,
    }
}

pub(crate) fn map_open_error(err: rusqlite::Error) -> DomainError {
    if primary_sqlite_code(&err) == Some(SQLITE_CORRUPT) {
        DomainError::DatabaseCorrupt
    } else {
        DomainError::DatabaseUnavailable
    }
}

pub(crate) fn map_statement_error(err: rusqlite::Error) -> DomainError {
    match primary_sqlite_code(&err) {
        Some(SQLITE_CORRUPT) => DomainError::DatabaseCorrupt,
        Some(SQLITE_NOTADB) => DomainError::DatabaseUnavailable,
        _ => DomainError::DatabaseFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TEST_DEK_A: [u8; VAULT_DEK_LEN] = [0x11; VAULT_DEK_LEN];
    const TEST_DEK_B: [u8; VAULT_DEK_LEN] = [0x22; VAULT_DEK_LEN];

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn temp_db(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("atago-sql-{}-{seq}-{tag}.db", std::process::id()))
    }

    #[test]
    fn open_with_correct_dek_succeeds_and_enforces_memory_temp_store() -> Result<(), DomainError> {
        let path = temp_db("correct");
        let _guard = Cleanup(path.clone());
        let db = LocalDb::open(&path, &TEST_DEK_A)?;
        assert_eq!(db.temp_store_mode()?, vacuum::TEMP_STORE_MEMORY);
        assert_eq!(db.secure_delete_mode()?, vacuum::SECURE_DELETE_ON);
        assert_eq!(db.journal_mode()?.to_ascii_lowercase(), "delete");
        Ok(())
    }

    #[test]
    fn open_with_wrong_dek_fails() {
        let path = temp_db("wrong");
        let _guard = Cleanup(path.clone());
        let _ = LocalDb::open(&path, &TEST_DEK_A);
        let db2 = LocalDb::open(&path, &TEST_DEK_B);
        assert!(matches!(
            db2.err(),
            Some(DomainError::DatabaseUnavailable | DomainError::DatabaseCorrupt)
        ));
    }

    #[test]
    fn append_only_trigger_prevents_update_and_delete() -> Result<(), DomainError> {
        let path = temp_db("trigger");
        let _guard = Cleanup(path.clone());
        let db = LocalDb::open(&path, &TEST_DEK_A)?;
        db.conn
            .execute_batch(
                "INSERT INTO local_events (event_id, cbor, created_at) VALUES (X'01', X'02', 1);",
            )
            .map_err(map_statement_error)?;
        assert!(db
            .conn
            .execute_batch("UPDATE local_events SET created_at = 2;")
            .is_err());
        assert!(db.conn.execute_batch("DELETE FROM local_events;").is_err());
        Ok(())
    }

    #[test]
    fn reopen_with_correct_dek_retains_data() -> Result<(), DomainError> {
        let path = temp_db("reopen");
        let _guard = Cleanup(path.clone());
        {
            let db = LocalDb::open(&path, &TEST_DEK_A)?;
            db.conn
                .execute_batch("INSERT INTO local_meta (key, value) VALUES ('device_head', 'abc');")
                .map_err(map_statement_error)?;
        }
        let db = LocalDb::open(&path, &TEST_DEK_A)?;
        let value =
            db.query_optional_text("SELECT value FROM local_meta WHERE key = 'device_head';")?;
        assert_eq!(value.as_deref(), Some("abc"));
        Ok(())
    }

    #[test]
    fn build_pragma_key_uses_single_exact_zeroizing_allocation() {
        use zeroize::Zeroize;
        let mut pragma = build_pragma_key(&TEST_DEK_A);
        let expected_len = PRAGMA_KEY_PREFIX.len() + DEK_HEX_CHARS + PRAGMA_KEY_SUFFIX.len();
        assert_eq!(pragma.len(), expected_len);
        assert_eq!(pragma.capacity(), expected_len);
        assert!(pragma.starts_with("PRAGMA key = \"x'1111"));
        assert!(pragma.ends_with("'\";"));
        pragma.zeroize();
        assert!(pragma.is_empty());
    }
}
