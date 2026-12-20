//! Low-level SQLCipher connection handle for `owner_vault.db`.

use std::path::Path;

use atago_core::constants::{UUID_LEN, VAULT_DEK_LEN};
use atago_core::error::DomainError;
use rusqlite::Connection;

use crate::{apply_raw_key, map_open_error, map_statement_error, vacuum, verify_readable};

use super::meta::ensure_or_verify_owner_meta;
use super::schema::apply_owner_schema;

const PRAGMA_SECURE_DELETE_ON: i64 = 1;
const PRAGMA_FOREIGN_KEYS_ON: i64 = 1;
const PRAGMA_JOURNAL_DELETE: &str = "delete";

/// Open SQLCipher connection to `owner_vault.db`.
pub struct OwnerVaultDb {
    pub(crate) conn: Connection,
}

impl Drop for OwnerVaultDb {
    fn drop(&mut self) {
        // `Connection`'s Drop closes the handle and lets SQLCipher clear its key material.
    }
}

impl OwnerVaultDb {
    /// Opens `owner_vault.db`, enforces all six PRAGMAs fail-closed, applies the Owner schema,
    /// and initializes or verifies `owner_meta` anti-swap bindings.
    pub fn open(
        path: &Path,
        dek_owner: &[u8; VAULT_DEK_LEN],
        tenant_id: &[u8; UUID_LEN],
        device_id: &[u8; UUID_LEN],
    ) -> Result<Self, DomainError> {
        let conn = Connection::open(path).map_err(map_open_error)?;
        apply_raw_key(&conn, dek_owner)?;
        verify_readable(&conn)?;
        enforce_owner_pragmas(&conn)?;
        let was_new = vacuum::prepare_new_file_auto_vacuum(&conn)?;
        apply_owner_schema(&conn)?;
        verify_auto_vacuum_incremental(&conn, was_new)?;
        verify_foreign_keys_on(&conn)?;
        ensure_or_verify_owner_meta(&conn, tenant_id, device_id)?;
        Ok(Self { conn })
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    /// Test-only readback helper for verifying PRAGMA state on a live `OwnerVaultDb` connection.
    #[doc(hidden)]
    pub fn inspect_pragma_text(&self, sql: &str) -> Result<Option<String>, DomainError> {
        use rusqlite::OptionalExtension;
        self.conn
            .query_row(sql, [], |row| match row.get_ref(0)? {
                rusqlite::types::ValueRef::Integer(v) => Ok(v.to_string()),
                rusqlite::types::ValueRef::Text(bytes) => {
                    Ok(String::from_utf8_lossy(bytes).into_owned())
                }
                _ => Ok(String::new()),
            })
            .optional()
            .map_err(map_statement_error)
    }
}

fn read_i64(conn: &Connection, sql: &str) -> Result<i64, DomainError> {
    conn.query_row(sql, [], |row| row.get::<_, i64>(0))
        .map_err(map_statement_error)
}

fn enforce_owner_pragmas(conn: &Connection) -> Result<(), DomainError> {
    vacuum::enforce_memory_temp_store(conn)?;
    conn.execute_batch("PRAGMA secure_delete = ON;")
        .map_err(map_statement_error)?;
    if read_i64(conn, "PRAGMA secure_delete")? != PRAGMA_SECURE_DELETE_ON {
        return Err(DomainError::DatabaseFailed);
    }
    let journal: String = conn
        .query_row("PRAGMA journal_mode = DELETE;", [], |row| row.get(0))
        .map_err(map_statement_error)?;
    if !journal.eq_ignore_ascii_case(PRAGMA_JOURNAL_DELETE) {
        return Err(DomainError::DatabaseFailed);
    }
    Ok(())
}

fn verify_auto_vacuum_incremental(conn: &Connection, was_new: bool) -> Result<(), DomainError> {
    match vacuum::settle_auto_vacuum(conn, was_new)? {
        vacuum::AutoVacuumOutcome::Ready(_) => Ok(()),
        vacuum::AutoVacuumOutcome::Deferred => Err(DomainError::DatabaseFailed),
    }
}

fn verify_foreign_keys_on(conn: &Connection) -> Result<(), DomainError> {
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(map_statement_error)?;
    if read_i64(conn, "PRAGMA foreign_keys")? != PRAGMA_FOREIGN_KEYS_ON {
        return Err(DomainError::DatabaseFailed);
    }
    Ok(())
}
