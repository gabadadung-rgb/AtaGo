//! SQLCipher `auto_vacuum = INCREMENTAL` lifecycle (SAD §6.1 item 4, ADR-0165 K3-beta).
//!
//! New files get `INCREMENTAL` before the first table exists. Older files created with
//! `NONE` are rebuilt exactly once with `VACUUM`; afterwards the pointer map stays active and
//! `incremental_vacuum(N)` reclaims the freelist in bounded steps.

use atago_core::error::DomainError;
use rusqlite::Connection;

use crate::map_statement_error;

/// `PRAGMA auto_vacuum` readback for `NONE`.
pub const AUTO_VACUUM_NONE: i64 = 0;
/// `PRAGMA auto_vacuum` readback for `FULL`.
pub const AUTO_VACUUM_FULL: i64 = 1;
/// `PRAGMA auto_vacuum` readback for `INCREMENTAL`.
pub const AUTO_VACUUM_INCREMENTAL: i64 = 2;
/// `PRAGMA temp_store` readback for `MEMORY` (no unencrypted OS temp files during `VACUUM`).
pub const TEMP_STORE_MEMORY: i64 = 2;
/// `PRAGMA secure_delete` readback for `ON` (deleted bytes overwritten with zeroes).
pub const SECURE_DELETE_ON: i64 = 1;
/// Maximum freelist pages released by one maintenance step (about 512 KiB at 4 KiB pages).
pub const INCREMENTAL_VACUUM_PAGES_PER_STEP: u32 = 128;
/// Freelist size (about 1 MiB at 4 KiB pages) below which maintenance does nothing.
pub const INCREMENTAL_VACUUM_FREELIST_THRESHOLD_PAGES: u32 = 256;

const SQL_READ_AUTO_VACUUM: &str = "PRAGMA auto_vacuum";
const SQL_SET_INCREMENTAL: &str = "PRAGMA auto_vacuum = INCREMENTAL";
const SQL_SET_TEMP_STORE_MEMORY: &str = "PRAGMA temp_store = MEMORY";
const SQL_READ_TEMP_STORE: &str = "PRAGMA temp_store";
const SQL_SET_SECURE_DELETE_ON: &str = "PRAGMA secure_delete = ON";
const SQL_READ_SECURE_DELETE: &str = "PRAGMA secure_delete";
const SQL_READ_JOURNAL_MODE: &str = "PRAGMA journal_mode";
const SQL_REBUILD: &str = "VACUUM";
const SQL_PAGE_COUNT: &str = "PRAGMA page_count";
const SQL_FREELIST_COUNT: &str = "PRAGMA freelist_count";

/// Persistent `auto_vacuum` mode of the open database file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoVacuumMode {
    Disabled,
    Full,
    Incremental,
}

/// How the file reached `INCREMENTAL` during this open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoVacuumMigration {
    NewFile,
    AlreadyIncremental,
    SwitchedFromFull,
    RebuiltFromDisabled,
}

/// Non-secret result of the `auto_vacuum` setup. `Deferred` means the one-time rebuild could
/// not run (disk full, busy file, ...); the vault stays usable and the rebuild is retried on
/// the next open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoVacuumOutcome {
    Ready(AutoVacuumMigration),
    Deferred,
}

/// Freelist size before and after one bounded maintenance step (no secrets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VacuumStepReport {
    pub freelist_before: u32,
    pub freelist_after: u32,
    pub pages_requested: u32,
}

fn read_i64_pragma(conn: &Connection, sql: &str) -> Result<i64, DomainError> {
    conn.query_row(sql, [], |row| row.get::<_, i64>(0))
        .map_err(map_statement_error)
}

fn read_u32_pragma(conn: &Connection, sql: &str) -> Result<u32, DomainError> {
    u32::try_from(read_i64_pragma(conn, sql)?).map_err(|_| DomainError::DatabaseFailed)
}

/// Reads the persistent `auto_vacuum` mode.
pub fn read_auto_vacuum_mode(conn: &Connection) -> Result<AutoVacuumMode, DomainError> {
    match read_i64_pragma(conn, SQL_READ_AUTO_VACUUM)? {
        AUTO_VACUUM_NONE => Ok(AutoVacuumMode::Disabled),
        AUTO_VACUUM_FULL => Ok(AutoVacuumMode::Full),
        AUTO_VACUUM_INCREMENTAL => Ok(AutoVacuumMode::Incremental),
        _ => Err(DomainError::DatabaseFailed),
    }
}

/// Reads the number of pages currently on the freelist.
pub fn read_freelist_count(conn: &Connection) -> Result<u32, DomainError> {
    read_u32_pragma(conn, SQL_FREELIST_COUNT)
}

/// Reads the active `PRAGMA temp_store` mode of the connection.
pub fn read_temp_store_mode(conn: &Connection) -> Result<i64, DomainError> {
    read_i64_pragma(conn, SQL_READ_TEMP_STORE)
}

/// Reads the active `PRAGMA secure_delete` mode of the connection.
pub fn read_secure_delete_mode(conn: &Connection) -> Result<i64, DomainError> {
    read_i64_pragma(conn, SQL_READ_SECURE_DELETE)
}

/// Reads the active `PRAGMA journal_mode` string of the connection.
pub fn read_journal_mode(conn: &Connection) -> Result<String, DomainError> {
    conn.query_row(SQL_READ_JOURNAL_MODE, [], |row| row.get::<_, String>(0))
        .map_err(map_statement_error)
}

/// Enforces `PRAGMA secure_delete = ON` fail-closed so deleted rows are zeroed in place
/// (`party-pii-sidechannel-v1` Addendum `H5-beta` `E-02`).
pub(crate) fn enforce_secure_delete_on(conn: &Connection) -> Result<(), DomainError> {
    conn.execute_batch(SQL_SET_SECURE_DELETE_ON)
        .map_err(map_statement_error)?;
    if read_secure_delete_mode(conn)? != SECURE_DELETE_ON {
        return Err(DomainError::DatabaseFailed);
    }
    Ok(())
}

/// Enforces `PRAGMA temp_store = MEMORY` fail-closed so `VACUUM` and temporary B-trees
/// never spill plaintext pages to OS temp files (`SAD §6.1`, `ADR-0165`).
pub(crate) fn enforce_memory_temp_store(conn: &Connection) -> Result<(), DomainError> {
    conn.execute_batch(SQL_SET_TEMP_STORE_MEMORY)
        .map_err(map_statement_error)?;
    if read_temp_store_mode(conn)? != TEMP_STORE_MEMORY {
        return Err(DomainError::DatabaseFailed);
    }
    Ok(())
}

fn set_incremental(conn: &Connection) -> Result<(), DomainError> {
    conn.execute_batch(SQL_SET_INCREMENTAL)
        .map_err(map_statement_error)
}

/// Sets `INCREMENTAL` on an empty file before the first table exists. Returns `true` when the
/// file is new (no pages yet).
pub(crate) fn prepare_new_file_auto_vacuum(conn: &Connection) -> Result<bool, DomainError> {
    if read_u32_pragma(conn, SQL_PAGE_COUNT)? != 0 {
        return Ok(false);
    }
    set_incremental(conn)?;
    Ok(true)
}

fn rebuild_from_disabled(conn: &Connection) -> Result<(), DomainError> {
    if !conn.is_autocommit() {
        return Err(DomainError::DatabaseFailed);
    }
    enforce_memory_temp_store(conn)?;
    set_incremental(conn)?;
    conn.execute_batch(SQL_REBUILD)
        .map_err(map_statement_error)?;
    match read_auto_vacuum_mode(conn)? {
        AutoVacuumMode::Incremental => Ok(()),
        _ => Err(DomainError::DatabaseFailed),
    }
}

fn finalize_auto_vacuum(
    conn: &Connection,
    was_new: bool,
) -> Result<AutoVacuumMigration, DomainError> {
    match read_auto_vacuum_mode(conn)? {
        AutoVacuumMode::Incremental if was_new => Ok(AutoVacuumMigration::NewFile),
        AutoVacuumMode::Incremental => Ok(AutoVacuumMigration::AlreadyIncremental),
        AutoVacuumMode::Full => {
            set_incremental(conn)?;
            Ok(AutoVacuumMigration::SwitchedFromFull)
        }
        AutoVacuumMode::Disabled => {
            rebuild_from_disabled(conn)?;
            Ok(AutoVacuumMigration::RebuiltFromDisabled)
        }
    }
}

/// Brings the file to `INCREMENTAL`. Corruption is fatal; any other failure defers the
/// one-time rebuild to the next open (the vault stays usable, never silently).
pub(crate) fn settle_auto_vacuum(
    conn: &Connection,
    was_new: bool,
) -> Result<AutoVacuumOutcome, DomainError> {
    match finalize_auto_vacuum(conn, was_new) {
        Ok(migration) => Ok(AutoVacuumOutcome::Ready(migration)),
        Err(DomainError::DatabaseCorrupt) => Err(DomainError::DatabaseCorrupt),
        Err(_) => Ok(AutoVacuumOutcome::Deferred),
    }
}

/// Runs `PRAGMA incremental_vacuum(pages)` to completion. The pragma yields one row per freed
/// page and SQLite frees a page only when its row is stepped, so every row must be drained.
fn drain_incremental_vacuum(conn: &Connection, pages: u32) -> Result<(), DomainError> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA incremental_vacuum({pages})"))
        .map_err(map_statement_error)?;
    let mut rows = stmt.query([]).map_err(map_statement_error)?;
    while rows.next().map_err(map_statement_error)?.is_some() {}
    Ok(())
}

/// Releases up to `pages` freelist pages. No-op when nothing is free or a transaction is open.
pub fn run_incremental_vacuum_step(
    conn: &Connection,
    pages: u32,
) -> Result<VacuumStepReport, DomainError> {
    let before = read_freelist_count(conn)?;
    if pages == 0 || before == 0 || !conn.is_autocommit() {
        return Ok(VacuumStepReport {
            freelist_before: before,
            freelist_after: before,
            pages_requested: pages,
        });
    }
    drain_incremental_vacuum(conn, pages)?;
    Ok(VacuumStepReport {
        freelist_before: before,
        freelist_after: read_freelist_count(conn)?,
        pages_requested: pages,
    })
}
