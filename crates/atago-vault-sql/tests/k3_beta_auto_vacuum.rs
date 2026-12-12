//! K3-beta: `auto_vacuum = INCREMENTAL` on new files, one-time rebuild of pre-K3 files,
//! chain-order preservation across `VACUUM`, and bounded `incremental_vacuum` maintenance.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

mod common;

use std::path::Path;

use atago_core::constants::VAULT_DEK_LEN;
use atago_core::error::DomainError;
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::vacuum::{
    read_auto_vacuum_mode, read_freelist_count, AutoVacuumMigration, AutoVacuumMode,
    AutoVacuumOutcome, INCREMENTAL_VACUUM_FREELIST_THRESHOLD_PAGES,
    INCREMENTAL_VACUUM_PAGES_PER_STEP,
};
use atago_vault_sql::{inspect_execute_sql, inspect_query_text, schema};
use common::{actor_signer, device_signer, fixture, hex, mldsa_signer, t, TempDb, DEK};
use rusqlite::Connection;

type TestResult = Result<(), String>;

const WRONG_DEK: [u8; VAULT_DEK_LEN] = [0x5A; VAULT_DEK_LEN];
const SQL_NOOP: &str = "SELECT CAST(1 AS TEXT)";
const MODE_NONE_SQL: &str = "PRAGMA auto_vacuum = NONE;";
const MODE_FULL_SQL: &str = "PRAGMA auto_vacuum = FULL;";
const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const FILLER_ROWS: u32 = 2_000;
const FILLER_ROW_BYTES: u32 = 2_048;
const MAX_MAINTENANCE_STEPS: u32 = 64;
const MIN_EXPECTED_STEPS: u32 = 2;
/// Insert order deliberately differs from `event_id` order.
const EVENT_BYTES: [u8; 6] = [0x90, 0x10, 0x70, 0x30, 0x50, 0xB0];
/// Deleted before migration so `rowid` values carry gaps.
const DELETED_EVENT_BYTES: [u8; 2] = [0x10, 0x50];
/// Outbox insert order, including an orphan (`0xA0`) that has no local event.
const OUTBOX_BYTES: [u8; 7] = [0x90, 0x10, 0xA0, 0x70, 0x30, 0x50, 0xB0];
/// Exact ordering SQL used by `recovery.rs` for the device chain.
const LOCAL_ORDER_SQL: &str = "SELECT hex(event_id) FROM local_events ORDER BY rowid ASC";
/// Exact ordering SQL used by `recovery.rs::list_outbox_entries`.
const OUTBOX_ORDER_SQL: &str = "SELECT hex(so.event_id) FROM sync_outbox so \
     LEFT JOIN local_events le ON le.event_id = so.event_id \
     ORDER BY COALESCE(le.rowid, so.rowid) ASC";

macro_rules! open_guard {
    ($path:expr, $session:expr) => {
        GuardedDb::open(
            $path,
            &mut $session,
            device_signer().device_id(),
            actor_signer(),
            mldsa_signer(),
            t(0),
        )
        .map_err(err)?
    };
}

fn err<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}

fn raw_open(path: &Path) -> Result<Connection, String> {
    let conn = Connection::open(path).map_err(err)?;
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex(&DEK)))
        .map_err(err)?;
    Ok(conn)
}

fn id_literal(byte: u8) -> String {
    format!("x'{}'", format!("{byte:02x}").repeat(16))
}

fn filler_sql() -> String {
    format!(
        "CREATE TABLE filler (id INTEGER PRIMARY KEY, payload BLOB NOT NULL); \
         WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < {FILLER_ROWS}) \
         INSERT INTO filler SELECT i, zeroblob({FILLER_ROW_BYTES}) FROM c; \
         DROP TABLE filler;"
    )
}

fn insert_events_and_outbox(conn: &Connection) -> TestResult {
    for (idx, byte) in EVENT_BYTES.iter().enumerate() {
        let sql = format!(
            "INSERT INTO local_events(event_id, cbor, created_at) VALUES ({}, x'01', {idx});",
            id_literal(*byte)
        );
        conn.execute_batch(&sql).map_err(err)?;
    }
    for byte in OUTBOX_BYTES {
        let sql = format!(
            "INSERT INTO sync_outbox(event_id, status) VALUES ({}, 0);",
            id_literal(byte)
        );
        conn.execute_batch(&sql).map_err(err)?;
    }
    for byte in DELETED_EVENT_BYTES {
        let sql = format!(
            "DELETE FROM local_events WHERE event_id = {};",
            id_literal(byte)
        );
        conn.execute_batch(&sql).map_err(err)?;
    }
    Ok(())
}

/// Builds a vault file the way a pre-K3 build would (no triggers, chosen `auto_vacuum` mode).
fn build_legacy_vault(path: &Path, mode_sql: &str) -> TestResult {
    let conn = raw_open(path)?;
    conn.execute_batch(mode_sql).map_err(err)?;
    for ddl in [
        schema::CREATE_META,
        schema::CREATE_EVENTS,
        schema::INDEX_EVENTS_CREATED_AT,
        schema::CREATE_OUTBOX,
    ] {
        conn.execute_batch(ddl).map_err(err)?;
    }
    insert_events_and_outbox(&conn)?;
    conn.execute_batch(&filler_sql()).map_err(err)
}

fn column_strings(conn: &Connection, sql: &str) -> Result<Vec<String>, String> {
    let mut stmt = conn.prepare(sql).map_err(err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(err)?;
    rows.collect::<Result<Vec<String>, rusqlite::Error>>()
        .map_err(err)
}

fn capture_orders(conn: &Connection) -> Result<(Vec<String>, Vec<String>), String> {
    Ok((
        column_strings(conn, LOCAL_ORDER_SQL)?,
        column_strings(conn, OUTBOX_ORDER_SQL)?,
    ))
}

fn file_len(path: &Path) -> Result<u64, String> {
    std::fs::metadata(path).map(|m| m.len()).map_err(err)
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(err)
}

fn mode_of(path: &Path) -> Result<AutoVacuumMode, String> {
    read_auto_vacuum_mode(&raw_open(path)?).map_err(err)
}

fn migrate_and_compare_orders(mode_sql: &str, tag: &str) -> TestResult {
    let tmp = TempDb::new(tag);
    build_legacy_vault(&tmp.0, mode_sql)?;
    let before = capture_orders(&raw_open(&tmp.0)?)?;
    assert_eq!(
        before.0.len(),
        EVENT_BYTES.len() - DELETED_EVENT_BYTES.len()
    );
    inspect_query_text(&tmp.0, &DEK, SQL_NOOP).map_err(err)?;
    let conn = raw_open(&tmp.0)?;
    assert_eq!(
        read_auto_vacuum_mode(&conn).map_err(err)?,
        AutoVacuumMode::Incremental
    );
    assert_eq!(capture_orders(&conn)?, before);
    Ok(())
}

#[test]
fn fresh_file_is_incremental_before_first_table() -> TestResult {
    let fx = fixture().map_err(err)?;
    let mut session = fx.unlocked_session().map_err(err)?;
    let tmp = TempDb::new("k3b_fresh");
    let guard = open_guard!(&tmp.0, session);
    assert_eq!(
        guard.auto_vacuum_outcome().map_err(err)?,
        AutoVacuumOutcome::Ready(AutoVacuumMigration::NewFile)
    );
    drop(guard);
    assert_eq!(mode_of(&tmp.0)?, AutoVacuumMode::Incremental);
    Ok(())
}

#[test]
fn legacy_none_file_is_rebuilt_once_and_shrinks() -> TestResult {
    let tmp = TempDb::new("k3b_legacy");
    build_legacy_vault(&tmp.0, MODE_NONE_SQL)?;
    assert_eq!(mode_of(&tmp.0)?, AutoVacuumMode::Disabled);
    let size_before = file_len(&tmp.0)?;
    let fx = fixture().map_err(err)?;
    let mut session = fx.unlocked_session().map_err(err)?;
    let guard = open_guard!(&tmp.0, session);
    assert_eq!(
        guard.auto_vacuum_outcome().map_err(err)?,
        AutoVacuumOutcome::Ready(AutoVacuumMigration::RebuiltFromDisabled)
    );
    drop(guard);
    let conn = raw_open(&tmp.0)?;
    assert_eq!(
        read_auto_vacuum_mode(&conn).map_err(err)?,
        AutoVacuumMode::Incremental
    );
    assert_eq!(read_freelist_count(&conn).map_err(err)?, 0);
    assert!(file_len(&tmp.0)? < size_before);
    Ok(())
}

#[test]
fn legacy_rebuild_preserves_chain_and_outbox_order() -> TestResult {
    migrate_and_compare_orders(MODE_NONE_SQL, "k3b_order_none")
}

#[test]
fn full_mode_switches_to_incremental_without_losing_order() -> TestResult {
    migrate_and_compare_orders(MODE_FULL_SQL, "k3b_order_full")
}

#[test]
fn second_open_does_not_rewrite_the_file() -> TestResult {
    let tmp = TempDb::new("k3b_idempotent");
    build_legacy_vault(&tmp.0, MODE_NONE_SQL)?;
    inspect_query_text(&tmp.0, &DEK, SQL_NOOP).map_err(err)?;
    let first = read_bytes(&tmp.0)?;
    inspect_query_text(&tmp.0, &DEK, SQL_NOOP).map_err(err)?;
    assert!(first == read_bytes(&tmp.0)?, "second open rewrote the file");
    Ok(())
}

#[test]
fn wrong_dek_leaves_legacy_file_untouched() -> TestResult {
    let tmp = TempDb::new("k3b_wrong_dek");
    build_legacy_vault(&tmp.0, MODE_NONE_SQL)?;
    let before = read_bytes(&tmp.0)?;
    assert!(inspect_query_text(&tmp.0, &WRONG_DEK, SQL_NOOP).is_err());
    assert!(before == read_bytes(&tmp.0)?, "wrong DEK modified the file");
    assert_eq!(mode_of(&tmp.0)?, AutoVacuumMode::Disabled);
    Ok(())
}

#[test]
fn rebuilt_file_has_no_plaintext_header() -> TestResult {
    let tmp = TempDb::new("k3b_header");
    build_legacy_vault(&tmp.0, MODE_NONE_SQL)?;
    inspect_query_text(&tmp.0, &DEK, SQL_NOOP).map_err(err)?;
    let bytes = read_bytes(&tmp.0)?;
    assert!(bytes.get(..SQLITE_MAGIC.len()) != Some(SQLITE_MAGIC));
    Ok(())
}

#[test]
fn maintenance_is_threshold_gated_bounded_and_shrinks_the_file() -> TestResult {
    let fx = fixture().map_err(err)?;
    let mut session = fx.unlocked_session().map_err(err)?;
    let tmp = TempDb::new("k3b_maint");
    let guard = open_guard!(&tmp.0, session);
    assert_eq!(guard.run_storage_maintenance().map_err(err)?, None);
    inspect_execute_sql(&tmp.0, &DEK, &filler_sql()).map_err(err)?;
    let size_before = file_len(&tmp.0)?;
    let mut steps = 0u32;
    while let Some(report) = guard.run_storage_maintenance().map_err(err)? {
        assert!(report.freelist_after < report.freelist_before);
        let freed = report.freelist_before - report.freelist_after;
        assert!(freed <= INCREMENTAL_VACUUM_PAGES_PER_STEP);
        steps += 1;
        assert!(steps <= MAX_MAINTENANCE_STEPS);
    }
    assert!(steps >= MIN_EXPECTED_STEPS);
    assert!(file_len(&tmp.0)? < size_before);
    let remaining = read_freelist_count(&raw_open(&tmp.0)?).map_err(err)?;
    assert!(remaining < INCREMENTAL_VACUUM_FREELIST_THRESHOLD_PAGES);
    Ok(())
}

#[test]
fn maintenance_refuses_when_locked() -> TestResult {
    let fx = fixture().map_err(err)?;
    let mut session = fx.unlocked_session().map_err(err)?;
    let tmp = TempDb::new("k3b_locked");
    let mut guard = open_guard!(&tmp.0, session);
    guard.lock_on_shift_change(&mut session);
    assert!(!guard.is_open());
    assert!(matches!(
        guard.run_storage_maintenance(),
        Err(DomainError::VaultLocked)
    ));
    Ok(())
}
