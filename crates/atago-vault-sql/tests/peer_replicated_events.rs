//! Local `peer_replicated_events` table contract (ADR-0142 decision 4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::constants::VAULT_DEK_LEN;
use atago_vault_sql::{inspect_execute_sql, inspect_query_text};

const DEK: [u8; VAULT_DEK_LEN] = [0xA5; VAULT_DEK_LEN];
const OCCURRED_AT: i64 = 1_800_000_000_000_000;
const RECEIVED_AT: i64 = 1_800_000_000_500_000;
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let name = format!("atago_peer_events_{}_{}.db", std::process::id(), n);
        Self {
            path: std::env::temp_dir().join(name),
        }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn id16(byte: u8) -> String {
    format!("x'{}'", format!("{byte:02x}").repeat(16))
}

fn insert_sql(device: &str, event: &str, occurred_at: i64, warning: i64) -> String {
    format!(
        "INSERT INTO peer_replicated_events(device_id, event_id, occurred_at, envelope_cbor, received_at, clock_warning) \
         VALUES ({device}, {event}, {occurred_at}, x'a0', {RECEIVED_AT}, {warning});"
    )
}

fn insert_valid(path: &Path, device_byte: u8, event_byte: u8) {
    let sql = insert_sql(&id16(device_byte), &id16(event_byte), OCCURRED_AT, 0);
    inspect_execute_sql(path, &DEK, &sql).expect("valid peer row must be stored");
}

fn scalar(path: &Path, sql: &str) -> String {
    inspect_query_text(path, &DEK, sql)
        .expect("query must succeed")
        .unwrap_or_default()
}

fn peer_count(path: &Path) -> String {
    scalar(
        path,
        "SELECT CAST(count(*) AS TEXT) FROM peer_replicated_events",
    )
}

#[test]
fn table_exists_after_open() {
    let db = TempDb::new();
    let name = scalar(
        &db.path,
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'peer_replicated_events'",
    );
    assert_eq!(name, "peer_replicated_events");
}

#[test]
fn stores_valid_row_with_its_fields() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    assert_eq!(peer_count(&db.path), "1");
    let occurred = scalar(
        &db.path,
        "SELECT CAST(occurred_at AS TEXT) FROM peer_replicated_events",
    );
    assert_eq!(occurred, OCCURRED_AT.to_string());
}

#[test]
fn same_event_id_from_two_devices_is_allowed() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    insert_valid(&db.path, 0x12, 0x21);
    assert_eq!(peer_count(&db.path), "2");
}

#[test]
fn duplicate_device_and_event_pair_is_rejected() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    let sql = insert_sql(&id16(0x11), &id16(0x21), OCCURRED_AT, 0);
    assert!(inspect_execute_sql(&db.path, &DEK, &sql).is_err());
    assert_eq!(peer_count(&db.path), "1");
}

#[test]
fn rejects_device_id_with_wrong_length() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    let sql = insert_sql("zeroblob(15)", &id16(0x22), OCCURRED_AT, 0);
    assert!(inspect_execute_sql(&db.path, &DEK, &sql).is_err());
    assert_eq!(peer_count(&db.path), "1");
}

#[test]
fn rejects_event_id_with_wrong_length() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    let sql = insert_sql(&id16(0x11), "zeroblob(17)", OCCURRED_AT, 0);
    assert!(inspect_execute_sql(&db.path, &DEK, &sql).is_err());
    assert_eq!(peer_count(&db.path), "1");
}

#[test]
fn rejects_negative_occurred_at() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    let sql = insert_sql(&id16(0x11), &id16(0x22), -1, 0);
    assert!(inspect_execute_sql(&db.path, &DEK, &sql).is_err());
    assert_eq!(peer_count(&db.path), "1");
}

#[test]
fn rejects_invalid_clock_warning_flag() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    let sql = insert_sql(&id16(0x11), &id16(0x22), OCCURRED_AT, 2);
    assert!(inspect_execute_sql(&db.path, &DEK, &sql).is_err());
    assert_eq!(peer_count(&db.path), "1");
}

#[test]
fn rows_cannot_be_updated() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    let sql = "UPDATE peer_replicated_events SET clock_warning = 1;";
    assert!(inspect_execute_sql(&db.path, &DEK, sql).is_err());
    let flag = scalar(
        &db.path,
        "SELECT CAST(clock_warning AS TEXT) FROM peer_replicated_events",
    );
    assert_eq!(flag, "0");
}

#[test]
fn rows_cannot_be_deleted() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    let sql = "DELETE FROM peer_replicated_events;";
    assert!(inspect_execute_sql(&db.path, &DEK, sql).is_err());
    assert_eq!(peer_count(&db.path), "1");
}

#[test]
fn local_events_stay_untouched() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    let local = scalar(&db.path, "SELECT CAST(count(*) AS TEXT) FROM local_events");
    assert_eq!(local, "0");
}

#[test]
fn schema_is_idempotent_across_reopen() {
    let db = TempDb::new();
    insert_valid(&db.path, 0x11, 0x21);
    insert_valid(&db.path, 0x11, 0x22);
    assert_eq!(peer_count(&db.path), "2");
}
