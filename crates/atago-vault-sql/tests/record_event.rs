//! Irisan 4E-1 (Red): record_event atomicity and consistency (SAD 6).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use atago_core::error::DomainError;
use atago_vault_sql::record::{record_event, RecordInput};
use atago_vault_sql::LocalDb;
use std::path::PathBuf;

const DEK_A: [u8; 32] = [0xA1; 32];
const DEK_B: [u8; 32] = [0xB2; 32];
const EVENT_ID: [u8; 16] = [0x11; 16];
const EVENT_ID_SQL_HEX: &str = "11111111111111111111111111111111";
const PREIMAGE_LEN: usize = 100; // >= DEVICE_PREIMAGE_FIXED_LEN (72)
/// Seed head built at runtime: 31 zero bytes then 0xff, hex (64 chars).
fn seed_head_hex() -> String {
    format!("{}ff", "00".repeat(31))
}
const HEAD_HEX_LEN: &str = "64";
const SELECT_HEAD: &str = "SELECT value FROM local_meta WHERE key = 'device_head'";

struct TempDb(PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("atago_4e_{}_{}.db", tag, std::process::id()));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn count_of(db: &LocalDb, table: &str) -> String {
    db.query_optional_text(&format!("SELECT CAST(count(*) AS TEXT) FROM {table}"))
        .unwrap()
        .unwrap()
}

fn input<'a>(preimage: &'a [u8], cbor: &'a [u8]) -> RecordInput<'a> {
    RecordInput {
        event_id: EVENT_ID,
        signed_preimage: preimage,
        envelope_cbor: cbor,
        created_at_micros: 1_700_000_000_000_000,
    }
}

// Edge case 1: failure in the middle of the transaction leaves device_head untouched.
#[test]
fn failed_transaction_leaves_device_head_and_events_unchanged() {
    let tmp = TempDb::new("atomic");
    let db = LocalDb::open(&tmp.0, &DEK_A).unwrap();
    let seed = seed_head_hex();
    db.execute(&format!(
        "INSERT INTO local_meta(key, value) VALUES ('device_head', '{seed}');
         INSERT INTO sync_outbox(event_id, status, retry_count) VALUES (X'{EVENT_ID_SQL_HEX}', 0, 0);"
    ))
    .unwrap();

    let preimage = vec![0x42u8; PREIMAGE_LEN];
    let result = record_event(&db, &input(&preimage, b"cbor"));

    assert_eq!(result, Err(DomainError::DatabaseFailed));
    assert_eq!(
        db.query_optional_text(SELECT_HEAD).unwrap().as_deref(),
        Some(seed.as_str())
    );
    assert_eq!(count_of(&db, "local_events"), "0");
}

// Edge case 2 (characterization, already green at the open boundary): wrong DEK is fail-closed.
// The idle-lock gate for record_event is Irisan 4E-2.
#[test]
fn wrong_dek_cannot_open_database() {
    let tmp = TempDb::new("wrongdek");
    drop(LocalDb::open(&tmp.0, &DEK_A).unwrap());

    let result = LocalDb::open(&tmp.0, &DEK_B);

    assert_eq!(result.err(), Some(DomainError::DatabaseUnavailable));
}

// Edge case 3: success writes event, outbox and head consistently.
#[test]
fn successful_record_syncs_events_outbox_and_head() {
    let tmp = TempDb::new("sync");
    let db = LocalDb::open(&tmp.0, &DEK_A).unwrap();
    let preimage = vec![0x42u8; PREIMAGE_LEN];

    record_event(&db, &input(&preimage, b"cbor")).unwrap();

    assert_eq!(count_of(&db, "local_events"), "1");
    assert_eq!(count_of(&db, "sync_outbox"), "1");
    let joined = db
        .query_optional_text(
            "SELECT CAST(count(*) AS TEXT) FROM local_events e \
             JOIN sync_outbox o ON o.event_id = e.event_id",
        )
        .unwrap();
    assert_eq!(joined.as_deref(), Some("1"));
    let head_len = db
        .query_optional_text(
            "SELECT CAST(length(value) AS TEXT) FROM local_meta WHERE key = 'device_head'",
        )
        .unwrap();
    assert_eq!(head_len.as_deref(), Some(HEAD_HEX_LEN));
}

use atago_core::device_head::next_device_head;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// The stored head is the ADR-0004 head of the recorded preimage, hex encoded (64 chars).
#[test]
fn recorded_head_equals_next_device_head_of_the_preimage() {
    let tmp = TempDb::new("headvalue");
    let db = LocalDb::open(&tmp.0, &DEK_A).unwrap();
    let preimage = vec![0x42u8; PREIMAGE_LEN];

    record_event(&db, &input(&preimage, b"cbor")).unwrap();

    let expected = hex(next_device_head(&preimage).unwrap().as_bytes().as_slice());
    assert_eq!(
        db.query_optional_text(SELECT_HEAD).unwrap().as_deref(),
        Some(expected.as_str())
    );
}

// A second event replaces the head (upsert path) and adds a second event and outbox row.
#[test]
fn second_event_moves_the_head_and_adds_rows() {
    let tmp = TempDb::new("second");
    let db = LocalDb::open(&tmp.0, &DEK_A).unwrap();
    let first = vec![0x42u8; PREIMAGE_LEN];
    let second = vec![0x43u8; PREIMAGE_LEN];
    record_event(&db, &input(&first, b"cbor1")).unwrap();

    let second_input = RecordInput {
        event_id: [0x22; 16],
        signed_preimage: &second,
        envelope_cbor: b"cbor2",
        created_at_micros: 1_700_000_000_000_001,
    };
    record_event(&db, &second_input).unwrap();

    let expected = hex(next_device_head(&second).unwrap().as_bytes().as_slice());
    assert_eq!(
        db.query_optional_text(SELECT_HEAD).unwrap().as_deref(),
        Some(expected.as_str())
    );
    assert_eq!(count_of(&db, "local_events"), "2");
    assert_eq!(count_of(&db, "sync_outbox"), "2");
}

// A preimage shorter than the fixed part is refused before anything is written.
#[test]
fn too_short_preimage_is_refused_and_writes_nothing() {
    let tmp = TempDb::new("short");
    let db = LocalDb::open(&tmp.0, &DEK_A).unwrap();
    let preimage = vec![0x42u8; 10];

    let result = record_event(&db, &input(&preimage, b"cbor"));

    assert!(matches!(result, Err(DomainError::InvalidLength { .. })));
    assert_eq!(db.query_optional_text(SELECT_HEAD).unwrap(), None);
    assert_eq!(count_of(&db, "local_events"), "0");
    assert_eq!(count_of(&db, "sync_outbox"), "0");
}

// Column values written by one successful record (closes mutation gaps M4, M6, M7).
#[test]
fn recorded_row_values_are_exact() {
    let tmp = TempDb::new("values");
    let db = LocalDb::open(&tmp.0, &DEK_A).unwrap();
    let preimage = vec![0x42u8; PREIMAGE_LEN];

    record_event(&db, &input(&preimage, b"cbor")).unwrap();

    let q = |sql: &str| db.query_optional_text(sql).unwrap();
    assert_eq!(
        q("SELECT CAST(status AS TEXT) FROM sync_outbox").as_deref(),
        Some("0")
    );
    assert_eq!(
        q("SELECT CAST(retry_count AS TEXT) FROM sync_outbox").as_deref(),
        Some("0")
    );
    assert_eq!(
        q("SELECT CAST(created_at AS TEXT) FROM local_events").as_deref(),
        Some("1700000000000000")
    );
    assert_eq!(
        q("SELECT CAST(cbor AS TEXT) FROM local_events").as_deref(),
        Some("cbor")
    );
    assert_eq!(
        q("SELECT hex(event_id) FROM local_events").as_deref(),
        Some("11111111111111111111111111111111")
    );
    assert_eq!(
        q("SELECT hex(event_id) FROM sync_outbox").as_deref(),
        Some("11111111111111111111111111111111")
    );
}
