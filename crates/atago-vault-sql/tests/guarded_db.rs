//! Irisan 4E-2c (Red): idle-lock gate, stored-head check and event_id check (SAD 4.2, 4.6, 6,
//! section 9 scenario 15).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use atago_core::constants::UUID_LEN;
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::Hash32;
use atago_core::vault_unlock::VaultSession;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::record::RecordInput;
use common::{
    count_rows, fixture, hex, preimage, raw_execute, stored_head, t, MemStore, TempDb,
    TIMEOUT_MICROS,
};

const CREATED_AT: i64 = 1_700_000_000_000_000;

fn rec(
    g: &mut GuardedDb,
    s: &mut VaultSession<MemStore>,
    now: MonotonicMicros,
    id_byte: u8,
    preimage_bytes: &[u8],
) -> Result<(), DomainError> {
    let input = RecordInput {
        event_id: [id_byte; UUID_LEN],
        signed_preimage: preimage_bytes,
        envelope_cbor: b"cbor",
        created_at_micros: CREATED_AT,
    };
    g.record(s, now, &input)
}

fn assert_nothing_written(db: &TempDb) {
    assert_eq!(count_rows(db, "local_events"), "0");
    assert_eq!(count_rows(db, "sync_outbox"), "0");
}

// 1. A session that was never unlocked cannot open the database.
#[test]
fn open_fails_when_the_session_was_never_unlocked() {
    let fx = fixture().unwrap();
    let mut s = fx.new_session().unwrap();
    let tmp = TempDb::new("neverunlocked");
    let result = GuardedDb::open(&tmp.0, &mut s, t(0));
    assert_eq!(result.err(), Some(DomainError::VaultLocked));
}

// 2. Genesis: no stored head, prev = zeros -> accepted.
#[test]
fn genesis_record_succeeds_and_stores_the_next_head() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("genesis");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();

    rec(&mut g, &mut s, t(1), 0x11, &first).unwrap();

    assert_eq!(count_rows(&tmp, "local_events"), "1");
    assert_eq!(count_rows(&tmp, "sync_outbox"), "1");
    let expected = hex(next_device_head(&first).unwrap().as_bytes());
    assert_eq!(stored_head(&tmp).as_deref(), Some(expected.as_str()));
}

// 3. Second event chained on the stored head -> accepted, head moves.
#[test]
fn second_event_on_the_stored_head_is_accepted() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("chain");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();
    rec(&mut g, &mut s, t(1), 0x11, &first).unwrap();
    let second = preimage(0x12, &next_device_head(&first).unwrap()).unwrap();

    rec(&mut g, &mut s, t(2), 0x12, &second).unwrap();

    assert_eq!(count_rows(&tmp, "local_events"), "2");
    let expected = hex(next_device_head(&second).unwrap().as_bytes());
    assert_eq!(stored_head(&tmp).as_deref(), Some(expected.as_str()));
}

// 4. Replaying the genesis preimage after a head exists is a stale head: refused, nothing written.
#[test]
fn stale_head_is_refused_and_writes_nothing_more() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("stale");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();
    rec(&mut g, &mut s, t(1), 0x11, &first).unwrap();
    let head_before = stored_head(&tmp);
    let stale = preimage(0x12, &Hash32::ZERO).unwrap();

    let result = rec(&mut g, &mut s, t(2), 0x12, &stale);

    assert_eq!(result, Err(DomainError::LocalDeviceHeadMismatch));
    assert_eq!(count_rows(&tmp, "local_events"), "1");
    assert_eq!(count_rows(&tmp, "sync_outbox"), "1");
    assert_eq!(stored_head(&tmp), head_before);
}

// 5. No stored head means genesis: a non-zero prev is refused.
#[test]
fn non_genesis_prev_without_a_stored_head_is_refused() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("nogenesis");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let other = preimage(0x11, &Hash32::ZERO).unwrap();
    let bad = preimage(0x12, &next_device_head(&other).unwrap()).unwrap();

    let result = rec(&mut g, &mut s, t(1), 0x12, &bad);

    assert_eq!(result, Err(DomainError::LocalDeviceHeadMismatch));
    assert_nothing_written(&tmp);
    assert_eq!(stored_head(&tmp), None);
}

// 6. event_id inside the preimage differs from the caller's event_id.
#[test]
fn event_id_mismatch_is_refused_and_writes_nothing() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("eventid");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();

    let result = rec(&mut g, &mut s, t(1), 0x99, &first);

    assert_eq!(result, Err(DomainError::EventIdMismatch));
    assert_nothing_written(&tmp);
    assert_eq!(stored_head(&tmp), None);
}

// 7. Too short preimage: InvalidLength, nothing written.
#[test]
fn short_preimage_is_refused_and_writes_nothing() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("short");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();

    let result = rec(&mut g, &mut s, t(1), 0x11, &[0x42u8; 10]);

    assert!(matches!(result, Err(DomainError::InvalidLength { .. })));
    assert_nothing_written(&tmp);
}

// 8. A damaged stored head fails closed with DatabaseCorrupt (Q3).
#[test]
fn damaged_stored_head_fails_closed_without_writing() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("badhead");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();
    let damaged = [
        "AB".repeat(32), // upper case
        "ab".repeat(31), // 62 chars
        "zz".repeat(32), // not hex
        String::new(),   // empty
    ];
    for value in damaged {
        raw_execute(
            &tmp,
            &format!(
                "INSERT OR REPLACE INTO local_meta(key, value) VALUES ('device_head', '{value}')"
            ),
        );
        let result = rec(&mut g, &mut s, t(1), 0x11, &first);
        assert_eq!(
            result,
            Err(DomainError::DatabaseCorrupt),
            "value = {value:?}"
        );
        assert_eq!(count_rows(&tmp, "local_events"), "0");
        assert_eq!(count_rows(&tmp, "sync_outbox"), "0");
    }
}

// 9a. Scenario 15: one microsecond before the limit still works.
#[test]
fn record_one_micro_before_the_idle_limit_works() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("idlebefore");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();

    rec(&mut g, &mut s, t(TIMEOUT_MICROS - 1), 0x11, &first).unwrap();

    assert_eq!(count_rows(&tmp, "local_events"), "1");
}

// 9b. Scenario 15: exactly at the limit the vault is locked, the connection is closed, nothing
// is written, and a correct PIN plus `reopen` makes record work again.
#[test]
fn record_at_the_idle_limit_fails_until_the_pin_is_entered_again() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("idleat");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();

    let result = rec(&mut g, &mut s, t(TIMEOUT_MICROS), 0x11, &first);

    assert_eq!(result, Err(DomainError::VaultLocked));
    assert!(!g.is_open());
    assert_nothing_written(&tmp);
    assert_eq!(
        rec(&mut g, &mut s, t(TIMEOUT_MICROS + 1), 0x11, &first),
        Err(DomainError::VaultLocked)
    );

    let later = t(TIMEOUT_MICROS + 10);
    assert_eq!(g.reopen(&mut s, later), Err(DomainError::VaultLocked));
    fx.unlock(&mut s, later).unwrap();
    g.reopen(&mut s, later).unwrap();
    assert!(g.is_open());
    rec(&mut g, &mut s, t(TIMEOUT_MICROS + 11), 0x11, &first).unwrap();
    assert_eq!(count_rows(&tmp, "local_events"), "1");
}

// 10. Shift change locks at once and closes the connection.
#[test]
fn shift_change_closes_the_connection_and_blocks_record() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("shift");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();

    g.lock_on_shift_change(&mut s);

    assert!(!g.is_open());
    assert_eq!(
        rec(&mut g, &mut s, t(1), 0x11, &first),
        Err(DomainError::VaultLocked)
    );
    assert_nothing_written(&tmp);
}

// 11. Precedence: the lock gate comes first, then length, then event_id, then the head.
#[test]
fn checks_run_in_the_documented_order() {
    let fx = fixture().unwrap();
    let tmp = TempDb::new("order");
    let mut s = fx.unlocked_session().unwrap();
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();

    // Locked beats a short preimage.
    assert_eq!(
        rec(&mut g, &mut s, t(TIMEOUT_MICROS), 0x11, &[0x42u8; 10]),
        Err(DomainError::VaultLocked)
    );

    // Unlocked again: wrong event_id beats a stale head.
    let later = t(TIMEOUT_MICROS + 10);
    fx.unlock(&mut s, later).unwrap();
    g.reopen(&mut s, later).unwrap();
    let other = preimage(0x11, &Hash32::ZERO).unwrap();
    let stale_and_wrong_id = preimage(0x12, &next_device_head(&other).unwrap()).unwrap();
    assert_eq!(
        rec(
            &mut g,
            &mut s,
            t(TIMEOUT_MICROS + 11),
            0x99,
            &stale_and_wrong_id
        ),
        Err(DomainError::EventIdMismatch)
    );

    // Short beats event_id mismatch.
    assert!(matches!(
        rec(&mut g, &mut s, t(TIMEOUT_MICROS + 12), 0x99, &[0x42u8; 10]),
        Err(DomainError::InvalidLength { .. })
    ));
    assert_nothing_written(&tmp);
}

// 12. A successful record counts as activity: the idle period restarts.
#[test]
fn successful_record_restarts_the_idle_period() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("touch");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();
    let second = preimage(0x12, &next_device_head(&first).unwrap()).unwrap();

    rec(&mut g, &mut s, t(TIMEOUT_MICROS - 1), 0x11, &first).unwrap();
    // Idle since the first record is TIMEOUT - 1; since the unlock it would be 2 * TIMEOUT - 2.
    rec(&mut g, &mut s, t(2 * TIMEOUT_MICROS - 2), 0x12, &second).unwrap();

    assert_eq!(count_rows(&tmp, "local_events"), "2");
}

// 13. Atomicity is kept: an outbox clash leaves events and head untouched.
#[test]
fn failed_transaction_leaves_events_and_head_unchanged() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("atomic");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();
    rec(&mut g, &mut s, t(1), 0x11, &first).unwrap();
    let head_before = stored_head(&tmp);
    let clash = "12".repeat(UUID_LEN);
    raw_execute(
        &tmp,
        &format!(
            "INSERT INTO sync_outbox(event_id, status, retry_count) VALUES (X'{clash}', 0, 0)"
        ),
    );
    let second = preimage(0x12, &next_device_head(&first).unwrap()).unwrap();

    let result = rec(&mut g, &mut s, t(2), 0x12, &second);

    assert_eq!(result, Err(DomainError::DatabaseFailed));
    assert_eq!(count_rows(&tmp, "local_events"), "1");
    assert_eq!(stored_head(&tmp), head_before);
}

// 14. sync_lock closes the connection once the vault is found locked.
#[test]
fn sync_lock_closes_the_connection_when_the_vault_is_locked() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("synclock");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();

    assert_eq!(
        g.sync_lock(&mut s, t(TIMEOUT_MICROS - 1)),
        LockState::Unlocked
    );
    assert!(g.is_open());
    assert_eq!(
        g.sync_lock(&mut s, t(2 * TIMEOUT_MICROS)),
        LockState::Locked
    );
    assert!(!g.is_open());
}

// 15. The connection stays usable across an unlocked reopen: data survives.
#[test]
fn reopen_keeps_earlier_data_and_the_chain() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("reopen");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();
    rec(&mut g, &mut s, t(1), 0x11, &first).unwrap();

    g.lock_on_shift_change(&mut s);
    let later = t(10);
    fx.unlock(&mut s, later).unwrap();
    g.reopen(&mut s, later).unwrap();
    let second = preimage(0x12, &next_device_head(&first).unwrap()).unwrap();
    rec(&mut g, &mut s, t(11), 0x12, &second).unwrap();

    assert_eq!(count_rows(&tmp, "local_events"), "2");
}

// 16. RC04: the write lock is taken at BEGIN (IMMEDIATE), before the stored head is read.
// Another connection holds the write lock. With IMMEDIATE the record fails at BEGIN
// (DatabaseFailed). With DEFERRED it would get past BEGIN, read the head and report a mismatch.
#[test]
fn record_takes_the_write_lock_before_reading_the_head() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("immediate");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();
    rec(&mut g, &mut s, t(1), 0x11, &first).unwrap();
    let stale = preimage(0x12, &Hash32::ZERO).unwrap();

    let other = atago_vault_sql::LocalDb::open(&tmp.0, &common::DEK).unwrap();
    other.execute("BEGIN IMMEDIATE;").unwrap();
    let blocked = rec(&mut g, &mut s, t(2), 0x12, &stale);
    other.execute("ROLLBACK;").unwrap();

    assert_eq!(blocked, Err(DomainError::DatabaseFailed));
    // Same input without the competing lock: the data really is a stale head.
    assert_eq!(
        rec(&mut g, &mut s, t(3), 0x12, &stale),
        Err(DomainError::LocalDeviceHeadMismatch)
    );
    assert_eq!(count_rows(&tmp, "local_events"), "1");
}

// 17. Column values written by one successful record (moved from the 4E-1 raw `record_event`
// test; guards the outbox status, retry count, created_at, cbor and event_id in both tables).
#[test]
fn recorded_row_values_are_exact() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("values");
    let mut g = GuardedDb::open(&tmp.0, &mut s, t(0)).unwrap();
    let first = preimage(0x11, &Hash32::ZERO).unwrap();

    rec(&mut g, &mut s, t(1), 0x11, &first).unwrap();

    let raw = atago_vault_sql::LocalDb::open(&tmp.0, &common::DEK).unwrap();
    let q = |sql: &str| raw.query_optional_text(sql).unwrap();
    let expected_id = "11".repeat(UUID_LEN);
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
        q("SELECT hex(event_id) FROM local_events")
            .map(|s| s.to_lowercase())
            .as_deref(),
        Some(expected_id.as_str())
    );
    assert_eq!(
        q("SELECT hex(event_id) FROM sync_outbox")
            .map(|s| s.to_lowercase())
            .as_deref(),
        Some(expected_id.as_str())
    );
}
