use atago_core::error::DomainError;
use atago_vault_sql::LocalDb;
use std::path::PathBuf;

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn temp_db(tag: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    dir.push(format!("atago-sql-{pid}-{nanos}-{tag}.db"));
    dir
}

#[test]
fn open_with_correct_dek_succeeds() {
    let path = temp_db("correct");
    let _guard = Cleanup(path.clone());
    let dek = [1u8; 32];

    let db = LocalDb::open(&path, &dek);
    assert!(db.is_ok(), "Harus berhasil membuka DB baru dengan DEK");
}

#[test]
fn open_with_wrong_dek_fails() {
    let path = temp_db("wrong");
    let _guard = Cleanup(path.clone());
    let dek1 = [1u8; 32];
    let dek2 = [2u8; 32];

    LocalDb::open(&path, &dek1).unwrap();

    let db2 = LocalDb::open(&path, &dek2);
    assert!(db2.is_err(), "Harus gagal membuka DB dengan DEK salah");
    assert!(matches!(
        db2.err().unwrap(),
        DomainError::DatabaseUnavailable | DomainError::DatabaseCorrupt
    ));
}

#[test]
fn append_only_trigger_prevents_update_and_delete() {
    let path = temp_db("trigger");
    let _guard = Cleanup(path.clone());
    let dek = [1u8; 32];

    let db = LocalDb::open(&path, &dek).unwrap();
    db.execute("INSERT INTO local_events (event_id, cbor, created_at) VALUES (X'01', X'02', 1);")
        .unwrap();

    let updated = db.execute("UPDATE local_events SET created_at = 2;");
    assert!(updated.is_err(), "UPDATE pada local_events harus ditolak");

    let deleted = db.execute("DELETE FROM local_events;");
    assert!(deleted.is_err(), "DELETE pada local_events harus ditolak");
}

#[test]
fn reopen_with_correct_dek_retains_data() {
    let path = temp_db("reopen");
    let _guard = Cleanup(path.clone());
    let dek = [1u8; 32];

    {
        let db = LocalDb::open(&path, &dek).unwrap();
        db.execute("INSERT INTO local_meta (key, value) VALUES ('device_head', 'abc');")
            .unwrap();
    }

    {
        let db = LocalDb::open(&path, &dek).unwrap();
        let value = db
            .query_optional_text("SELECT value FROM local_meta WHERE key = 'device_head';")
            .unwrap();
        assert_eq!(value.as_deref(), Some("abc"));
    }
}
