//! Disk tests for `FilePinStateStore` (ADR-0066 F1-F3). Real files, `StdIo`.

use std::fs::{self, OpenOptions};
use std::path::PathBuf;

use atago_core::error::DomainError;
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_vault_store::constants::{PIN_STATE_FILE_LEN, SLOT_STRIDE};
use atago_vault_store::io::StdIo;
use atago_vault_store::slot::Slot;
use atago_vault_store::FilePinStateStore;

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mut p = std::env::temp_dir();
        p.push(format!("atago-ss-{}-{nanos}-{tag}", std::process::id()));
        fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }
    fn pin(&self) -> PathBuf {
        self.0.join("pin_state.bin")
    }
    fn blob(&self) -> PathBuf {
        self.0.join("vault_dek.blob")
    }
    fn store(&self) -> FilePinStateStore<StdIo> {
        FilePinStateStore::open(self.pin(), self.blob(), StdIo)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn flip_byte(path: &PathBuf, offset: usize) {
    let mut bytes = fs::read(path).expect("read");
    bytes[offset] ^= 0xFF;
    fs::write(path, bytes).expect("write");
}

fn truncate(path: &PathBuf, len: u64) {
    OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open")
        .set_len(len)
        .expect("set_len");
}

fn slot_at(path: &PathBuf, offset: usize) -> Option<Slot> {
    let bytes = fs::read(path).expect("read");
    let raw: [u8; SLOT_STRIDE] = bytes[offset..offset + SLOT_STRIDE]
        .try_into()
        .expect("slice");
    Slot::decode(&raw)
}

#[test]
fn load_not_provisioned_when_nothing_exists() {
    let d = Dir::new("nothing");
    assert!(matches!(
        d.store().load(),
        Ok(StoredPinState::NotProvisioned)
    ));
}

#[test]
fn load_unreadable_when_blob_present_but_counter_absent_k4() {
    let d = Dir::new("k4");
    fs::write(d.blob(), b"anything").expect("blob");
    assert!(matches!(d.store().load(), Ok(StoredPinState::Unreadable)));
}

#[test]
fn first_persist_creates_8192_byte_file() {
    let d = Dir::new("create");
    let mut s = d.store();
    s.persist(3).expect("persist");
    assert_eq!(
        fs::metadata(d.pin()).expect("meta").len(),
        PIN_STATE_FILE_LEN as u64
    );
    assert!(matches!(
        s.load(),
        Ok(StoredPinState::Provisioned { failures: 3 })
    ));
}

#[test]
fn persist_alternates_slots_and_seq_grows() {
    let d = Dir::new("alt");
    let mut s = d.store();
    s.persist(3).expect("1");
    s.persist(2).expect("2");
    s.persist(1).expect("3");
    let a = slot_at(&d.pin(), 0).expect("A valid");
    let b = slot_at(&d.pin(), SLOT_STRIDE).expect("B valid");
    assert_eq!((a.seq, a.failures), (3, 1));
    assert_eq!((b.seq, b.failures), (2, 2));
    assert!(matches!(
        s.load(),
        Ok(StoredPinState::Provisioned { failures: 1 })
    ));
}

#[test]
fn load_survives_reopen() {
    let d = Dir::new("reopen");
    d.store().persist(4).expect("persist");
    assert!(matches!(
        d.store().load(),
        Ok(StoredPinState::Provisioned { failures: 4 })
    ));
}

#[test]
fn k3_load_uses_valid_slot_when_other_is_corrupt() {
    let d = Dir::new("k3");
    let mut s = d.store();
    s.persist(3).expect("1");
    s.persist(2).expect("2");
    flip_byte(&d.pin(), 0); // slot A rusak, B (seq 2) utuh
    assert!(matches!(
        s.load(),
        Ok(StoredPinState::Provisioned { failures: 2 })
    ));
}

#[test]
fn load_unreadable_when_both_slots_corrupt() {
    let d = Dir::new("both");
    let mut s = d.store();
    s.persist(3).expect("1"); // A valid, B nol
    flip_byte(&d.pin(), 0);
    assert!(matches!(s.load(), Ok(StoredPinState::Unreadable)));
}

#[test]
fn load_unreadable_when_file_truncated() {
    let d = Dir::new("trunc-load");
    let mut s = d.store();
    s.persist(3).expect("1");
    truncate(&d.pin(), 4000);
    assert!(matches!(s.load(), Ok(StoredPinState::Unreadable)));
}

#[test]
fn persist_fails_closed_on_truncated_file() {
    let d = Dir::new("trunc-persist");
    let mut s = d.store();
    s.persist(3).expect("1");
    truncate(&d.pin(), 4000);
    assert_eq!(s.persist(2), Err(DomainError::PinStoreUnavailable));
    assert_eq!(fs::metadata(d.pin()).expect("meta").len(), 4000); // tidak disentuh
}

#[test]
fn persist_fails_closed_when_both_slots_corrupt() {
    let d = Dir::new("both-persist");
    let mut s = d.store();
    s.persist(3).expect("1");
    flip_byte(&d.pin(), 0);
    let before = fs::read(d.pin()).expect("read");
    assert_eq!(s.persist(2), Err(DomainError::PinStoreUnavailable));
    assert_eq!(fs::read(d.pin()).expect("read"), before); // bukti rusak tidak ditimpa
}

#[test]
fn persist_repairs_the_corrupt_slot_and_keeps_the_valid_one() {
    let d = Dir::new("repair");
    let mut s = d.store();
    s.persist(3).expect("1");
    s.persist(2).expect("2");
    flip_byte(&d.pin(), 0); // A rusak, B seq 2
    s.persist(1).expect("3");
    assert!(matches!(
        s.load(),
        Ok(StoredPinState::Provisioned { failures: 1 })
    ));
    assert_eq!(slot_at(&d.pin(), 0).expect("A repaired").seq, 3);
    assert_eq!(slot_at(&d.pin(), SLOT_STRIDE).expect("B kept").seq, 2);
}

#[test]
fn persist_fourth_write_overwrites_older_slot_b_and_keeps_newer_slot_a() {
    let d = Dir::new("alt-4");
    let mut s = d.store();
    s.persist(3).expect("1"); // A=(1,3), B=None
    s.persist(2).expect("2"); // A=(1,3), B=(2,2)
    s.persist(1).expect("3"); // A=(3,1), B=(2,2)
    s.persist(0).expect("4"); // A tetap (3,1), B menjadi (4,0)

    let a = slot_at(&d.pin(), 0).expect("A valid");
    let b = slot_at(&d.pin(), SLOT_STRIDE).expect("B valid");
    assert_eq!((a.seq, a.failures), (3, 1));
    assert_eq!((b.seq, b.failures), (4, 0));
    assert!(matches!(
        s.load(),
        Ok(StoredPinState::Provisioned { failures: 0 })
    ));
}

#[test]
fn load_unreadable_when_file_oversized() {
    let d = Dir::new("over-load");
    let mut s = d.store();
    s.persist(3).expect("1");
    truncate(&d.pin(), (PIN_STATE_FILE_LEN + 1) as u64);
    assert!(matches!(s.load(), Ok(StoredPinState::Unreadable)));
}

#[test]
fn persist_fails_closed_on_oversized_file() {
    let d = Dir::new("over-persist");
    let mut s = d.store();
    s.persist(3).expect("1");
    truncate(&d.pin(), (PIN_STATE_FILE_LEN + 1) as u64);
    let before = fs::read(d.pin()).expect("read");
    assert_eq!(s.persist(2), Err(DomainError::PinStoreUnavailable));
    assert_eq!(fs::read(d.pin()).expect("read"), before);
}
