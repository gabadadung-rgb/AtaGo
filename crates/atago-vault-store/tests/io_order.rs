//! I/O order and failure tests (ADR-0066 F1, wipe). Proves the sequence, not just the result.

use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atago_core::error::DomainError;
use atago_core::pin_attempt_store::PinAttemptStore;
use atago_vault_store::constants::SLOT_STRIDE;
use atago_vault_store::io::{StdIo, StoreIo};
use atago_vault_store::{reconcile_wipe, FilePinStateStore};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    Write(u64, usize),
    Sync,
    Remove,
}

/// Wraps `StdIo`, records mutating calls, and can fail one named operation.
struct TestIo {
    log: Rc<RefCell<Vec<Op>>>,
    fail_write: bool,
    fail_sync: bool,
    inner: StdIo,
}

impl TestIo {
    fn new(log: Rc<RefCell<Vec<Op>>>) -> Self {
        Self {
            log,
            fail_write: false,
            fail_sync: false,
            inner: StdIo,
        }
    }
}

fn injected() -> io::Error {
    io::Error::other("injected")
}

impl StoreIo for TestIo {
    fn read_exact_at(&mut self, p: &Path, b: &mut [u8], o: u64) -> io::Result<()> {
        self.inner.read_exact_at(p, b, o)
    }
    fn write_all_at(&mut self, p: &Path, b: &[u8], o: u64) -> io::Result<()> {
        self.log.borrow_mut().push(Op::Write(o, b.len()));
        if self.fail_write {
            return Err(injected());
        }
        self.inner.write_all_at(p, b, o)
    }
    fn sync_all(&mut self, p: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::Sync);
        if self.fail_sync {
            return Err(injected());
        }
        self.inner.sync_all(p)
    }
    fn exists(&mut self, p: &Path) -> bool {
        self.inner.exists(p)
    }
    fn remove_file(&mut self, p: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::Remove);
        self.inner.remove_file(p)
    }
    fn len(&mut self, p: &Path) -> io::Result<u64> {
        self.inner.len(p)
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mut p = std::env::temp_dir();
        p.push(format!("atago-order-{}-{nanos}-{tag}", std::process::id()));
        fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn new_log() -> Rc<RefCell<Vec<Op>>> {
    Rc::new(RefCell::new(Vec::new()))
}

#[test]
fn first_persist_is_one_write_then_sync() {
    let d = Dir::new("first");
    let log = new_log();
    let mut s = FilePinStateStore::open(
        d.0.join("pin_state.bin"),
        d.0.join("vault_dek.blob"),
        TestIo::new(log.clone()),
    );
    s.persist(3).expect("persist");
    assert_eq!(*log.borrow(), vec![Op::Write(0, SLOT_STRIDE * 2), Op::Sync]);
}

#[test]
fn later_persists_write_the_older_slot_then_sync() {
    let d = Dir::new("later");
    let log = new_log();
    let mut s = FilePinStateStore::open(
        d.0.join("pin_state.bin"),
        d.0.join("vault_dek.blob"),
        TestIo::new(log.clone()),
    );
    s.persist(3).expect("1"); // A seq 1
    log.borrow_mut().clear();
    s.persist(2).expect("2"); // harus ke B
    assert_eq!(
        *log.borrow(),
        vec![Op::Write(SLOT_STRIDE as u64, SLOT_STRIDE), Op::Sync]
    );
    log.borrow_mut().clear();
    s.persist(1).expect("3"); // harus kembali ke A
    assert_eq!(*log.borrow(), vec![Op::Write(0, SLOT_STRIDE), Op::Sync]);
}

#[test]
fn persist_reports_error_when_sync_fails() {
    let d = Dir::new("syncfail");
    let log = new_log();
    let mut io = TestIo::new(log);
    io.fail_sync = true;
    let mut s = FilePinStateStore::open(d.0.join("pin_state.bin"), d.0.join("vault_dek.blob"), io);
    assert_eq!(s.persist(3), Err(DomainError::PinStoreUnavailable));
}

#[test]
fn persist_reports_error_when_write_fails() {
    let d = Dir::new("writefail");
    let log = new_log();
    let mut io = TestIo::new(log.clone());
    io.fail_write = true;
    let mut s = FilePinStateStore::open(d.0.join("pin_state.bin"), d.0.join("vault_dek.blob"), io);
    assert_eq!(s.persist(3), Err(DomainError::PinStoreUnavailable));
    assert!(!log.borrow().contains(&Op::Sync)); // tidak sync setelah write gagal
}

#[test]
fn wipe_order_is_write_zeros_then_sync_then_remove() {
    let d = Dir::new("wipeorder");
    let blob = d.0.join("vault_dek.blob");
    fs::write(&blob, [0xAAu8; 102]).expect("blob");
    let log = new_log();
    let mut io = TestIo::new(log.clone());
    reconcile_wipe(&mut io, &blob).expect("wipe");
    assert_eq!(*log.borrow(), vec![Op::Write(0, 102), Op::Sync, Op::Remove]);
}

#[test]
fn wipe_does_not_remove_when_sync_fails() {
    let d = Dir::new("wipesync");
    let blob = d.0.join("vault_dek.blob");
    fs::write(&blob, [0xAAu8; 102]).expect("blob");
    let log = new_log();
    let mut io = TestIo::new(log.clone());
    io.fail_sync = true;
    assert_eq!(
        reconcile_wipe(&mut io, &blob),
        Err(DomainError::VaultWipeFailed)
    );
    assert!(!log.borrow().contains(&Op::Remove));
    assert!(blob.exists());
}

#[test]
fn wipe_does_not_sync_or_remove_when_write_fails() {
    let d = Dir::new("wipewrite");
    let blob = d.0.join("vault_dek.blob");
    fs::write(&blob, [0xAAu8; 102]).expect("blob");
    let log = new_log();
    let mut io = TestIo::new(log.clone());
    io.fail_write = true;
    assert_eq!(
        reconcile_wipe(&mut io, &blob),
        Err(DomainError::VaultWipeFailed)
    );
    assert_eq!(*log.borrow(), vec![Op::Write(0, 102)]);
}
