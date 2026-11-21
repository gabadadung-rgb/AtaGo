//! I/O order and failure tests (ADR-0066 F1, provisioning, and wipe). Proves the exact
//! sequence: file contents are synced before parent directory entries are synced.

use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atago_core::argon2id::KdfParams;
use atago_core::constants::{KDF_SECRET_LEN, VAULT_BLOB_LEN, VAULT_DEK_LEN, VAULT_ID_LEN};
use atago_core::error::DomainError;
use atago_core::pin_attempt_store::PinAttemptStore;
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::vault_blob::VaultContext;
use atago_vault_store::constants::SLOT_STRIDE;
use atago_vault_store::io::{StdIo, StoreIo};
use atago_vault_store::{provision_vault, reconcile_wipe, FilePinStateStore, ProvisionParams};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    Write(String, u64, usize),
    Sync(String),
    SyncParentDir(String),
    Remove(String),
}

/// Wraps `StdIo`, records mutating calls, and can fail one named operation.
struct TestIo {
    log: Rc<RefCell<Vec<Op>>>,
    fail_write: bool,
    fail_sync: bool,
    fail_sync_parent: bool,
    inner: StdIo,
}

impl TestIo {
    fn new(log: Rc<RefCell<Vec<Op>>>) -> Self {
        Self {
            log,
            fail_write: false,
            fail_sync: false,
            fail_sync_parent: false,
            inner: StdIo,
        }
    }
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("<unknown>")
        .to_string()
}

fn injected() -> io::Error {
    io::Error::other("injected")
}

impl StoreIo for TestIo {
    fn read_exact_at(&mut self, p: &Path, b: &mut [u8], o: u64) -> io::Result<()> {
        self.inner.read_exact_at(p, b, o)
    }

    fn write_all_at(&mut self, p: &Path, b: &[u8], o: u64) -> io::Result<()> {
        self.log
            .borrow_mut()
            .push(Op::Write(name_of(p), o, b.len()));
        if self.fail_write {
            return Err(injected());
        }
        self.inner.write_all_at(p, b, o)
    }

    fn sync_all(&mut self, p: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::Sync(name_of(p)));
        if self.fail_sync {
            return Err(injected());
        }
        self.inner.sync_all(p)
    }

    fn sync_parent_dir(&mut self, p: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::SyncParentDir(name_of(p)));
        if self.fail_sync_parent {
            return Err(injected());
        }
        self.inner.sync_parent_dir(p)
    }

    fn exists(&mut self, p: &Path) -> bool {
        self.inner.exists(p)
    }

    fn remove_file(&mut self, p: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::Remove(name_of(p)));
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

struct FixedSecret;
impl DeviceSecretPort for FixedSecret {
    fn device_secret(&self) -> Result<zeroize::Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(zeroize::Zeroizing::new([0x33u8; KDF_SECRET_LEN]))
    }
}

struct CounterEntropy(u8);
impl EntropyPort for CounterEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

#[test]
fn first_persist_is_one_write_then_sync_and_sync_parent_dir() {
    let d = Dir::new("first");
    let log = new_log();
    let mut s = FilePinStateStore::open(
        d.0.join("pin_state.bin"),
        d.0.join("vault_dek.blob"),
        TestIo::new(log.clone()),
    );
    s.persist(3).expect("persist");
    assert_eq!(
        *log.borrow(),
        vec![
            Op::Write("pin_state.bin".into(), 0, SLOT_STRIDE * 2),
            Op::Sync("pin_state.bin".into()),
            Op::SyncParentDir("pin_state.bin".into()),
        ]
    );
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
    s.persist(2).expect("2"); // must target B
    assert_eq!(
        *log.borrow(),
        vec![
            Op::Write("pin_state.bin".into(), SLOT_STRIDE as u64, SLOT_STRIDE),
            Op::Sync("pin_state.bin".into()),
        ]
    );
    log.borrow_mut().clear();
    s.persist(1).expect("3"); // must return to A
    assert_eq!(
        *log.borrow(),
        vec![
            Op::Write("pin_state.bin".into(), 0, SLOT_STRIDE),
            Op::Sync("pin_state.bin".into()),
        ]
    );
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
fn persist_reports_error_when_sync_parent_dir_fails() {
    let d = Dir::new("syncparentfail");
    let log = new_log();
    let mut io = TestIo::new(log);
    io.fail_sync_parent = true;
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
    assert!(!log.borrow().contains(&Op::Sync("pin_state.bin".into())));
}

#[test]
fn provision_io_order_syncs_files_before_parent_dir() {
    let d = Dir::new("provorder");
    let log = new_log();
    let mut s = FilePinStateStore::open(
        d.0.join("pin_state.bin"),
        d.0.join("vault_dek.blob"),
        TestIo::new(log.clone()),
    );
    let dek = [0x42u8; VAULT_DEK_LEN];
    let device_id = [0x11u8; VAULT_ID_LEN];
    let tenant_id = [0x22u8; VAULT_ID_LEN];
    let ctx = VaultContext {
        device_id: &device_id,
        tenant_id: &tenant_id,
    };
    let kdf_params = KdfParams::new(65_536, 3, 1).expect("kdf params");
    let mut entropy = CounterEntropy(0);
    provision_vault(
        &mut s,
        ProvisionParams {
            dek: &dek,
            pin: b"123456",
            ctx: &ctx,
            kdf_params,
            secret_port: &FixedSecret,
            entropy: &mut entropy,
        },
    )
    .expect("provision");
    assert_eq!(
        *log.borrow(),
        vec![
            Op::Write("pin_state.bin".into(), 0, SLOT_STRIDE * 2),
            Op::Sync("pin_state.bin".into()),
            Op::SyncParentDir("pin_state.bin".into()),
            Op::Write("vault_dek.blob".into(), 0, VAULT_BLOB_LEN),
            Op::Sync("vault_dek.blob".into()),
            Op::SyncParentDir("vault_dek.blob".into()),
        ]
    );
}

#[test]
fn wipe_order_is_write_zeros_then_sync_then_remove_then_sync_dir() {
    let d = Dir::new("wipeorder");
    let blob = d.0.join("vault_dek.blob");
    fs::write(&blob, [0xAAu8; VAULT_BLOB_LEN]).expect("blob");
    let log = new_log();
    let mut io = TestIo::new(log.clone());
    reconcile_wipe(&mut io, &blob).expect("wipe");
    assert_eq!(
        *log.borrow(),
        vec![
            Op::Write("vault_dek.blob".into(), 0, VAULT_BLOB_LEN),
            Op::Sync("vault_dek.blob".into()),
            Op::Remove("vault_dek.blob".into()),
            Op::SyncParentDir("vault_dek.blob".into()),
        ]
    );
}

#[test]
fn wipe_does_not_remove_when_sync_fails() {
    let d = Dir::new("wipesync");
    let blob = d.0.join("vault_dek.blob");
    fs::write(&blob, [0xAAu8; VAULT_BLOB_LEN]).expect("blob");
    let log = new_log();
    let mut io = TestIo::new(log.clone());
    io.fail_sync = true;
    assert_eq!(
        reconcile_wipe(&mut io, &blob),
        Err(DomainError::VaultWipeFailed)
    );
    assert!(!log.borrow().contains(&Op::Remove("vault_dek.blob".into())));
    assert!(blob.exists());
}

#[test]
fn wipe_reports_error_when_sync_parent_dir_fails() {
    let d = Dir::new("wipesyncparent");
    let blob = d.0.join("vault_dek.blob");
    fs::write(&blob, [0xAAu8; VAULT_BLOB_LEN]).expect("blob");
    let log = new_log();
    let mut io = TestIo::new(log);
    io.fail_sync_parent = true;
    assert_eq!(
        reconcile_wipe(&mut io, &blob),
        Err(DomainError::VaultWipeFailed)
    );
}

#[test]
fn wipe_does_not_sync_or_remove_when_write_fails() {
    let d = Dir::new("wipewrite");
    let blob = d.0.join("vault_dek.blob");
    fs::write(&blob, [0xAAu8; VAULT_BLOB_LEN]).expect("blob");
    let log = new_log();
    let mut io = TestIo::new(log.clone());
    io.fail_write = true;
    assert_eq!(
        reconcile_wipe(&mut io, &blob),
        Err(DomainError::VaultWipeFailed)
    );
    assert_eq!(
        *log.borrow(),
        vec![Op::Write("vault_dek.blob".into(), 0, VAULT_BLOB_LEN)]
    );
}
