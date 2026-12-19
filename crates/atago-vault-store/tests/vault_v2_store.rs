//! Integration tests for `FileKeyringV2Store`, `FilePinStateStoreV2`, and `detect_dir_generation`.

use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::argon2id::KdfParams;
use atago_core::constants::{ED25519_SEED_LEN, KDF_SECRET_LEN};
use atago_core::error::DomainError;
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::consts::{
    MAX_KEYRING_FILE_BYTES, MAX_PIN_STATE_BYTES, OWNER_BUNDLE_PLAINTEXT_LEN, PIN_STATE_V1_MAGIC,
};
use atago_core::vault_v2::error::{ClockError, DestroyError, StoreError};
use atago_core::vault_v2::generation::KeyringGeneration;
use atago_core::vault_v2::keyring_ops::enroll_owner;
use atago_core::vault_v2::pin_gate::PinGate;
use atago_core::vault_v2::pin_policy::{resolve_policy, RequestedPinPolicy};
use atago_core::vault_v2::ports::{
    AnchoredServerTimePort, DeviceSecretDestroyPort, KeyringV2StorePort, MonotonicClockPort,
    NoRecoveryRegistered, PinStateStoreV2Port,
};
use atago_core::vault_v2::types::{ActorId, DestroyOutcome, DeviceId, PinGateOutcome, TenantId};
use atago_vault_store::atomic_io::AtomicStoreIo;
use atago_vault_store::constants::{DEK_BLOB_FILE_NAME, FILE_MODE_UNIX, PIN_STATE_FILE_LEN};
use atago_vault_store::io::{StdIo, StoreIo};
use atago_vault_store::{
    detect_dir_generation, FileKeyringV2Store, FilePinStateStoreV2, KEYRING_V2_FILE_NAME,
};
use zeroize::Zeroizing;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago-v2-store-{}-{seq}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    CreateNew(String),
    WriteAt(String, u64, usize),
    Sync(String),
    Rename(String, String),
    SyncParentDir(String),
    Remove(String),
}

#[derive(Default)]
struct Faults {
    create_new: bool,
    already_exists_left: usize,
    sync_all: bool,
    rename: bool,
}

#[derive(Clone)]
struct SpyIo {
    log: Rc<RefCell<Vec<Op>>>,
    faults: Rc<RefCell<Faults>>,
}

impl SpyIo {
    fn new() -> Self {
        Self {
            log: Rc::new(RefCell::new(Vec::new())),
            faults: Rc::new(RefCell::new(Faults::default())),
        }
    }
    fn take_ops(&self) -> Vec<Op> {
        self.log.borrow_mut().drain(..).collect()
    }
    fn fail_create_new(&self, v: bool) {
        self.faults.borrow_mut().create_new = v;
    }
    fn fail_sync_all(&self, v: bool) {
        self.faults.borrow_mut().sync_all = v;
    }
    fn fail_rename(&self, v: bool) {
        self.faults.borrow_mut().rename = v;
    }
}

fn name(p: &Path) -> String {
    p.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("?")
        .to_string()
}

fn injected() -> io::Error {
    io::Error::other("injected")
}

impl StoreIo for SpyIo {
    fn read_exact_at(&mut self, p: &Path, b: &mut [u8], o: u64) -> io::Result<()> {
        StdIo.read_exact_at(p, b, o)
    }
    fn write_all_at(&mut self, p: &Path, b: &[u8], o: u64) -> io::Result<()> {
        self.log.borrow_mut().push(Op::WriteAt(name(p), o, b.len()));
        StdIo.write_all_at(p, b, o)
    }
    fn sync_all(&mut self, p: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::Sync(name(p)));
        if self.faults.borrow().sync_all {
            return Err(injected());
        }
        StdIo.sync_all(p)
    }
    fn sync_parent_dir(&mut self, p: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::SyncParentDir(name(p)));
        StdIo.sync_parent_dir(p)
    }
    fn exists(&mut self, p: &Path) -> bool {
        StdIo.exists(p)
    }
    fn remove_file(&mut self, p: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::Remove(name(p)));
        StdIo.remove_file(p)
    }
    fn len(&mut self, p: &Path) -> io::Result<u64> {
        StdIo.len(p)
    }
}

impl AtomicStoreIo for SpyIo {
    fn read_bounded(&mut self, p: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
        StdIo.read_bounded(p, max_bytes)
    }
    fn read_prefix(&mut self, p: &Path, len: usize) -> io::Result<Vec<u8>> {
        StdIo.read_prefix(p, len)
    }
    fn create_new_write_all(&mut self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        self.log.borrow_mut().push(Op::CreateNew(name(p)));
        let mut faults = self.faults.borrow_mut();
        if faults.already_exists_left > 0 {
            faults.already_exists_left -= 1;
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "collision"));
        }
        if faults.create_new {
            return Err(injected());
        }
        drop(faults);
        StdIo.create_new_write_all(p, bytes)
    }
    fn rename_file(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::Rename(name(from), name(to)));
        if self.faults.borrow().rename {
            return Err(injected());
        }
        StdIo.rename_file(from, to)
    }
}

fn temp_file_count(dir: &Path) -> usize {
    fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .count()
}

#[test]
fn keyring_persist_follows_atomic_order_and_mode_0600() {
    let dir = TempDir::new("kr-order");
    let spy = SpyIo::new();
    let mut store = FileKeyringV2Store::with_io(dir.path(), spy.clone());
    store.persist_bytes(b"hello-keyring").expect("persist");
    let ops = spy.take_ops();
    assert_eq!(ops.len(), 4);
    assert!(matches!(&ops[0], Op::CreateNew(t) if t.contains(".tmp.")));
    assert!(matches!(&ops[1], Op::Sync(t) if t.contains(".tmp.")));
    assert!(
        matches!(&ops[2], Op::Rename(t, dst) if t.contains(".tmp.") && dst == KEYRING_V2_FILE_NAME)
    );
    assert!(matches!(&ops[3], Op::SyncParentDir(dst) if dst == KEYRING_V2_FILE_NAME));
    assert_eq!(temp_file_count(dir.path()), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(store.path())
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, FILE_MODE_UNIX & 0o777);
    }
    assert_eq!(
        store.load_bytes().expect("load"),
        Some(b"hello-keyring".to_vec())
    );
}

#[test]
fn fault_injection_preserves_previous_bytes_and_cleans_temp() {
    let dir = TempDir::new("faults");
    let spy = SpyIo::new();
    let mut store = FileKeyringV2Store::with_io(dir.path(), spy.clone());
    store.persist_bytes(b"original-v2").expect("seed");

    for point in 0..3 {
        spy.fail_create_new(point == 0);
        spy.fail_sync_all(point == 1);
        spy.fail_rename(point == 2);
        assert_eq!(
            store.persist_bytes(b"new-bytes"),
            Err(StoreError::IoFailure)
        );
        assert_eq!(
            store.load_bytes().expect("load"),
            Some(b"original-v2".to_vec())
        );
        assert_eq!(temp_file_count(dir.path()), 0);
    }
}

#[test]
fn persist_retries_on_already_exists_up_to_16_times() {
    let dir = TempDir::new("retry-exists");
    let spy = SpyIo::new();
    let mut store = FileKeyringV2Store::with_io(dir.path(), spy.clone());
    spy.faults.borrow_mut().already_exists_left = 3;
    store.persist_bytes(b"after-retry").expect("retry succeeds");
    assert_eq!(
        store.load_bytes().expect("load"),
        Some(b"after-retry".to_vec())
    );
    let creates = spy
        .take_ops()
        .into_iter()
        .filter(|op| matches!(op, Op::CreateNew(_)))
        .count();
    assert_eq!(creates, 4);

    spy.faults.borrow_mut().already_exists_left = 20;
    assert_eq!(store.persist_bytes(b"never"), Err(StoreError::IoFailure));
    assert_eq!(
        store.load_bytes().expect("old intact"),
        Some(b"after-retry".to_vec())
    );
    let creates = spy
        .take_ops()
        .into_iter()
        .filter(|op| matches!(op, Op::CreateNew(_)))
        .count();
    assert_eq!(creates, 16);
}

#[test]
fn keyring_wipe_zeros_syncs_removes_syncs_dir_and_is_idempotent() {
    let dir = TempDir::new("wipe");
    let spy = SpyIo::new();
    let mut kr = FileKeyringV2Store::with_io(dir.path(), spy.clone());
    let mut ps = FilePinStateStoreV2::with_io(dir.path(), spy.clone());
    kr.persist_bytes(&[0xAA; 128]).expect("kr");
    ps.persist_bytes(b"pin-keep").expect("ps");
    spy.take_ops();

    kr.zero_and_delete().expect("wipe");
    let ops = spy.take_ops();
    assert_eq!(
        ops,
        vec![
            Op::WriteAt(KEYRING_V2_FILE_NAME.to_string(), 0, 128),
            Op::Sync(KEYRING_V2_FILE_NAME.to_string()),
            Op::Remove(KEYRING_V2_FILE_NAME.to_string()),
            Op::SyncParentDir(KEYRING_V2_FILE_NAME.to_string()),
        ]
    );
    assert_eq!(kr.load_bytes().expect("after wipe"), None);
    assert_eq!(
        ps.load_bytes().expect("ps intact"),
        Some(b"pin-keep".to_vec())
    );

    // Idempotent second wipe.
    kr.zero_and_delete().expect("second wipe");
    assert!(spy.take_ops().is_empty());
}

#[test]
fn legacy_atagopin_is_never_overwritten_and_mixed_generations_detected() {
    let dir = TempDir::new("legacy");
    let mut v1 = vec![0x5Au8; PIN_STATE_FILE_LEN];
    v1[..PIN_STATE_V1_MAGIC.len()].copy_from_slice(&PIN_STATE_V1_MAGIC);
    let pin_path = dir.path().join("pin_state.bin");
    fs::write(&pin_path, &v1).expect("write v1");

    let mut ps = FilePinStateStoreV2::new(dir.path());
    assert_eq!(
        ps.load_bytes().expect("load"),
        Some(PIN_STATE_V1_MAGIC.to_vec())
    );
    assert_eq!(
        ps.persist_bytes(b"AGPS-overwrite"),
        Err(StoreError::Corrupt)
    );
    assert_eq!(fs::read(&pin_path).expect("re-read"), v1);
    assert_eq!(
        detect_dir_generation(dir.path(), &mut StdIo).expect("gen"),
        KeyringGeneration::LegacyPinState
    );

    fs::write(dir.path().join(DEK_BLOB_FILE_NAME), b"v1").expect("dek");
    fs::write(dir.path().join(KEYRING_V2_FILE_NAME), b"AGKR").expect("kr");
    assert_eq!(
        detect_dir_generation(dir.path(), &mut StdIo).expect("gen"),
        KeyringGeneration::MixedGenerations
    );
}

#[test]
fn oversized_files_are_rejected_as_corrupt() {
    let dir = TempDir::new("oversized");
    fs::write(
        dir.path().join(KEYRING_V2_FILE_NAME),
        vec![0u8; MAX_KEYRING_FILE_BYTES + 1],
    )
    .expect("big kr");
    fs::write(
        dir.path().join("pin_state.bin"),
        vec![0u8; MAX_PIN_STATE_BYTES + 1],
    )
    .expect("big ps");
    assert_eq!(
        FileKeyringV2Store::new(dir.path()).load_bytes(),
        Err(StoreError::Corrupt)
    );
    assert_eq!(
        FilePinStateStoreV2::new(dir.path()).load_bytes(),
        Err(StoreError::Corrupt)
    );
}

struct FixedSecret([u8; KDF_SECRET_LEN]);
impl DeviceSecretPort for FixedSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}
struct FixedEntropy(u8);
impl EntropyPort for FixedEntropy {
    fn fill(&mut self, dst: &mut [u8]) -> Result<(), DomainError> {
        for byte in dst.iter_mut() {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}
struct FixedClock(RefCell<u64>);
impl MonotonicClockPort for FixedClock {
    fn now_mono_ms(&self) -> Result<u64, ClockError> {
        Ok(*self.0.borrow())
    }
}
struct NoServerTime;
impl AnchoredServerTimePort for NoServerTime {}
struct FakeDestroy(u32);
impl DeviceSecretDestroyPort for FakeDestroy {
    fn destroy_device_secret(&mut self) -> Result<DestroyOutcome, DestroyError> {
        self.0 += 1;
        Ok(DestroyOutcome::Destroyed)
    }
}

#[test]
fn pin_gate_end_to_end_on_disk_stores() {
    let dir = TempDir::new("e2e-gate");
    let secret = FixedSecret([0x42; KDF_SECRET_LEN]);
    let mut entropy = FixedEntropy(7);
    let tenant = TenantId([1; 16]);
    let device = DeviceId([2; 16]);
    let owner = ActorId([3; 16]);
    let kdf = KdfParams::hardware_tier();
    let mut kr_store = FileKeyringV2Store::new(dir.path());
    let mut ps_store = FilePinStateStoreV2::new(dir.path());
    enroll_owner(
        tenant,
        device,
        owner,
        b"123456",
        &[0x22; ED25519_SEED_LEN],
        kdf,
        VaultTierPolicy::HighValue,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    )
    .expect("enroll");

    let policy = resolve_policy(
        VaultTierPolicy::HighValue,
        RequestedPinPolicy::WipeAfter(5),
        &NoRecoveryRegistered,
    )
    .expect("policy");
    let gate = PinGate::new(VaultTierPolicy::HighValue, policy, kdf);
    let clock = FixedClock(RefCell::new(10_000));
    let mut destroy = FakeDestroy(0);
    let mut out = [0u8; OWNER_BUNDLE_PLAINTEXT_LEN];

    let ok = gate
        .unlock_into(
            owner,
            b"123456",
            &mut out,
            false,
            &secret,
            &clock,
            &NoServerTime,
            &mut kr_store,
            &mut ps_store,
            &mut destroy,
        )
        .expect("unlock");
    assert_eq!(
        ok,
        PinGateOutcome::Unlocked {
            len: OWNER_BUNDLE_PLAINTEXT_LEN
        }
    );

    for attempt in 1..=4 {
        let wrong = gate
            .unlock_into(
                owner,
                b"999999",
                &mut out,
                false,
                &secret,
                &clock,
                &NoServerTime,
                &mut kr_store,
                &mut ps_store,
                &mut destroy,
            )
            .expect("wrong pin");
        assert!(
            matches!(wrong, PinGateOutcome::WrongPin { .. }),
            "attempt {attempt}: {wrong:?}"
        );
        // Simulate reboot reset by advancing clock backward on next attempt.
        *clock.0.borrow_mut() = 1_000;
    }
    let fifth = gate
        .unlock_into(
            owner,
            b"999999",
            &mut out,
            false,
            &secret,
            &clock,
            &NoServerTime,
            &mut kr_store,
            &mut ps_store,
            &mut destroy,
        )
        .expect("wipe");
    assert!(matches!(fifth, PinGateOutcome::Wiped(_)));
    assert_eq!(destroy.0, 1);
    assert_eq!(kr_store.load_bytes().expect("kr gone"), None);
    assert!(ps_store.load_bytes().expect("ps kept").is_some());
}
