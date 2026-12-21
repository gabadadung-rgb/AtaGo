//! Integration and fault-injection tests for `FileRecoveryStore` and `FileWipeStateStore`
//! (`docs/rfc/vault-recovery-v1.md` §5.3, §10).

use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::constants::{ED25519_SEED_LEN, KDF_SECRET_LEN, VAULT_DEK_LEN, VAULT_NONCE_LEN};
use atago_core::vault_v2::error::StoreError;
use atago_core::vault_v2::ports::{RecoveryRegistration, RecoveryStorePort, WipeStateStorePort};
use atago_core::vault_v2::types::{ActorId, DeviceId, TenantId};
use atago_core::vault_v2::vault_recovery::{
    unwrap_recovery_bundle, wrap_recovery_bundle, RecoveryBundle, RecoveryError, RecoveryHeader,
    RECOVERY_FILE_LEN, RECOVERY_SECRET_LEN, VAULT_RECOVERY_FILE_NAME,
};
use atago_core::vault_v2::wipe_state::{
    encode_wipe_state, WipeState, WipeStateError, WipeStateRecord, VAULT_WIPE_STATE_FILE_NAME,
    WIPE_STATE_FILE_LEN,
};
use atago_vault_store::atomic_io::AtomicStoreIo;
use atago_vault_store::constants::FILE_MODE_UNIX;
use atago_vault_store::io::{StdIo, StoreIo};
use atago_vault_store::{
    FileRecoveryStore, FileWipeStateStore, RecoveryStoreError, WipeStateLoadError,
};

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "atago-recovery-store-{}-{seq}-{tag}",
            std::process::id()
        ));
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
    Sync(String),
    Rename(String, String),
    SyncParentDir(String),
}

#[derive(Default)]
struct Faults {
    write_all: bool,
    sync_all: bool,
    rename: bool,
    sync_parent_dir: bool,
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

    fn set_fault(&self, point: u8) {
        let mut f = self.faults.borrow_mut();
        f.write_all = point == 0;
        f.sync_all = point == 1;
        f.rename = point == 2;
        f.sync_parent_dir = point == 3;
    }
}

fn file_name(p: &Path) -> String {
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
        StdIo.write_all_at(p, b, o)
    }
    fn sync_all(&mut self, p: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::Sync(file_name(p)));
        if self.faults.borrow().sync_all {
            return Err(injected());
        }
        StdIo.sync_all(p)
    }
    fn sync_parent_dir(&mut self, p: &Path) -> io::Result<()> {
        self.log.borrow_mut().push(Op::SyncParentDir(file_name(p)));
        if self.faults.borrow().sync_parent_dir {
            return Err(injected());
        }
        StdIo.sync_parent_dir(p)
    }
    fn exists(&mut self, p: &Path) -> bool {
        StdIo.exists(p)
    }
    fn remove_file(&mut self, p: &Path) -> io::Result<()> {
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
        self.log.borrow_mut().push(Op::CreateNew(file_name(p)));
        if self.faults.borrow().write_all {
            return Err(injected());
        }
        StdIo.create_new_write_all(p, bytes)
    }
    fn rename_file(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        self.log
            .borrow_mut()
            .push(Op::Rename(file_name(from), file_name(to)));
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

fn sample_agvr(
    seed_byte: u8,
) -> (
    [u8; RECOVERY_FILE_LEN],
    RecoveryHeader,
    [u8; RECOVERY_SECRET_LEN],
) {
    let header = RecoveryHeader::new(
        TenantId([0x11; 16]),
        DeviceId([0x22; 16]),
        ActorId([0x33; 16]),
    );
    let bundle = RecoveryBundle::new(
        [seed_byte; VAULT_DEK_LEN],
        [seed_byte.wrapping_add(1); VAULT_DEK_LEN],
        [seed_byte.wrapping_add(2); ED25519_SEED_LEN],
    )
    .expect("valid bundle");
    let secret = [seed_byte.wrapping_add(0x40); RECOVERY_SECRET_LEN];
    let nonce = [seed_byte.wrapping_add(0x80); VAULT_NONCE_LEN];
    let wrapped = wrap_recovery_bundle(&header, &bundle, &secret, &nonce).expect("wrap");
    (wrapped, header, secret)
}

#[cfg(unix)]
fn assert_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, FILE_MODE_UNIX & 0o777);
}

#[test]
fn recovery_store_round_trip_registration_and_mode_0600() {
    let dir = TempDir::new("rcv-rt");
    let spy = SpyIo::new();
    let mut store = FileRecoveryStore::with_io(dir.path(), spy.clone());

    assert!(!store.exists());
    assert!(!store.is_registered());
    assert_eq!(store.load_bytes().expect("load absent"), None);
    assert_eq!(store.load_header().expect("header absent"), None);

    let (wrapped, header, secret) = sample_agvr(0x10);
    store.persist_bytes(&wrapped).expect("persist agvr");
    let ops = spy.take_ops();
    assert_eq!(ops.len(), 4);
    assert!(matches!(&ops[0], Op::CreateNew(t) if t.contains(".tmp.")));
    assert!(matches!(&ops[1], Op::Sync(t) if t.contains(".tmp.")));
    assert!(
        matches!(&ops[2], Op::Rename(t, dst) if t.contains(".tmp.") && dst == VAULT_RECOVERY_FILE_NAME)
    );
    assert!(matches!(&ops[3], Op::SyncParentDir(dst) if dst == VAULT_RECOVERY_FILE_NAME));
    assert_eq!(temp_file_count(dir.path()), 0);
    #[cfg(unix)]
    assert_mode_0600(store.path());

    assert!(store.exists());
    assert!(store.is_registered());
    assert_eq!(store.load_header().expect("header"), Some(header));

    let loaded = store.load_bytes().expect("load").expect("present");
    let (decoded_hdr, decoded_bundle) = unwrap_recovery_bundle(&loaded, &secret).expect("unwrap");
    assert_eq!(decoded_hdr, header);
    assert_eq!(decoded_bundle.dek_main(), &[0x10; VAULT_DEK_LEN]);
    assert_eq!(decoded_bundle.dek_owner(), &[0x11; VAULT_DEK_LEN]);
    assert_eq!(
        decoded_bundle.owner_actor_ed25519_seed(),
        &[0x12; ED25519_SEED_LEN]
    );
}

#[test]
fn recovery_registration_fails_closed_on_corrupt_or_bad_header() {
    let dir = TempDir::new("rcv-bad");
    let store = FileRecoveryStore::new(dir.path());
    let (valid, _, _) = sample_agvr(0x20);

    // Truncated (189 B) and oversized (191 B)
    fs::write(store.path(), &valid[..RECOVERY_FILE_LEN - 1]).expect("write 189");
    assert_eq!(store.load_bytes(), Err(StoreError::Corrupt));
    assert!(!store.is_registered());

    let mut oversized = valid.to_vec();
    oversized.push(0xFF);
    fs::write(store.path(), &oversized).expect("write 191");
    assert_eq!(store.load_bytes(), Err(StoreError::Corrupt));
    assert!(!store.is_registered());

    // Bad magic
    let mut bad_magic = valid;
    bad_magic[0] = b'X';
    fs::write(store.path(), bad_magic).expect("write bad magic");
    assert!(!store.is_registered());
    assert_eq!(
        store.load_header(),
        Err(RecoveryStoreError::Header(RecoveryError::InvalidMagic))
    );

    // Unsupported version
    let mut bad_ver = valid;
    bad_ver[5] = 0x02;
    fs::write(store.path(), bad_ver).expect("write bad ver");
    assert!(!store.is_registered());
    assert_eq!(
        store.load_header(),
        Err(RecoveryStoreError::Header(
            RecoveryError::UnsupportedVersion
        ))
    );
}

#[test]
fn wipe_state_store_transitions_and_mode_0600() {
    let dir = TempDir::new("ws-trans");
    let spy = SpyIo::new();
    let mut store = FileWipeStateStore::with_io(dir.path(), spy.clone());
    let secret = [0x55u8; KDF_SECRET_LEN];
    let tenant = TenantId([0xAA; 16]);
    let device = DeviceId([0xBB; 16]);

    assert_eq!(
        store
            .load_verified_record(&secret, tenant, device)
            .expect("absent"),
        None
    );

    for state in [
        WipeState::None,
        WipeState::RecoveryDrainOnly,
        WipeState::ReEnrollRequired,
    ] {
        let rec = WipeStateRecord {
            tenant_id: tenant,
            device_id: device,
            state,
        };
        store.persist_record(&rec, &secret).expect("persist");
        let ops = spy.take_ops();
        assert_eq!(ops.len(), 4);
        assert!(matches!(&ops[2], Op::Rename(_, dst) if dst == VAULT_WIPE_STATE_FILE_NAME));
        assert!(matches!(&ops[3], Op::SyncParentDir(dst) if dst == VAULT_WIPE_STATE_FILE_NAME));
        assert_eq!(temp_file_count(dir.path()), 0);
        #[cfg(unix)]
        assert_mode_0600(store.path());

        let loaded = store
            .load_verified_record(&secret, tenant, device)
            .expect("verify")
            .expect("present");
        assert_eq!(loaded, rec);
    }
}

#[test]
fn fault_injection_on_recovery_store_preserves_previous_file() {
    let dir = TempDir::new("rcv-fault");
    let spy = SpyIo::new();
    let mut store = FileRecoveryStore::with_io(dir.path(), spy.clone());
    let (old_bytes, _, _) = sample_agvr(0x01);
    let (new_bytes, _, _) = sample_agvr(0x99);
    store.persist_bytes(&old_bytes).expect("seed");

    for point in 0..4 {
        spy.set_fault(point);
        assert_eq!(store.persist_bytes(&new_bytes), Err(StoreError::IoFailure));
        assert_eq!(temp_file_count(dir.path()), 0);
        let expected = if point == 3 { new_bytes } else { old_bytes };
        assert_eq!(store.load_bytes().expect("load"), Some(expected));
    }
}

#[test]
fn fault_injection_on_wipe_state_store_preserves_previous_file() {
    let dir = TempDir::new("ws-fault");
    let spy = SpyIo::new();
    let mut store = FileWipeStateStore::with_io(dir.path(), spy.clone());
    let secret = [0x77u8; KDF_SECRET_LEN];
    let old_rec = WipeStateRecord {
        tenant_id: TenantId([1; 16]),
        device_id: DeviceId([2; 16]),
        state: WipeState::None,
    };
    let new_rec = WipeStateRecord {
        state: WipeState::RecoveryDrainOnly,
        ..old_rec
    };
    let old_bytes = encode_wipe_state(&old_rec, &secret);
    let new_bytes = encode_wipe_state(&new_rec, &secret);
    store.persist_bytes(&old_bytes).expect("seed");

    for point in 0..4 {
        spy.set_fault(point);
        assert_eq!(store.persist_bytes(&new_bytes), Err(StoreError::IoFailure));
        assert_eq!(temp_file_count(dir.path()), 0);
        let expected = if point == 3 { new_bytes } else { old_bytes };
        assert_eq!(store.load_bytes().expect("load"), Some(expected));
    }
}

#[test]
fn wipe_state_store_rejects_corrupt_sizes_bad_mac_identity_and_tag() {
    let dir = TempDir::new("ws-tamper");
    let store = FileWipeStateStore::new(dir.path());
    let secret = [0x33u8; KDF_SECRET_LEN];
    let wrong_secret = [0x34u8; KDF_SECRET_LEN];
    let tenant = TenantId([0x0A; 16]);
    let device = DeviceId([0x0B; 16]);
    let rec = WipeStateRecord {
        tenant_id: tenant,
        device_id: device,
        state: WipeState::RecoveryDrainOnly,
    };
    let valid = encode_wipe_state(&rec, &secret);

    // Truncated (70 B) and oversized (72 B)
    fs::write(store.path(), &valid[..WIPE_STATE_FILE_LEN - 1]).expect("write 70");
    assert_eq!(store.load_bytes(), Err(StoreError::Corrupt));
    assert_eq!(
        store.load_verified_record(&secret, tenant, device),
        Err(WipeStateLoadError::Corrupt)
    );

    let mut oversized = valid.to_vec();
    oversized.push(0x01);
    fs::write(store.path(), &oversized).expect("write 72");
    assert_eq!(store.load_bytes(), Err(StoreError::Corrupt));
    assert_eq!(
        store.load_verified_record(&secret, tenant, device),
        Err(WipeStateLoadError::Corrupt)
    );

    // Flip 1 bit in header (tenant_id), wipe_state byte, and MAC bytes
    for idx in [6usize, 22, 38, 39, WIPE_STATE_FILE_LEN - 1] {
        let mut tampered = valid;
        tampered[idx] ^= 0x01;
        fs::write(store.path(), tampered).expect("write tampered");
        assert_eq!(
            store.load_verified_record(&secret, tenant, device),
            Err(WipeStateLoadError::InvalidRecord(
                WipeStateError::InvalidMac
            )),
            "expected InvalidMac for flip at offset {idx}"
        );
    }

    // Wrong device_bound_secret
    fs::write(store.path(), valid).expect("write valid");
    assert_eq!(
        store.load_verified_record(&wrong_secret, tenant, device),
        Err(WipeStateLoadError::InvalidRecord(
            WipeStateError::InvalidMac
        ))
    );

    // Valid MAC, mismatched tenant_id or device_id
    assert_eq!(
        store.load_verified_record(&secret, TenantId([0x99; 16]), device),
        Err(WipeStateLoadError::InvalidRecord(
            WipeStateError::IdentityMismatch
        ))
    );
    assert_eq!(
        store.load_verified_record(&secret, tenant, DeviceId([0x99; 16])),
        Err(WipeStateLoadError::InvalidRecord(
            WipeStateError::IdentityMismatch
        ))
    );

    // Invalid wipe_state tag = 3
    let mut bad_tag = valid;
    bad_tag[38] = 3;
    fs::write(store.path(), bad_tag).expect("write bad tag");
    assert_eq!(
        store.load_verified_record(&secret, tenant, device),
        Err(WipeStateLoadError::InvalidRecord(
            WipeStateError::InvalidStateTag
        ))
    );
}
