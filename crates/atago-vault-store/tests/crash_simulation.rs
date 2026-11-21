//! Real subprocess `std::process::abort()` crash simulations at 4 critical I/O points.
//! Assertions are crash-tolerant: `store.load()` must fall in `{state_before, state_after}` and
//! never become `Unreadable` or leave recoverable key material behind.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::argon2id::KdfParams;
use atago_core::constants::{
    IDLE_LOCK_TIMEOUT_SECS, KDF_SECRET_LEN, MAX_PIN_ATTEMPTS, MICROS_PER_SEC, VAULT_BLOB_LEN,
    VAULT_DEK_LEN, VAULT_ID_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::vault_blob::{open_vault, VaultContext};
use atago_vault_store::io::{StdIo, StoreIo};
use atago_vault_store::{
    provision_vault, reconcile_wipe, DiskVault, FilePinStateStore, ProvisionParams,
};
use zeroize::Zeroizing;

const ENV_SCENARIO: &str = "ATAGO_CRASH_SCENARIO";
const ENV_DIR: &str = "ATAGO_CRASH_DIR";

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mut p = std::env::temp_dir();
        p.push(format!(
            "atago-crash-{}-{nanos}-{seq}-{tag}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
enum AbortHook {
    OnSyncParentDir {
        target_file: &'static str,
        nth: usize,
    },
    OnSyncAll {
        target_file: &'static str,
        nth: usize,
    },
}

struct CrashHookIo {
    hook: AbortHook,
    seen: usize,
    inner: StdIo,
}

impl CrashHookIo {
    fn new(hook: AbortHook) -> Self {
        Self {
            hook,
            seen: 0,
            inner: StdIo,
        }
    }

    fn matches(path: &Path, expected: &str) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some(expected)
    }
}

impl StoreIo for CrashHookIo {
    fn read_exact_at(&mut self, p: &Path, b: &mut [u8], o: u64) -> io::Result<()> {
        self.inner.read_exact_at(p, b, o)
    }

    fn write_all_at(&mut self, p: &Path, b: &[u8], o: u64) -> io::Result<()> {
        self.inner.write_all_at(p, b, o)
    }

    fn sync_all(&mut self, p: &Path) -> io::Result<()> {
        self.inner.sync_all(p)?;
        if let AbortHook::OnSyncAll { target_file, nth } = self.hook {
            if Self::matches(p, target_file) {
                self.seen += 1;
                if self.seen == nth {
                    std::process::abort();
                }
            }
        }
        Ok(())
    }

    fn sync_parent_dir(&mut self, p: &Path) -> io::Result<()> {
        self.inner.sync_parent_dir(p)?;
        if let AbortHook::OnSyncParentDir { target_file, nth } = self.hook {
            if Self::matches(p, target_file) {
                self.seen += 1;
                if self.seen == nth {
                    std::process::abort();
                }
            }
        }
        Ok(())
    }

    fn exists(&mut self, p: &Path) -> bool {
        self.inner.exists(p)
    }

    fn remove_file(&mut self, p: &Path) -> io::Result<()> {
        self.inner.remove_file(p)
    }

    fn len(&mut self, p: &Path) -> io::Result<u64> {
        self.inner.len(p)
    }
}

struct FixedSecret;
impl DeviceSecretPort for FixedSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0x31u8; KDF_SECRET_LEN]))
    }
}

struct FixedEntropy(u8);
impl EntropyPort for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(5);
            *byte = self.0;
        }
        Ok(())
    }
}

fn spawn_child_expect_abort(
    test_name: &str,
    scenario: &str,
    dir: &Path,
) -> Result<(), DomainError> {
    let exe = std::env::current_exe().map_err(|_| DomainError::PinStoreUnavailable)?;
    let status = Command::new(exe)
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(ENV_SCENARIO, scenario)
        .env(ENV_DIR, dir)
        .status()
        .map_err(|_| DomainError::PinStoreUnavailable)?;
    assert!(
        !status.success(),
        "child process must terminate abnormally via abort()"
    );
    Ok(())
}

#[test]
fn crash_after_persist_zero_before_blob_write_is_recoverable() -> Result<(), DomainError> {
    if std::env::var(ENV_SCENARIO).as_deref() == Ok("after_persist_zero") {
        let dir = PathBuf::from(std::env::var(ENV_DIR).unwrap_or_default());
        let mut store = FilePinStateStore::open(
            dir.join("pin_state.bin"),
            dir.join("vault_dek.blob"),
            CrashHookIo::new(AbortHook::OnSyncParentDir {
                target_file: "pin_state.bin",
                nth: 1,
            }),
        );
        let dek = [0x21u8; VAULT_DEK_LEN];
        let (dev_id, ten_id) = ([0x01u8; VAULT_ID_LEN], [0x02u8; VAULT_ID_LEN]);
        let ctx = VaultContext {
            device_id: &dev_id,
            tenant_id: &ten_id,
        };
        let mut entropy = FixedEntropy(1);
        let _ = provision_vault(
            &mut store,
            ProvisionParams {
                dek: &dek,
                pin: b"111222",
                ctx: &ctx,
                kdf_params: KdfParams::new(65_536, 3, 1)?,
                secret_port: &FixedSecret,
                entropy: &mut entropy,
            },
        );
        return Ok(());
    }

    let dir = Dir::new("persist0");
    spawn_child_expect_abort(
        "crash_after_persist_zero_before_blob_write_is_recoverable",
        "after_persist_zero",
        &dir.0,
    )?;

    let mut store = FilePinStateStore::open(
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        StdIo,
    );
    let loaded = store.load()?;
    assert!(
        matches!(
            loaded,
            StoredPinState::NotProvisioned | StoredPinState::Provisioned { failures: 0 }
        ),
        "unexpected state after crash: {loaded:?}"
    );
    assert!(!dir.0.join("vault_dek.blob").exists());

    // Retry provisioning recovers cleanly
    let dek = [0x21u8; VAULT_DEK_LEN];
    let (dev_id, ten_id) = ([0x01u8; VAULT_ID_LEN], [0x02u8; VAULT_ID_LEN]);
    let ctx = VaultContext {
        device_id: &dev_id,
        tenant_id: &ten_id,
    };
    let mut entropy = FixedEntropy(2);
    let _ = provision_vault(
        &mut store,
        ProvisionParams {
            dek: &dek,
            pin: b"111222",
            ctx: &ctx,
            kdf_params: KdfParams::new(65_536, 3, 1)?,
            secret_port: &FixedSecret,
            entropy: &mut entropy,
        },
    )?;
    assert!(dir.0.join("vault_dek.blob").exists());
    Ok(())
}

#[test]
fn crash_after_write_ahead_keeps_valid_slot_state() -> Result<(), DomainError> {
    let (dev_id, ten_id) = ([0x03u8; VAULT_ID_LEN], [0x04u8; VAULT_ID_LEN]);
    let ctx = VaultContext {
        device_id: &dev_id,
        tenant_id: &ten_id,
    };

    if std::env::var(ENV_SCENARIO).as_deref() == Ok("after_write_ahead") {
        let dir = PathBuf::from(std::env::var(ENV_DIR).unwrap_or_default());
        let store = FilePinStateStore::open(
            dir.join("pin_state.bin"),
            dir.join("vault_dek.blob"),
            CrashHookIo::new(AbortHook::OnSyncAll {
                target_file: "pin_state.bin",
                nth: 1,
            }),
        );
        let mut vault = DiskVault::open(store, IDLE_LOCK_TIMEOUT_SECS)?;
        let _ = vault.unlock_with_pin(
            b"wrong-pin",
            &ctx,
            &FixedSecret,
            MonotonicMicros(MICROS_PER_SEC),
        );
        return Ok(());
    }

    let dir = Dir::new("writeahead");
    let mut store = FilePinStateStore::open(
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        StdIo,
    );
    let dek = [0x22u8; VAULT_DEK_LEN];
    let mut entropy = FixedEntropy(3);
    let _ = provision_vault(
        &mut store,
        ProvisionParams {
            dek: &dek,
            pin: b"333444",
            ctx: &ctx,
            kdf_params: KdfParams::new(65_536, 3, 1)?,
            secret_port: &FixedSecret,
            entropy: &mut entropy,
        },
    )?;

    spawn_child_expect_abort(
        "crash_after_write_ahead_keeps_valid_slot_state",
        "after_write_ahead",
        &dir.0,
    )?;

    let loaded = store.load()?;
    assert!(
        matches!(
            loaded,
            StoredPinState::Provisioned { failures: 0 }
                | StoredPinState::Provisioned { failures: 1 }
        ),
        "unexpected state after write-ahead crash: {loaded:?}"
    );
    Ok(())
}

#[test]
fn crash_after_fifth_failure_before_wipe_completes_wipe_on_reopen() -> Result<(), DomainError> {
    let (dev_id, ten_id) = ([0x05u8; VAULT_ID_LEN], [0x06u8; VAULT_ID_LEN]);
    let ctx = VaultContext {
        device_id: &dev_id,
        tenant_id: &ten_id,
    };

    if std::env::var(ENV_SCENARIO).as_deref() == Ok("after_fifth_before_wipe") {
        let dir = PathBuf::from(std::env::var(ENV_DIR).unwrap_or_default());
        let store = FilePinStateStore::open(
            dir.join("pin_state.bin"),
            dir.join("vault_dek.blob"),
            CrashHookIo::new(AbortHook::OnSyncAll {
                target_file: "pin_state.bin",
                nth: 1,
            }),
        );
        let mut vault = DiskVault::open(store, IDLE_LOCK_TIMEOUT_SECS)?;
        let _ = vault.unlock_with_pin(
            b"wrong-pin",
            &ctx,
            &FixedSecret,
            MonotonicMicros(MICROS_PER_SEC),
        );
        return Ok(());
    }

    let dir = Dir::new("fifthcrash");
    let mut store = FilePinStateStore::open(
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        StdIo,
    );
    let dek = [0x23u8; VAULT_DEK_LEN];
    let mut entropy = FixedEntropy(4);
    let _ = provision_vault(
        &mut store,
        ProvisionParams {
            dek: &dek,
            pin: b"555666",
            ctx: &ctx,
            kdf_params: KdfParams::new(65_536, 3, 1)?,
            secret_port: &FixedSecret,
            entropy: &mut entropy,
        },
    )?;
    store.persist(MAX_PIN_ATTEMPTS - 1)?;

    spawn_child_expect_abort(
        "crash_after_fifth_failure_before_wipe_completes_wipe_on_reopen",
        "after_fifth_before_wipe",
        &dir.0,
    )?;

    let loaded = store.load()?;
    assert!(
        matches!(
            loaded,
            StoredPinState::Provisioned { failures: 4 }
                | StoredPinState::Provisioned {
                    failures: MAX_PIN_ATTEMPTS
                }
        ),
        "unexpected state after 5th-attempt crash: {loaded:?}"
    );

    if matches!(
        loaded,
        StoredPinState::Provisioned {
            failures: MAX_PIN_ATTEMPTS
        }
    ) {
        let mut reopened = DiskVault::open(store, IDLE_LOCK_TIMEOUT_SECS)?;
        assert!(reopened.is_wipe_required());
        assert_eq!(
            reopened.unlock_with_pin(
                b"555666",
                &ctx,
                &FixedSecret,
                MonotonicMicros(2 * MICROS_PER_SEC)
            ),
            Err(DomainError::PinWipeRequired)
        );
        assert!(!dir.0.join("vault_dek.blob").exists());
    }
    Ok(())
}

#[test]
fn crash_mid_wipe_after_zero_sync_leaves_no_decryptable_blob() -> Result<(), DomainError> {
    let (dev_id, ten_id) = ([0x07u8; VAULT_ID_LEN], [0x08u8; VAULT_ID_LEN]);
    let ctx = VaultContext {
        device_id: &dev_id,
        tenant_id: &ten_id,
    };

    if std::env::var(ENV_SCENARIO).as_deref() == Ok("mid_wipe_after_zero_sync") {
        let dir = PathBuf::from(std::env::var(ENV_DIR).unwrap_or_default());
        let mut io = CrashHookIo::new(AbortHook::OnSyncAll {
            target_file: "vault_dek.blob",
            nth: 1,
        });
        let _ = reconcile_wipe(&mut io, &dir.join("vault_dek.blob"));
        return Ok(());
    }

    let dir = Dir::new("midwipe");
    let mut store = FilePinStateStore::open(
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        StdIo,
    );
    let dek = [0x24u8; VAULT_DEK_LEN];
    let mut entropy = FixedEntropy(5);
    let _ = provision_vault(
        &mut store,
        ProvisionParams {
            dek: &dek,
            pin: b"777888",
            ctx: &ctx,
            kdf_params: KdfParams::new(65_536, 3, 1)?,
            secret_port: &FixedSecret,
            entropy: &mut entropy,
        },
    )?;
    store.persist(MAX_PIN_ATTEMPTS)?;

    spawn_child_expect_abort(
        "crash_mid_wipe_after_zero_sync_leaves_no_decryptable_blob",
        "mid_wipe_after_zero_sync",
        &dir.0,
    )?;

    let blob_path = dir.0.join("vault_dek.blob");
    if blob_path.exists() {
        let bytes = fs::read(&blob_path).map_err(|_| DomainError::VaultWipeFailed)?;
        assert_eq!(bytes, vec![0u8; VAULT_BLOB_LEN]);
        assert_eq!(
            open_vault(&bytes, b"777888", &ctx, &FixedSecret).err(),
            Some(DomainError::InvalidVaultBlob)
        );
    }

    // Idempotent reconcile_wipe finishes removing the zeroed blob
    reconcile_wipe(&mut StdIo, &blob_path)?;
    assert!(!blob_path.exists());
    assert_eq!(
        store.load()?,
        StoredPinState::Provisioned {
            failures: MAX_PIN_ATTEMPTS
        }
    );
    Ok(())
}
