//! Full lifecycle integration tests for `provision_vault` and `DiskVault` on real disk
//! (ADR-0059, ADR-0065, ADR-0066, ADR-0067).

use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::argon2id::KdfParams;
use atago_core::constants::{
    IDLE_LOCK_TIMEOUT_SECS, KDF_SECRET_LEN, MAX_PIN_ATTEMPTS, MICROS_PER_SEC, VAULT_BLOB_LEN,
    VAULT_DEK_LEN, VAULT_ID_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_vault_store::io::{StdIo, StoreIo};
use atago_vault_store::{provision_vault, DiskVault, FilePinStateStore, ProvisionParams};
use zeroize::Zeroizing;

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
            "atago-disk-vault-{}-{nanos}-{seq}-{tag}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&p);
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

struct TestSecret {
    secret: [u8; KDF_SECRET_LEN],
    fail: bool,
}

impl TestSecret {
    fn ok() -> Self {
        Self {
            secret: [0x5Au8; KDF_SECRET_LEN],
            fail: false,
        }
    }

    fn failing() -> Self {
        Self {
            secret: [0x5Au8; KDF_SECRET_LEN],
            fail: true,
        }
    }
}

impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        if self.fail {
            Err(DomainError::DeviceSecretUnavailable)
        } else {
            Ok(Zeroizing::new(self.secret))
        }
    }
}

struct TestEntropy(u8);

impl EntropyPort for TestEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(3);
            *byte = self.0;
        }
        Ok(())
    }
}

fn at(secs: u64) -> MonotonicMicros {
    MonotonicMicros(secs * MICROS_PER_SEC)
}

fn test_params() -> Result<KdfParams, DomainError> {
    KdfParams::new(65_536, 3, 1)
}

fn test_ids() -> ([u8; VAULT_ID_LEN], [u8; VAULT_ID_LEN]) {
    ([0x10u8; VAULT_ID_LEN], [0x20u8; VAULT_ID_LEN])
}

#[derive(Default)]
struct FaultState {
    fail_blob_write: bool,
    fail_blob_remove: bool,
}

struct FaultIo {
    state: Rc<RefCell<FaultState>>,
    inner: StdIo,
}

impl StoreIo for FaultIo {
    fn read_exact_at(&mut self, p: &Path, b: &mut [u8], o: u64) -> io::Result<()> {
        self.inner.read_exact_at(p, b, o)
    }

    fn write_all_at(&mut self, p: &Path, b: &[u8], o: u64) -> io::Result<()> {
        if self.state.borrow().fail_blob_write
            && p.file_name().and_then(|n| n.to_str()) == Some("vault_dek.blob")
        {
            return Err(io::Error::other("injected blob write failure"));
        }
        self.inner.write_all_at(p, b, o)
    }

    fn sync_all(&mut self, p: &Path) -> io::Result<()> {
        self.inner.sync_all(p)
    }

    fn sync_parent_dir(&mut self, p: &Path) -> io::Result<()> {
        self.inner.sync_parent_dir(p)
    }

    fn exists(&mut self, p: &Path) -> bool {
        self.inner.exists(p)
    }

    fn remove_file(&mut self, p: &Path) -> io::Result<()> {
        if self.state.borrow().fail_blob_remove
            && p.file_name().and_then(|n| n.to_str()) == Some("vault_dek.blob")
        {
            return Err(io::Error::other("injected blob remove failure"));
        }
        self.inner.remove_file(p)
    }

    fn len(&mut self, p: &Path) -> io::Result<u64> {
        self.inner.len(p)
    }
}

#[test]
fn provision_unlock_and_read_dek_roundtrip() -> Result<(), DomainError> {
    let dir = Dir::new("roundtrip");
    let mut store = dir.store();
    let dek = [0x99u8; VAULT_DEK_LEN];
    let (dev_id, ten_id) = test_ids();
    let ctx = VaultContext {
        device_id: &dev_id,
        tenant_id: &ten_id,
    };
    let secret = TestSecret::ok();
    let mut entropy = TestEntropy(1);

    let _blob = provision_vault(
        &mut store,
        ProvisionParams {
            dek: &dek,
            pin: b"258014",
            ctx: &ctx,
            kdf_params: test_params()?,
            secret_port: &secret,
            entropy: &mut entropy,
        },
    )?;

    assert!(dir.pin().exists());
    assert!(dir.blob().exists());
    assert_eq!(
        dir.store().load()?,
        StoredPinState::Provisioned { failures: 0 }
    );

    // Reopen across process restart boundary
    let mut vault = DiskVault::open(dir.store(), IDLE_LOCK_TIMEOUT_SECS)?;
    assert_eq!(
        vault.unlock_with_pin(b"258014", &ctx, &secret, at(1))?,
        SubmitPinOutcome::Unlocked
    );
    let recovered = vault.with_dek(at(2), |k| *k)?;
    assert_eq!(recovered, dek);
    Ok(())
}

#[test]
fn provision_matrix_enforces_already_provisioned_unreadable_and_retry() -> Result<(), DomainError> {
    let (dev_id, ten_id) = test_ids();
    let ctx = VaultContext {
        device_id: &dev_id,
        tenant_id: &ten_id,
    };
    let dek = [0x77u8; VAULT_DEK_LEN];
    let secret = TestSecret::ok();
    let mut entropy = TestEntropy(7);

    // Case 1: Unreadable (F3 orphan blob without pin_state.bin) -> PinStoreUnavailable
    let dir_f3 = Dir::new("f3");
    let _ = fs::write(dir_f3.blob(), [0xAAu8; VAULT_BLOB_LEN]);
    let mut store_f3 = dir_f3.store();
    assert_eq!(
        provision_vault(
            &mut store_f3,
            ProvisionParams {
                dek: &dek,
                pin: b"112233",
                ctx: &ctx,
                kdf_params: test_params()?,
                secret_port: &secret,
                entropy: &mut entropy,
            },
        ),
        Err(DomainError::PinStoreUnavailable)
    );
    assert!(!dir_f3.pin().exists());

    // Case 2: Provisioned { failures: 0 } + blob present -> VaultAlreadyProvisioned
    let dir_dup = Dir::new("dup");
    let mut store_dup = dir_dup.store();
    let _ = provision_vault(
        &mut store_dup,
        ProvisionParams {
            dek: &dek,
            pin: b"112233",
            ctx: &ctx,
            kdf_params: test_params()?,
            secret_port: &secret,
            entropy: &mut entropy,
        },
    )?;
    assert_eq!(
        provision_vault(
            &mut store_dup,
            ProvisionParams {
                dek: &dek,
                pin: b"999999",
                ctx: &ctx,
                kdf_params: test_params()?,
                secret_port: &secret,
                entropy: &mut entropy,
            },
        ),
        Err(DomainError::VaultAlreadyProvisioned)
    );

    // Case 3: Provisioned { failures > 0 } (with or without blob) -> VaultAlreadyProvisioned
    let dir_nonzero = Dir::new("nonzero");
    let mut store_nonzero = dir_nonzero.store();
    store_nonzero.persist(2)?;
    assert_eq!(
        provision_vault(
            &mut store_nonzero,
            ProvisionParams {
                dek: &dek,
                pin: b"112233",
                ctx: &ctx,
                kdf_params: test_params()?,
                secret_port: &secret,
                entropy: &mut entropy,
            },
        ),
        Err(DomainError::VaultAlreadyProvisioned)
    );

    // Case 4: Provisioned { failures: 0 } + blob absent (interrupted blob write) -> Retry succeeds
    let dir_retry = Dir::new("retry");
    let fault_state = Rc::new(RefCell::new(FaultState {
        fail_blob_write: true,
        fail_blob_remove: false,
    }));
    let mut fault_store = FilePinStateStore::open(
        dir_retry.pin(),
        dir_retry.blob(),
        FaultIo {
            state: Rc::clone(&fault_state),
            inner: StdIo,
        },
    );
    assert_eq!(
        provision_vault(
            &mut fault_store,
            ProvisionParams {
                dek: &dek,
                pin: b"445566",
                ctx: &ctx,
                kdf_params: test_params()?,
                secret_port: &secret,
                entropy: &mut entropy,
            },
        ),
        Err(DomainError::VaultSealFailed)
    );
    assert_eq!(
        dir_retry.store().load()?,
        StoredPinState::Provisioned { failures: 0 }
    );
    assert!(!dir_retry.blob().exists());

    // Now clear the I/O fault and retry provisioning -> succeeds cleanly
    fault_state.borrow_mut().fail_blob_write = false;
    let _ = provision_vault(
        &mut fault_store,
        ProvisionParams {
            dek: &dek,
            pin: b"445566",
            ctx: &ctx,
            kdf_params: test_params()?,
            secret_port: &secret,
            entropy: &mut entropy,
        },
    )?;
    assert!(dir_retry.blob().exists());

    let mut vault = DiskVault::open(dir_retry.store(), IDLE_LOCK_TIMEOUT_SECS)?;
    assert_eq!(
        vault.unlock_with_pin(b"445566", &ctx, &secret, at(10))?,
        SubmitPinOutcome::Unlocked
    );
    assert_eq!(vault.with_dek(at(11), |k| *k)?, dek);
    Ok(())
}

#[test]
fn five_wrong_pins_across_restarts_wipe_blob_and_lock_permanently() -> Result<(), DomainError> {
    let dir = Dir::new("wipe5");
    let mut store = dir.store();
    let dek = [0x55u8; VAULT_DEK_LEN];
    let (dev_id, ten_id) = test_ids();
    let ctx = VaultContext {
        device_id: &dev_id,
        tenant_id: &ten_id,
    };
    let secret = TestSecret::ok();
    let mut entropy = TestEntropy(13);

    let _ = provision_vault(
        &mut store,
        ProvisionParams {
            dek: &dek,
            pin: b"135790",
            ctx: &ctx,
            kdf_params: test_params()?,
            secret_port: &secret,
            entropy: &mut entropy,
        },
    )?;

    for expected_remaining in [4u8, 3, 2, 1] {
        let mut vault = DiskVault::open(dir.store(), IDLE_LOCK_TIMEOUT_SECS)?;
        assert_eq!(
            vault.unlock_with_pin(b"000000", &ctx, &secret, at(1))?,
            SubmitPinOutcome::Rejected {
                remaining: expected_remaining
            }
        );
        assert!(dir.blob().exists());
    }

    // 5th wrong PIN triggers automatic wipe of vault_dek.blob while retaining pin_state.bin
    let mut vault = DiskVault::open(dir.store(), IDLE_LOCK_TIMEOUT_SECS)?;
    assert_eq!(
        vault.unlock_with_pin(b"000000", &ctx, &secret, at(2))?,
        SubmitPinOutcome::WipeRequired
    );
    assert!(vault.is_wipe_required());
    assert!(!dir.blob().exists());
    assert!(dir.pin().exists());
    assert_eq!(
        dir.store().load()?,
        StoredPinState::Provisioned {
            failures: MAX_PIN_ATTEMPTS
        }
    );

    // After reboot, entering even the correct PIN is refused with PinWipeRequired
    let mut after_reboot = DiskVault::open(dir.store(), IDLE_LOCK_TIMEOUT_SECS)?;
    assert!(after_reboot.is_wipe_required());
    assert_eq!(
        after_reboot.unlock_with_pin(b"135790", &ctx, &secret, at(3)),
        Err(DomainError::PinWipeRequired)
    );
    Ok(())
}

#[test]
fn preflight_errors_do_not_spend_pin_attempts() -> Result<(), DomainError> {
    let dir = Dir::new("preflight");
    let mut store = dir.store();
    let dek = [0x66u8; VAULT_DEK_LEN];
    let (dev_id, ten_id) = test_ids();
    let ctx = VaultContext {
        device_id: &dev_id,
        tenant_id: &ten_id,
    };
    let ok_secret = TestSecret::ok();
    let failing_secret = TestSecret::failing();
    let mut entropy = TestEntropy(19);

    let _ = provision_vault(
        &mut store,
        ProvisionParams {
            dek: &dek,
            pin: b"246810",
            ctx: &ctx,
            kdf_params: test_params()?,
            secret_port: &ok_secret,
            entropy: &mut entropy,
        },
    )?;

    let mut vault = DiskVault::open(dir.store(), IDLE_LOCK_TIMEOUT_SECS)?;
    assert_eq!(
        vault.unlock_with_pin(b"246810", &ctx, &failing_secret, at(1)),
        Err(DomainError::DeviceSecretUnavailable)
    );
    assert_eq!(
        dir.store().load()?,
        StoredPinState::Provisioned { failures: 0 }
    );

    // Corrupt blob length on disk -> InvalidVaultBlob before gate, no attempt spent
    let saved_blob = fs::read(dir.blob()).map_err(|_| DomainError::InvalidVaultBlob)?;
    let _ = fs::write(dir.blob(), b"short");
    assert_eq!(
        vault.unlock_with_pin(b"246810", &ctx, &ok_secret, at(2)),
        Err(DomainError::InvalidVaultBlob)
    );
    assert_eq!(
        dir.store().load()?,
        StoredPinState::Provisioned { failures: 0 }
    );

    // Restore valid blob -> still has full attempts and unlocks cleanly
    let _ = fs::write(dir.blob(), saved_blob);
    assert_eq!(
        vault.unlock_with_pin(b"246810", &ctx, &ok_secret, at(3))?,
        SubmitPinOutcome::Unlocked
    );
    Ok(())
}

#[test]
fn wipe_failure_takes_precedence_over_pin_wipe_required() -> Result<(), DomainError> {
    let dir = Dir::new("precedence");
    let mut store = dir.store();
    let dek = [0x88u8; VAULT_DEK_LEN];
    let (dev_id, ten_id) = test_ids();
    let ctx = VaultContext {
        device_id: &dev_id,
        tenant_id: &ten_id,
    };
    let secret = TestSecret::ok();
    let mut entropy = TestEntropy(23);

    let _ = provision_vault(
        &mut store,
        ProvisionParams {
            dek: &dek,
            pin: b"987654",
            ctx: &ctx,
            kdf_params: test_params()?,
            secret_port: &secret,
            entropy: &mut entropy,
        },
    )?;

    // Reach wipe state on pin_state.bin while leaving vault_dek.blob present
    store.persist(MAX_PIN_ATTEMPTS)?;

    let fault_state = Rc::new(RefCell::new(FaultState {
        fail_blob_write: false,
        fail_blob_remove: true,
    }));
    let fault_store = FilePinStateStore::open(
        dir.pin(),
        dir.blob(),
        FaultIo {
            state: Rc::clone(&fault_state),
            inner: StdIo,
        },
    );
    let mut vault = DiskVault::open(fault_store, IDLE_LOCK_TIMEOUT_SECS)?;
    assert_eq!(
        vault.unlock_with_pin(b"987654", &ctx, &secret, at(1)),
        Err(DomainError::VaultWipeFailed)
    );

    // Once disk fault clears, retry returns PinWipeRequired and removes blob
    fault_state.borrow_mut().fail_blob_remove = false;
    assert_eq!(
        vault.unlock_with_pin(b"987654", &ctx, &secret, at(2)),
        Err(DomainError::PinWipeRequired)
    );
    assert!(!dir.blob().exists());
    Ok(())
}

#[test]
fn take_dek_for_locked_page_evicts_disk_vault_dek_and_keeps_idle_tracking(
) -> Result<(), DomainError> {
    let dir = Dir::new("take_dek");
    let mut store = dir.store();
    let dek = [0x66u8; VAULT_DEK_LEN];
    let (dev_id, ten_id) = test_ids();
    let ctx = VaultContext {
        device_id: &dev_id,
        tenant_id: &ten_id,
    };
    let secret = TestSecret::ok();
    let mut entropy = TestEntropy(29);
    let _ = provision_vault(
        &mut store,
        ProvisionParams {
            dek: &dek,
            pin: b"246810",
            ctx: &ctx,
            kdf_params: test_params()?,
            secret_port: &secret,
            entropy: &mut entropy,
        },
    )?;

    let mut vault = DiskVault::open(dir.store(), IDLE_LOCK_TIMEOUT_SECS)?;
    assert_eq!(
        vault.unlock_with_pin(b"246810", &ctx, &secret, at(10))?,
        SubmitPinOutcome::Unlocked
    );
    let moved = vault.take_dek_for_locked_page(at(11))?;
    assert_eq!(*moved, dek);
    assert_eq!(
        vault.with_dek(at(12), |k| *k).err(),
        Some(DomainError::VaultLocked)
    );
    assert_eq!(vault.require_unlocked(at(12)), Ok(()));
    assert_eq!(
        vault.state(at(12 + IDLE_LOCK_TIMEOUT_SECS)),
        LockState::Locked
    );
    Ok(())
}
