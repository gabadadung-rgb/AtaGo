//! Generic ADR-0059 contract suite executed identically against `InMemoryPinStateStore` and
//! `FilePinStateStore<StdIo>`, reusing `crates/atago-core/tests/pin_store_fakes/mod.rs` as the
//! single source of truth.

#[path = "../../atago-core/tests/pin_store_fakes/mod.rs"]
mod pin_store_fakes;

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use atago_core::error::DomainError;
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_vault_store::constants::{PIN_STATE_FILE_LEN, SLOT_STRIDE};
use atago_vault_store::io::StdIo;
use atago_vault_store::FilePinStateStore;
use pin_store_fakes::{assert_store_contract, ContractStore};

#[derive(Debug)]
struct InMemoryInner {
    state: StoredPinState,
    corrupted: bool,
}

impl Default for InMemoryPinStateStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Test-only in-memory store with shared state across clones to simulate process restarts.
#[derive(Debug, Clone)]
struct InMemoryPinStateStore {
    inner: Arc<Mutex<InMemoryInner>>,
}

impl InMemoryPinStateStore {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(InMemoryInner {
                state: StoredPinState::NotProvisioned,
                corrupted: false,
            })),
        }
    }
}

impl PinAttemptStore for InMemoryPinStateStore {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| DomainError::PinStoreUnavailable)?;
        if guard.corrupted {
            Ok(StoredPinState::Unreadable)
        } else {
            Ok(guard.state)
        }
    }

    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| DomainError::PinStoreUnavailable)?;
        if guard.corrupted {
            return Err(DomainError::PinStoreUnavailable);
        }
        guard.state = StoredPinState::Provisioned { failures };
        Ok(())
    }
}

impl ContractStore for InMemoryPinStateStore {
    fn fresh() -> Self {
        Self::new()
    }

    fn lose_count_keep_marker(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.corrupted = true;
            guard.state = StoredPinState::Unreadable;
        }
    }

    fn garble_count(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.corrupted = true;
            guard.state = StoredPinState::Unreadable;
        }
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mut path = std::env::temp_dir();
        path.push(format!(
            "atago-contract-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&path);
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct DiskContractStore {
    _dir: TempDir,
    inner: FilePinStateStore<StdIo>,
}

impl PinAttemptStore for DiskContractStore {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        self.inner.load()
    }

    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        self.inner.persist(failures)
    }
}

impl ContractStore for DiskContractStore {
    fn fresh() -> Self {
        let dir = TempDir::new();
        let pin_path = dir.0.join("pin_state.bin");
        let blob_path = dir.0.join("vault_dek.blob");
        let inner = FilePinStateStore::open(pin_path, blob_path, StdIo);
        Self { _dir: dir, inner }
    }

    fn lose_count_keep_marker(&mut self) {
        // Keep magic/version header intact while corrupting the failures byte at offset 17
        // (and slot B offset SLOT_STRIDE + 17) so BLAKE3 verification fails -> Unreadable.
        if let Ok(mut file) = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.inner.pin_state_path())
        {
            for offset in [17u64, (SLOT_STRIDE + 17) as u64] {
                let mut byte = [0u8; 1];
                if file.seek(SeekFrom::Start(offset)).is_ok() && file.read_exact(&mut byte).is_ok()
                {
                    let flipped = [byte[0] ^ 0xFF];
                    if file.seek(SeekFrom::Start(offset)).is_ok() {
                        let _ = file.write_all(&flipped);
                    }
                }
            }
            let _ = file.sync_all();
        }
    }

    fn garble_count(&mut self) {
        let _ = fs::write(self.inner.pin_state_path(), [0xFFu8; PIN_STATE_FILE_LEN]);
    }
}

#[test]
fn in_memory_store_passes_adr0059_contract() -> Result<(), DomainError> {
    assert_store_contract::<InMemoryPinStateStore>()
}

#[test]
fn file_pin_state_store_passes_adr0059_contract() -> Result<(), DomainError> {
    assert_store_contract::<DiskContractStore>()
}
