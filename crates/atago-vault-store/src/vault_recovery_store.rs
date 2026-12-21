//! Atomic durable stores for `vault_recovery.bin` (`AGVR`, 190 B) and
//! `vault_wipe_state.bin` (`AGWS`, 71 B) (`docs/rfc/vault-recovery-v1.md` §5.3, §10).
//!
//! Neither store provides a delete or wipe method: both files must survive
//! `WipeAfter(10)` (`D4`, `D10`). Writes use `write_atomic_durable_with_retry`
//! (`create_new -> write_all -> sync_all -> rename -> sync_parent_dir`, mode `0o600`).

use std::cell::RefCell;
use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use atago_core::constants::KDF_SECRET_LEN;
use atago_core::vault_v2::error::StoreError;
use atago_core::vault_v2::ports::{RecoveryRegistration, RecoveryStorePort, WipeStateStorePort};
use atago_core::vault_v2::types::{DeviceId, TenantId};
use atago_core::vault_v2::vault_recovery::{
    inspect_recovery_header, RecoveryError, RecoveryHeader, RECOVERY_FILE_LEN,
    VAULT_RECOVERY_FILE_NAME,
};
use atago_core::vault_v2::wipe_state::{
    decode_wipe_state, encode_wipe_state, WipeStateError, WipeStateRecord,
    VAULT_WIPE_STATE_FILE_NAME, WIPE_STATE_FILE_LEN,
};

use crate::atomic_io::{write_atomic_durable_with_retry, AtomicStoreIo};
use crate::io::StdIo;

/// Error returned by `FileRecoveryStore::load_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStoreError {
    Store(StoreError),
    Header(RecoveryError),
}

impl fmt::Display for RecoveryStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(StoreError::IoFailure) => {
                write!(f, "Gagal membaca berkas pemulihan dari penyimpanan.")
            }
            Self::Store(StoreError::Corrupt) => {
                write!(f, "Berkas pemulihan tidak valid atau terpotong.")
            }
            Self::Header(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for RecoveryStoreError {}

/// Error returned by `FileWipeStateStore::load_verified_record`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipeStateLoadError {
    IoFailure,
    Corrupt,
    InvalidRecord(WipeStateError),
}

impl fmt::Display for WipeStateLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IoFailure => write!(f, "Gagal membaca berkas status penghapusan."),
            Self::Corrupt => write!(
                f,
                "Berkas status penghapusan rusak atau ukuran tidak sesuai."
            ),
            Self::InvalidRecord(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for WipeStateLoadError {}

fn read_exact_len<I: AtomicStoreIo, const N: usize>(
    io: &mut I,
    path: &Path,
) -> Result<Option<[u8; N]>, StoreError> {
    if !io.exists(path) {
        return Ok(None);
    }
    match io.read_bounded(path, N) {
        Ok(bytes) => bytes.try_into().map(Some).map_err(|_| StoreError::Corrupt),
        Err(err) if err.kind() == ErrorKind::InvalidData => Err(StoreError::Corrupt),
        Err(_) => Err(StoreError::IoFailure),
    }
}

/// Durable `RecoveryStorePort` backed by `vault_recovery.bin` (never deleted on wipe).
pub struct FileRecoveryStore<I: AtomicStoreIo = StdIo> {
    path: PathBuf,
    io: RefCell<I>,
}

impl FileRecoveryStore<StdIo> {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self::with_io(dir, StdIo)
    }
}

impl<I: AtomicStoreIo> FileRecoveryStore<I> {
    pub fn with_io(dir: impl Into<PathBuf>, io: I) -> Self {
        Self {
            path: dir.into().join(VAULT_RECOVERY_FILE_NAME),
            io: RefCell::new(io),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads and validates the non-secret `AGVR` header without requiring `recovery_secret`.
    pub fn load_header(&self) -> Result<Option<RecoveryHeader>, RecoveryStoreError> {
        let Some(bytes) = self.load_bytes().map_err(RecoveryStoreError::Store)? else {
            return Ok(None);
        };
        inspect_recovery_header(&bytes)
            .map(Some)
            .map_err(RecoveryStoreError::Header)
    }
}

impl<I: AtomicStoreIo> RecoveryStorePort for FileRecoveryStore<I> {
    fn load_bytes(&self) -> Result<Option<[u8; RECOVERY_FILE_LEN]>, StoreError> {
        read_exact_len(&mut *self.io.borrow_mut(), &self.path)
    }

    fn persist_bytes(&mut self, bytes: &[u8; RECOVERY_FILE_LEN]) -> Result<(), StoreError> {
        write_atomic_durable_with_retry(self.io.get_mut(), &self.path, bytes)
            .map_err(|_| StoreError::IoFailure)
    }

    fn exists(&self) -> bool {
        self.io.borrow_mut().exists(&self.path)
    }
}

impl<I: AtomicStoreIo> RecoveryRegistration for FileRecoveryStore<I> {
    /// Fail-closed: returns `true` only when `vault_recovery.bin` exists, is 190 B,
    /// and passes `inspect_recovery_header`.
    fn is_registered(&self) -> bool {
        matches!(self.load_bytes(), Ok(Some(bytes)) if inspect_recovery_header(&bytes).is_ok())
    }
}

/// Durable `WipeStateStorePort` backed by `vault_wipe_state.bin` (never deleted on wipe).
pub struct FileWipeStateStore<I: AtomicStoreIo = StdIo> {
    path: PathBuf,
    io: RefCell<I>,
}

impl FileWipeStateStore<StdIo> {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self::with_io(dir, StdIo)
    }
}

impl<I: AtomicStoreIo> FileWipeStateStore<I> {
    pub fn with_io(dir: impl Into<PathBuf>, io: I) -> Self {
        Self {
            path: dir.into().join(VAULT_WIPE_STATE_FILE_NAME),
            io: RefCell::new(io),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Encodes with `device_bound_secret` MAC and atomically persists `vault_wipe_state.bin`.
    pub fn persist_record(
        &mut self,
        record: &WipeStateRecord,
        device_bound_secret: &[u8; KDF_SECRET_LEN],
    ) -> Result<(), StoreError> {
        let encoded = encode_wipe_state(record, device_bound_secret);
        self.persist_bytes(&encoded)
    }

    /// Loads, verifies MAC in constant time, and verifies `(tenant_id, device_id)` binding.
    pub fn load_verified_record(
        &self,
        device_bound_secret: &[u8; KDF_SECRET_LEN],
        expected_tenant_id: TenantId,
        expected_device_id: DeviceId,
    ) -> Result<Option<WipeStateRecord>, WipeStateLoadError> {
        let bytes = match self.load_bytes() {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(None),
            Err(StoreError::IoFailure) => return Err(WipeStateLoadError::IoFailure),
            Err(StoreError::Corrupt) => return Err(WipeStateLoadError::Corrupt),
        };
        decode_wipe_state(
            &bytes,
            device_bound_secret,
            expected_tenant_id,
            expected_device_id,
        )
        .map(Some)
        .map_err(WipeStateLoadError::InvalidRecord)
    }
}

impl<I: AtomicStoreIo> WipeStateStorePort for FileWipeStateStore<I> {
    fn load_bytes(&self) -> Result<Option<[u8; WIPE_STATE_FILE_LEN]>, StoreError> {
        read_exact_len(&mut *self.io.borrow_mut(), &self.path)
    }

    fn persist_bytes(&mut self, bytes: &[u8; WIPE_STATE_FILE_LEN]) -> Result<(), StoreError> {
        write_atomic_durable_with_retry(self.io.get_mut(), &self.path, bytes)
            .map_err(|_| StoreError::IoFailure)
    }
}
