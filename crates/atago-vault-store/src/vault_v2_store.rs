//! Atomic durable stores for `vault_v2` (`ADR-0176` Rev. 3, D3a + D3b).
//!
//! - `FileKeyringV2Store`: manages `vault_keyring_v2.bin` with `write-temp-fsync-rename`
//!   and idempotent `zero -> sync_all -> remove -> sync_parent_dir` wipe.
//! - `FilePinStateStoreV2`: manages `pin_state.bin` v2 with `write-temp-fsync-rename`
//!   and strict no-overwrite protection for legacy `ATAGOPIN` v1 files.

use std::cell::RefCell;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use atago_core::vault_v2::consts::{
    MAX_KEYRING_FILE_BYTES, MAX_PIN_STATE_BYTES, PIN_STATE_V1_MAGIC,
};
use atago_core::vault_v2::error::StoreError;
use atago_core::vault_v2::generation::{detect_generation, KeyringGeneration};
use atago_core::vault_v2::pin_state_codec::peek_pin_state_magic;
use atago_core::vault_v2::ports::{KeyringV2StorePort, PinStateStoreV2Port};

use crate::atomic_io::{write_atomic_durable_with_retry, AtomicStoreIo};
use crate::constants::{DEK_BLOB_FILE_NAME, PIN_STATE_FILE_NAME};
use crate::io::StdIo;

/// Canonical file name for the v2 multi-actor keyring.
pub const KEYRING_V2_FILE_NAME: &str = "vault_keyring_v2.bin";
const WIPE_CHUNK_BYTES: usize = 4_096;

/// Durable `KeyringV2StorePort` backed by `vault_keyring_v2.bin`.
pub struct FileKeyringV2Store<I: AtomicStoreIo = StdIo> {
    path: PathBuf,
    io: RefCell<I>,
}

impl FileKeyringV2Store<StdIo> {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self::with_io(dir, StdIo)
    }
}

impl<I: AtomicStoreIo> FileKeyringV2Store<I> {
    pub fn with_io(dir: impl Into<PathBuf>, io: I) -> Self {
        Self {
            path: dir.into().join(KEYRING_V2_FILE_NAME),
            io: RefCell::new(io),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn overwrite_zeros<I: AtomicStoreIo>(
    io: &mut I,
    path: &Path,
    total_len: u64,
) -> Result<(), StoreError> {
    let zeros = [0u8; WIPE_CHUNK_BYTES];
    let mut offset = 0u64;
    while offset < total_len {
        let remaining = total_len.saturating_sub(offset);
        let chunk_len = usize::try_from(remaining.min(WIPE_CHUNK_BYTES as u64))
            .map_err(|_| StoreError::IoFailure)?;
        let Some(slice) = zeros.get(..chunk_len) else {
            return Err(StoreError::IoFailure);
        };
        io.write_all_at(path, slice, offset)
            .map_err(|_| StoreError::IoFailure)?;
        offset = offset.saturating_add(chunk_len as u64);
    }
    Ok(())
}

impl<I: AtomicStoreIo> KeyringV2StorePort for FileKeyringV2Store<I> {
    fn load_bytes(&self) -> Result<Option<Vec<u8>>, StoreError> {
        let mut io = self.io.borrow_mut();
        if !io.exists(&self.path) {
            return Ok(None);
        }
        match io.read_bounded(&self.path, MAX_KEYRING_FILE_BYTES) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == ErrorKind::InvalidData => Err(StoreError::Corrupt),
            Err(_) => Err(StoreError::IoFailure),
        }
    }

    fn persist_bytes(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        if bytes.len() > MAX_KEYRING_FILE_BYTES {
            return Err(StoreError::IoFailure);
        }
        write_atomic_durable_with_retry(self.io.get_mut(), &self.path, bytes)
            .map_err(|_| StoreError::IoFailure)
    }

    fn zero_and_delete(&mut self) -> Result<(), StoreError> {
        let io = self.io.get_mut();
        if !io.exists(&self.path) {
            return Ok(());
        }
        let total_len = io.len(&self.path).map_err(|_| StoreError::IoFailure)?;
        overwrite_zeros(io, &self.path, total_len)?;
        io.sync_all(&self.path).map_err(|_| StoreError::IoFailure)?;
        io.remove_file(&self.path)
            .map_err(|_| StoreError::IoFailure)?;
        io.sync_parent_dir(&self.path)
            .map_err(|_| StoreError::IoFailure)
    }
}

/// Durable `PinStateStoreV2Port` backed by `pin_state.bin` (never deleted on wipe).
pub struct FilePinStateStoreV2<I: AtomicStoreIo = StdIo> {
    path: PathBuf,
    io: RefCell<I>,
}

impl FilePinStateStoreV2<StdIo> {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self::with_io(dir, StdIo)
    }
}

impl<I: AtomicStoreIo> FilePinStateStoreV2<I> {
    pub fn with_io(dir: impl Into<PathBuf>, io: I) -> Self {
        Self {
            path: dir.into().join(PIN_STATE_FILE_NAME),
            io: RefCell::new(io),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn has_legacy_magic_with_io(io: &mut I, path: &Path) -> Result<bool, StoreError> {
        if !io.exists(path) {
            return Ok(false);
        }
        let prefix = io
            .read_prefix(path, PIN_STATE_V1_MAGIC.len())
            .map_err(|_| StoreError::IoFailure)?;
        Ok(prefix.starts_with(&PIN_STATE_V1_MAGIC))
    }
}

impl<I: AtomicStoreIo> PinStateStoreV2Port for FilePinStateStoreV2<I> {
    fn load_bytes(&self) -> Result<Option<Vec<u8>>, StoreError> {
        let mut io = self.io.borrow_mut();
        if !io.exists(&self.path) {
            return Ok(None);
        }
        if Self::has_legacy_magic_with_io(&mut io, &self.path)? {
            return Ok(Some(PIN_STATE_V1_MAGIC.to_vec()));
        }
        match io.read_bounded(&self.path, MAX_PIN_STATE_BYTES) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == ErrorKind::InvalidData => Err(StoreError::Corrupt),
            Err(_) => Err(StoreError::IoFailure),
        }
    }

    fn persist_bytes(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        if bytes.len() > MAX_PIN_STATE_BYTES {
            return Err(StoreError::IoFailure);
        }
        let io = self.io.get_mut();
        if Self::has_legacy_magic_with_io(io, &self.path)? {
            return Err(StoreError::Corrupt);
        }
        write_atomic_durable_with_retry(io, &self.path, bytes).map_err(|_| StoreError::IoFailure)
    }
}

/// Detects local vault generation from file presence and `pin_state.bin` magic bytes.
pub fn detect_dir_generation<I: AtomicStoreIo>(
    dir: &Path,
    io: &mut I,
) -> Result<KeyringGeneration, StoreError> {
    let has_v1_blob = io.exists(&dir.join(DEK_BLOB_FILE_NAME));
    let has_v2_keyring = io.exists(&dir.join(KEYRING_V2_FILE_NAME));
    let pin_path = dir.join(PIN_STATE_FILE_NAME);
    let prefix = if io.exists(&pin_path) {
        Some(
            io.read_prefix(&pin_path, PIN_STATE_V1_MAGIC.len())
                .map_err(|_| StoreError::IoFailure)?,
        )
    } else {
        None
    };
    let magic = peek_pin_state_magic(prefix.as_deref());
    Ok(detect_generation(has_v1_blob, has_v2_keyring, magic))
}
