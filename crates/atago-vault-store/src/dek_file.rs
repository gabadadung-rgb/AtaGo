//! Durable helpers for `vault_dek.blob` (ADR-0066 F3, provisioning, and wipe).
//!
//! Principle: file contents are written and synced (`sync_all`) before the parent directory
//! entry is synced (`sync_parent_dir`).

use std::io;
use std::path::Path;

use atago_core::constants::VAULT_BLOB_LEN;
use atago_core::error::DomainError;
use atago_core::vault_blob::VaultBlob;

use crate::constants::WIPE_LEN;
use crate::io::StoreIo;

/// True if `vault_dek.blob` exists. F3: a present blob with a missing `pin_state.bin` is
/// `StoredPinState::Unreadable`.
pub(crate) fn dek_blob_present<I: StoreIo>(io: &mut I, path: &Path) -> bool {
    io.exists(path)
}

/// Reads and validates the fixed-length `VaultBlob` from disk without heap slicing.
pub(crate) fn read_blob<I: StoreIo>(io: &mut I, path: &Path) -> Result<VaultBlob, DomainError> {
    let len = io.len(path).map_err(|_| DomainError::InvalidVaultBlob)?;
    if len != VAULT_BLOB_LEN as u64 {
        return Err(DomainError::InvalidVaultBlob);
    }
    let mut buf = [0u8; VAULT_BLOB_LEN];
    io.read_exact_at(path, &mut buf, 0)
        .map_err(|_| DomainError::InvalidVaultBlob)?;
    VaultBlob::from_bytes(&buf)
}

/// Writes a new `VaultBlob` durably. Fails closed if the blob already exists so a live blob is
/// never overwritten. Syncs file contents before syncing the parent directory entry.
pub(crate) fn write_blob_durable<I: StoreIo>(
    io: &mut I,
    path: &Path,
    blob: &VaultBlob,
) -> io::Result<()> {
    if io.exists(path) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "vault DEK blob already exists",
        ));
    }
    io.write_all_at(path, blob.as_bytes(), 0)?;
    io.sync_all(path)?;
    io.sync_parent_dir(path)
}

/// Overwrites the blob with `WIPE_LEN` zero bytes at offset 0. Does not sync; the caller
/// sequences `sync_all`, `remove_file`, and `sync_parent_dir` (see `wipe.rs`).
pub(crate) fn overwrite_with_zeros<I: StoreIo>(io: &mut I, path: &Path) -> io::Result<()> {
    let zeros = [0u8; WIPE_LEN];
    io.write_all_at(path, &zeros, 0)
}

/// Removes the blob. Not idempotent by itself; `wipe.rs` checks existence first.
pub(crate) fn remove_blob<I: StoreIo>(io: &mut I, path: &Path) -> io::Result<()> {
    io.remove_file(path)
}
