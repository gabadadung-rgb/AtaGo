//! `reconcile_wipe`: durable wipe of `vault_dek.blob` (ADR-0066).
//!
//! Sequence: overwrite with `WIPE_LEN` zero bytes, `sync_all`, `remove_file`, `sync_parent_dir`.
//! File contents are synced before the parent directory entry is updated. The function takes no
//! `pin_state_path`: a `pin_state.bin` with `failures >= 5` must survive so the permanent lock
//! outlives a restart. Omitting the path makes that invariant a matter of types, not convention.
//!
//! Wiping is idempotent: a missing blob is `Ok(())`. Wear-levelling on flash/SSD means the
//! physical bytes may still exist; the cryptographic guarantee rests on erasing the secret in
//! the keystore (`TODO(spec)`, ADR-0066).

use std::path::Path;

use atago_core::error::DomainError;

use crate::dek_file;
use crate::io::StoreIo;

/// Overwrites, syncs, removes, and syncs the parent directory of `dek_blob_path`. Fails closed
/// with `VaultWipeFailed` on any I/O error so the caller never mistakes a partial wipe for a
/// full one.
pub fn reconcile_wipe<I: StoreIo>(io: &mut I, dek_blob_path: &Path) -> Result<(), DomainError> {
    if !dek_file::dek_blob_present(io, dek_blob_path) {
        return Ok(());
    }
    dek_file::overwrite_with_zeros(io, dek_blob_path).map_err(|_| DomainError::VaultWipeFailed)?;
    io.sync_all(dek_blob_path)
        .map_err(|_| DomainError::VaultWipeFailed)?;
    dek_file::remove_blob(io, dek_blob_path).map_err(|_| DomainError::VaultWipeFailed)?;
    io.sync_parent_dir(dek_blob_path)
        .map_err(|_| DomainError::VaultWipeFailed)?;
    Ok(())
}
