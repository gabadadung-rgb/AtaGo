//! Small helpers for `vault_dek.blob` (ADR-0066 F3, wipe).
//!
//! `reconcile_wipe` is the only caller that overwrites or removes the blob. `state_store` only
//! asks whether it exists (F3). Keeping these three operations here, next to `StoreIo`, lets
//! `wipe.rs` read the sequence as three plain function calls.

use std::io;
use std::path::Path;

use crate::constants::WIPE_LEN;
use crate::io::StoreIo;

/// True if `vault_dek.blob` exists. F3: a present blob with a missing `pin_state.bin` is
/// `StoredPinState::Unreadable`.
pub(crate) fn dek_blob_present<I: StoreIo>(io: &mut I, path: &Path) -> bool {
    io.exists(path)
}

/// Overwrites the blob with `WIPE_LEN` zero bytes at offset 0. Does not sync; the caller
/// sequences `sync_all` and `remove_file` (see `wipe.rs`).
pub(crate) fn overwrite_with_zeros<I: StoreIo>(io: &mut I, path: &Path) -> io::Result<()> {
    let zeros = [0u8; WIPE_LEN];
    io.write_all_at(path, &zeros, 0)
}

/// Removes the blob. Not idempotent by itself; `wipe.rs` checks existence first.
pub(crate) fn remove_blob<I: StoreIo>(io: &mut I, path: &Path) -> io::Result<()> {
    io.remove_file(path)
}
