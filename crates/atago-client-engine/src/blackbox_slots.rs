//! K3-gamma blackbox slots (ADR-0165): two fixed files next to the DEK blob, written in turn
//! (`flush_seq % 2`), so a torn or failed write can only damage the older slot. `StoreIo` has no
//! rename, so there is none: each slot is overwritten in place and validated by its AEAD tag.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use atago_vault_store::io::StoreIo;

use crate::blackbox::BlackboxError;
use crate::blackbox_seal::{
    open_blackbox, BlackboxContext, BlackboxKey, OpenedBlackbox, BLACKBOX_SEALED_BYTES,
};

pub const BLACKBOX_SLOT_COUNT: u64 = 2;
const SLOT_A_SUFFIX: &str = ".blackbox-a";
const SLOT_B_SUFFIX: &str = ".blackbox-b";

/// Sibling file of `base`: index 0 gives `.blackbox-a`, any other index gives `.blackbox-b`.
pub fn slot_path(base: &Path, index: u8) -> PathBuf {
    let mut name: OsString = base.file_name().map(OsString::from).unwrap_or_default();
    name.push(if index == 0 {
        SLOT_A_SUFFIX
    } else {
        SLOT_B_SUFFIX
    });
    base.with_file_name(name)
}

fn io_err(error: std::io::Error) -> BlackboxError {
    BlackboxError::Io(error.kind())
}

/// Writes one sealed blackbox into slot `flush_seq % 2`: write, fsync file, fsync directory.
/// The length is checked before any I/O.
pub fn write_slot<I: StoreIo>(
    io: &mut I,
    base: &Path,
    flush_seq: u64,
    sealed: &[u8],
) -> Result<(), BlackboxError> {
    if sealed.len() != BLACKBOX_SEALED_BYTES {
        return Err(BlackboxError::InvalidLength);
    }
    let index = u8::from(!flush_seq.is_multiple_of(BLACKBOX_SLOT_COUNT));
    let path = slot_path(base, index);
    io.write_all_at(&path, sealed, 0).map_err(io_err)?;
    io.sync_all(&path).map_err(io_err)?;
    io.sync_parent_dir(&path).map_err(io_err)
}

/// `Ok(None)` for a missing, wrong-length or unopenable slot; `Err` only for a read failure.
fn read_one<I: StoreIo>(
    io: &mut I,
    path: &Path,
    key: &BlackboxKey,
    ctx: &BlackboxContext,
) -> Result<Option<OpenedBlackbox>, BlackboxError> {
    if !io.exists(path) {
        return Ok(None);
    }
    let len = io.len(path).map_err(io_err)?;
    if len != BLACKBOX_SEALED_BYTES as u64 {
        return Ok(None);
    }
    let mut buf = vec![0u8; BLACKBOX_SEALED_BYTES];
    io.read_exact_at(path, &mut buf, 0).map_err(io_err)?;
    Ok(open_blackbox(key, ctx, &buf).ok())
}

/// Returns the valid slot with the highest `flush_seq`. A slot that cannot be read is skipped;
/// its I/O error is reported only when no slot is valid, so it never hides a good one.
pub fn read_latest_slot<I: StoreIo>(
    io: &mut I,
    base: &Path,
    key: &BlackboxKey,
    ctx: &BlackboxContext,
) -> Result<Option<OpenedBlackbox>, BlackboxError> {
    let mut best: Option<OpenedBlackbox> = None;
    let mut first_error: Option<BlackboxError> = None;
    for index in 0..=1u8 {
        match read_one(io, &slot_path(base, index), key, ctx) {
            Ok(Some(found)) if best.as_ref().is_none_or(|b| found.flush_seq > b.flush_seq) => {
                best = Some(found);
            }
            Ok(_) => {}
            Err(error) => first_error = first_error.or(Some(error)),
        }
    }
    match (best, first_error) {
        (Some(found), _) => Ok(Some(found)),
        (None, Some(error)) => Err(error),
        (None, None) => Ok(None),
    }
}
