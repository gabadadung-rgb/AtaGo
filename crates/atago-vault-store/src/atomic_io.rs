//! Additive atomic file I/O port for `vault_v2` stores (`ADR-0176` Rev. 3, D3a + D3b).
//!
//! Keeps V1 `StoreIo` and `VS01`–`VS12` untouched while allowing deterministic spy/fault
//! injection for `create_new`, `sync_all`, `rename`, and `sync_parent_dir`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::constants::FILE_MODE_UNIX;
use crate::io::{StdIo, StoreIo};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_TEMP_ATTEMPTS: usize = 16;

/// Atomic and bounded I/O extensions over `StoreIo` for `vault_v2`.
pub trait AtomicStoreIo: StoreIo {
    fn read_bounded(&mut self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>>;
    fn read_prefix(&mut self, path: &Path, len: usize) -> io::Result<Vec<u8>>;
    fn create_new_write_all(&mut self, path: &Path, bytes: &[u8]) -> io::Result<()>;
    fn rename_file(&mut self, from: &Path, to: &Path) -> io::Result<()>;
}

fn open_create_new_0600(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(FILE_MODE_UNIX);
    }
    options.open(path)
}

impl AtomicStoreIo for StdIo {
    fn read_bounded(&mut self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
        let max_u64 = u64::try_from(max_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "max"))?;
        let file = File::open(path)?;
        if file.metadata()?.len() > max_u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file exceeds maximum allowed size",
            ));
        }
        let limit = max_u64.saturating_add(1);
        let mut buf = Vec::new();
        file.take(limit).read_to_end(&mut buf)?;
        if buf.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file grew beyond maximum allowed size during read",
            ));
        }
        Ok(buf)
    }

    fn read_prefix(&mut self, path: &Path, len: usize) -> io::Result<Vec<u8>> {
        let limit =
            u64::try_from(len).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "len"))?;
        let file = File::open(path)?;
        let mut buf = Vec::with_capacity(len);
        file.take(limit).read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn create_new_write_all(&mut self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut file = open_create_new_0600(path)?;
        let result = file.write_all(bytes);
        drop(file);
        if let Err(err) = result {
            let _ = fs::remove_file(path);
            return Err(err);
        }
        Ok(())
    }

    fn rename_file(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }
}

/// Builds a unique temporary sibling path without `getrandom` or wall-clock calls.
pub fn next_temp_path(target: &Path) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault_v2");
    target.with_file_name(format!(".{base}.tmp.{pid}.{seq}"))
}

fn finalize_atomic_write<I: AtomicStoreIo>(
    io: &mut I,
    target: &Path,
    temp_path: &Path,
) -> io::Result<()> {
    if let Err(err) = io.sync_all(temp_path) {
        let _ = io.remove_file(temp_path);
        return Err(err);
    }
    if let Err(err) = io.rename_file(temp_path, target) {
        let _ = io.remove_file(temp_path);
        return Err(err);
    }
    io.sync_parent_dir(target)
}

/// Atomically replaces `target` via `create_new -> write_all -> sync_all -> rename -> sync_parent_dir`.
///
/// Cleans up `temp_path` best-effort if `sync_all` or `rename_file` fails, leaving `target` intact.
pub fn write_atomic_durable<I: AtomicStoreIo>(
    io: &mut I,
    target: &Path,
    temp_path: &Path,
    bytes: &[u8],
) -> io::Result<()> {
    io.create_new_write_all(temp_path, bytes)?;
    finalize_atomic_write(io, target, temp_path)
}

/// Atomically replaces `target`, retrying with a fresh sibling temp path on `AlreadyExists`.
pub fn write_atomic_durable_with_retry<I: AtomicStoreIo>(
    io: &mut I,
    target: &Path,
    bytes: &[u8],
) -> io::Result<()> {
    let mut last_err = None;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let temp = next_temp_path(target);
        match io.create_new_write_all(&temp, bytes) {
            Ok(()) => return finalize_atomic_write(io, target, &temp),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::AlreadyExists, "temp path collision limit")
    }))
}
