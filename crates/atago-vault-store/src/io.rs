//! I/O port (ADR-0066 F4). Production uses `StdIo`; tests inject a recording or failing
//! implementation.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::constants::FILE_MODE_UNIX;

/// Every I/O the store performs goes through this trait.
pub trait StoreIo {
    fn read_exact_at(&mut self, path: &Path, buf: &mut [u8], offset: u64) -> io::Result<()>;
    fn write_all_at(&mut self, path: &Path, buf: &[u8], offset: u64) -> io::Result<()>;
    fn sync_all(&mut self, path: &Path) -> io::Result<()>;
    fn sync_parent_dir(&mut self, path: &Path) -> io::Result<()>;
    fn exists(&mut self, path: &Path) -> bool;
    fn remove_file(&mut self, path: &Path) -> io::Result<()>;
    fn len(&mut self, path: &Path) -> io::Result<u64>;
}

/// Real filesystem I/O. Creates files with mode 0600 on Unix.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdIo;

fn open_for_write(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(FILE_MODE_UNIX);
    }
    options.open(path)
}

impl StoreIo for StdIo {
    fn read_exact_at(&mut self, path: &Path, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)
    }

    fn write_all_at(&mut self, path: &Path, buf: &[u8], offset: u64) -> io::Result<()> {
        let mut file = open_for_write(path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(buf)
    }

    fn sync_all(&mut self, path: &Path) -> io::Result<()> {
        OpenOptions::new().write(true).open(path)?.sync_all()
    }

    #[cfg(unix)]
    fn sync_parent_dir(&mut self, path: &Path) -> io::Result<()> {
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory")
        })?;
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        File::open(dir_path)?.sync_all()
    }

    #[cfg(not(unix))]
    fn sync_parent_dir(&mut self, path: &Path) -> io::Result<()> {
        // Non-Unix platforms cannot open directory handles with standard File::open;
        // validate parent presence and return Ok(()).
        if path.parent().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path has no parent directory",
            ));
        }
        Ok(())
    }

    fn exists(&mut self, path: &Path) -> bool {
        path.exists()
    }

    fn remove_file(&mut self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn len(&mut self, path: &Path) -> io::Result<u64> {
        fs::metadata(path).map(|meta| meta.len())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_path(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        dir.push(format!("atago-vault-store-{pid}-{nanos}-{tag}"));
        dir
    }

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn write_then_read_roundtrip() {
        let path = temp_path("roundtrip");
        let _guard = Cleanup(path.clone());
        let mut io = StdIo;
        let payload = [0xABu8; 32];
        io.write_all_at(&path, &payload, 0).expect("write");
        let mut buf = [0u8; 32];
        io.read_exact_at(&path, &mut buf, 0).expect("read");
        assert_eq!(buf, payload);
    }

    #[test]
    fn write_does_not_truncate() {
        let path = temp_path("notruncate");
        let _guard = Cleanup(path.clone());
        let mut io = StdIo;
        io.write_all_at(&path, &[0x11u8; 100], 0).expect("first");
        io.write_all_at(&path, &[0x22u8; 50], 50).expect("second");
        let mut buf = [0u8; 100];
        io.read_exact_at(&path, &mut buf, 0).expect("read");
        assert!(buf[0..50].iter().all(|b| *b == 0x11));
        assert!(buf[50..100].iter().all(|b| *b == 0x22));
        assert_eq!(io.len(&path).expect("len"), 100);
    }

    #[test]
    fn exists_and_remove_are_idempotent() {
        let path = temp_path("exists");
        let _guard = Cleanup(path.clone());
        let mut io = StdIo;
        assert!(!io.exists(&path));
        io.write_all_at(&path, b"x", 0).expect("write");
        assert!(io.exists(&path));
        io.remove_file(&path).expect("remove");
        assert!(!io.exists(&path));
        assert!(io.remove_file(&path).is_err());
    }

    #[test]
    fn sync_all_and_sync_parent_dir_succeed() {
        let path = temp_path("sync");
        let _guard = Cleanup(path.clone());
        let mut io = StdIo;
        io.write_all_at(&path, b"data", 0).expect("write");
        io.sync_all(&path).expect("sync");
        io.sync_parent_dir(&path).expect("sync parent");
        assert!(io.sync_parent_dir(Path::new("/")).is_err());
    }

    #[test]
    fn read_past_end_is_an_error() {
        let path = temp_path("pastend");
        let _guard = Cleanup(path.clone());
        let mut io = StdIo;
        io.write_all_at(&path, b"short", 0).expect("write");
        let mut buf = [0u8; 16];
        let err = io.read_exact_at(&path, &mut buf, 0).expect_err("must fail");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[cfg(unix)]
    #[test]
    fn created_file_has_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("mode");
        let _guard = Cleanup(path.clone());
        let mut io = StdIo;
        io.write_all_at(&path, b"x", 0).expect("write");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, FILE_MODE_UNIX & 0o777);
    }
}
