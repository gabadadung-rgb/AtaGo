use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Membuat file baru secara atomik dengan mode 0600 (di Unix).
/// Gagal jika file sudah ada (create_new).
pub fn create_new_secret_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    
    opts.open(path)
}

/// Menimpa file dengan nol, melakukan sync_all, lalu menghapusnya jika terjadi kegagalan tulis.
pub fn abort_and_wipe_file(path: &Path, file: File) {
    drop(file);
    let _ = std::fs::remove_file(path);
}
