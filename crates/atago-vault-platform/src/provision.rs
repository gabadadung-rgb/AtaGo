use std::io::Write;
use std::path::{Path, PathBuf};

use atago_core::constants::KDF_SECRET_LEN;
use atago_core::error::DomainError;
use atago_core::ports::EntropyPort;
use zeroize::Zeroizing;

use crate::secret_io;

fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let dir_path = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    #[cfg(unix)]
    {
        std::fs::File::open(dir_path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir_path;
        Ok(())
    }
}

/// Membuat file rahasia baru secara atomik. Menolak jika file sudah ada.
pub fn provision_secret(path: PathBuf, entropy: &mut impl EntropyPort) -> Result<(), DomainError> {
    // 1. Buat file secara atomik
    let mut file = secret_io::create_new_secret_file(&path)
        .map_err(|_| DomainError::DeviceSecretUnavailable)?;

    // 2. Dapatkan entropi
    let mut secret = Zeroizing::new([0u8; KDF_SECRET_LEN]);
    if let Err(e) = entropy.fill(secret.as_mut()) {
        secret_io::abort_and_wipe_file(&path, file);
        return Err(e);
    }

    // 3. Tulis dan sinkronkan
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(secret.as_ref())?;
        file.sync_all()?;
        sync_parent_dir(&path)?;
        Ok(())
    })();

    if write_res.is_err() {
        secret_io::abort_and_wipe_file(&path, file);
        return Err(DomainError::DeviceSecretUnavailable);
    }

    Ok(())
}
