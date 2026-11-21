use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;

use atago_core::constants::KDF_SECRET_LEN;
use atago_core::error::DomainError;
use atago_core::ports::DeviceSecretPort;
use zeroize::Zeroizing;

pub struct FileDeviceSecret {
    path: PathBuf,
}

impl std::fmt::Debug for FileDeviceSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileDeviceSecret")
            .field("path", &self.path)
            .finish()
    }
}

impl FileDeviceSecret {
    /// Membuka rahasia perangkat. Tidak pernah membuat file baru.
    pub fn open(path: PathBuf) -> Result<Self, DomainError> {
        // 1. Cek keberadaan dan panjang file
        let meta = fs::metadata(&path).map_err(|_| DomainError::DeviceSecretUnavailable)?;
        if !meta.is_file() || meta.len() != KDF_SECRET_LEN as u64 {
            return Err(DomainError::DeviceSecretUnavailable);
        }

        // 2. Cek mode file (hanya Unix)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(DomainError::DeviceSecretUnavailable);
            }
        }

        Ok(Self { path })
    }
}

impl DeviceSecretPort for FileDeviceSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        let mut file = File::open(&self.path).map_err(|_| DomainError::DeviceSecretUnavailable)?;
        let mut buf = Zeroizing::new([0u8; KDF_SECRET_LEN]);
        file.read_exact(buf.as_mut())
            .map_err(|_| DomainError::DeviceSecretUnavailable)?;
        Ok(buf)
    }
}
