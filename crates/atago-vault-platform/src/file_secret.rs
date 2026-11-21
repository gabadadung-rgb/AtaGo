use std::path::PathBuf;
use atago_core::error::DomainError;
use atago_core::ports::DeviceSecretPort;
use zeroize::Zeroizing;

pub struct FileDeviceSecret {
    path: PathBuf,
}

// Implementasi Debug manual: hanya cetak path, jangan pernah cetak isi rahasia.
impl std::fmt::Debug for FileDeviceSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileDeviceSecret").field("path", &self.path).finish()
    }
}

impl FileDeviceSecret {
    pub fn open(path: PathBuf) -> Result<Self, DomainError> {
        unimplemented!("Tes Merah: FileDeviceSecret::open")
    }
}

impl DeviceSecretPort for FileDeviceSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        unimplemented!("Tes Merah: device_secret")
    }
}
