use std::path::PathBuf;
use atago_core::error::DomainError;
use atago_core::ports::DeviceSecretPort;
use zeroize::Zeroizing;

pub struct FileDeviceSecret;
impl FileDeviceSecret {
    pub fn open(_path: PathBuf) -> Result<Self, DomainError> {
        unimplemented!("Tes Merah")
    }
}
impl DeviceSecretPort for FileDeviceSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        unimplemented!("Tes Merah")
    }
}
