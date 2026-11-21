use std::path::PathBuf;
use atago_core::error::DomainError;
use atago_core::ports::EntropyPort;

pub fn provision_secret(_path: PathBuf, _entropy: &mut impl EntropyPort) -> Result<(), DomainError> {
    unimplemented!("Tes Merah")
}
