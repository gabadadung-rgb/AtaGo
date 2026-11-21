use atago_core::error::DomainError;
use atago_core::ports::EntropyPort;

#[derive(Debug)]
pub struct OsEntropy;

impl OsEntropy {
    pub fn new() -> Self { Self }
}

impl EntropyPort for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        getrandom::getrandom(out).map_err(|_| DomainError::EntropyUnavailable)
    }
}
