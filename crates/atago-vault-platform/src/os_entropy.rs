use atago_core::error::DomainError;
use atago_core::ports::EntropyPort;

pub struct OsEntropy;
impl OsEntropy {
    pub fn new() -> Self { Self }
}
impl EntropyPort for OsEntropy {
    fn fill(&mut self, _out: &mut [u8]) -> Result<(), DomainError> {
        unimplemented!("Tes Merah")
    }
}
