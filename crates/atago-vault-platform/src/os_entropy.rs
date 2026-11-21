use atago_core::error::DomainError;
use atago_core::ports::EntropyPort;

type EntropySource = fn(&mut [u8]) -> Result<(), DomainError>;

#[derive(Debug)]
pub struct OsEntropy {
    source: EntropySource,
}

impl Default for OsEntropy {
    fn default() -> Self {
        Self::new()
    }
}

impl OsEntropy {
    pub fn new() -> Self {
        Self {
            source: |out| getrandom::getrandom(out).map_err(|_| DomainError::EntropyUnavailable),
        }
    }

    #[doc(hidden)]
    pub fn with_source(source: EntropySource) -> Self {
        Self { source }
    }
}

impl EntropyPort for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        (self.source)(out)
    }
}
