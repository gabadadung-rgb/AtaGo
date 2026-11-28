//! Simulator error types. No silent swallowing of domain or worker failures.

use core::fmt;

use atago_admit::error::WorkerError;
use atago_core::decision::RejectCode;
use atago_core::error::DomainError;

#[derive(Debug)]
pub enum SimError {
    Domain(DomainError),
    Worker(WorkerError),
    Reject(RejectCode),
    InvalidSeal,
    InvalidArg(String),
    Invariant(String),
    Io(std::io::Error),
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(err) => write!(f, "domain error: {err:?}"),
            Self::Worker(err) => write!(f, "worker error: {err:?}"),
            Self::Reject(code) => write!(f, "rejected: {}", code.name()),
            Self::InvalidSeal => write!(f, "invalid process seal signature"),
            Self::InvalidArg(msg) => write!(f, "invalid argument: {msg}"),
            Self::Invariant(msg) => write!(f, "invariant violation: {msg}"),
            Self::Io(err) => write!(f, "io error: {err}"),
        }
    }
}

impl std::error::Error for SimError {}

impl From<DomainError> for SimError {
    fn from(value: DomainError) -> Self {
        Self::Domain(value)
    }
}

impl From<WorkerError> for SimError {
    fn from(value: WorkerError) -> Self {
        Self::Worker(value)
    }
}

impl From<std::io::Error> for SimError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
