//! Platform adapters (ADR-0068).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

pub mod file_secret;
pub mod os_entropy;
pub mod provision;
pub mod secret_io;

pub use file_secret::FileDeviceSecret;
pub use os_entropy::OsEntropy;
pub use provision::provision_secret;
