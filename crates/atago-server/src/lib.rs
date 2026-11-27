//! Jalur A sync ingest and post-`REJECT` device chain recovery protocol (SAD 7.1, ADR-0112).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic
)]

pub mod api_error;
pub mod protocol;
pub mod session;
pub mod sync_ingest;
pub mod sync_status;
