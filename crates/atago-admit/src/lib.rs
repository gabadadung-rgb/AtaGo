//! AtaGO worker (SAD 7.2 to 7.4, Step 6). Slice 6B-2 foundation: deterministic constants,
//! ports, PostgreSQL error classification, and explicit database transaction boundaries.
//! No hidden retries or wall-clock reads are performed here.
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

pub mod constants;
pub mod error;
pub mod inbox;
pub mod owner_keys;
pub mod pg_error;
pub mod session;
pub mod signer;
pub mod unique;
