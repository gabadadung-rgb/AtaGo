//! AtaGO worker (SAD 7.2 to 7.4, Step 6). Slice 6B-1 only: constants, ports and the
//! classification of unique violations. No SQL, no network, no clock.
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
pub mod owner_keys;
pub mod signer;
pub mod unique;
