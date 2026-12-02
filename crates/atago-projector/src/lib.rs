//! AtaGO POS M-1 PN-Counter stock reducer and PostgreSQL projection worker
//! (SAD 3.1, 7.5; ADR-0120, ADR-0121).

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

pub mod checkpoint;
pub mod cli;
pub mod error;
pub mod pncounter;
pub mod worker;
