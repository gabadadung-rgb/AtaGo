//! Deterministic AtaGO end-to-end simulator (`SAD §9` and Step 7, ADR-0115).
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

pub mod client;
pub mod error;
pub mod rng;
pub mod scenarios;
pub mod scenarios_12b2;
pub mod scenarios_3f;
pub mod scenarios_3h;
pub mod scenarios_3i;
pub mod scenarios_v6;
pub mod types;
pub mod world;
