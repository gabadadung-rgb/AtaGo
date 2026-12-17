//! AtaGO deterministic golden benchmark harness for `atago-neuro` (`13A-delta`, ADR-0172).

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

/// Minimum deterministic benchmark case count required to close Fase `13A`.
pub const NEURO_EVAL_MIN_BENCHMARK_CASES: usize = 200;
