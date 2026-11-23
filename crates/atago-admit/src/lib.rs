//! AtaGO worker (SAD 7.2 to 7.4, Step 6). Slice 6B-2 foundation: deterministic constants,
//! ports, PostgreSQL error classification, and explicit database transaction boundaries.
//! Slice 6C-1: apply one admitted event and retry only chain forks (SAD 7.3).
//! Slice 6D: readers for `admit()` (6D-1), input assembly and decision mapping (6D-2).
//! No hidden retries or wall-clock reads are performed outside `retry` and `process`.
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

pub mod admit_input;
pub mod admit_material;
pub mod apply;
pub mod apply_plan;
pub mod chain_head;
pub mod constants;
pub mod entries_json;
pub mod error;
pub mod inbox;
pub mod lookup_actor;
pub mod lookup_cert;
pub mod lookup_device;
pub mod lookup_parent;
pub mod outcome;
pub mod owner_keys;
pub mod pg_error;
pub mod process;
pub mod retry;
pub mod session;
pub mod signer;
pub mod unique;
