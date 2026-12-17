//! AtaGO role-separated episodic memory and bounded DAG crystallizer (`13A-gamma`, ADR-0172).
//!
//! Enforces two physically separate SQLCipher files (`cashier` vs `owner`) and zero `usize`
//! fields inside `rkyv` archived DAG structs for cross-ARM/x86_64 portability.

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

/// Schema version reserved for the role-separated SQLCipher neuro memory stores (`13A-gamma`).
pub const NEURO_MEMORY_SCHEMA_VERSION: i64 = 1;
