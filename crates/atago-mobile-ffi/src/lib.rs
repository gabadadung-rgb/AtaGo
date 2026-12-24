//! Thin 1-APK mobile composition crate (`ADR-0183`).
//!
//! Contains zero domain logic: links `atago-ffi` (Cashier boundary) and `atago-owner-ffi`
//! (Owner boundary) into a single `libatago_mobile_ffi.so` so both UniFFI namespaces share
//! one `ClientEngineHandle`, Tokio runtime, and SQLCipher handle without duplicating static deps.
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

pub use atago_ffi;
pub use atago_owner_ffi;
