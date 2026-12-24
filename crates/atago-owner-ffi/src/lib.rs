//! Owner-only UniFFI boundary crate (`ADR-0183`, `ADR-0179` H3 isolation).
//!
//! Isolates Owner-authority operations (`UnlockOwnerVaultV2` + `OwnerSessionProof`,
//! store genesis/claim, and Owner PIN recovery) outside `atago-ffi` while sharing a single
//! `FfiLiveEngineHandle` / `ClientEngineHandle` instance for 1-APK mobile deployments.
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

pub mod owner_access;
pub mod owner_onboarding;
pub mod owner_recovery;

uniffi::setup_scaffolding!();
