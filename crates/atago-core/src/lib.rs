//! atago-core: frozen byte contract of AtaGO (SAD v0.4.0, section 4).
//!
//! Scope: deterministic CBOR payload, device preimage, chain preimage, chain hash (BLAKE3),
//! pure Ed25519 verification and the pure admission checks. The public `admit()` exists only
//! with the `foundation-ed25519` feature (ADR-0031). No SQL, no network, no hidden clock.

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

pub mod actor_record;
pub mod actor_sig_check;
pub mod admit_stages;
pub mod admit_stages_authorize;
pub mod capability_check;
pub mod cbor;
pub mod chain_hash;
pub mod clock_drift_check;
pub mod constants;
pub mod decision;
pub mod device_chain_check;
pub mod device_head;
pub mod device_known_check;
pub mod device_mldsa_sig_check;
pub mod device_record;
pub mod device_sig_check;
pub mod device_status_check;
pub mod envelope;
pub mod error;
pub mod ids;
pub mod journal_check;
pub mod mldsa_signature;
pub mod payload;
pub mod payload_shape;
pub mod preimage;
pub mod reversal_check;
pub mod signature;
pub mod step_up_check;
pub mod type_registry;

// Compiled only in the test profile: check #5 (ML-DSA-65) is not implemented, so the stage
// that can return ADMIT_LEDGER must not exist in a production build (ADR-0031).
#[cfg(feature = "foundation-ed25519")]
pub mod admit_stages_decide;

// The public admit() has the same gate as the decide stage (ADR-0031).
#[cfg(feature = "foundation-ed25519")]
pub mod admit;
