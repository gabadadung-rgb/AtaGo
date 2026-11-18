//! atago-core: frozen byte contract of AtaGO (SAD v0.4.0, section 4).
//!
//! Step 1 scope: deterministic CBOR payload, device preimage, chain preimage,
//! chain hash (BLAKE3) and pure Ed25519 verification. No SQL, no network, no clock.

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
pub mod device_record;
pub mod device_sig_check;
pub mod device_status_check;
pub mod envelope;
pub mod error;
pub mod ids;
pub mod journal_check;
pub mod payload;
pub mod payload_shape;
pub mod preimage;
pub mod reversal_check;
pub mod signature;
pub mod step_up_check;
pub mod type_registry;
