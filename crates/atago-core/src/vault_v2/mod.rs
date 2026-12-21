//! `vault_v2`: pure multi-actor keyring, monotonic PIN backoff, and policy contracts
//! (`ADR-0176` Rev. 3, D3a + D3b).
//!
//! No OS/filesystem I/O, no hidden clock, no entropy calls, no floating-point arithmetic.

pub mod aad;
pub mod bundle;
pub mod clock;
pub mod consts;
pub mod error;
pub mod generation;
pub mod kek;
pub mod keyring_codec;
pub mod keyring_ops;
mod keyring_ops_helpers;
pub mod pin_gate;
pub mod pin_machine;
pub mod pin_policy;
pub mod pin_state_codec;
pub mod ports;
pub mod recovery_code;
pub mod recovery_mode;
pub mod recovery_ops;
pub mod types;
pub mod vault_recovery;
pub mod wipe_state;
