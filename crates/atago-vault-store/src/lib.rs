//! Durable PIN attempt store and vault DEK blob (ADR-0066, Irisan 4A).
//!
//! `pin_state.bin` holds two A/B slots of 4096 bytes: magic, version, sequence, failures, and
//! a BLAKE3 tag over the 18-byte header. `persist` writes the slot that is not the newest and
//! then `sync_all`s; `load` picks the valid slot with the highest `seq`. A slot that is damaged
//! does not erase the count (F2). `vault_dek.blob` present without `pin_state.bin` is
//! `StoredPinState::Unreadable` (F3).
//!
//! `reconcile_wipe` overwrites `vault_dek.blob` with 102 zero bytes, `sync_all`s it, and removes
//! it idempotently. It never touches `pin_state.bin`: a state with `failures >= 5` must stay on
//! disk so the permanent lock survives a restart (F1, wipe).
//!
//! `atago-core` stays I/O-free and key-material-free. `FilePinStateStore` implements
//! `PinAttemptStore`; `VaultGate<S>` and `VaultSession<S>` accept it as-is.
//!
//! Limits (ADR-0066): wear-levelling on flash/SSD means a deleted file does not guarantee the
//! physical bytes are gone; the cryptographic guarantee still rests on erasing the secret in
//! the keystore (`TODO(spec)`). Rollback of an older `pin_state.bin` is not defended against
//! (`TODO(spec)`, ADR-0059 item 1). WSL is the only platform where the `sync_all` ordering is
//! proven (via `RecordingIo`); Windows, Darwin and physical power loss are not proven here.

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

pub mod constants;

pub mod dek_file;
pub mod io;
pub mod slot;
pub mod state_store;
pub mod wipe;
pub use state_store::FilePinStateStore;
pub use wipe::reconcile_wipe;
