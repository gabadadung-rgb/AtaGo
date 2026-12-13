//! `atago-auditor`: independent read-only ledger verifier and WORM S3 anchor
//! (SAD v0.4.7 sections 7.5, 8.3; ADR-0130).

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

mod checkpoint_v6_db;
pub mod checkpoint_v6_verify;
pub mod cli;
pub mod db;
pub mod error;
pub mod reject_log_archive;
pub mod session;
pub mod tls_config;
pub mod verifier;
pub mod webauthn_verify;
pub mod worm_s3;
