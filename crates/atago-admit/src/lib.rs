//! AtaGO worker (SAD 7.2 to 7.4, Step 6). No hidden retries or wall-clock reads are performed
//! outside `retry` and `process_batch`.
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

#[cfg(all(feature = "forbid-test-features", feature = "insecure-test-seal-key"))]
compile_error!("ADR-0124: test-only feature 'insecure-test-seal-key' cannot be combined with 'forbid-test-features' (e.g. via --all-features).");
pub mod admit_input;
pub mod admit_material;
pub mod apply;
pub mod apply_plan;
pub mod aws_kms_seal_signer;
pub mod batch_ports;
pub mod chain_head;
pub mod cli;
pub mod cli_error;
pub mod config_error;
pub mod constants;
pub mod entries_json;
pub mod error;
pub mod file_owner_keys;
pub mod gcp_kms_seal_signer;
pub mod http_response;
pub mod inbox;
pub mod journal_plan;
pub mod lookup_actor;
pub mod lookup_cert;
pub mod lookup_device;
pub mod lookup_event;
pub mod lookup_parent;
pub mod openbao_seal_signer;
pub mod outcome;
pub mod owner_keys;
pub mod pending_alarm;
pub mod pending_reprocess;
pub mod pending_sweep;
pub mod pg_error;
pub mod process;
pub mod process_batch;
pub mod process_event;
pub mod quarantine_release;
pub mod quarantine_ttl;
pub mod reject_log;
pub mod remote_kms_seal_signer;
pub mod retry;
pub mod round_log;
pub mod session;
pub mod signer;
pub mod stale_horizon;
pub mod stuck_alarm;
pub mod tenant_loop;
pub mod test_seal_signer;
pub mod tls_config;
pub mod transit_response;
pub mod unique;
pub mod worker_config;
