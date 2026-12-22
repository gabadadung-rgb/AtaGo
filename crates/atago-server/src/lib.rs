//! Jalur A HTTP/TLS + `zstd` sync ingest and post-`REJECT` device chain recovery protocol
//! (SAD 2, 3, 7.1; ADR-0112, ADR-0113).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

pub mod api_error;
pub mod cli;
pub mod cli_roster;
pub mod digital_payment_db;
mod digital_payment_db_reconcile;
mod digital_payment_http;
pub mod digital_payment_settler;
pub mod digital_payment_wire;
pub mod enrollment_db;
pub mod enrollment_http;
pub mod genesis_constants;
pub mod genesis_crypto;
pub mod genesis_db;
pub mod genesis_error;
pub mod genesis_gate;
pub mod genesis_http;
pub mod genesis_wire;
pub mod heavy_brain_db;
pub mod heavy_brain_error;
mod heavy_brain_http;
pub mod heavy_brain_mock;
pub mod heavy_brain_port;
pub mod heavy_brain_types;
pub mod heavy_brain_wire;
mod heavy_brain_wire_codec;
pub mod http_transport;
mod lane_b_http;
pub mod lane_b_ops;
pub mod lane_b_protocol;
pub mod lane_b_session;
pub mod lane_b_vt_events;
pub mod lane_b_vt_policy;
pub mod lane_b_wire;
pub mod owner_keys;
pub mod owner_report_aging_loader;
pub mod owner_report_clearing;
pub mod owner_report_http;
pub mod owner_report_income_loader;
pub mod owner_report_inventory_loader;
pub mod owner_report_session;
pub mod owner_report_shift_audit_loader;
pub mod owner_report_trial_balance_loader;
pub mod owner_report_wire;
pub mod owner_report_wire_extra;
pub mod payment_gateway_error;
pub mod payment_gateway_mock;
pub mod payment_gateway_port;
pub mod payment_gateway_types;
pub mod pii_http;
pub mod pii_store_db;
pub mod pii_tombstone_signer;
pub mod pii_wire;
pub mod ppob_biller_error;
pub mod ppob_biller_mock;
mod ppob_biller_mock_webhook;
pub mod ppob_biller_port;
pub mod ppob_biller_types;
pub mod ppob_db;
mod ppob_db_reconcile;
mod ppob_http;
mod ppob_http_exec;
pub mod ppob_settler;
pub mod ppob_wire;
mod ppob_wire_codec;
pub mod protocol;
pub mod roster_signer;
pub mod session;
pub mod store_roster;
pub mod sync_ingest;
pub mod sync_status;
pub mod tls_server;
pub mod vt_signer;
pub mod webauthn;
pub mod wire_cbor;
pub mod zstd_codec;
