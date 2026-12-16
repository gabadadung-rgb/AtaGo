//! AtaGO POS M-1 PN-Counter stock reducer, LWW catalog/cost reducer, general reversal verifier,
//! and PostgreSQL projection worker (SAD 3.1, 7.5; ADR-0120, ADR-0121, ADR-0134, ADR-0135).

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

pub mod ar_credit_writer;
pub mod ar_invoice_writer;
pub mod barcode_warning;
pub mod bom_writer;
pub mod checkpoint;
mod checkpoint_header;
mod checkpoint_v3_capture;
mod checkpoint_v3_store;
pub mod checkpoint_v4;
mod checkpoint_v4_capture;
pub mod checkpoint_v4_seal;
mod checkpoint_v4_store;
pub mod checkpoint_v5;
mod checkpoint_v5_capture;
pub mod checkpoint_v5_seal;
mod checkpoint_v5_store;
pub mod checkpoint_v6;
mod checkpoint_v6_append_capture;
mod checkpoint_v6_capture;
pub mod checkpoint_v6_seal;
mod checkpoint_v6_store;
pub mod cli;
pub mod container_writer;
pub mod cost_mac;
mod daily_rollup_writer;
mod digital_payment_writer;
pub mod error;
pub mod gamma1b_backfill;
pub mod lww_projector;
pub mod master_lww;
pub mod master_writer;
pub mod pncounter;
mod ppob_writer;
mod sale_allocation;
mod sale_payment_leg_writer;
mod sale_restore;
mod sale_reversal_v2;
mod sale_stock_writer;
mod sales_return_writer;
pub mod serial_writer;
pub mod shift_treasury_writer;
pub mod stock_writer;
pub mod worker;
