//! atago-core: frozen byte contract of AtaGO (SAD v0.4.0, section 4).
//!
//! Scope: deterministic CBOR payload, device preimage, chain preimage, chain hash (BLAKE3),
//! pure Ed25519 and ML-DSA-65 verification and the pure admission checks. The public `admit()`
//! takes an `AdmitProfile` (ADR-0036). No SQL, no network, no hidden clock.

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

#[cfg(all(feature = "forbid-test-features", feature = "foundation-ed25519"))]
compile_error!("ADR-0124: test-only feature 'foundation-ed25519' cannot be combined with 'forbid-test-features' (e.g. via --all-features).");
pub mod actor_record;
pub mod actor_sig_check;
pub mod admit_stages;
pub mod admit_stages_authorize;
pub mod ap_settlement;
pub mod ar_allocation;
pub mod ar_ap_adjustment;
pub mod ar_credit_common;
pub mod argon2id;
pub mod capability_check;
pub mod cash_payout;
pub mod catalog_lww;
pub mod catalog_uom_upsert;
pub mod cbor;
pub mod chain_hash;
pub mod checkpoint_12b1a;
pub mod checkpoint_12b1b;
pub mod checkpoint_12b2;
pub mod checkpoint_12b2_flow_rows;
pub mod checkpoint_12b2_rows;
pub mod checkpoint_12b3;
pub mod checkpoint_12b3_append_rows;
pub mod checkpoint_12b3_digest;
pub mod checkpoint_12b3_rows;
pub mod clock_drift_check;
pub mod consignment_stock_in;
pub mod constants;
pub mod container_common;
pub mod container_deposit_refund;
pub mod container_loan_return;
pub mod customer_credit_policy_upsert;
pub mod customer_deposit_in;
pub mod daily_close;
pub mod daily_rollup;
pub mod debt_settlement;
pub mod decision;
pub mod device_chain_check;
pub mod device_head;
pub mod device_known_check;
pub mod device_mldsa_sig_check;
pub mod device_preimage;
pub mod device_record;
pub mod device_sig_check;
pub mod device_status_check;
pub mod digital_payment;
pub mod digital_payment_common;
pub mod digital_payment_journal_match;
pub mod envelope;
pub mod epoch_checkpoint;
pub mod equity_movement;
pub mod error;
pub mod ext_common;
pub mod ext_step_up;
pub mod fulfillment;
pub mod idle_lock;
pub mod ids;
pub mod initial_stock;
pub mod item_bom_upsert;
pub mod journal_check;
pub mod journaled_movement;
pub mod location_upsert;
pub mod mldsa_blob;
pub mod mldsa_signature;
pub mod mmr;
pub mod mmr_proof;
pub mod owner_report_aging;
pub mod owner_report_common;
pub mod owner_report_income;
pub mod owner_report_inventory;
pub mod owner_report_shift_audit;
pub mod owner_report_trial_balance;
pub mod payload;
pub mod payload_shape;
pub mod pii_envelope;
pub mod pin_attempt_store;
pub mod pin_guard;
pub mod ports;
pub mod pos_m1;
pub mod ppob_common;
pub mod ppob_deposit_topup;
pub mod ppob_refund;
pub mod ppob_sale;
pub mod ppob_settled;
pub mod preimage;
pub mod price_book_upsert;
pub mod promo_upsert;
pub mod purchase_return;
pub mod quarantine_release;
pub mod quick_sku_create;
pub mod reversal_check;
pub mod sale_common;
pub mod sale_container;
pub mod sale_journal_match;
pub mod sale_pricing;
pub mod sale_step_up;
pub mod sale_v2;
pub mod sales_return;
pub mod sales_return_journal_match;
pub mod shift_cash_common;
pub mod shift_close;
pub mod shift_open;
pub mod signature;
pub mod signer;
pub mod step_up_check;
pub mod stock_adjustment;
pub mod stock_assembly;
pub mod stock_cost_check;
pub mod stock_in;
pub mod stock_in_bonus;
pub mod stock_journal_match;
pub mod stock_movement_common;
pub mod stock_transfer;
pub mod supplier_container_exchange;
pub mod tender_saga_takeover;
pub mod treasury_expense;
pub mod treasury_transfer;
pub mod type_registry;
pub mod type_registry_12b1a;
pub mod type_registry_12b2;
pub mod type_registry_12b4;
pub mod type_registry_3f;
pub mod type_registry_3h;
pub mod vault_blob;
pub mod vault_gate;
pub mod vault_policy;
pub mod vault_unlock;
pub mod vault_v2;

// Check #5 exists (ADR-0036), so admit() and the decide stage are always compiled. Only the
// `Foundation` profile, which skips #5, stays behind the feature (see `admit_profile`).
pub mod admit;
pub mod admit_profile;
pub mod admit_stages_decide;
pub mod journal_rows;
pub mod seal;
