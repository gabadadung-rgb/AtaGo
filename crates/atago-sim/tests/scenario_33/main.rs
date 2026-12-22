//! Scenario 33 (`12B-5δ`, `ADR-0174`, `ADR-0175`): deterministic 2-seed end-to-end
//! simulation of a full Sembako Grosir day across `ClientEngineCore`, SQLCipher `vault.db`
//! & `owner_vault.db`, `OwnerMemoryStore` v3, `admit()` `Production`, LAN codec/roster
//! `verify_strict`, Sandbox Training Mode, 90-Second Phone Rescue, and `atago-ffi` mirrors.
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

mod fulfillment_and_lan;
mod harness;
mod harness_vault;
mod onboarding_and_grosir;
mod sandbox_and_rescue;

use atago_core::constants::HASH_LEN;
use atago_core::ids::Hash32;
use atago_sim::error::SimError;

use crate::fulfillment_and_lan::run_fulfillment_and_lan_flows;
use crate::harness::{setup_s33_harness, verify_vault_db_zero_owner_tables};
use crate::onboarding_and_grosir::run_onboarding_and_grosir_flows;
use crate::sandbox_and_rescue::run_sandbox_and_rescue_flows;

const S33_PRIMARY_SEED: u64 = 12_033;
const S33_ALT_SEED: u64 = 12_034;

fn run_s33_digest(seed: u64) -> Result<Hash32, SimError> {
    let mut h = setup_s33_harness(seed)?;
    let og = run_onboarding_and_grosir_flows(&mut h)?;
    let fl = run_fulfillment_and_lan_flows(&mut h)?;
    let sr = run_sandbox_and_rescue_flows(&mut h)?;
    verify_vault_db_zero_owner_tables(&h)?;
    let world_digest = h.world.verify_invariants_and_digest()?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ATAGO_S33_SEMBAKO_GROSIR_DIGEST_V1:");
    hasher.update(world_digest.as_bytes());
    hasher.update(&og.uom_template_count.to_le_bytes());
    hasher.update(&og.cash_payout_preset_count.to_le_bytes());
    hasher.update(&[u8::from(og.quick_sku_merged)]);
    hasher.update(&og.reprice_draft_count.to_le_bytes());
    hasher.update(&og.reprice_emitted_count.to_le_bytes());
    hasher.update(&[u8::from(og.supplier_price_creep_flagged)]);
    hasher.update(&[u8::from(og.supplier_missing_bonus_flagged)]);
    hasher.update(&og.rolling_audit_count.to_le_bytes());
    hasher.update(&[u8::from(og.variance_draft_emitted)]);
    hasher.update(&[u8::from(fl.cashier_release_denied)]);
    hasher.update(&[fl.peer_status_after_release as u8]);
    hasher.update(&[u8::from(fl.forged_release_rejected)]);
    hasher.update(&fl.slip_zone_count.to_le_bytes());
    hasher.update(&[u8::from(fl.reprint_stamp_seen)]);
    hasher.update(&[u8::from(fl.over_collected_triggered)]);
    hasher.update(&[fl.overdue_alert_kind as u8]);
    hasher.update(&[u8::from(fl.ffi_zero_hpp_verified)]);
    hasher.update(&[u8::from(sr.sandbox_watermark_verified)]);
    hasher.update(&sr.sandbox_blocked_effects.to_le_bytes());
    hasher.update(&[u8::from(sr.sandbox_cleanup_clean)]);
    hasher.update(&sr.rescue_restored_items.to_le_bytes());
    hasher.update(&[u8::from(sr.rescue_honest_parked_carts)]);
    hasher.update(&[u8::from(sr.rescue_forged_rejected)]);
    hasher.update(&[u8::from(sr.rescue_rollback_rejected)]);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(hasher.finalize().as_bytes());
    Ok(Hash32::from_bytes(out))
}

#[test]
fn scenario_33_sembako_grosir_is_bit_identical_and_varies_across_seeds() -> Result<(), SimError> {
    let first = run_s33_digest(S33_PRIMARY_SEED)?;
    let second = run_s33_digest(S33_PRIMARY_SEED)?;
    let alt = run_s33_digest(S33_ALT_SEED)?;
    println!("S33 seed={S33_PRIMARY_SEED} run1={:?}", first.as_bytes());
    println!("S33 seed={S33_PRIMARY_SEED} run2={:?}", second.as_bytes());
    println!("S33 seed={S33_ALT_SEED} alt={:?}", alt.as_bytes());
    assert_eq!(
        first, second,
        "Scenario 33 must be bit-identical for seed {S33_PRIMARY_SEED}"
    );
    assert_ne!(
        first, alt,
        "Scenario 33 digest must vary across seeds {S33_PRIMARY_SEED} vs {S33_ALT_SEED}"
    );
    Ok(())
}
