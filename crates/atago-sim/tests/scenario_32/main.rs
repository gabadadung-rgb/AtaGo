//! Scenario 32 (Fase 13B-delta, `ADR-0173`): deterministic end-to-end simulation of
//! `:neuro` sandbox isolation, Cashier Zero-HPP `DraftTicket` & Crop-Assist, Owner
//! `BootstrapAndStockIn` + `XChaCha20-Poly1305` Deferred VLM Inbox, 1:1 Cloud VLM wire
//! parity (`MockSimVlm` + fail-closed `Production` guard), downgrade, and `PinWipe`.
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

mod harness;
mod neuro_e2e_flows;
mod sandbox_flows;

use atago_core::constants::HASH_LEN;
use atago_core::ids::Hash32;
use atago_sim::error::SimError;

use crate::harness::setup_s32_harness;
use crate::neuro_e2e_flows::run_cashier_owner_cloud_and_pin_wipe;
use crate::sandbox_flows::run_sandbox_flows;

const S32_PRIMARY_SEED: u64 = 13_032;
const S32_ALT_SEED: u64 = 13_033;

fn run_s32_digest(seed: u64) -> Result<Hash32, SimError> {
    let sb = run_sandbox_flows(seed)?;
    let mut h = setup_s32_harness(seed)?;
    let e2e = run_cashier_owner_cloud_and_pin_wipe(&mut h)?;
    let world_digest = h.world.verify_invariants_and_digest()?;

    // Strictly folds deterministic digests & outputs only (never random AEAD nonce/ciphertext).
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ATAGO_S32_NEURO_DIGEST_V1:");
    hasher.update(world_digest.as_bytes());
    hasher.update(&sb.luma_digest);
    hasher.update(&sb.stt_digest);
    hasher.update(&[u8::from(sb.degraded_after_two_faults)]);
    hasher.update(&sb.recovered_frames.to_le_bytes());
    hasher.update(&e2e.cart_qty_scaled.to_le_bytes());
    hasher.update(&e2e.cart_grand_total_minor.to_le_bytes());
    hasher.update(&e2e.bootstrap_grand_total_minor.to_le_bytes());
    hasher.update(&e2e.vlm_request_blake3);
    hasher.update(&e2e.vlm_preview_digest);
    hasher.update(&e2e.vlm_redaction_count.to_le_bytes());
    hasher.update(&e2e.vlm_output_tokens.to_le_bytes());
    hasher.update(e2e.extracted_item_text.as_bytes());
    hasher.update(&[u8::from(e2e.pin_wipe_purged_both_dbs)]);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(hasher.finalize().as_bytes());
    Ok(Hash32::from_bytes(out))
}

#[test]
fn scenario_32_neuro_is_bit_identical_for_same_seed_and_varies_across_seeds() -> Result<(), SimError>
{
    let first = run_s32_digest(S32_PRIMARY_SEED)?;
    let second = run_s32_digest(S32_PRIMARY_SEED)?;
    let alt = run_s32_digest(S32_ALT_SEED)?;
    assert_eq!(
        first, second,
        "Scenario 32 must be bit-identical for seed 13032"
    );
    assert_ne!(first, alt, "Scenario 32 digest must vary across seeds");
    Ok(())
}
