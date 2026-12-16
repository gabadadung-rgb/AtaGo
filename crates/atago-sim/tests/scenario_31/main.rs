//! Scenario 31 (Fase 12B-4δ3, `ADR-0170`): deterministic PPOB Non-Custodial simulation.
//!
//! Bridges real `ClientEngineCore` (Zero-HPP SQLCipher + `ReceiptKind::PpobReceipt`),
//! `MockSimPpobBiller` (webhook HMAC, Active Pull under `DRAINING_ONLY`, Production guard),
//! `SimWorld::admit(Production)`, and Owner Report 1 (`compute_income_statement`).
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

mod envelope_codec;
mod harness;
mod harness_types;
mod ledger_checks;
mod ppob_biller_flows;
mod ppob_client_flows;

use atago_core::constants::HASH_LEN;
use atago_core::ids::Hash32;
use atago_sim::error::SimError;

use crate::harness::setup_harness;
use crate::ledger_checks::verify_ppob_ledger_and_income_statement;
use crate::ppob_biller_flows::run_biller_and_settler_flows;
use crate::ppob_client_flows::{run_client_ppob_sales_and_refund, verify_post_flow_client_guards};

const S31_PRIMARY_SEED: u64 = 12_031;
const S31_ALT_SEED: u64 = 12_032;

fn run_s31_digest(seed: u64) -> Result<Hash32, SimError> {
    let mut h = setup_harness(seed)?;
    let client_ids = run_client_ppob_sales_and_refund(&mut h)?;
    let biller = run_biller_and_settler_flows(
        &mut h,
        client_ids.prepaid_sale_id,
        client_ids.prepaid_intent_id,
        client_ids.postpaid_sale_id,
        client_ids.postpaid_intent_id,
        client_ids.failed_intent_id,
    )?;
    let receipt_digest =
        verify_post_flow_client_guards(&mut h, &biller.sample_settled_env, &biller.prepaid_token)?;
    let world_digest = h.world.verify_invariants_and_digest()?;
    let audit = verify_ppob_ledger_and_income_statement(h.world.ledger(), h.location_id)?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ATAGO_S31_PPOB_DIGEST_V1:");
    hasher.update(world_digest.as_bytes());
    hasher.update(&receipt_digest);
    hasher.update(&client_ids.client_events_admitted.to_le_bytes());
    hasher.update(&biller.settled_count.to_le_bytes());
    hasher.update(&[u8::from(biller.replay_detected)]);
    hasher.update(biller.prepaid_token.as_bytes());
    hasher.update(biller.postpaid_sn.as_bytes());
    hasher.update(&audit.total_debit_minor.to_le_bytes());
    hasher.update(&audit.total_credit_minor.to_le_bytes());
    hasher.update(&audit.remaining_deposit_minor.to_le_bytes());
    hasher.update(&audit.net_ppob_revenue_minor.to_le_bytes());
    hasher.update(&audit.ppob_biller_cost_minor.to_le_bytes());
    hasher.update(&audit.gross_profit_minor.to_le_bytes());
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(hasher.finalize().as_bytes());
    Ok(Hash32::from_bytes(out))
}

#[test]
fn scenario_31_ppob_is_bit_identical_for_same_seed_and_varies_across_seeds() -> Result<(), SimError>
{
    let first = run_s31_digest(S31_PRIMARY_SEED)?;
    let second = run_s31_digest(S31_PRIMARY_SEED)?;
    let alt = run_s31_digest(S31_ALT_SEED)?;
    assert_eq!(
        first, second,
        "Scenario 31 must be bit-identical for seed 12031"
    );
    assert_ne!(first, alt, "Scenario 31 digest must vary across seeds");
    Ok(())
}
