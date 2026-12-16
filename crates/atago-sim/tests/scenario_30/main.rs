//! Scenario 30 (Fase 12B-4γ5, `ADR-0170`): deterministic digital payment simulation.
//!
//! Lives under `tests/` so `atago-client-engine` and `atago-server` stay dev-dependencies of
//! `atago-sim` while `cargo test --workspace` still runs it.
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
mod gateway_flows;
mod gateway_webhooks;
mod harness;
mod harness_types;
mod ledger_checks;
mod mock_ecr;
mod sale_bodies;
mod settlement_flows;
mod tender_ecr;
mod tender_flows;
mod tender_session;
mod tender_split;

use atago_core::cbor::CborValue;
use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, KEY_ACTOR_ID, MLDSA65_SIG_LEN};
use atago_core::decision::RejectCode;
use atago_core::digital_payment_common::{
    DIGITAL_PAYMENT_SCHEMA_VERSION, EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
};
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::ppob_common::{
    EVENT_TYPE_PPOB_DEPOSIT_TOPUP, EVENT_TYPE_PPOB_REFUND, EVENT_TYPE_PPOB_SALE,
    EVENT_TYPE_PPOB_SETTLED, PPOB_SCHEMA_VERSION,
};
use atago_core::tender_saga_takeover::{
    EVENT_TYPE_TENDER_SAGA_TAKEOVER, TENDER_SAGA_TAKEOVER_SCHEMA_VERSION,
};
use atago_sim::error::SimError;
use atago_sim::rng::{SimRng, SimSeed};
use atago_sim::types::{build_signed_payload, EnvelopeData, SimOutcome};
use atago_sim::world::SimWorld;

use crate::harness::{setup_harness, BASE_WALL_MICROS};
use crate::settlement_flows::run_settlement_flows;
use crate::tender_flows::run_tender_flows;

const S30_PRIMARY_SEED: u64 = 12_030;
const S30_ALT_SEED: u64 = 12_031;

fn probe_unenrolled_device(
    world: &mut SimWorld,
    rng: &mut SimRng,
    schema: u64,
    event_type: &str,
) -> Result<SimOutcome, SimError> {
    let actor = rng.derive_uuid(b"s30_probe_actor");
    let payload = build_signed_payload(
        schema,
        event_type,
        vec![(KEY_ACTOR_ID, CborValue::Bytes(&actor))],
    )?;
    let index = world.submit_to_inbox(EnvelopeData {
        tenant_id: world.tenant_id(),
        event_id: EventId::from_bytes(rng.derive_uuid(b"s30_probe_event")),
        device_id: DeviceId::from_bytes(rng.derive_uuid(b"s30_probe_device")),
        prev_hash: Hash32::from_bytes([0; HASH_LEN]),
        occurred_at_us: BASE_WALL_MICROS,
        payload,
        sig_ed25519: [0; ED25519_SIG_LEN],
        sig_mldsa65: vec![0; MLDSA65_SIG_LEN],
        sig_actor_ed25519: [0; ED25519_SIG_LEN],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    })?;
    world.process_inbox_item(index)
}

fn run_s30_digest(seed: u64) -> Result<Hash32, SimError> {
    let mut h = setup_harness(seed)?;
    let tender = run_tender_flows(&mut h)?;
    let settlement = run_settlement_flows(&mut h, &tender)?;
    let world_digest = h.world.verify_invariants_and_digest()?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ATAGO_S30_DIGEST_V1:");
    hasher.update(world_digest.as_bytes());
    hasher.update(&tender.client_events_admitted.to_le_bytes());
    hasher.update(&tender.ecr_stats.sale_calls.to_le_bytes());
    hasher.update(&tender.ecr_stats.inquiry_calls.to_le_bytes());
    hasher.update(&tender.ecr_stats.charges_executed.to_le_bytes());
    hasher.update(settlement.qris_dyn_instruction.as_bytes());
    hasher.update(settlement.va_instruction.as_bytes());
    hasher.update(&settlement.online_sales_admitted.to_le_bytes());
    hasher.update(&settlement.settlements_admitted.to_le_bytes());
    hasher.update(&[u8::from(settlement.replay_detected)]);
    hasher.update(&[u8::from(settlement.expired_intent_verified)]);
    hasher.update(&settlement.total_debit_minor.to_le_bytes());
    hasher.update(&settlement.total_credit_minor.to_le_bytes());
    hasher.update(&settlement.total_mdr_fee_minor.to_le_bytes());
    hasher.update(&settlement.orphan_liability_minor.to_le_bytes());
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(hasher.finalize().as_bytes());
    Ok(Hash32::from_bytes(out))
}

#[test]
fn sim_world_registers_12b4_event_types() -> Result<(), SimError> {
    let mut rng = SimRng::new(SimSeed(S30_PRIMARY_SEED));
    let mut world = SimWorld::new(&mut rng, BASE_WALL_MICROS)?;
    for (schema, event_type) in [
        (
            DIGITAL_PAYMENT_SCHEMA_VERSION,
            EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
        ),
        (
            TENDER_SAGA_TAKEOVER_SCHEMA_VERSION,
            EVENT_TYPE_TENDER_SAGA_TAKEOVER,
        ),
        (PPOB_SCHEMA_VERSION, EVENT_TYPE_PPOB_DEPOSIT_TOPUP),
        (PPOB_SCHEMA_VERSION, EVENT_TYPE_PPOB_SALE),
        (PPOB_SCHEMA_VERSION, EVENT_TYPE_PPOB_SETTLED),
        (PPOB_SCHEMA_VERSION, EVENT_TYPE_PPOB_REFUND),
    ] {
        let outcome = probe_unenrolled_device(&mut world, &mut rng, schema, event_type)?;
        assert_eq!(
            outcome,
            SimOutcome::Rejected(RejectCode::UnknownDevice),
            "{event_type}"
        );
    }
    Ok(())
}

#[test]
fn scenario_30_is_bit_identical_for_same_seed_and_varies_across_seeds() -> Result<(), SimError> {
    let first = run_s30_digest(S30_PRIMARY_SEED)?;
    let second = run_s30_digest(S30_PRIMARY_SEED)?;
    let alt = run_s30_digest(S30_ALT_SEED)?;
    assert_eq!(
        first, second,
        "Scenario 30 must be bit-identical for seed 12030"
    );
    assert_ne!(first, alt, "Scenario 30 digest must vary across seeds");
    Ok(())
}
