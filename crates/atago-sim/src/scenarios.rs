//! All 17 SAD section 9 scenarios + ADR-0111/0112/0114 + multi-device deterministic schedule.

use std::collections::VecDeque;

use atago_admit::apply::QuarantineReason;
use atago_admit::constants::MAX_CHAIN_RETRIES;
use atago_admit::unique::{classify_unique_violation, retry_allowed, UniqueViolationKind};
use atago_core::actor_record::ActorStatus;
use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, encode_catalog_price_update_payload, CatalogItemUpsertSpec,
    CatalogPriceUpdateSpec, EVENT_TYPE_CATALOG_ITEM_UPSERT, EVENT_TYPE_CATALOG_PRICE_UPDATE,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::{CertValidityWindow, OfflinePolicy};
use atago_core::constants::{
    APPROVE_ACTION, DISMISS_QUARANTINE_ACTION, GENESIS_DEVICE_HEAD, IDLE_LOCK_TIMEOUT_SECS,
    KEY_ACTOR_ID, MAX_CLOCK_DRIFT_MICROS, MICROS_PER_SEC, QUARANTINE_TTL_MICROS,
    RELEASE_QUARANTINE_ACTION, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_record::DeviceStatus;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, EventId, Hash32, ItemId};
use atago_core::quarantine_release::{QuarantineDismissCommand, QuarantineReleaseCommand};
use atago_core::signer::SoftwareEd25519ActorSigner;
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use atago_vault_sql::recovery::{
    DeviceHorizon, OutboxStatus, ResignInput, SyncEventStatus, SyncStatusEntry, SyncStatusReply,
};
use ed25519_dalek::SigningKey as EdSigningKey;

use crate::client::SimClient;
use crate::error::SimError;
use crate::rng::{SimRng, SimSeed};
use crate::types::{
    build_actor_only_body, build_expense_body, build_general_reversal_body, build_journal_pair,
    build_sale_body, build_void_body, extract_body_bytes, sign_quarantine_dismiss,
    sign_quarantine_release, EnvelopeData, SimOutcome, SimRole, EVENT_TYPE_EXPENSE,
    EVENT_TYPE_EXPENSE_REVERSAL, EVENT_TYPE_NO_JOURNAL_NOTE, EVENT_TYPE_PRICE_UPDATE,
    EVENT_TYPE_SALE, EVENT_TYPE_VOID,
};
use crate::world::SimWorld;

pub(crate) const BASE_WALL_MICROS: i64 = 1_700_000_000_000_000;
pub(crate) const HOUR_US: i64 = 3_600 * (MICROS_PER_SEC as i64);
const MINUTE_US: i64 = 60 * (MICROS_PER_SEC as i64);
const DAY_US: i64 = 24 * HOUR_US;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimSummary {
    pub seed: u64,
    pub ledger_events: usize,
    pub chain_fork_retries: u64,
    pub digest: Hash32,
}

pub(crate) struct SetupEnv {
    pub(crate) rng: SimRng,
    pub(crate) world: SimWorld,
    pub(crate) client: SimClient,
    pub(crate) approver_signer: SoftwareEd25519ActorSigner,
    owner_actor_id: ActorId,
    pub(crate) cert_window: CertValidityWindow,
    pub(crate) mono: MonotonicMicros,
}

pub(crate) fn setup_standard_env(seed: u64, tag: &str) -> Result<SetupEnv, SimError> {
    let mut rng = SimRng::new(SimSeed(seed));
    let mut world = SimWorld::new(&mut rng, BASE_WALL_MICROS)?;
    let mono = MonotonicMicros(MICROS_PER_SEC);
    let client = SimClient::provision(&mut rng, world.tenant_id(), tag, mono)?;
    world.enroll_device(
        client.device_id(),
        client.device_ed25519_pub(),
        client.device_mldsa65_pub(),
    );

    let cert_window = CertValidityWindow::new(0, BASE_WALL_MICROS + 365 * DAY_US)?;
    world.enroll_actor_with_cert(
        client.actor_id(),
        client.actor_ed25519_pub(),
        &[
            EVENT_TYPE_SALE,
            EVENT_TYPE_VOID,
            EVENT_TYPE_NO_JOURNAL_NOTE,
            EVENT_TYPE_CATALOG_ITEM_UPSERT,
            EVENT_TYPE_EXPENSE,
            EVENT_TYPE_EXPENSE_REVERSAL,
        ],
        cert_window,
    )?;

    let approver_id = ActorId::from_bytes(rng.derive_uuid(b"approver_id"));
    let approver_seed = rng.derive_ed25519_seed(b"approver_key");
    let approver_signer = SoftwareEd25519ActorSigner::new(approver_id, approver_seed);
    world.enroll_actor_with_cert(
        approver_id,
        approver_signer.public_key_bytes(),
        &[APPROVE_ACTION],
        cert_window,
    )?;

    let owner_actor_id = ActorId::from_bytes(rng.derive_uuid(b"owner_actor_id"));
    world.enroll_actor_with_cert(
        owner_actor_id,
        world.owner_pub(),
        &[
            EVENT_TYPE_SALE,
            EVENT_TYPE_VOID,
            EVENT_TYPE_PRICE_UPDATE,
            EVENT_TYPE_CATALOG_ITEM_UPSERT,
            EVENT_TYPE_CATALOG_PRICE_UPDATE,
            RELEASE_QUARANTINE_ACTION,
            DISMISS_QUARANTINE_ACTION,
        ],
        cert_window,
    )?;

    Ok(SetupEnv {
        rng,
        world,
        client,
        approver_signer,
        owner_actor_id,
        cert_window,
        mono,
    })
}

pub(crate) fn next_event_id(rng: &mut SimRng) -> EventId {
    EventId::from_bytes(rng.derive_uuid(b"ev"))
}

pub(crate) fn next_entry_pair(rng: &mut SimRng) -> ([u8; UUID_LEN], [u8; UUID_LEN]) {
    (rng.derive_uuid(b"e1"), rng.derive_uuid(b"e2"))
}

pub(crate) struct RecordSpec<'a> {
    pub(crate) event_id: EventId,
    pub(crate) event_type: &'a str,
    pub(crate) body_cbor: &'a [u8],
    pub(crate) occurred_at_micros: i64,
    pub(crate) cert_validity: CertValidityWindow,
    pub(crate) step_up: Option<StepUpApproval<'a>>,
}

pub(crate) fn record_client(
    client: &mut SimClient,
    spec: RecordSpec<'_>,
    now: MonotonicMicros,
) -> Result<EnvelopeData, SimError> {
    let input = SignedRecordInput {
        event_id: spec.event_id,
        schema: 1,
        event_type: spec.event_type,
        body_cbor: spec.body_cbor,
        occurred_at_micros: spec.occurred_at_micros,
        cert_validity: spec.cert_validity,
        step_up: spec.step_up,
    };
    let (_, env) = client.record_event(&input, now)?;
    Ok(env)
}

fn record_and_submit_sale(
    env: &mut SetupEnv,
    occurred_at: i64,
    amount: u64,
    role_claim: Option<&str>,
) -> Result<(EventId, SimOutcome), SimError> {
    let ev_id = next_event_id(&mut env.rng);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let body = build_sale_body(&env.client.actor_id(), &e1, &e2, amount, amount, role_claim)?;
    let packet = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_id,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body,
            occurred_at_micros: occurred_at,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let idx = env.world.submit_to_inbox(packet)?;
    let out = env.world.process_inbox_item(idx)?;
    Ok((ev_id, out))
}

/// Flips 1 bit inside the CBOR uint value following `"total_minor"` so CBOR remains valid
/// deterministic CBOR of known type `"sale"`, hitting check #4 `BadDeviceSig`.
fn flip_one_bit_in_total_minor(payload: &mut [u8]) -> Result<(), SimError> {
    let needle = b"total_minor";
    let pos = payload
        .windows(needle.len())
        .position(|w| w == needle)
        .ok_or_else(|| SimError::Invariant("total_minor key not found in payload".into()))?;
    // `total_minor` for 25_000 is encoded as 0x19 <hi> <lo>; flipping lo keeps uint valid & deterministic.
    let target_idx = pos + needle.len() + 2;
    let byte = payload
        .get_mut(target_idx)
        .ok_or_else(|| SimError::Invariant("total_minor value byte out of range".into()))?;
    *byte ^= 0x01;
    Ok(())
}

/// SAD §9 #1: valid signed envelope + capable actor + balanced journal -> ADMIT_LEDGER.
pub fn scenario_01_valid_admit() -> Result<(), SimError> {
    let mut env = setup_standard_env(101, "s01")?;
    let (_, out) = record_and_submit_sale(&mut env, BASE_WALL_MICROS, 25_000, None)?;
    if out != SimOutcome::Admitted || env.world.ledger().len() != 1 {
        return Err(SimError::Invariant(
            "s01 expected single Admitted event".into(),
        ));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}

/// SAD §9 #2: 1-bit payload value tamper -> BAD_DEVICE_SIG (or BAD_ACTOR_SIG), head untouched.
pub fn scenario_02_tampered_payload() -> Result<(), SimError> {
    let mut env = setup_standard_env(102, "s02")?;
    let ev_id = next_event_id(&mut env.rng);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let body = build_sale_body(&env.client.actor_id(), &e1, &e2, 25_000, 25_000, None)?;
    let mut packet = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_id,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    flip_one_bit_in_total_minor(&mut packet.payload)?;
    let idx = env.world.submit_to_inbox(packet)?;
    let out = env.world.process_inbox_item(idx)?;
    if !matches!(
        out,
        SimOutcome::Rejected(RejectCode::BadDeviceSig | RejectCode::BadActorSig)
    ) {
        return Err(SimError::Invariant(format!(
            "s02 unexpected outcome: {out:?}"
        )));
    }
    if env.world.device_head(&env.client.device_id())
        != Some(Hash32::from_bytes(GENESIS_DEVICE_HEAD))
    {
        return Err(SimError::Invariant(
            "s02 moved device head on REJECT".into(),
        ));
    }
    Ok(())
}

/// SAD §9 #3: payload claims role=Owner, cert only permits cashier actions -> FORBIDDEN_CAPABILITY.
pub fn scenario_03_forbidden_capability_owner_claim() -> Result<(), SimError> {
    let mut env = setup_standard_env(103, "s03")?;
    let ev_id = next_event_id(&mut env.rng);
    let body_cbor = encode(&CborValue::Map(vec![
        (
            KEY_ACTOR_ID,
            CborValue::Bytes(env.client.actor_id().as_bytes()),
        ),
        ("role", CborValue::Text("Owner")),
    ]))?;
    let packet = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_id,
            event_type: EVENT_TYPE_PRICE_UPDATE,
            body_cbor: &body_cbor,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let idx = env.world.submit_to_inbox(packet)?;
    let out = env.world.process_inbox_item(idx)?;
    if out != SimOutcome::Rejected(RejectCode::ForbiddenCapability) {
        return Err(SimError::Invariant(format!(
            "s03 expected ForbiddenCapability, got {out:?}"
        )));
    }
    Ok(())
}

/// SAD §9 #4: risky step-up void without approver -> STEP_UP_REQUIRED; with approver -> Admitted.
pub fn scenario_04_step_up_void_requires_approver() -> Result<(), SimError> {
    let mut env = setup_standard_env(104, "s04")?;
    let (sale_id, out1) = record_and_submit_sale(&mut env, BASE_WALL_MICROS, 30_000, None)?;
    if out1 != SimOutcome::Admitted {
        return Err(SimError::Invariant("s04 parent sale failed".into()));
    }
    let void1 = next_event_id(&mut env.rng);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let body1 = build_void_body(&env.client.actor_id(), &sale_id, &e1, &e2, 30_000)?;
    let pkt_no_approver = record_client(
        &mut env.client,
        RecordSpec {
            event_id: void1,
            event_type: EVENT_TYPE_VOID,
            body_cbor: &body1,
            occurred_at_micros: BASE_WALL_MICROS + 1000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let idx_bad = env.world.submit_to_inbox(pkt_no_approver)?;
    if env.world.process_inbox_item(idx_bad)? != SimOutcome::Rejected(RejectCode::StepUpRequired) {
        return Err(SimError::Invariant("s04 expected StepUpRequired".into()));
    }

    let mut c2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s04b", env.mono)?;
    env.world.enroll_device(
        c2.device_id(),
        c2.device_ed25519_pub(),
        c2.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c2.actor_id(),
        c2.actor_ed25519_pub(),
        &[EVENT_TYPE_VOID],
        env.cert_window,
    )?;
    let void2 = next_event_id(&mut env.rng);
    let (e3, e4) = next_entry_pair(&mut env.rng);
    let body2 = build_void_body(&c2.actor_id(), &sale_id, &e3, &e4, 30_000)?;
    let pkt_approved = record_client(
        &mut c2,
        RecordSpec {
            event_id: void2,
            event_type: EVENT_TYPE_VOID,
            body_cbor: &body2,
            occurred_at_micros: BASE_WALL_MICROS + 2000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idx_ok = env.world.submit_to_inbox(pkt_approved)?;
    if env.world.process_inbox_item(idx_ok)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s04 approved void must succeed".into()));
    }
    Ok(())
}

/// SAD §9 #5: future drift 15m + 1us -> CLOCK_DRIFT.
pub fn scenario_05_clock_drift_boundary() -> Result<(), SimError> {
    let mut env = setup_standard_env(105, "s05")?;
    let boundary_plus_one =
        BASE_WALL_MICROS + i64::try_from(MAX_CLOCK_DRIFT_MICROS).unwrap_or(0) + 1;
    let (_, out) = record_and_submit_sale(&mut env, boundary_plus_one, 15_000, None)?;
    if out != SimOutcome::Rejected(RejectCode::ClockDrift) {
        return Err(SimError::Invariant(format!(
            "s05 expected ClockDrift, got {out:?}"
        )));
    }
    Ok(())
}

/// SAD §9 #6: unbalanced debit/credit and zero amount -> UNBALANCED.
pub fn scenario_06_unbalanced_and_zero_amount() -> Result<(), SimError> {
    let mut env = setup_standard_env(106, "s06")?;
    let ev1 = next_event_id(&mut env.rng);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let bad_sum = build_sale_body(&env.client.actor_id(), &e1, &e2, 25_000, 24_000, None)?;
    let pkt1 = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev1,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &bad_sum,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let idx1 = env.world.submit_to_inbox(pkt1)?;
    if env.world.process_inbox_item(idx1)? != SimOutcome::Rejected(RejectCode::Unbalanced) {
        return Err(SimError::Invariant(
            "s06 expected Unbalanced on unequal sums".into(),
        ));
    }

    let mut c2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s06b", env.mono)?;
    env.world.enroll_device(
        c2.device_id(),
        c2.device_ed25519_pub(),
        c2.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c2.actor_id(),
        c2.actor_ed25519_pub(),
        &[EVENT_TYPE_SALE],
        env.cert_window,
    )?;
    let ev2 = next_event_id(&mut env.rng);
    let (e3, e4) = next_entry_pair(&mut env.rng);
    let zero_amt = build_sale_body(&c2.actor_id(), &e3, &e4, 0, 0, None)?;
    let pkt2 = record_client(
        &mut c2,
        RecordSpec {
            event_id: ev2,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &zero_amt,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let idx2 = env.world.submit_to_inbox(pkt2)?;
    if env.world.process_inbox_item(idx2)? != SimOutcome::Rejected(RejectCode::Unbalanced) {
        return Err(SimError::Invariant(
            "s06 expected Unbalanced on zero amount".into(),
        ));
    }
    Ok(())
}

/// SAD §9 #7: reversal arrives before parent -> PendingCausal -> auto-admitted after parent arrives.
pub fn scenario_07_reversal_before_parent_pending_then_admitted() -> Result<(), SimError> {
    let mut env = setup_standard_env(107, "s07")?;
    let sale_id = next_event_id(&mut env.rng);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let sale_body = build_sale_body(&env.client.actor_id(), &e1, &e2, 40_000, 40_000, None)?;
    let sale_pkt = record_client(
        &mut env.client,
        RecordSpec {
            event_id: sale_id,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &sale_body,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;

    let mut c2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s07b", env.mono)?;
    env.world.enroll_device(
        c2.device_id(),
        c2.device_ed25519_pub(),
        c2.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c2.actor_id(),
        c2.actor_ed25519_pub(),
        &[EVENT_TYPE_VOID],
        env.cert_window,
    )?;
    let void_id = next_event_id(&mut env.rng);
    let (e3, e4) = next_entry_pair(&mut env.rng);
    let void_body = build_void_body(&c2.actor_id(), &sale_id, &e3, &e4, 40_000)?;
    let void_pkt = record_client(
        &mut c2,
        RecordSpec {
            event_id: void_id,
            event_type: EVENT_TYPE_VOID,
            body_cbor: &void_body,
            occurred_at_micros: BASE_WALL_MICROS + 10_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;

    let idx_void = env.world.submit_to_inbox(void_pkt)?;
    if env.world.process_inbox_item(idx_void)? != SimOutcome::PendingCausal {
        return Err(SimError::Invariant(
            "s07 expected PendingCausal first".into(),
        ));
    }
    if env.world.pending().len() != 1 {
        return Err(SimError::Invariant("s07 expected 1 row in pending".into()));
    }

    let idx_sale = env.world.submit_to_inbox(sale_pkt)?;
    if env.world.process_inbox_item(idx_sale)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s07 parent sale should admit".into()));
    }
    if !env.world.pending().is_empty() || env.world.ledger().len() != 2 {
        return Err(SimError::Invariant(
            "s07 causal child failed to cascade into ledger".into(),
        ));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}

/// SAD §9 #8: REVOKED device with valid crypto -> QUARANTINE.
pub fn scenario_08_revoked_valid_crypto_quarantines() -> Result<(), SimError> {
    let mut env = setup_standard_env(108, "s08")?;
    env.world
        .set_device_status(&env.client.device_id(), DeviceStatus::Revoked)?;
    let (_, out) = record_and_submit_sale(&mut env, BASE_WALL_MICROS, 10_000, None)?;
    if out != SimOutcome::Quarantined(QuarantineReason::RevokedOrStaleDevice) {
        return Err(SimError::Invariant(format!(
            "s08 expected Quarantine, got {out:?}"
        )));
    }
    Ok(())
}

/// SAD §9 #9: REVOKED device with broken crypto -> REJECT (not quarantine).
pub fn scenario_09_revoked_broken_crypto_rejects() -> Result<(), SimError> {
    let mut env = setup_standard_env(109, "s09")?;
    env.world
        .set_device_status(&env.client.device_id(), DeviceStatus::Revoked)?;
    let ev_id = next_event_id(&mut env.rng);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let body = build_sale_body(&env.client.actor_id(), &e1, &e2, 10_000, 10_000, None)?;
    let mut packet = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_id,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    if let Some(first) = packet.sig_ed25519.first_mut() {
        *first ^= 0x80;
    }
    let idx = env.world.submit_to_inbox(packet)?;
    let out = env.world.process_inbox_item(idx)?;
    if out != SimOutcome::Rejected(RejectCode::BadDeviceSig) || !env.world.quarantined().is_empty()
    {
        return Err(SimError::Invariant(format!(
            "s09 expected Reject(BadDeviceSig), got {out:?}"
        )));
    }
    Ok(())
}

/// SAD §9 #10: two genesis events or two children of one parent -> second retries without fork;
/// second reversal for one parent -> DuplicateReversal quarantine.
pub fn scenario_10_chain_contention_no_fork() -> Result<(), SimError> {
    let mut env = setup_standard_env(110, "s10")?;
    let mut c2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s10b", env.mono)?;
    env.world.enroll_device(
        c2.device_id(),
        c2.device_ed25519_pub(),
        c2.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c2.actor_id(),
        c2.actor_ed25519_pub(),
        &[EVENT_TYPE_SALE, EVENT_TYPE_VOID],
        env.cert_window,
    )?;

    let ev_a = next_event_id(&mut env.rng);
    let (ea1, ea2) = next_entry_pair(&mut env.rng);
    let body_a = build_sale_body(&env.client.actor_id(), &ea1, &ea2, 50_000, 50_000, None)?;
    let pkt_a = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_a,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body_a,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;

    let ev_b = next_event_id(&mut env.rng);
    let (eb1, eb2) = next_entry_pair(&mut env.rng);
    let body_b = build_sale_body(&c2.actor_id(), &eb1, &eb2, 60_000, 60_000, None)?;
    let pkt_b = record_client(
        &mut c2,
        RecordSpec {
            event_id: ev_b,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body_b,
            occurred_at_micros: BASE_WALL_MICROS + 10,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;

    let idx_a = env.world.submit_to_inbox(pkt_a)?;
    let idx_b = env.world.submit_to_inbox(pkt_b)?;
    let (out_a, out_b) = env.world.race_two_workers(idx_a, idx_b)?;
    if out_a != SimOutcome::Admitted
        || out_b != SimOutcome::Admitted
        || env.world.chain_fork_retries < 1
    {
        return Err(SimError::Invariant(
            "s10 concurrent genesis race failed".into(),
        ));
    }

    let v1 = next_event_id(&mut env.rng);
    let (v1a, v1b) = next_entry_pair(&mut env.rng);
    let vb1 = build_void_body(&env.client.actor_id(), &ev_a, &v1a, &v1b, 50_000)?;
    let vp1 = record_client(
        &mut env.client,
        RecordSpec {
            event_id: v1,
            event_type: EVENT_TYPE_VOID,
            body_cbor: &vb1,
            occurred_at_micros: BASE_WALL_MICROS + 20,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let iv1 = env.world.submit_to_inbox(vp1)?;
    if env.world.process_inbox_item(iv1)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s10 first reversal must admit".into()));
    }

    let v2 = next_event_id(&mut env.rng);
    let (v2a, v2b) = next_entry_pair(&mut env.rng);
    let vb2 = build_void_body(&c2.actor_id(), &ev_a, &v2a, &v2b, 50_000)?;
    let vp2 = record_client(
        &mut c2,
        RecordSpec {
            event_id: v2,
            event_type: EVENT_TYPE_VOID,
            body_cbor: &vb2,
            occurred_at_micros: BASE_WALL_MICROS + 30,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let iv2 = env.world.submit_to_inbox(vp2)?;
    if env.world.process_inbox_item(iv2)?
        != SimOutcome::Quarantined(QuarantineReason::DuplicateReversal)
    {
        return Err(SimError::Invariant(
            "s10 second reversal must quarantine".into(),
        ));
    }

    env.world.verify_invariants_and_digest()?;
    Ok(())
}

/// SAD §9 #11: replay of an already applied event_id -> ALREADY_APPLIED, heads stay fixed.
pub fn scenario_11_replay_already_applied() -> Result<(), SimError> {
    let mut env = setup_standard_env(111, "s11")?;
    let ev_id = next_event_id(&mut env.rng);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let body = build_sale_body(&env.client.actor_id(), &e1, &e2, 18_000, 18_000, None)?;
    let pkt = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_id,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let idx1 = env.world.submit_to_inbox(pkt.clone())?;
    if env.world.process_inbox_item(idx1)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s11 initial insert failed".into()));
    }
    let head_before = env.world.chain_head();
    let dev_before = env.world.device_head(&env.client.device_id());

    let idx2 = env.world.submit_to_inbox(pkt)?;
    if env.world.process_inbox_item(idx2)? != SimOutcome::AlreadyApplied {
        return Err(SimError::Invariant("s11 expected AlreadyApplied".into()));
    }
    if env.world.chain_head() != head_before
        || env.world.device_head(&env.client.device_id()) != dev_before
    {
        return Err(SimError::Invariant(
            "s11 moved chain or device head on replay".into(),
        ));
    }
    Ok(())
}

/// SAD §9 #12: raw ledger INSERT outside sealed path is refused for API and worker roles.
pub fn scenario_12_raw_ledger_insert_denied() -> Result<(), SimError> {
    let mut env = setup_standard_env(112, "s12")?;
    for role in [
        SimRole::ApiUser,
        SimRole::AdmitWorker,
        SimRole::CashierReader,
    ] {
        if env.world.attempt_raw_ledger_insert(role).is_ok() {
            return Err(SimError::Invariant("s12 allowed raw ledger insert".into()));
        }
    }
    Ok(())
}

/// SAD §9 #13: bad seal signature -> rejected with 0 rows added and chain head unchanged.
pub fn scenario_13_bad_seal_rejected_zero_rows() -> Result<(), SimError> {
    let mut env = setup_standard_env(113, "s13")?;
    let ev_id = next_event_id(&mut env.rng);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let body = build_sale_body(&env.client.actor_id(), &e1, &e2, 22_000, 22_000, None)?;
    let pkt = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_id,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let idx = env.world.submit_to_inbox(pkt)?;
    let mut prep = env
        .world
        .prepare_inbox_item(idx)?
        .map_err(SimError::Reject)?;
    if let Some(first) = prep.seal_sig.first_mut() {
        *first ^= 0xff;
    }
    match env.world.commit_prepared(&prep) {
        Err(SimError::InvalidSeal) => {}
        other => {
            return Err(SimError::Invariant(format!(
                "s13 expected InvalidSeal, got {other:?}"
            )));
        }
    }
    if !env.world.ledger().is_empty()
        || env.world.chain_head() != Hash32::from_bytes(GENESIS_DEVICE_HEAD)
    {
        return Err(SimError::Invariant(
            "s13 bad seal mutated ledger or head".into(),
        ));
    }
    Ok(())
}

/// SAD §9 #14: cashier reader sees only catalog prices, never cost/margin/payout.
pub fn scenario_14_cashier_cost_isolation() -> Result<(), SimError> {
    let env = setup_standard_env(114, "s14")?;
    if env
        .world
        .read_cashier_catalog(SimRole::CashierReader)?
        .is_empty()
    {
        return Err(SimError::Invariant("s14 cashier catalog empty".into()));
    }
    if env
        .world
        .read_owner_cost_projection(SimRole::CashierReader)
        .is_ok()
    {
        return Err(SimError::Invariant(
            "s14 cashier read cost projection".into(),
        ));
    }
    if env
        .world
        .read_owner_cost_projection(SimRole::OwnerReader)?
        .is_empty()
    {
        return Err(SimError::Invariant(
            "s14 owner cost projection empty".into(),
        ));
    }
    Ok(())
}

/// SAD §9 #15: real VaultSession + GuardedDb idle 5 minutes -> record fails and keys purged until PIN unlock.
pub fn scenario_15_idle_five_minutes_locks_and_purges() -> Result<(), SimError> {
    let mut env = setup_standard_env(115, "s15")?;
    let t0 = env.mono;
    let (_, out) = record_and_submit_sale(&mut env, BASE_WALL_MICROS, 15_000, None)?;
    if out != SimOutcome::Admitted {
        return Err(SimError::Invariant("s15 initial sale failed".into()));
    }

    let t_idle = MonotonicMicros(t0.0 + IDLE_LOCK_TIMEOUT_SECS * MICROS_PER_SEC);
    if env.client.sync_lock(t_idle) != LockState::Locked {
        return Err(SimError::Invariant("s15 expected Locked at 5m".into()));
    }
    if env.client.is_open() || env.client.has_actor_key() || env.client.has_mldsa_key() {
        return Err(SimError::Invariant(
            "s15 failed to purge DB/keys on idle lock".into(),
        ));
    }

    let ev_locked = next_event_id(&mut env.rng);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let body_locked = build_sale_body(&env.client.actor_id(), &e1, &e2, 5_000, 5_000, None)?;
    match record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_locked,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body_locked,
            occurred_at_micros: BASE_WALL_MICROS + 1000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        t_idle,
    ) {
        Err(SimError::Domain(DomainError::VaultLocked)) => {}
        other => {
            return Err(SimError::Invariant(format!(
                "s15 expected VaultLocked, got {other:?}"
            )));
        }
    }

    let t_reopen = MonotonicMicros(t_idle.0 + 1_000);
    env.client.unlock_and_reopen(t_reopen)?;
    env.mono = t_reopen;
    let (_, out_after) = record_and_submit_sale(&mut env, BASE_WALL_MICROS + 2000, 9_000, None)?;
    if out_after != SimOutcome::Admitted || env.world.ledger().len() != 2 {
        return Err(SimError::Invariant("s15 failed after unlock".into()));
    }
    Ok(())
}

/// SAD §9 #16: two workers competing on same tenant chain -> single linear chain from genesis.
pub fn scenario_16_two_workers_single_chain() -> Result<(), SimError> {
    let mut env = setup_standard_env(116, "s16")?;
    let mut c2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s16b", env.mono)?;
    env.world.enroll_device(
        c2.device_id(),
        c2.device_ed25519_pub(),
        c2.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c2.actor_id(),
        c2.actor_ed25519_pub(),
        &[EVENT_TYPE_SALE],
        env.cert_window,
    )?;

    for round in 0_u64..3 {
        let ev1 = next_event_id(&mut env.rng);
        let (a1, a2) = next_entry_pair(&mut env.rng);
        let b1 = build_sale_body(
            &env.client.actor_id(),
            &a1,
            &a2,
            10_000 + round,
            10_000 + round,
            None,
        )?;
        let p1 = record_client(
            &mut env.client,
            RecordSpec {
                event_id: ev1,
                event_type: EVENT_TYPE_SALE,
                body_cbor: &b1,
                occurred_at_micros: BASE_WALL_MICROS + i64::try_from(round).unwrap_or(0) * 100,
                cert_validity: env.cert_window,
                step_up: None,
            },
            env.mono,
        )?;

        let ev2 = next_event_id(&mut env.rng);
        let (b2_a, b2_b) = next_entry_pair(&mut env.rng);
        let b2 = build_sale_body(
            &c2.actor_id(),
            &b2_a,
            &b2_b,
            20_000 + round,
            20_000 + round,
            None,
        )?;
        let p2 = record_client(
            &mut c2,
            RecordSpec {
                event_id: ev2,
                event_type: EVENT_TYPE_SALE,
                body_cbor: &b2,
                occurred_at_micros: BASE_WALL_MICROS + i64::try_from(round).unwrap_or(0) * 100 + 50,
                cert_validity: env.cert_window,
                step_up: None,
            },
            env.mono,
        )?;

        let i1 = env.world.submit_to_inbox(p1)?;
        let i2 = env.world.submit_to_inbox(p2)?;
        let (o1, o2) = env.world.race_two_workers(i1, i2)?;
        if o1 != SimOutcome::Admitted || o2 != SimOutcome::Admitted {
            return Err(SimError::Invariant("s16 race commit failed".into()));
        }
    }

    if retry_allowed(UniqueViolationKind::ChainFork, MAX_CHAIN_RETRIES) {
        return Err(SimError::Invariant(
            "retry_allowed exceeded MAX_CHAIN_RETRIES".into(),
        ));
    }
    if classify_unique_violation("uq_ledger_entries_tenant_entry_id")
        != UniqueViolationKind::EntryIdCollision
    {
        return Err(SimError::Invariant("wrong unique classification".into()));
    }
    if env.world.ledger().len() != 6 || env.world.chain_fork_retries != 3 {
        return Err(SimError::Invariant(
            "s16 unexpected ledger count or retries".into(),
        ));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}

/// SAD §9 #17: clock jumped 16 minutes ahead -> rejected CLOCK_DRIFT, heads do not move.
pub fn scenario_17_clock_jump_16m_head_unchanged() -> Result<(), SimError> {
    let mut env = setup_standard_env(117, "s17")?;
    let (_, ok1) = record_and_submit_sale(&mut env, BASE_WALL_MICROS, 12_000, None)?;
    if ok1 != SimOutcome::Admitted {
        return Err(SimError::Invariant("s17 baseline failed".into()));
    }
    let chain_before = env.world.chain_head();
    let dev_before = env.world.device_head(&env.client.device_id());

    let (_, bad_out) =
        record_and_submit_sale(&mut env, BASE_WALL_MICROS + 16 * MINUTE_US, 12_000, None)?;
    if bad_out != SimOutcome::Rejected(RejectCode::ClockDrift) {
        return Err(SimError::Invariant(
            "s17 expected ClockDrift at +16m".into(),
        ));
    }
    if env.world.chain_head() != chain_before
        || env.world.device_head(&env.client.device_id()) != dev_before
    {
        return Err(SimError::Invariant(
            "s17 moved chain or device head on ClockDrift".into(),
        ));
    }
    Ok(())
}

/// Extended ADR-0111: offline window (>24h) & rollback (>60s) quarantine, pending uses parked_at,
/// and signed owner quarantine release keeps device_head_hash untouched.
pub fn scenario_18_adr0111_offline_rollback_and_release() -> Result<(), SimError> {
    let mut env = setup_standard_env(118, "s18")?;
    let t_later = BASE_WALL_MICROS + 48 * HOUR_US;
    env.world.set_clock_now(t_later);

    // 1) Old offline sale -> OfflineWindowExceeded
    let (old_id, out_old) = record_and_submit_sale(&mut env, BASE_WALL_MICROS, 35_000, None)?;
    if out_old != SimOutcome::Quarantined(QuarantineReason::OfflineWindowExceeded) {
        return Err(SimError::Invariant(format!(
            "s18 expected OfflineWindowExceeded, got {out_old:?}"
        )));
    }

    // 2) Normal sale at t_later, followed by rollback > 60s -> ClockRollbackSuspected
    let (_, out_now) = record_and_submit_sale(&mut env, t_later, 10_000, None)?;
    if out_now != SimOutcome::Admitted {
        return Err(SimError::Invariant("s18 current sale failed".into()));
    }
    let dev_head_after_now = env
        .world
        .device_head(&env.client.device_id())
        .ok_or_else(|| SimError::Invariant("s18 missing dev head".into()))?;
    let rb_id = next_event_id(&mut env.rng);
    let (r1, r2) = next_entry_pair(&mut env.rng);
    let rb_body = build_sale_body(&env.client.actor_id(), &r1, &r2, 10_000, 10_000, None)?;
    let rb_pkt = env.client.sign_bypassing_local_hlc(
        rb_id,
        EVENT_TYPE_SALE,
        &rb_body,
        t_later - 120 * (MICROS_PER_SEC as i64),
        dev_head_after_now,
    )?;
    let irb = env.world.submit_to_inbox(rb_pkt)?;
    let out_rb = env.world.process_inbox_item(irb)?;
    if out_rb != SimOutcome::Quarantined(QuarantineReason::ClockRollbackSuspected) {
        return Err(SimError::Invariant(format!(
            "s18 expected ClockRollbackSuspected, got {out_rb:?}"
        )));
    }
    let head_before_release = env.world.device_head(&env.client.device_id());

    // 3) Owner signs release for both old_id and rb_id
    let rel_id = env.rng.derive_uuid(b"rel");
    let ids = [old_id, rb_id];
    let ten = env.world.tenant_id();
    let owner_actor = env.owner_actor_id;
    let cmd = QuarantineReleaseCommand {
        tenant_id: &ten,
        release_id: &rel_id,
        actor_id: &owner_actor,
        issued_at_micros: t_later,
        event_ids: &ids,
    };
    let owner_key_copy = EdSigningKey::from_bytes(&env.world.owner_key().to_bytes());
    let sig = sign_quarantine_release(&owner_key_copy, &cmd)?;
    let released = env.world.execute_quarantine_release(&cmd, &sig)?;
    if released != 2 || env.world.device_head(&env.client.device_id()) != head_before_release {
        return Err(SimError::Invariant(
            "s18 release count or head mismatch".into(),
        ));
    }
    if env.world.execute_quarantine_release(&cmd, &sig)? != 0 {
        return Err(SimError::Invariant(
            "s18 expected idempotent release = 0".into(),
        ));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}

/// Extended ADR-0114: inter-event entry_id collision quarantines without chain retry, and
/// empty ledger rows quarantine as NO_JOURNAL_ROWS before sealing.
pub fn scenario_19_adr0114_entry_collision_and_no_journal_rows() -> Result<(), SimError> {
    let mut env = setup_standard_env(119, "s19")?;
    let shared_entry = env.rng.derive_uuid(b"shared_entry");
    let other_entry = env.rng.derive_uuid(b"other_entry");
    let third_entry = env.rng.derive_uuid(b"third_entry");

    let ev1 = next_event_id(&mut env.rng);
    let b1 = build_sale_body(
        &env.client.actor_id(),
        &shared_entry,
        &other_entry,
        5_000,
        5_000,
        None,
    )?;
    let p1 = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev1,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &b1,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let i1 = env.world.submit_to_inbox(p1)?;
    if env.world.process_inbox_item(i1)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s19 first event failed".into()));
    }

    let ev2 = next_event_id(&mut env.rng);
    let b2 = build_sale_body(
        &env.client.actor_id(),
        &shared_entry,
        &third_entry,
        5_000,
        5_000,
        None,
    )?;
    let p2 = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev2,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &b2,
            occurred_at_micros: BASE_WALL_MICROS + 10,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let retries_before = env.world.chain_fork_retries;
    let i2 = env.world.submit_to_inbox(p2)?;
    if env.world.process_inbox_item(i2)?
        != SimOutcome::Quarantined(QuarantineReason::EntryIdCollision)
    {
        return Err(SimError::Invariant(
            "s19 expected EntryIdCollision quarantine".into(),
        ));
    }
    if env.world.chain_fork_retries != retries_before {
        return Err(SimError::Invariant(
            "s19 EntryIdCollision triggered chain retry".into(),
        ));
    }

    let ev3 = next_event_id(&mut env.rng);
    let b3 = build_actor_only_body(&env.client.actor_id(), "note_seq", 7)?;
    let p3 = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev3,
            event_type: EVENT_TYPE_NO_JOURNAL_NOTE,
            body_cbor: &b3,
            occurred_at_micros: BASE_WALL_MICROS + 20,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let i3 = env.world.submit_to_inbox(p3)?;
    if env.world.process_inbox_item(i3)? != SimOutcome::Quarantined(QuarantineReason::NoJournalRows)
    {
        return Err(SimError::Invariant(
            "s19 expected NoJournalRows quarantine".into(),
        ));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}

/// SAD §9 explicit combo + ADR-0112: 2 offline devices, reversal before sale, STALE device,
/// and SQLCipher post-REJECT recovery (`reconcile_sync_status` + `resign_after_reject`).
pub fn scenario_20_offline_multi_device_stale_and_recovery() -> Result<(), SimError> {
    let mut env = setup_standard_env(120, "s20")?;
    let mut dev2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s20_dev2", env.mono)?;
    env.world.enroll_device(
        dev2.device_id(),
        dev2.device_ed25519_pub(),
        dev2.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        dev2.actor_id(),
        dev2.actor_ed25519_pub(),
        &[EVENT_TYPE_SALE, EVENT_TYPE_VOID],
        env.cert_window,
    )?;

    let sale1_id = next_event_id(&mut env.rng);
    let (s1a, s1b) = next_entry_pair(&mut env.rng);
    let sale1_body = build_sale_body(&env.client.actor_id(), &s1a, &s1b, 75_000, 75_000, None)?;
    let sale1_pkt = record_client(
        &mut env.client,
        RecordSpec {
            event_id: sale1_id,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &sale1_body,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;

    let void1_id = next_event_id(&mut env.rng);
    let (v1a, v1b) = next_entry_pair(&mut env.rng);
    let void1_body = build_void_body(&dev2.actor_id(), &sale1_id, &v1a, &v1b, 75_000)?;
    let void1_pkt = record_client(
        &mut dev2,
        RecordSpec {
            event_id: void1_id,
            event_type: EVENT_TYPE_VOID,
            body_cbor: &void1_body,
            occurred_at_micros: BASE_WALL_MICROS + 1_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;

    let iv = env.world.submit_to_inbox(void1_pkt)?;
    if env.world.process_inbox_item(iv)? != SimOutcome::PendingCausal {
        return Err(SimError::Invariant("s20 expected PendingCausal".into()));
    }

    env.world.set_clock_now(BASE_WALL_MICROS + 3 * DAY_US);
    env.world.set_offline_policy(OfflinePolicy::new(
        7 * DAY_US,
        60 * (MICROS_PER_SEC as i64),
    )?);
    let is = env.world.submit_to_inbox(sale1_pkt)?;
    if env.world.process_inbox_item(is)? != SimOutcome::Admitted || env.world.ledger().len() != 2 {
        return Err(SimError::Invariant(
            "s20 sale1 must unlock void1 via parked_at".into(),
        ));
    }

    env.world
        .set_device_status(&dev2.device_id(), DeviceStatus::Stale)?;
    let ev_stale = next_event_id(&mut env.rng);
    let (st1, st2) = next_entry_pair(&mut env.rng);
    let b_stale = build_sale_body(&dev2.actor_id(), &st1, &st2, 8_000, 8_000, None)?;
    let p_stale = record_client(
        &mut dev2,
        RecordSpec {
            event_id: ev_stale,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &b_stale,
            occurred_at_micros: BASE_WALL_MICROS + 3 * DAY_US,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let ist = env.world.submit_to_inbox(p_stale)?;
    if env.world.process_inbox_item(ist)?
        != SimOutcome::Quarantined(QuarantineReason::RevokedOrStaleDevice)
    {
        return Err(SimError::Invariant("s20 expected Stale quarantine".into()));
    }

    let clock_now = BASE_WALL_MICROS + 3 * DAY_US;
    env.world.set_clock_now(clock_now);
    let ev_bad = next_event_id(&mut env.rng);
    let (b1a, b1b) = next_entry_pair(&mut env.rng);
    let body_bad = build_sale_body(&env.client.actor_id(), &b1a, &b1b, 9_000, 9_000, None)?;
    let pkt_bad = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_bad,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body_bad,
            occurred_at_micros: clock_now + 40 * MINUTE_US,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let ib = env.world.submit_to_inbox(pkt_bad)?;
    if env.world.process_inbox_item(ib)? != SimOutcome::Rejected(RejectCode::ClockDrift) {
        return Err(SimError::Invariant("s20 expected ev_bad rejected".into()));
    }

    let ev_downstream = next_event_id(&mut env.rng);
    let (d1a, d1b) = next_entry_pair(&mut env.rng);
    let body_down = build_sale_body(&env.client.actor_id(), &d1a, &d1b, 11_000, 11_000, None)?;
    let _ = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_downstream,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body_down,
            occurred_at_micros: clock_now + 41 * MINUTE_US,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;

    let server_head = env
        .world
        .device_head(&env.client.device_id())
        .ok_or_else(|| SimError::Invariant("missing dev1 head".into()))?;
    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: server_head,
            last_accepted_occurred_at: env.world.device_last_occurred_at(&env.client.device_id()),
        },
        statuses: vec![
            SyncStatusEntry {
                event_id: sale1_id,
                status: SyncEventStatus::Acked,
            },
            SyncStatusEntry {
                event_id: ev_bad,
                status: SyncEventStatus::Rejected(RejectCode::ClockDrift),
            },
            SyncStatusEntry {
                event_id: ev_downstream,
                status: SyncEventStatus::Missing,
            },
        ],
        server_now_micros: 1_700_000_000_000_000,
    };
    let report = env.client.reconcile_sync_status(env.mono, &reply)?;
    if !report.chain_rebased || report.marked_needs_recovery_count != 1 {
        return Err(SimError::Invariant(
            "s20 expected chain rebase and NeedsRecovery".into(),
        ));
    }
    let outbox = env.client.outbox_entry(&ev_downstream)?;
    if outbox.as_ref().map(|o| o.status) != Some(OutboxStatus::NeedsRecovery) {
        return Err(SimError::Invariant(
            "s20 expected NeedsRecovery status".into(),
        ));
    }

    let ev_resigned = next_event_id(&mut env.rng);
    let (_, pkt_resigned) = env.client.resign_after_reject(
        env.mono,
        &ResignInput {
            original_event_id: ev_downstream,
            new_event_id: ev_resigned,
            occurred_at_micros: clock_now + 5_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
    )?;
    let ir = env.world.submit_to_inbox(pkt_resigned)?;
    if env.world.process_inbox_item(ir)? != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s20 expected resigned event to admit".into(),
        ));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}

/// Deterministic seeded simulation across multi-device offline bursts, worker races, and orphan sweeps.
pub fn run_seeded_workload(seed: u64) -> Result<SimSummary, SimError> {
    let mut env = setup_standard_env(seed, "workload")?;
    let mut c2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "wl2", env.mono)?;
    env.world.enroll_device(
        c2.device_id(),
        c2.device_ed25519_pub(),
        c2.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c2.actor_id(),
        c2.actor_ed25519_pub(),
        &[EVENT_TYPE_SALE, EVENT_TYPE_VOID],
        env.cert_window,
    )?;

    let mut c_offline = SimClient::provision(&mut env.rng, env.world.tenant_id(), "wl3", env.mono)?;
    env.world.enroll_device(
        c_offline.device_id(),
        c_offline.device_ed25519_pub(),
        c_offline.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c_offline.actor_id(),
        c_offline.actor_ed25519_pub(),
        &[EVENT_TYPE_SALE],
        env.cert_window,
    )?;

    let mut known_sales: Vec<EventId> = Vec::new();
    let mut offline_fifo: VecDeque<(EventId, EnvelopeData)> = VecDeque::new();

    for step in 0_i64..14 {
        let now_wall = BASE_WALL_MICROS + step * 60_000_000;
        env.world.set_clock_now(now_wall);
        let choice = env.rng.next_usize_bounded(6);
        match choice {
            0 | 1 => {
                let amt1 =
                    u64::try_from(10_000 + env.rng.next_usize_bounded(40_000)).unwrap_or(10_000);
                let amt2 =
                    u64::try_from(10_000 + env.rng.next_usize_bounded(40_000)).unwrap_or(10_000);
                let id1 = next_event_id(&mut env.rng);
                let (a1, a2) = next_entry_pair(&mut env.rng);
                let b1 = build_sale_body(&env.client.actor_id(), &a1, &a2, amt1, amt1, None)?;
                let p1 = record_client(
                    &mut env.client,
                    RecordSpec {
                        event_id: id1,
                        event_type: EVENT_TYPE_SALE,
                        body_cbor: &b1,
                        occurred_at_micros: now_wall,
                        cert_validity: env.cert_window,
                        step_up: None,
                    },
                    env.mono,
                )?;

                let id2 = next_event_id(&mut env.rng);
                let (b1_id, b2_id) = next_entry_pair(&mut env.rng);
                let b2 = build_sale_body(&c2.actor_id(), &b1_id, &b2_id, amt2, amt2, None)?;
                let p2 = record_client(
                    &mut c2,
                    RecordSpec {
                        event_id: id2,
                        event_type: EVENT_TYPE_SALE,
                        body_cbor: &b2,
                        occurred_at_micros: now_wall + 50,
                        cert_validity: env.cert_window,
                        step_up: None,
                    },
                    env.mono,
                )?;

                let i1 = env.world.submit_to_inbox(p1)?;
                let i2 = env.world.submit_to_inbox(p2)?;
                let _ = env.world.race_two_workers(i1, i2)?;
                known_sales.push(id1);
                known_sales.push(id2);
            }
            2 => {
                // Dedicated offline device holds parent sale in its local FIFO outbox while c2
                // submits a void referencing that sale immediately -> PendingCausal -> later cascaded.
                let future_sale_id = next_event_id(&mut env.rng);
                let (s1, s2) = next_entry_pair(&mut env.rng);
                let sb = build_sale_body(&c_offline.actor_id(), &s1, &s2, 22_000, 22_000, None)?;
                let sp = record_client(
                    &mut c_offline,
                    RecordSpec {
                        event_id: future_sale_id,
                        event_type: EVENT_TYPE_SALE,
                        body_cbor: &sb,
                        occurred_at_micros: now_wall,
                        cert_validity: env.cert_window,
                        step_up: None,
                    },
                    env.mono,
                )?;
                offline_fifo.push_back((future_sale_id, sp));

                let vid = next_event_id(&mut env.rng);
                let (v1, v2) = next_entry_pair(&mut env.rng);
                let vb = build_void_body(&c2.actor_id(), &future_sale_id, &v1, &v2, 22_000)?;
                let vp = record_client(
                    &mut c2,
                    RecordSpec {
                        event_id: vid,
                        event_type: EVENT_TYPE_VOID,
                        body_cbor: &vb,
                        occurred_at_micros: now_wall + 100,
                        cert_validity: env.cert_window,
                        step_up: Some(StepUpApproval {
                            approver_signer: &env.approver_signer,
                        }),
                    },
                    env.mono,
                )?;
                let iv = env.world.submit_to_inbox(vp)?;
                let _ = env.world.process_inbox_item(iv)?;
            }
            3 => {
                if let Some((parent_id, sp)) = offline_fifo.pop_front() {
                    let is = env.world.submit_to_inbox(sp)?;
                    let _ = env.world.process_inbox_item(is)?;
                    known_sales.push(parent_id);
                }
            }
            4 => {
                let item_id = ItemId::from_bytes(env.rng.derive_uuid(b"wl_item"));
                let cat_payload = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
                    actor_id: env.client.actor_id(),
                    item_id,
                    sku: Some(format!("WL-{step}")),
                    item_name: Some("Item Seeded".into()),
                    selling_price_minor: Some(15_000),
                    cost_price_minor: None,
                    payout_minor: None,
                    is_active: Some(true),
                })?;
                let cat_body = extract_body_bytes(&cat_payload)?;
                let cid = next_event_id(&mut env.rng);
                let cp = record_client(
                    &mut env.client,
                    RecordSpec {
                        event_id: cid,
                        event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
                        body_cbor: &cat_body,
                        occurred_at_micros: now_wall,
                        cert_validity: env.cert_window,
                        step_up: None,
                    },
                    env.mono,
                )?;
                let ic = env.world.submit_to_inbox(cp)?;
                let _ = env.world.process_inbox_item(ic)?;

                let exp_id = next_event_id(&mut env.rng);
                let (ee1, ee2) = next_entry_pair(&mut env.rng);
                let eb = build_expense_body(
                    &env.client.actor_id(),
                    &ee1,
                    &ee2,
                    "SUPPLIES",
                    "CASH",
                    12_000,
                )?;
                let ep = record_client(
                    &mut env.client,
                    RecordSpec {
                        event_id: exp_id,
                        event_type: EVENT_TYPE_EXPENSE,
                        body_cbor: &eb,
                        occurred_at_micros: now_wall + 10,
                        cert_validity: env.cert_window,
                        step_up: None,
                    },
                    env.mono,
                )?;
                let ie = env.world.submit_to_inbox(ep)?;
                let _ = env.world.process_inbox_item(ie)?;
            }
            _ => {
                if let Some(&sale_id) = known_sales.last() {
                    if let Ok(env_data) = env.client.read_stored_envelope(&sale_id) {
                        let idx = env.world.submit_to_inbox(env_data)?;
                        if env.world.process_inbox_item(idx)? != SimOutcome::AlreadyApplied {
                            return Err(SimError::Invariant(
                                "seeded replay must return AlreadyApplied".into(),
                            ));
                        }
                    }
                }
            }
        }
    }

    while let Some((_, sp)) = offline_fifo.pop_front() {
        let is = env.world.submit_to_inbox(sp)?;
        let _ = env.world.process_inbox_item(is)?;
    }
    env.world.drain_inbox()?;
    let digest = env.world.verify_invariants_and_digest()?;
    Ok(SimSummary {
        seed,
        ledger_events: env.world.ledger().len(),
        chain_fork_retries: env.world.chain_fork_retries,
        digest,
    })
}

fn s21_suspended_actor_chain_gap_and_recovery() -> Result<(), SimError> {
    let mut env = setup_standard_env(121, "s21a")?;
    let ev1 = next_event_id(&mut env.rng);
    let (a1, a2) = next_entry_pair(&mut env.rng);
    let b1 = build_sale_body(&env.client.actor_id(), &a1, &a2, 5_000, 5_000, None)?;
    let p1 = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev1,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &b1,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let i1 = env.world.submit_to_inbox(p1)?;
    if env.world.process_inbox_item(i1)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s21 ev1 must admit".into()));
    }

    env.world
        .set_actor_status(&env.client.actor_id(), ActorStatus::Suspended)?;
    let ev_blocked = next_event_id(&mut env.rng);
    let (b_d, b_c) = next_entry_pair(&mut env.rng);
    let bb = build_sale_body(&env.client.actor_id(), &b_d, &b_c, 6_000, 6_000, None)?;
    let pb = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_blocked,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &bb,
            occurred_at_micros: BASE_WALL_MICROS + 1_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let ev_down = next_event_id(&mut env.rng);
    let (d_d, d_c) = next_entry_pair(&mut env.rng);
    let bd = build_sale_body(&env.client.actor_id(), &d_d, &d_c, 7_000, 7_000, None)?;
    let pd = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_down,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &bd,
            occurred_at_micros: BASE_WALL_MICROS + 2_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;

    let ib = env.world.submit_to_inbox(pb)?;
    if env.world.process_inbox_item(ib)? != SimOutcome::Rejected(RejectCode::ForbiddenCapability) {
        return Err(SimError::Invariant(
            "s21 expected ForbiddenCapability".into(),
        ));
    }
    let idn = env.world.submit_to_inbox(pd)?;
    if env.world.process_inbox_item(idn)? != SimOutcome::Rejected(RejectCode::DeviceChainGap) {
        return Err(SimError::Invariant("s21 expected DeviceChainGap".into()));
    }

    let head = env
        .world
        .device_head(&env.client.device_id())
        .ok_or_else(|| SimError::Invariant("s21 missing head".into()))?;
    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: head,
            last_accepted_occurred_at: env.world.device_last_occurred_at(&env.client.device_id()),
        },
        statuses: vec![
            SyncStatusEntry {
                event_id: ev1,
                status: SyncEventStatus::Acked,
            },
            SyncStatusEntry {
                event_id: ev_blocked,
                status: SyncEventStatus::Rejected(RejectCode::ForbiddenCapability),
            },
            SyncStatusEntry {
                event_id: ev_down,
                status: SyncEventStatus::Missing,
            },
        ],
        server_now_micros: 1_700_000_000_000_000,
    };
    let report = env.client.reconcile_sync_status(env.mono, &reply)?;
    if !report.chain_rebased || report.marked_needs_recovery_count != 1 {
        return Err(SimError::Invariant("s21 expected chain rebase".into()));
    }
    env.world
        .set_actor_status(&env.client.actor_id(), ActorStatus::Active)?;
    let ev_resigned = next_event_id(&mut env.rng);
    let (_, pr) = env.client.resign_after_reject(
        env.mono,
        &ResignInput {
            original_event_id: ev_down,
            new_event_id: ev_resigned,
            occurred_at_micros: BASE_WALL_MICROS + 3_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
    )?;
    let ir = env.world.submit_to_inbox(pr)?;
    if env.world.process_inbox_item(ir)? != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s21 expected resigned event admitted".into(),
        ));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}

fn s21_revoked_approver_and_revoked_certs() -> Result<(), SimError> {
    let mut env = setup_standard_env(122, "s21b")?;
    let sale_id = next_event_id(&mut env.rng);
    let (sa, sb) = next_entry_pair(&mut env.rng);
    let sale_body = build_sale_body(&env.client.actor_id(), &sa, &sb, 15_000, 15_000, None)?;
    let p_sale = record_client(
        &mut env.client,
        RecordSpec {
            event_id: sale_id,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &sale_body,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let is = env.world.submit_to_inbox(p_sale)?;
    if env.world.process_inbox_item(is)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s21b sale must admit".into()));
    }

    let app_rev_id = ActorId::from_bytes(env.rng.derive_uuid(b"s21_app_rev"));
    let app_rev_signer =
        SoftwareEd25519ActorSigner::new(app_rev_id, env.rng.derive_ed25519_seed(b"s21_app_rev_k"));
    env.world.enroll_actor_with_cert(
        app_rev_id,
        app_rev_signer.public_key_bytes(),
        &[APPROVE_ACTION],
        env.cert_window,
    )?;
    env.world
        .set_actor_status(&app_rev_id, ActorStatus::Revoked)?;
    let void1_id = next_event_id(&mut env.rng);
    let (v1a, v1b) = next_entry_pair(&mut env.rng);
    let void1_body = build_void_body(&env.client.actor_id(), &sale_id, &v1a, &v1b, 15_000)?;
    let pv1 = record_client(
        &mut env.client,
        RecordSpec {
            event_id: void1_id,
            event_type: EVENT_TYPE_VOID,
            body_cbor: &void1_body,
            occurred_at_micros: BASE_WALL_MICROS + 1_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &app_rev_signer,
            }),
        },
        env.mono,
    )?;
    let iv1 = env.world.submit_to_inbox(pv1)?;
    if env.world.process_inbox_item(iv1)? != SimOutcome::Rejected(RejectCode::StepUpRequired) {
        return Err(SimError::Invariant(
            "s21b revoked approver must require step-up".into(),
        ));
    }

    let mut c2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s21c2", env.mono)?;
    env.world.enroll_device(
        c2.device_id(),
        c2.device_ed25519_pub(),
        c2.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c2.actor_id(),
        c2.actor_ed25519_pub(),
        &[EVENT_TYPE_SALE, EVENT_TYPE_VOID],
        env.cert_window,
    )?;
    let app_cert_id = ActorId::from_bytes(env.rng.derive_uuid(b"s21_app_cert"));
    let app_cert_signer = SoftwareEd25519ActorSigner::new(
        app_cert_id,
        env.rng.derive_ed25519_seed(b"s21_app_cert_k"),
    );
    env.world.enroll_actor_with_cert(
        app_cert_id,
        app_cert_signer.public_key_bytes(),
        &[APPROVE_ACTION],
        env.cert_window,
    )?;
    env.world.revoke_actor_cert(&app_cert_id)?;
    let void2_id = next_event_id(&mut env.rng);
    let (v2a, v2b) = next_entry_pair(&mut env.rng);
    let void2_body = build_void_body(&c2.actor_id(), &sale_id, &v2a, &v2b, 15_000)?;
    let pv2 = record_client(
        &mut c2,
        RecordSpec {
            event_id: void2_id,
            event_type: EVENT_TYPE_VOID,
            body_cbor: &void2_body,
            occurred_at_micros: BASE_WALL_MICROS + 2_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &app_cert_signer,
            }),
        },
        env.mono,
    )?;
    let iv2 = env.world.submit_to_inbox(pv2)?;
    if env.world.process_inbox_item(iv2)? != SimOutcome::Rejected(RejectCode::StepUpRequired) {
        return Err(SimError::Invariant(
            "s21b revoked approver cert must require step-up".into(),
        ));
    }

    let mut c3 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s21c3", env.mono)?;
    env.world.enroll_device(
        c3.device_id(),
        c3.device_ed25519_pub(),
        c3.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c3.actor_id(),
        c3.actor_ed25519_pub(),
        &[EVENT_TYPE_SALE],
        env.cert_window,
    )?;
    env.world.revoke_actor_cert(&c3.actor_id())?;
    let ev3 = next_event_id(&mut env.rng);
    let (s3a, s3b) = next_entry_pair(&mut env.rng);
    let b3 = build_sale_body(&c3.actor_id(), &s3a, &s3b, 4_000, 4_000, None)?;
    let p3 = record_client(
        &mut c3,
        RecordSpec {
            event_id: ev3,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &b3,
            occurred_at_micros: BASE_WALL_MICROS + 3_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let i3 = env.world.submit_to_inbox(p3)?;
    if env.world.process_inbox_item(i3)? != SimOutcome::Rejected(RejectCode::ForbiddenCapability) {
        return Err(SimError::Invariant(
            "s21b revoked actor cert must reject ForbiddenCapability".into(),
        ));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}

/// ADR-0117: `actors.status` (SUSPENDED/REVOKED), `capability_cert_revocations`, and recovery.
pub fn scenario_21_adr0117_actor_status_and_cert_revocation() -> Result<(), SimError> {
    s21_suspended_actor_chain_gap_and_recovery()?;
    s21_revoked_approver_and_revoked_certs()
}

pub fn run_all_with_seed(seed: u64) -> Result<SimSummary, SimError> {
    scenario_01_valid_admit()?;
    scenario_02_tampered_payload()?;
    scenario_03_forbidden_capability_owner_claim()?;
    scenario_04_step_up_void_requires_approver()?;
    scenario_05_clock_drift_boundary()?;
    scenario_06_unbalanced_and_zero_amount()?;
    scenario_07_reversal_before_parent_pending_then_admitted()?;
    scenario_08_revoked_valid_crypto_quarantines()?;
    scenario_09_revoked_broken_crypto_rejects()?;
    scenario_10_chain_contention_no_fork()?;
    scenario_11_replay_already_applied()?;
    scenario_12_raw_ledger_insert_denied()?;
    scenario_13_bad_seal_rejected_zero_rows()?;
    scenario_14_cashier_cost_isolation()?;
    scenario_15_idle_five_minutes_locks_and_purges()?;
    scenario_16_two_workers_single_chain()?;
    scenario_17_clock_jump_16m_head_unchanged()?;
    scenario_18_adr0111_offline_rollback_and_release()?;
    scenario_19_adr0114_entry_collision_and_no_journal_rows()?;
    scenario_20_offline_multi_device_stale_and_recovery()?;
    scenario_21_adr0117_actor_status_and_cert_revocation()?;
    scenario_22_adr0135_catalog_lww_and_cost_isolation()?;
    scenario_23_adr0135_general_reversal_and_quarantine_dismiss()?;
    scenario_24_adr0135_revoked_device_quarantine_release_and_ttl()?;
    crate::scenarios_12b2::scenario_25_fase12b2_shift_treasury_and_daily_close()?;
    run_seeded_workload(seed)
}

fn s22_submit_server_cost_event(
    env: &mut SetupEnv,
    client: &mut SimClient,
    event_id: EventId,
    event_type: &str,
    body_cbor: &[u8],
    occurred_at_us: i64,
    with_step_up: bool,
) -> Result<SimOutcome, SimError> {
    let prev_hash = env
        .world
        .device_head(&client.device_id())
        .unwrap_or_else(|| Hash32::from_bytes(atago_core::constants::GENESIS_DEVICE_HEAD));
    let mut pkt = client.sign_bypassing_local_hlc(
        event_id,
        event_type,
        body_cbor,
        occurred_at_us,
        prev_hash,
    )?;
    if with_step_up {
        use atago_core::signer::ActorSignerPort;
        let preimage = atago_core::preimage::device_preimage(
            &pkt.device_id,
            &pkt.event_id,
            &pkt.prev_hash,
            pkt.occurred_at_us,
            &pkt.payload,
        );
        let approver_id = env.approver_signer.actor_id();
        let approve_bytes = atago_core::preimage::approve_preimage(&preimage);
        let approve_sig = env.approver_signer.sign_approver_preimage(&approve_bytes)?;
        pkt.approver_actor_id = Some(approver_id);
        pkt.sig_approver_ed25519 = Some(approve_sig);
    }
    let idx = env.world.submit_to_inbox(pkt)?;
    env.world.process_inbox_item(idx)
}

fn s22_submit_catalog_and_check_lww(
    env: &mut SetupEnv,
    c2: &mut SimClient,
    c3: &mut SimClient,
    item_id: ItemId,
) -> Result<(), SimError> {
    let p_new = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: env.client.actor_id(),
        item_id,
        sku: Some("KOP-01".into()),
        item_name: Some("Kopi Tubruk".into()),
        selling_price_minor: Some(18_000),
        cost_price_minor: Some(9_000),
        payout_minor: Some(18_000),
        is_active: Some(true),
    })?;
    let b_new = extract_body_bytes(&p_new)?;
    let ev1 = next_event_id(&mut env.rng);
    let prev1 = env
        .world
        .device_head(&env.client.device_id())
        .unwrap_or_else(|| Hash32::from_bytes(atago_core::constants::GENESIS_DEVICE_HEAD));
    let pkt1 = env.client.sign_bypassing_local_hlc(
        ev1,
        EVENT_TYPE_CATALOG_ITEM_UPSERT,
        &b_new,
        BASE_WALL_MICROS + 10_000,
        prev1,
    )?;
    let i1 = env.world.submit_to_inbox(pkt1)?;
    if env.world.process_inbox_item(i1)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s22 initial upsert failed".into()));
    }

    let p_old = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: c2.actor_id(),
        item_id,
        sku: Some("OLD-SKU".into()),
        item_name: Some("Old Kopi".into()),
        selling_price_minor: Some(12_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: Some(true),
    })?;
    let b_old = extract_body_bytes(&p_old)?;
    let ev2 = next_event_id(&mut env.rng);
    let pkt2 = record_client(
        c2,
        RecordSpec {
            event_id: ev2,
            event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
            body_cbor: &b_old,
            occurred_at_micros: BASE_WALL_MICROS + 5_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let i2 = env.world.submit_to_inbox(pkt2)?;
    if env.world.process_inbox_item(i2)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s22 older upsert failed".into()));
    }

    let p_nostep = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: c2.actor_id(),
        item_id,
        selling_price_minor: Some(20_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;
    let b_nostep = extract_body_bytes(&p_nostep)?;
    let ev_ns = next_event_id(&mut env.rng);
    let pkt_ns = record_client(
        c2,
        RecordSpec {
            event_id: ev_ns,
            event_type: EVENT_TYPE_CATALOG_PRICE_UPDATE,
            body_cbor: &b_nostep,
            occurred_at_micros: BASE_WALL_MICROS + 12_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let ins = env.world.submit_to_inbox(pkt_ns)?;
    if env.world.process_inbox_item(ins)? != SimOutcome::Rejected(RejectCode::StepUpRequired) {
        return Err(SimError::Invariant("s22 expected StepUpRequired".into()));
    }
    let c2_head = env
        .world
        .device_head(&c2.device_id())
        .ok_or_else(|| SimError::Invariant("s22 missing c2 device_head".into()))?;
    let c2_last_at = env.world.device_last_occurred_at(&c2.device_id());
    c2.reconcile_sync_status(
        env.mono,
        &SyncStatusReply {
            horizon: DeviceHorizon {
                device_head_hash: c2_head,
                last_accepted_occurred_at: c2_last_at,
            },
            statuses: vec![
                SyncStatusEntry {
                    event_id: ev2,
                    status: SyncEventStatus::Acked,
                },
                SyncStatusEntry {
                    event_id: ev_ns,
                    status: SyncEventStatus::Rejected(RejectCode::StepUpRequired),
                },
            ],
            server_now_micros: BASE_WALL_MICROS + 12_000,
        },
    )?;

    // Equal-timestamp tie-break between c2 and c3 -> higher EventId bytes wins.
    // Signed server-side directly (bypassing client vault.db Zero-HPP guard) so server-side
    // owner cost/margin isolation assertions remain 100% intact.
    let ev_low = EventId::from_bytes([0x10; UUID_LEN]);
    let ev_high = EventId::from_bytes([0xF0; UUID_LEN]);
    let p_high = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: c3.actor_id(),
        item_id,
        selling_price_minor: Some(21_000),
        cost_price_minor: Some(12_000),
        payout_minor: Some(21_000),
        is_active: None,
    })?;
    let b_high = extract_body_bytes(&p_high)?;
    if s22_submit_server_cost_event(
        env,
        c3,
        ev_high,
        EVENT_TYPE_CATALOG_PRICE_UPDATE,
        &b_high,
        BASE_WALL_MICROS + 20_000,
        true,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant("s22 tie high failed".into()));
    }

    let p_low = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: c2.actor_id(),
        item_id,
        selling_price_minor: Some(10_000),
        cost_price_minor: Some(9_999),
        payout_minor: Some(10_000),
        is_active: None,
    })?;
    let b_low = extract_body_bytes(&p_low)?;
    if s22_submit_server_cost_event(
        env,
        c2,
        ev_low,
        EVENT_TYPE_CATALOG_PRICE_UPDATE,
        &b_low,
        BASE_WALL_MICROS + 20_000,
        true,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant("s22 tie low failed".into()));
    }
    Ok(())
}

/// Fase 10A (ADR-0135): `StrictLww` catalog/price folding, step-up enforcement, `Forbidden`
/// journal guard, tie-breaking, and strict cashier vs owner HPP/margin isolation.
pub fn scenario_22_adr0135_catalog_lww_and_cost_isolation() -> Result<(), SimError> {
    let mut env = setup_standard_env(1220, "s22a")?;
    let mut c2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s22b", env.mono)?;
    let mut c3 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s22c", env.mono)?;
    for c in [&c2, &c3] {
        env.world.enroll_device(
            c.device_id(),
            c.device_ed25519_pub(),
            c.device_mldsa65_pub(),
        );
        env.world.enroll_actor_with_cert(
            c.actor_id(),
            c.actor_ed25519_pub(),
            &[
                EVENT_TYPE_CATALOG_ITEM_UPSERT,
                EVENT_TYPE_CATALOG_PRICE_UPDATE,
            ],
            env.cert_window,
        )?;
    }

    let item_a = ItemId::from_bytes(env.rng.derive_uuid(b"item_a"));
    s22_submit_catalog_and_check_lww(&mut env, &mut c2, &mut c3, item_a)?;

    // Unexpected journal rows on Forbidden event -> Quarantined(UnexpectedJournalRows)
    let (ue1, ue2) = next_entry_pair(&mut env.rng);
    let bad_body = encode(&CborValue::Map(vec![
        (
            KEY_ACTOR_ID,
            CborValue::Bytes(env.client.actor_id().as_bytes()),
        ),
        (
            "entries",
            build_journal_pair(&ue1, &ue2, "CASH", "SALES", 1_000, 1_000),
        ),
    ]))?;
    let ev_bad = next_event_id(&mut env.rng);
    let prev_bad = env
        .world
        .device_head(&env.client.device_id())
        .unwrap_or_else(|| Hash32::from_bytes(atago_core::constants::GENESIS_DEVICE_HEAD));
    let pkt_bad = env.client.sign_bypassing_local_hlc(
        ev_bad,
        EVENT_TYPE_CATALOG_ITEM_UPSERT,
        &bad_body,
        BASE_WALL_MICROS + 30_000,
        prev_bad,
    )?;
    let ib = env.world.submit_to_inbox(pkt_bad)?;
    if env.world.process_inbox_item(ib)?
        != SimOutcome::Quarantined(QuarantineReason::UnexpectedJournalRows)
    {
        return Err(SimError::Invariant(
            "s22 expected UnexpectedJournalRows".into(),
        ));
    }

    let cashier_rows = env.world.read_lww_cashier_catalog(SimRole::CashierReader)?;
    let cat = cashier_rows
        .first()
        .ok_or_else(|| SimError::Invariant("s22 missing cashier catalog row".into()))?;
    if cat.sku.as_deref() != Some("KOP-01") || cat.selling_price_minor != Some(21_000) {
        return Err(SimError::Invariant("s22 LWW catalog mismatch".into()));
    }
    if env
        .world
        .read_lww_owner_costs(SimRole::CashierReader)
        .is_ok()
    {
        return Err(SimError::Invariant(
            "s22 cashier leaked owner cost projection".into(),
        ));
    }
    let owner_rows = env.world.read_lww_owner_costs(SimRole::OwnerReader)?;
    let cost = owner_rows
        .first()
        .ok_or_else(|| SimError::Invariant("s22 missing owner cost row".into()))?;
    if cost.cost_price_minor != Some(12_000)
        || cost.margin_minor != Some(9_000)
        || cost.payout_minor != 21_000
    {
        return Err(SimError::Invariant("s22 owner cost/margin mismatch".into()));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}

/// Fase 10A (`ADR-0024` & `ADR-0041`): general non-POS multiset reversal check and signed owner
/// quarantine dismiss for `DUPLICATE_REVERSAL` only.
pub fn scenario_23_adr0135_general_reversal_and_quarantine_dismiss() -> Result<(), SimError> {
    let mut env = setup_standard_env(1230, "s23a")?;
    let mut c2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s23b", env.mono)?;
    env.world.enroll_device(
        c2.device_id(),
        c2.device_ed25519_pub(),
        c2.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c2.actor_id(),
        c2.actor_ed25519_pub(),
        &[EVENT_TYPE_EXPENSE_REVERSAL],
        env.cert_window,
    )?;

    let exp_id = next_event_id(&mut env.rng);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let exp_body = build_expense_body(
        &env.client.actor_id(),
        &e1,
        &e2,
        "RENT_EXPENSE",
        "CASH",
        150_000,
    )?;
    let exp_pkt = record_client(
        &mut env.client,
        RecordSpec {
            event_id: exp_id,
            event_type: EVENT_TYPE_EXPENSE,
            body_cbor: &exp_body,
            occurred_at_micros: BASE_WALL_MICROS,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let ie = env.world.submit_to_inbox(exp_pkt)?;
    if env.world.process_inbox_item(ie)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s23 expense failed".into()));
    }

    // Wrong-account non-POS reversal -> Rejected(Unbalanced)
    let bad_rev_id = next_event_id(&mut env.rng);
    let (b1, b2) = next_entry_pair(&mut env.rng);
    let bad_body = build_general_reversal_body(
        &c2.actor_id(),
        &exp_id,
        &b1,
        &b2,
        "CASH",
        "WRONG_EXPENSE",
        150_000,
    )?;
    let bad_pkt = record_client(
        &mut c2,
        RecordSpec {
            event_id: bad_rev_id,
            event_type: EVENT_TYPE_EXPENSE_REVERSAL,
            body_cbor: &bad_body,
            occurred_at_micros: BASE_WALL_MICROS + 1_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let ib = env.world.submit_to_inbox(bad_pkt)?;
    if env.world.process_inbox_item(ib)? != SimOutcome::Rejected(RejectCode::Unbalanced) {
        return Err(SimError::Invariant("s23 expected Unbalanced".into()));
    }
    let c2_head = env
        .world
        .device_head(&c2.device_id())
        .unwrap_or_else(|| Hash32::from_bytes(GENESIS_DEVICE_HEAD));
    let c2_last_at = env.world.device_last_occurred_at(&c2.device_id());
    c2.reconcile_sync_status(
        env.mono,
        &SyncStatusReply {
            horizon: DeviceHorizon {
                device_head_hash: c2_head,
                last_accepted_occurred_at: c2_last_at,
            },
            statuses: vec![SyncStatusEntry {
                event_id: bad_rev_id,
                status: SyncEventStatus::Rejected(RejectCode::Unbalanced),
            }],
            server_now_micros: BASE_WALL_MICROS + 1_000,
        },
    )?;

    // Valid flipped reversal -> Admitted
    let rev1_id = next_event_id(&mut env.rng);
    let (r1, r2) = next_entry_pair(&mut env.rng);
    let rev1_body = build_general_reversal_body(
        &env.client.actor_id(),
        &exp_id,
        &r1,
        &r2,
        "CASH",
        "RENT_EXPENSE",
        150_000,
    )?;
    let rev1_pkt = record_client(
        &mut env.client,
        RecordSpec {
            event_id: rev1_id,
            event_type: EVENT_TYPE_EXPENSE_REVERSAL,
            body_cbor: &rev1_body,
            occurred_at_micros: BASE_WALL_MICROS + 2_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let ir1 = env.world.submit_to_inbox(rev1_pkt)?;
    if env.world.process_inbox_item(ir1)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s23 valid reversal failed".into()));
    }

    // Second reversal for same parent -> Quarantined(DuplicateReversal)
    let dup_id = next_event_id(&mut env.rng);
    let (d1, d2) = next_entry_pair(&mut env.rng);
    let dup_body = build_general_reversal_body(
        &c2.actor_id(),
        &exp_id,
        &d1,
        &d2,
        "CASH",
        "RENT_EXPENSE",
        150_000,
    )?;
    let dup_pkt = record_client(
        &mut c2,
        RecordSpec {
            event_id: dup_id,
            event_type: EVENT_TYPE_EXPENSE_REVERSAL,
            body_cbor: &dup_body,
            occurred_at_micros: BASE_WALL_MICROS + 3_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idup = env.world.submit_to_inbox(dup_pkt)?;
    if env.world.process_inbox_item(idup)?
        != SimOutcome::Quarantined(QuarantineReason::DuplicateReversal)
    {
        return Err(SimError::Invariant("s23 expected DuplicateReversal".into()));
    }

    let head_before = env.world.device_head(&c2.device_id());
    let did = env.rng.derive_uuid(b"dismiss_id");
    let ids = [dup_id];
    let ten = env.world.tenant_id();
    let owner_actor = env.owner_actor_id;
    let dcmd = QuarantineDismissCommand {
        tenant_id: &ten,
        dismiss_id: &did,
        actor_id: &owner_actor,
        issued_at_micros: BASE_WALL_MICROS + 10_000,
        reason: "duplicate_expense_reversal",
        event_ids: &ids,
    };
    let owner_key_copy = EdSigningKey::from_bytes(&env.world.owner_key().to_bytes());
    let dsig = sign_quarantine_dismiss(&owner_key_copy, &dcmd)?;
    if env.world.execute_quarantine_dismiss(&dcmd, &dsig)? != 1 {
        return Err(SimError::Invariant("s23 expected dismiss = 1".into()));
    }
    if env.world.execute_quarantine_dismiss(&dcmd, &dsig)? != 0
        || env.world.device_head(&c2.device_id()) != head_before
        || !env.world.quarantined().is_empty()
        || env.world.dismissals().len() != 1
    {
        return Err(SimError::Invariant(
            "s23 dismiss post-state mismatch".into(),
        ));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}

/// Fase 10A (`ADR-0088` & `ADR-0134`): `REVOKED_OR_STALE_DEVICE` cannot release while non-Active,
/// can release once device returns `ACTIVE` within 90d TTL, and fails past 90d TTL.
pub fn scenario_24_adr0135_revoked_device_quarantine_release_and_ttl() -> Result<(), SimError> {
    let mut env = setup_standard_env(1240, "s24a")?;
    env.world
        .set_device_status(&env.client.device_id(), DeviceStatus::Revoked)?;
    let (ev1, out1) = record_and_submit_sale(&mut env, BASE_WALL_MICROS, 25_000, None)?;
    if out1 != SimOutcome::Quarantined(QuarantineReason::RevokedOrStaleDevice) {
        return Err(SimError::Invariant(
            "s24 expected RevokedOrStaleDevice".into(),
        ));
    }

    let ten = env.world.tenant_id();
    let owner_actor = env.owner_actor_id;
    let owner_key_copy = EdSigningKey::from_bytes(&env.world.owner_key().to_bytes());
    let rel1 = env.rng.derive_uuid(b"s24_rel1");
    let ids1 = [ev1];
    let cmd1 = QuarantineReleaseCommand {
        tenant_id: &ten,
        release_id: &rel1,
        actor_id: &owner_actor,
        issued_at_micros: BASE_WALL_MICROS + 1_000,
        event_ids: &ids1,
    };
    let sig1 = sign_quarantine_release(&owner_key_copy, &cmd1)?;
    if env.world.execute_quarantine_release(&cmd1, &sig1).is_ok() {
        return Err(SimError::Invariant(
            "s24 allowed release while device Revoked".into(),
        ));
    }

    env.world
        .set_device_status(&env.client.device_id(), DeviceStatus::Active)?;
    if env.world.execute_quarantine_release(&cmd1, &sig1)? != 1 || env.world.ledger().len() != 1 {
        return Err(SimError::Invariant("s24 reactivated release failed".into()));
    }

    // Expired 90d TTL quarantine event cannot be released even when device returns ACTIVE
    let mut c2 = SimClient::provision(&mut env.rng, env.world.tenant_id(), "s24b", env.mono)?;
    env.world.enroll_device(
        c2.device_id(),
        c2.device_ed25519_pub(),
        c2.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        c2.actor_id(),
        c2.actor_ed25519_pub(),
        &[EVENT_TYPE_SALE],
        env.cert_window,
    )?;
    env.world
        .set_device_status(&c2.device_id(), DeviceStatus::Stale)?;
    let ev2 = next_event_id(&mut env.rng);
    let (s2a, s2b) = next_entry_pair(&mut env.rng);
    let b2 = build_sale_body(&c2.actor_id(), &s2a, &s2b, 15_000, 15_000, None)?;
    let p2 = record_client(
        &mut c2,
        RecordSpec {
            event_id: ev2,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &b2,
            occurred_at_micros: BASE_WALL_MICROS + 2_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let i2 = env.world.submit_to_inbox(p2)?;
    if env.world.process_inbox_item(i2)?
        != SimOutcome::Quarantined(QuarantineReason::RevokedOrStaleDevice)
    {
        return Err(SimError::Invariant("s24 expected Stale quarantine".into()));
    }

    env.world
        .set_device_status(&c2.device_id(), DeviceStatus::Active)?;
    env.world
        .set_clock_now(BASE_WALL_MICROS + 2_000 + QUARANTINE_TTL_MICROS);
    let rel2 = env.rng.derive_uuid(b"s24_rel2");
    let ids2 = [ev2];
    let cmd2 = QuarantineReleaseCommand {
        tenant_id: &ten,
        release_id: &rel2,
        actor_id: &owner_actor,
        issued_at_micros: BASE_WALL_MICROS + 2_000 + QUARANTINE_TTL_MICROS,
        event_ids: &ids2,
    };
    let sig2 = sign_quarantine_release(&owner_key_copy, &cmd2)?;
    if env.world.execute_quarantine_release(&cmd2, &sig2).is_ok() {
        return Err(SimError::Invariant("s24 released past 90d TTL".into()));
    }
    env.world.verify_invariants_and_digest()?;
    Ok(())
}
