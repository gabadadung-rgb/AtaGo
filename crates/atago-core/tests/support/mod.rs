//! Support for `admit_first_failure_wins.rs` and `admit_section9.rs` (ADR-0026 item 6,
//! ADR-0027, ADR-0032).
//!
//! A `Scenario` owns the raw bytes of one event and everything `admit()` reads. The base event is
//! a valid sale. `scenario_with` first picks the payload variant (balanced or not, reversal or
//! not) from the whole set of defects, then applies the other defects, which do not depend on each
//! other. So the order in which defects are listed cannot hide one of them.
//!
//! The tests declare `common`, `vector_004`, `vector_tahap_c` and `vector_tahap_d` at their root;
//! this module reads them through `crate::`.

#![allow(dead_code)]

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit_with_outcome, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::{DecideInput, ParentEvidence};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::MLDSA65_PUBKEY_LEN;
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, MAX_CLOCK_DRIFT_MICROS, MLDSA65_SIG_LEN,
    UUID_LEN,
};
use atago_core::decision::{AdmitOutcome, Decision};
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::preimage::device_preimage;
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};

type Boxed = Box<dyn std::error::Error>;

/// One kind of defect. Each is injected alone or in pairs by the tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defect {
    BadLength,
    TrailingByte,
    UnknownType,
    NoDevice,
    BadDeviceSig,
    BadActorSig,
    ChainGap,
    ClockDrift,
    Unbalanced,
    NoCertificate,
    StepUpMissing,
    DeviceRevoked,
    ReversalNoParent,
}

/// An actor certificate and its owner signature.
type Certificate = (Vec<u8>, [u8; ED25519_SIG_LEN]);

/// The bytes and lookups of one event, ready for `admit()`.
pub struct Scenario {
    event_id: Vec<u8>,
    device_id: [u8; UUID_LEN],
    device_prev_hash: [u8; HASH_LEN],
    device_head: [u8; HASH_LEN],
    sig_device: [u8; ED25519_SIG_LEN],
    sig_actor: [u8; ED25519_SIG_LEN],
    mldsa: Vec<u8>,
    mldsa_pub: [u8; MLDSA65_PUBKEY_LEN],
    profile: AdmitProfile,
    payload: Vec<u8>,
    occurred_at: i64,
    clock_now: i64,
    offline_policy: OfflinePolicy,
    admission_mode: AdmissionMode,
    registry: TypeRegistry,
    status: DeviceStatus,
    known_device: bool,
    cert: Option<Certificate>,
    tenant: [u8; UUID_LEN],
    owner: [u8; ED25519_PUBKEY_LEN],
    device_pub: [u8; ED25519_PUBKEY_LEN],
    actor_pub: [u8; ED25519_PUBKEY_LEN],
    actor_id: [u8; UUID_LEN],
}

/// Hex of one fixture case: event id, payload, device signature, actor signature.
struct CaseHex {
    event_id: &'static str,
    payload: &'static str,
    sig_device: &'static str,
    sig_actor: &'static str,
}

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Boxed> {
    Ok(<[u8; N]>::try_from(hex::decode(text)?.as_slice())?)
}

/// A case of `vector_tahap_c` (journal fixtures), found by name.
fn tahap_c_case(name: &str) -> Result<CaseHex, Boxed> {
    let c = crate::vector_tahap_c::CASES
        .iter()
        .find(|c| c.0 == name)
        .ok_or("missing tahap C case")?;
    Ok(CaseHex {
        event_id: c.2,
        payload: c.3,
        sig_device: c.4,
        sig_actor: c.5,
    })
}

/// A case of `vector_tahap_d` (reversal, fake role, approver in body), found by name.
fn tahap_d_case(name: &str) -> Result<CaseHex, Boxed> {
    let c = crate::vector_tahap_d::CASES
        .iter()
        .find(|c| c.0 == name)
        .ok_or("missing tahap D case")?;
    Ok(CaseHex {
        event_id: c.1,
        payload: c.2,
        sig_device: c.3,
        sig_actor: c.4,
    })
}

/// Picks the fixture for the payload variant. All four are `sale` events of the same device.
fn case_hex(unbalanced: bool, reversal: bool) -> Result<CaseHex, Boxed> {
    match (reversal, unbalanced) {
        (true, true) => tahap_d_case("reversal_unbalanced"),
        (true, false) => tahap_d_case("reversal_valid"),
        (false, true) => tahap_c_case("debit_not_equal_credit"),
        (false, false) => tahap_c_case("balanced"),
    }
}

/// Registry with one type at schema 1.
fn registry_with(type_name: &str, policy: StepUpPolicy) -> Result<TypeRegistry, Boxed> {
    let mut registry = TypeRegistry::new();
    registry
        .register_with_policy(type_name, &[1], policy)
        .map_err(|_| "registry")?;
    Ok(registry)
}

/// The certificate of Vektor Emas 003: allows the `sale` action only.
fn sale_cert() -> Result<Certificate, Boxed> {
    Ok((
        hex::decode(crate::common::CERT_HEX)?,
        hex_array(crate::common::SIG_HEX)?,
    ))
}

/// Valid scenario for one fixture case, one registry and one actor certificate.
fn build(case: &CaseHex, registry: TypeRegistry, cert: Certificate) -> Result<Scenario, Boxed> {
    let occurred_at = crate::vector_tahap_d::OCCURRED_AT_US;
    Ok(Scenario {
        event_id: hex::decode(case.event_id)?,
        device_id: hex_array(crate::vector_tahap_d::DEVICE_ID_HEX)?,
        device_prev_hash: [0u8; HASH_LEN],
        device_head: [0u8; HASH_LEN],
        sig_device: hex_array(case.sig_device)?,
        sig_actor: hex_array(case.sig_actor)?,
        mldsa: vec![0u8; MLDSA65_SIG_LEN],
        mldsa_pub: [0u8; MLDSA65_PUBKEY_LEN],
        profile: AdmitProfile::Foundation,
        payload: hex::decode(case.payload)?,
        occurred_at,
        clock_now: occurred_at,
        offline_policy: OfflinePolicy::default(),
        admission_mode: AdmissionMode::Initial {
            prev_device_occurred_at: None,
        },
        registry,
        status: DeviceStatus::Active,
        known_device: true,
        cert: Some(cert),
        tenant: hex_array(crate::common::TENANT_ID_HEX)?,
        owner: hex_array(crate::common::OWNER_PUB_HEX)?,
        device_pub: hex_array(crate::vector_004::DEVICE_PUB_HEX)?,
        actor_pub: hex_array(crate::vector_004::ACTOR_PUB_HEX)?,
        actor_id: hex_array(crate::vector_004::ACTOR_ID_HEX)?,
    })
}

fn flip_first_bit(signature: &mut [u8; ED25519_SIG_LEN]) {
    if let Some(byte) = signature.get_mut(0) {
        *byte ^= 1;
    }
}

/// Applies one defect that does not change the payload variant or the registry policy.
fn apply(scenario: &mut Scenario, defect: Defect) -> Result<(), Boxed> {
    match defect {
        Defect::BadLength => {
            scenario.event_id.pop();
        }
        Defect::TrailingByte => scenario.payload.push(0),
        Defect::UnknownType => scenario.registry = TypeRegistry::new(),
        Defect::NoDevice => scenario.known_device = false,
        Defect::BadDeviceSig => flip_first_bit(&mut scenario.sig_device),
        Defect::BadActorSig => flip_first_bit(&mut scenario.sig_actor),
        Defect::ChainGap => scenario.device_head = [1u8; HASH_LEN],
        Defect::ClockDrift => {
            let drift = i64::try_from(MAX_CLOCK_DRIFT_MICROS)?;
            scenario.clock_now = scenario.occurred_at - drift - 1;
        }
        Defect::NoCertificate => scenario.cert = None,
        Defect::DeviceRevoked => scenario.status = DeviceStatus::Revoked,
        // Chosen before the build: they decide the payload variant or the registry policy.
        Defect::Unbalanced | Defect::StepUpMissing | Defect::ReversalNoParent => {}
    }
    Ok(())
}

/// A valid `sale` event with the given defects. The list order does not matter.
pub fn scenario_with(defects: &[Defect]) -> Result<Scenario, Boxed> {
    let has = |defect: Defect| defects.contains(&defect);
    let case = case_hex(has(Defect::Unbalanced), has(Defect::ReversalNoParent))?;
    let policy = if has(Defect::StepUpMissing) {
        StepUpPolicy::Required
    } else {
        StepUpPolicy::NotRequired
    };
    let mut scenario = build(&case, registry_with("sale", policy)?, sale_cert()?)?;
    for defect in defects {
        apply(&mut scenario, *defect)?;
    }
    Ok(scenario)
}

/// A `sale` event of one named journal fixture of `vector_tahap_c`, with no other defect.
pub fn sale_scenario_named(name: &str) -> Result<Scenario, Boxed> {
    build(
        &tahap_c_case(name)?,
        registry_with("sale", StepUpPolicy::NotRequired)?,
        sale_cert()?,
    )
}

/// A `price_change` event whose signed body says `role = Owner`. The certificate is still the
/// sale certificate, so the answer must be FORBIDDEN_CAPABILITY (SAD section 9).
pub fn owner_role_scenario() -> Result<Scenario, Boxed> {
    build(
        &tahap_d_case("price_change_owner_role")?,
        registry_with("price_change", StepUpPolicy::NotRequired)?,
        sale_cert()?,
    )
}

/// A `void` event (step-up type). The signed payload names an approver inside `body`, but the
/// envelope carries no approver, so the answer must be STEP_UP_REQUIRED.
pub fn void_scenario_approver_only_in_body() -> Result<Scenario, Boxed> {
    let cert = (
        hex::decode(crate::vector_004::ACTOR_CERT_HEX)?,
        hex_array(crate::vector_004::ACTOR_CERT_SIG_HEX)?,
    );
    build(
        &tahap_d_case("void_approver_in_body")?,
        registry_with("void", StepUpPolicy::Required)?,
        cert,
    )
}

/// Sets the caller's clock to `occurred_at` plus `offset_micros` (negative = clock behind).
pub fn with_clock_offset(scenario: &mut Scenario, offset_micros: i64) {
    scenario.clock_now = scenario.occurred_at + offset_micros;
}

/// Flips one bit of the payload byte at `index`. Does nothing if `index` is out of range.
pub fn flip_payload_bit(scenario: &mut Scenario, index: usize) {
    if let Some(byte) = scenario.payload.get_mut(index) {
        *byte ^= 1;
    }
}

pub fn occurred_at(scenario: &Scenario) -> i64 {
    scenario.occurred_at
}

pub fn set_admission_mode(scenario: &mut Scenario, mode: AdmissionMode) {
    scenario.admission_mode = mode;
}

pub fn set_offline_policy(scenario: &mut Scenario, policy: OfflinePolicy) {
    scenario.offline_policy = policy;
}

/// Runs the public `admit()` with no parent evidence.
pub fn run(scenario: &Scenario) -> Decision {
    run_with_parent(scenario, None)
}

/// Runs `admit_with_outcome()` with no parent evidence.
pub fn run_outcome(scenario: &Scenario) -> AdmitOutcome {
    run_outcome_with_parent(scenario, None)
}

/// Runs the public `admit()` with the caller's answer about the reversal parent.
pub fn run_with_parent(scenario: &Scenario, evidence: Option<&ParentEvidence>) -> Decision {
    run_outcome_with_parent(scenario, evidence).decision
}

/// Runs `admit_with_outcome()` with the caller's answer about the reversal parent.
pub fn run_outcome_with_parent(
    scenario: &Scenario,
    evidence: Option<&ParentEvidence>,
) -> AdmitOutcome {
    let device = DeviceRecord {
        device_id: DeviceId::from_bytes(scenario.device_id),
        status: scenario.status,
        ed25519_pub: scenario.device_pub,
        mldsa65_pub: scenario.mldsa_pub,
    };
    let actor = ActorRecord {
        actor_id: ActorId::from_bytes(scenario.actor_id),
        ed25519_pub: scenario.actor_pub,
        status: ActorStatus::Active,
    };
    let head = Hash32::from_bytes(scenario.device_head);
    let input = AdmitInput {
        profile: scenario.profile,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id: &scenario.event_id,
                device_id: &scenario.device_id,
                device_prev_hash: &scenario.device_prev_hash,
                sig_ed25519: &scenario.sig_device,
                sig_mldsa65: &scenario.mldsa,
                sig_actor_ed25519: &scenario.sig_actor,
                sig_approver_ed25519: None,
                approver_actor_id: None,
            },
            payload: &scenario.payload,
            occurred_at_micros: scenario.occurred_at,
            registry: &scenario.registry,
        },
        device: DeviceStageInput {
            device_record: scenario.known_device.then_some(&device),
            actor_record: Some(&actor),
            device_head: &head,
        },
        authorize: AuthorizeInput {
            tenant_id: &scenario.tenant,
            owner_pub: &scenario.owner,
            clock_now_micros: scenario.clock_now,
            offline_policy: scenario.offline_policy,
            admission_mode: scenario.admission_mode,
            actor_cert: scenario.cert.as_ref().map(|(bytes, sig)| CertificateInput {
                bytes,
                owner_sig: sig,
                revoked: false,
            }),
            approver: None,
        },
        decide: DecideInput {
            parent_evidence: evidence,
        },
    };
    admit_with_outcome(&input)
}

// ---------------------------------------------------------------------------------------------
// Helpers for `admit_robustness.rs` and `admit_determinism.rs` (Step 2, slice D2).
// They only change what the caller of `admit()` would hand over; no rule is written here.
// ---------------------------------------------------------------------------------------------

/// Constants of the SplitMix64 generator (Steele, Lea, Flood). Not secret, not for crypto:
/// only a fixed-seed source of test bytes, so every run sees the same inputs.
const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
const SPLITMIX_MUL_1: u64 = 0xBF58_476D_1CE4_E5B9;
const SPLITMIX_MUL_2: u64 = 0x94D0_49BB_1331_11EB;
const SPLITMIX_SHIFT_1: u32 = 30;
const SPLITMIX_SHIFT_2: u32 = 27;
const SPLITMIX_SHIFT_3: u32 = 31;

/// Small deterministic random generator with a fixed seed.
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(SPLITMIX_GAMMA);
        let mut z = self.state;
        z = (z ^ (z >> SPLITMIX_SHIFT_1)).wrapping_mul(SPLITMIX_MUL_1);
        z = (z ^ (z >> SPLITMIX_SHIFT_2)).wrapping_mul(SPLITMIX_MUL_2);
        z ^ (z >> SPLITMIX_SHIFT_3)
    }

    /// `len` pseudo-random bytes.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            for byte in self.next_u64().to_le_bytes() {
                if out.len() < len {
                    out.push(byte);
                }
            }
        }
        out
    }

    /// A value in `0..bound`. Returns 0 when `bound` is 0.
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }
}

/// Replaces the signed payload bytes (the signatures are NOT recomputed).
pub fn set_payload(scenario: &mut Scenario, payload: Vec<u8>) {
    scenario.payload = payload;
}

/// A copy of the payload bytes of the scenario.
pub fn payload_of(scenario: &Scenario) -> Vec<u8> {
    scenario.payload.clone()
}

/// Replaces both Ed25519 signatures.
pub fn set_signatures(
    scenario: &mut Scenario,
    device: [u8; ED25519_SIG_LEN],
    actor: [u8; ED25519_SIG_LEN],
) {
    scenario.sig_device = device;
    scenario.sig_actor = actor;
}

/// Replaces the device, actor and owner public keys the caller hands to `admit()`.
pub fn set_public_keys(
    scenario: &mut Scenario,
    device: [u8; ED25519_PUBKEY_LEN],
    actor: [u8; ED25519_PUBKEY_LEN],
    owner: [u8; ED25519_PUBKEY_LEN],
) {
    scenario.device_pub = device;
    scenario.actor_pub = actor;
    scenario.owner = owner;
}

/// Sets `occurred_at` and the caller's clock to any values. Changing `occurred_at` breaks the
/// signatures on purpose: the signed preimage contains it.
pub fn set_times(scenario: &mut Scenario, occurred_at: i64, clock_now: i64) {
    scenario.occurred_at = occurred_at;
    scenario.clock_now = clock_now;
}

/// Replaces the ML-DSA-65 field by `len` zero bytes (any length other than the fixed one is
/// wrong, check #1).
pub fn set_mldsa_len(scenario: &mut Scenario, len: usize) {
    scenario.mldsa = vec![0u8; len];
}

/// Replaces the `event_id` field by `len` zero bytes (any length other than 16 is wrong).
pub fn set_event_id_len(scenario: &mut Scenario, len: usize) {
    scenario.event_id = vec![0u8; len];
}

/// Hex of the device preimage the scenario signs (SAD 4.2). Used to prove that signed fixture
/// data (ADR-0036) belongs to the scenario and is not stale.
pub fn device_preimage_hex(scenario: &Scenario) -> Result<String, Boxed> {
    let device_id = DeviceId::from_bytes(scenario.device_id);
    let event_id = EventId::try_from_slice(&scenario.event_id)?;
    let prev = Hash32::from_bytes(scenario.device_prev_hash);
    let built = device_preimage(
        &device_id,
        &event_id,
        &prev,
        scenario.occurred_at,
        &scenario.payload,
    );
    Ok(hex::encode(built.as_slice()))
}

/// Selects the admission profile. Scenarios start on `Foundation` (ADR-0036).
pub fn set_profile(scenario: &mut Scenario, profile: AdmitProfile) {
    scenario.profile = profile;
}

/// Replaces the device ML-DSA-65 public key the caller hands to `admit()`.
pub fn set_mldsa_pub(scenario: &mut Scenario, key: [u8; MLDSA65_PUBKEY_LEN]) {
    scenario.mldsa_pub = key;
}

/// Replaces the ML-DSA-65 signature field (any length other than the fixed one is check #1).
pub fn set_mldsa(scenario: &mut Scenario, signature: Vec<u8>) {
    scenario.mldsa = signature;
}

/// Replaces the actor capability certificate and its owner signature.
pub fn set_cert(scenario: &mut Scenario, cert: Vec<u8>, owner_sig: [u8; ED25519_SIG_LEN]) {
    scenario.cert = Some((cert, owner_sig));
}
