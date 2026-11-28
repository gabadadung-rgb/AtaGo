//! admit() assembly, authorize stage: checks #9, #11, #12 after the device stage (ADR-0030).
//! The base is the Vektor Emas 004 step-up event ("void") with its real signatures and
//! certificates. Each case changes exactly one thing from the base, except the two-defect
//! cases that test priority. Every rejection class has an accepted control.
//! Check #10 needs a signed payload with `entries`; see the fixture note at the end.
#![cfg(feature = "foundation-ed25519")]

mod vector_004;

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit_stages::{check_device_stage, check_shape, DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{
    check_authorize_stage, ApproverMaterial, AuthorizeInput, CertificateInput,
};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, MAX_CLOCK_DRIFT_MICROS, MLDSA65_SIG_LEN,
    UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::ids::{ActorId, DeviceId, Hash32};
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use vector_004::{
    ACTOR_CERT_HEX, ACTOR_CERT_SIG_HEX, ACTOR_ID_HEX, ACTOR_PUB_HEX, APPROVER_CERT_HEX,
    APPROVER_CERT_SIG_HEX, APPROVER_CERT_VARIANTS, APPROVER_ID_HEX, APPROVER_PUB_HEX,
    DEVICE_ID_HEX, DEVICE_PREV_HASH_HEX, EVENT_ID_HEX, OCCURRED_AT_US, OWNER_PUB_HEX, PAYLOAD_HEX,
    SIG_ACTOR_HEX, SIG_APPROVER_HEX, SIG_DEVICE_HEX, TENANT_ID_HEX, WRONG_APPROVER_SIGNATURES,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Boxed = Box<dyn std::error::Error>;

const OK: Result<(), RejectCode> = Ok(());

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Boxed> {
    Ok(<[u8; N]>::try_from(hex::decode(text)?.as_slice())?)
}

fn flip_bit<const N: usize>(mut bytes: [u8; N], index: usize) -> [u8; N] {
    if let Some(byte) = bytes.get_mut(index) {
        *byte ^= 1;
    }
    bytes
}

fn drift_micros() -> Result<i64, Boxed> {
    Ok(i64::try_from(MAX_CLOCK_DRIFT_MICROS)?)
}

/// Everything the three stages read, owned, so a test can break exactly one field.
#[derive(Clone)]
struct Scenario {
    clock_now: i64,
    tenant_id: [u8; UUID_LEN],
    owner_pub: [u8; ED25519_PUBKEY_LEN],
    actor_cert: Option<(Vec<u8>, [u8; ED25519_SIG_LEN])>,
    approver_record: Option<ActorRecord>,
    approver_cert: (Vec<u8>, [u8; ED25519_SIG_LEN]),
    envelope_approver_id: Option<[u8; UUID_LEN]>,
    envelope_approver_sig: Option<[u8; ED25519_SIG_LEN]>,
    require_step_up: bool,
}

fn actor_record(id_hex: &str, pub_hex: &str) -> Result<ActorRecord, Boxed> {
    Ok(ActorRecord {
        actor_id: ActorId::from_bytes(hex_array(id_hex)?),
        ed25519_pub: hex_array(pub_hex)?,
        status: ActorStatus::Active,
    })
}

fn base() -> Result<Scenario, Boxed> {
    Ok(Scenario {
        clock_now: OCCURRED_AT_US,
        tenant_id: hex_array(TENANT_ID_HEX)?,
        owner_pub: hex_array(OWNER_PUB_HEX)?,
        actor_cert: Some((hex::decode(ACTOR_CERT_HEX)?, hex_array(ACTOR_CERT_SIG_HEX)?)),
        approver_record: Some(actor_record(APPROVER_ID_HEX, APPROVER_PUB_HEX)?),
        approver_cert: (
            hex::decode(APPROVER_CERT_HEX)?,
            hex_array(APPROVER_CERT_SIG_HEX)?,
        ),
        envelope_approver_id: Some(hex_array(APPROVER_ID_HEX)?),
        envelope_approver_sig: Some(hex_array(SIG_APPROVER_HEX)?),
        require_step_up: true,
    })
}

/// Runs shape, device and authorize stages and returns the first reject code.
fn run(scenario: &Scenario) -> Result<(), RejectCode> {
    let to_malformed = |_: Boxed| RejectCode::Malformed;
    let device_id: [u8; UUID_LEN] = hex_array(DEVICE_ID_HEX).map_err(to_malformed)?;
    let event_id: [u8; UUID_LEN] = hex_array(EVENT_ID_HEX).map_err(to_malformed)?;
    let prev: [u8; HASH_LEN] = hex_array(DEVICE_PREV_HASH_HEX).map_err(to_malformed)?;
    let sig_device: [u8; ED25519_SIG_LEN] = hex_array(SIG_DEVICE_HEX).map_err(to_malformed)?;
    let sig_actor: [u8; ED25519_SIG_LEN] = hex_array(SIG_ACTOR_HEX).map_err(to_malformed)?;
    let payload = hex::decode(PAYLOAD_HEX).map_err(|_| RejectCode::Malformed)?;
    let mldsa = vec![0u8; MLDSA65_SIG_LEN];
    let policy = if scenario.require_step_up {
        StepUpPolicy::Required
    } else {
        StepUpPolicy::NotRequired
    };
    let mut registry = TypeRegistry::new();
    registry
        .register_with_policy("void", &[1], policy)
        .map_err(|_| RejectCode::Malformed)?;
    let envelope = RawEnvelope {
        event_id: &event_id,
        device_id: &device_id,
        device_prev_hash: &prev,
        sig_ed25519: &sig_device,
        sig_mldsa65: &mldsa,
        sig_actor_ed25519: &sig_actor,
        sig_approver_ed25519: scenario
            .envelope_approver_sig
            .as_ref()
            .map(|s| s.as_slice()),
        approver_actor_id: scenario.envelope_approver_id.as_ref().map(|s| s.as_slice()),
    };
    let shape_input = ShapeInput {
        envelope,
        payload: &payload,
        occurred_at_micros: OCCURRED_AT_US,
        registry: &registry,
    };
    let shaped = check_shape(&shape_input)?;
    let device_record = DeviceRecord {
        mldsa65_pub: [0u8; atago_core::constants::MLDSA65_PUBKEY_LEN],
        device_id: DeviceId::from_bytes(device_id),
        status: DeviceStatus::Active,
        ed25519_pub: hex_array(vector_004::DEVICE_PUB_HEX).map_err(to_malformed)?,
    };
    let actor = actor_record(ACTOR_ID_HEX, ACTOR_PUB_HEX).map_err(to_malformed)?;
    let head = Hash32::from_bytes(prev);
    let device_input = DeviceStageInput {
        device_record: Some(&device_record),
        actor_record: Some(&actor),
        device_head: &head,
    };
    let authenticated = check_device_stage(
        &shaped,
        &device_input,
        atago_core::admit_profile::AdmitProfile::Foundation,
    )?;
    let approver = scenario
        .approver_record
        .as_ref()
        .map(|record| ApproverMaterial {
            record,
            cert: CertificateInput {
                bytes: &scenario.approver_cert.0,
                owner_sig: &scenario.approver_cert.1,
                revoked: false,
            },
        });
    let input = AuthorizeInput {
        tenant_id: &scenario.tenant_id,
        owner_pub: &scenario.owner_pub,
        clock_now_micros: scenario.clock_now,
        offline_policy: OfflinePolicy::default(),
        admission_mode: AdmissionMode::Initial {
            prev_device_occurred_at: None,
        },
        actor_cert: scenario
            .actor_cert
            .as_ref()
            .map(|(bytes, sig)| CertificateInput {
                bytes,
                owner_sig: sig,
                revoked: false,
            }),
        approver,
    };
    check_authorize_stage(authenticated, &input).map(|_| ())
}

fn assert_case(scenario: &Scenario, expected: Result<(), RejectCode>, label: &str) {
    assert_eq!(run(scenario), expected, "case: {label}");
}

#[test]
fn the_base_step_up_event_passes_all_three_stages() -> TestResult {
    assert_case(&base()?, OK, "base");
    Ok(())
}

#[test]
fn check_09_boundary_is_exactly_fifteen_minutes_ahead_and_allows_past() -> TestResult {
    let drift = drift_micros()?;
    for (label, delta, expected) in [
        ("15min behind", drift, OK),
        ("15min ahead", -drift, OK),
        ("15min+1us behind (past)", drift + 1, OK),
        (
            "15min+1us ahead (future)",
            -drift - 1,
            Err(RejectCode::ClockDrift),
        ),
    ] {
        let mut scenario = base()?;
        scenario.clock_now = OCCURRED_AT_US + delta;
        assert_case(&scenario, expected, label);
    }
    Ok(())
}

#[test]
fn check_11_missing_or_wrong_certificate_is_forbidden() -> TestResult {
    let forbidden = Err(RejectCode::ForbiddenCapability);
    let mut none = base()?;
    none.actor_cert = None;
    assert_case(&none, forbidden, "actor_cert None");

    let mut bad_sig = base()?;
    bad_sig.actor_cert = Some((
        hex::decode(ACTOR_CERT_HEX)?,
        flip_bit(hex_array(ACTOR_CERT_SIG_HEX)?, 0),
    ));
    assert_case(&bad_sig, forbidden, "owner signature wrong");

    let mut tenant = base()?;
    tenant.tenant_id = flip_bit(tenant.tenant_id, UUID_LEN - 1);
    assert_case(&tenant, forbidden, "session tenant differs");

    let mut other_actor = base()?;
    other_actor.actor_cert = Some((
        hex::decode(APPROVER_CERT_HEX)?,
        hex_array(APPROVER_CERT_SIG_HEX)?,
    ));
    assert_case(&other_actor, forbidden, "certificate of another actor");
    Ok(())
}

#[test]
fn check_12_missing_pieces_are_step_up_required() -> TestResult {
    let required = Err(RejectCode::StepUpRequired);
    let mut no_material = base()?;
    no_material.approver_record = None;
    assert_case(&no_material, required, "no approver material");

    let mut no_sig = base()?;
    no_sig.envelope_approver_sig = None;
    assert_case(&no_sig, required, "id without signature");

    let mut no_id = base()?;
    no_id.envelope_approver_id = None;
    assert_case(&no_id, required, "signature without id");

    let mut mismatch = base()?;
    mismatch.approver_record = Some(actor_record(ACTOR_ID_HEX, ACTOR_PUB_HEX)?);
    assert_case(&mismatch, required, "record id differs from envelope id");
    Ok(())
}

#[test]
fn check_12_wrong_signatures_and_certificates() -> TestResult {
    let required = Err(RejectCode::StepUpRequired);
    for (label, sig_hex) in WRONG_APPROVER_SIGNATURES {
        let mut scenario = base()?;
        scenario.envelope_approver_sig = Some(hex_array(sig_hex)?);
        assert_case(&scenario, required, label);
    }
    for (label, accepted, cert_hex, sig_hex) in APPROVER_CERT_VARIANTS {
        let mut scenario = base()?;
        scenario.approver_cert = (hex::decode(cert_hex)?, hex_array(sig_hex)?);
        let expected = if *accepted { OK } else { required };
        assert_case(&scenario, expected, label);
    }
    Ok(())
}

#[test]
fn non_step_up_type_ignores_approver_fields_and_absence() -> TestResult {
    let mut with_fields = base()?;
    with_fields.require_step_up = false;
    assert_case(&with_fields, OK, "approver fields present, type not risky");

    let mut without = with_fields.clone();
    without.approver_record = None;
    without.envelope_approver_id = None;
    without.envelope_approver_sig = None;
    assert_case(&without, OK, "approver fields absent, type not risky");
    Ok(())
}

#[test]
fn first_failure_wins_between_neighbouring_checks() -> TestResult {
    let mut drift_and_cert = base()?;
    drift_and_cert.clock_now = OCCURRED_AT_US - drift_micros()? - 1;
    drift_and_cert.actor_cert = None;
    assert_case(
        &drift_and_cert,
        Err(RejectCode::ClockDrift),
        "#9 before #11",
    );

    let mut cert_and_approver = base()?;
    cert_and_approver.actor_cert = None;
    cert_and_approver.approver_record = None;
    assert_case(
        &cert_and_approver,
        Err(RejectCode::ForbiddenCapability),
        "#11 before #12",
    );
    Ok(())
}

// Fixture note (ADR-0030): checks #10 and "#9 vs #10", "#10 vs #11" need a payload with
// `entries` and valid device and actor signatures. No such vector exists yet. Generate it with
// an independent script (hitung_vektor_tahap_c.py) and add the cases then.
