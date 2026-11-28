//! admit() authorize stage, check #10 with real signed journal events (ADR-0030).
//! Fixtures come from `hitung_vektor_tahap_c.py`: five `sale` events with `body.entries`, each
//! with valid device and actor signatures, so the shape and device stages pass and only the
//! journal can reject. The accepted case is the control for every rejected one.
#![cfg(feature = "foundation-ed25519")]

mod common;
mod vector_004;
mod vector_tahap_c;

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit_stages::{check_device_stage, check_shape, DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{check_authorize_stage, AuthorizeInput, CertificateInput};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, MAX_CLOCK_DRIFT_MICROS, MLDSA65_SIG_LEN,
    UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::ids::{ActorId, DeviceId, Hash32};
use atago_core::type_registry::TypeRegistry;
use vector_tahap_c::{CASES, DEVICE_ID_HEX, OCCURRED_AT_US};

type Boxed = Box<dyn std::error::Error>;
type TestResult = Result<(), Boxed>;

const OK: Result<(), RejectCode> = Ok(());
const UNBALANCED: Result<(), RejectCode> = Err(RejectCode::Unbalanced);

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Boxed> {
    Ok(<[u8; N]>::try_from(hex::decode(text)?.as_slice())?)
}

/// One event of the fixture plus the two inputs the tests vary.
struct Run {
    event_id: [u8; UUID_LEN],
    payload: Vec<u8>,
    sig_device: [u8; ED25519_SIG_LEN],
    sig_actor: [u8; ED25519_SIG_LEN],
    clock_now: i64,
    cert: (Vec<u8>, [u8; ED25519_SIG_LEN]),
}

fn sale_cert() -> Result<(Vec<u8>, [u8; ED25519_SIG_LEN]), Boxed> {
    Ok((hex::decode(common::CERT_HEX)?, hex_array(common::SIG_HEX)?))
}

fn void_cert() -> Result<(Vec<u8>, [u8; ED25519_SIG_LEN]), Boxed> {
    Ok((
        hex::decode(vector_004::ACTOR_CERT_HEX)?,
        hex_array(vector_004::ACTOR_CERT_SIG_HEX)?,
    ))
}

fn run_for(index: usize) -> Result<Run, Boxed> {
    let (_, _, event_id, payload, sig_device, sig_actor) =
        CASES.get(index).ok_or("case index out of range")?;
    Ok(Run {
        event_id: hex_array(event_id)?,
        payload: hex::decode(payload)?,
        sig_device: hex_array(sig_device)?,
        sig_actor: hex_array(sig_actor)?,
        clock_now: OCCURRED_AT_US,
        cert: sale_cert()?,
    })
}

fn execute(run: &Run) -> Result<(), RejectCode> {
    let bad = |_: Boxed| RejectCode::Malformed;
    let device_id: [u8; UUID_LEN] = hex_array(DEVICE_ID_HEX).map_err(bad)?;
    let prev = [0u8; HASH_LEN];
    let mldsa = vec![0u8; MLDSA65_SIG_LEN];
    let mut registry = TypeRegistry::new();
    registry
        .register("sale", &[1])
        .map_err(|_| RejectCode::Malformed)?;
    let shape_input = ShapeInput {
        envelope: RawEnvelope {
            event_id: &run.event_id,
            device_id: &device_id,
            device_prev_hash: &prev,
            sig_ed25519: &run.sig_device,
            sig_mldsa65: &mldsa,
            sig_actor_ed25519: &run.sig_actor,
            sig_approver_ed25519: None,
            approver_actor_id: None,
        },
        payload: &run.payload,
        occurred_at_micros: OCCURRED_AT_US,
        registry: &registry,
    };
    let shaped = check_shape(&shape_input)?;
    let device = DeviceRecord {
        mldsa65_pub: [0u8; atago_core::constants::MLDSA65_PUBKEY_LEN],
        device_id: DeviceId::from_bytes(device_id),
        status: DeviceStatus::Active,
        ed25519_pub: hex_array(vector_004::DEVICE_PUB_HEX).map_err(bad)?,
    };
    let actor = ActorRecord {
        actor_id: ActorId::from_bytes(hex_array(vector_004::ACTOR_ID_HEX).map_err(bad)?),
        ed25519_pub: hex_array(vector_004::ACTOR_PUB_HEX).map_err(bad)?,
        status: ActorStatus::Active,
    };
    let head = Hash32::from_bytes(prev);
    let device_input = DeviceStageInput {
        device_record: Some(&device),
        actor_record: Some(&actor),
        device_head: &head,
    };
    let authenticated = check_device_stage(
        &shaped,
        &device_input,
        atago_core::admit_profile::AdmitProfile::Foundation,
    )?;
    let tenant: [u8; UUID_LEN] = hex_array(common::TENANT_ID_HEX).map_err(bad)?;
    let owner: [u8; ED25519_PUBKEY_LEN] = hex_array(common::OWNER_PUB_HEX).map_err(bad)?;
    let input = AuthorizeInput {
        tenant_id: &tenant,
        owner_pub: &owner,
        clock_now_micros: run.clock_now,
        offline_policy: OfflinePolicy::default(),
        admission_mode: AdmissionMode::Initial {
            prev_device_occurred_at: None,
        },
        actor_cert: Some(CertificateInput {
            bytes: &run.cert.0,
            owner_sig: &run.cert.1,
            revoked: false,
        }),
        approver: None,
    };
    check_authorize_stage(authenticated, &input).map(|_| ())
}

#[test]
fn every_fixture_case_gets_the_journal_result() -> TestResult {
    assert!(CASES.iter().any(|case| case.1), "need an accepted control");
    assert!(CASES.iter().any(|case| !case.1), "need rejected cases");
    for (index, case) in CASES.iter().enumerate() {
        let expected = if case.1 { OK } else { UNBALANCED };
        assert_eq!(execute(&run_for(index)?), expected, "case: {}", case.0);
    }
    Ok(())
}

#[test]
fn check_9_runs_before_check_10() -> TestResult {
    let drift = i64::try_from(MAX_CLOCK_DRIFT_MICROS)?;
    for (index, case) in CASES.iter().enumerate().filter(|(_, case)| !case.1) {
        let mut run = run_for(index)?;
        run.clock_now = OCCURRED_AT_US - drift - 1;
        assert_eq!(
            execute(&run),
            Err(RejectCode::ClockDrift),
            "case: {}",
            case.0
        );
    }
    Ok(())
}

#[test]
fn check_10_runs_before_check_11() -> TestResult {
    for (index, case) in CASES.iter().enumerate() {
        let mut run = run_for(index)?;
        run.cert = void_cert()?;
        let expected = if case.1 {
            Err(RejectCode::ForbiddenCapability)
        } else {
            UNBALANCED
        };
        assert_eq!(execute(&run), expected, "case: {}", case.0);
    }
    Ok(())
}

#[test]
fn a_malformed_payload_is_malformed_before_the_journal_is_read() -> TestResult {
    let index = CASES
        .iter()
        .position(|case| !case.1)
        .ok_or("need a rejected case")?;
    let mut run = run_for(index)?;
    run.payload.push(0x00);
    assert_eq!(execute(&run), Err(RejectCode::Malformed));
    Ok(())
}
