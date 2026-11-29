//! Pure test for the Production fixture (Step 6D-3, ADR-0085 keputusan 4). No database.
//! Proves the full `admit()` path under Production returns `Decision::AdmitLedger` for the
//! recorded `c1` fixture (vector_tahap_c "balanced") and `Decision::PendingCausal` for `r91`.
//! This closes the "Batas bukti" gap from ADR-0084 for the pure path.
//!
//! The test skips itself (prints SKIP, returns Ok) when the ML-DSA-65 constants are still
//! `"REPLACE_ME"`. Run `scripts/gen_6d3_fixture.py` once to fill them.

mod production_fixture;

use atago_admit::admit_input::{build_admit_input, AdmitContext};
use atago_admit::admit_material::{payload_hints, AdmitMaterial, PayloadHints};
use atago_admit::apply_plan::{plan_disposition, Disposition};
use atago_admit::inbox::InboxRow;
use atago_admit::lookup_cert::CertMaterial;
use atago_admit::lookup_device::DeviceLookup;
use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::admit_with_outcome;
use atago_core::admit_stages_decide::ParentEvidence;
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::decision::Decision;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::reversal_check::ParentLookup;
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    let bytes = decode_hex(text)?;
    Ok(<[u8; N]>::try_from(bytes.as_slice())?)
}

fn hex_vec(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    decode_hex(text)
}

fn decode_hex(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !text.len().is_multiple_of(2) {
        return Err("odd-length hex".into());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Result<u8, Box<dyn std::error::Error>> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("invalid hex digit: {c:#x}").into()),
    }
}

fn registry() -> Result<TypeRegistry, Box<dyn std::error::Error>> {
    let mut r = TypeRegistry::new();
    r.register_with_policy("sale", &[1], StepUpPolicy::NotRequired)?;
    Ok(r)
}

fn c1_inbox() -> Result<InboxRow, Box<dyn std::error::Error>> {
    Ok(InboxRow {
        tenant_id: hex_array(production_fixture::TENANT_ID_HEX)?,
        event_id: hex_array(production_fixture::C1_EVENT_ID_HEX)?,
        device_id: hex_array(production_fixture::DEVICE_ID_HEX)?,
        prev_hash: [0u8; 32],
        occurred_at_us: production_fixture::OCCURRED_AT_US,
        payload: hex_vec(production_fixture::C1_PAYLOAD_HEX)?,
        sig_ed25519: hex_array(production_fixture::C1_SIG_DEVICE_HEX)?,
        sig_mldsa65: hex_vec(production_fixture::C1_SIG_MLDSA_HEX)?,
        sig_actor_ed25519: hex_array(production_fixture::C1_SIG_ACTOR_HEX)?,
        approver_actor_id: None,
        sig_approver_ed25519: None,
    })
}

fn c1_material() -> Result<AdmitMaterial, Box<dyn std::error::Error>> {
    Ok(AdmitMaterial {
        tenant_id: hex_array(production_fixture::TENANT_ID_HEX)?,
        owner_pub: hex_array(production_fixture::OWNER_PUB_HEX)?,
        device: Some(DeviceLookup {
            record: DeviceRecord {
                device_id: DeviceId::from_bytes(hex_array(production_fixture::DEVICE_ID_HEX)?),
                status: DeviceStatus::Active,
                ed25519_pub: hex_array(production_fixture::DEVICE_PUB_HEX)?,
                mldsa65_pub: hex_array(production_fixture::MLDSA_PUBLIC_KEY_HEX)?,
            },
            head: Hash32::ZERO,
            last_accepted_occurred_at: None,
        }),
        actor: Some(ActorRecord {
            actor_id: ActorId::from_bytes(hex_array(production_fixture::ACTOR_ID_HEX)?),
            ed25519_pub: hex_array(production_fixture::ACTOR_PUB_HEX)?,
            status: ActorStatus::Active,
        }),
        actor_cert: Some(CertMaterial {
            cert_cbor: hex_vec(production_fixture::CERT_HEX)?,
            owner_sig: hex_array(production_fixture::CERT_SIG_HEX)?,
            revoked: false,
        }),
        approver: None,
        parent: None,
    })
}

#[test]
fn c1_fixture_reaches_admit_ledger_through_real_admit() -> TestResult {
    if !production_fixture::fixture_is_ready() {
        eprintln!(
            "SKIP c1_fixture_reaches_admit_ledger_through_real_admit: run scripts/gen_6d3_fixture.py first"
        );
        return Ok(());
    }
    let inbox = c1_inbox()?;
    let material = c1_material()?;
    let registry = registry()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: production_fixture::OCCURRED_AT_US,
        offline_policy: OfflinePolicy::default(),
    };
    let outcome = admit_with_outcome(&build_admit_input(&inbox, &material, &ctx));
    assert_eq!(outcome.decision, Decision::AdmitLedger);

    let plan = match plan_disposition(
        outcome,
        &inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )? {
        Disposition::Apply(plan) => plan,
        Disposition::Reject(code) => return Err(format!("unexpected Reject({code:?})").into()),
    };
    assert_eq!(plan.decision, Decision::AdmitLedger);
    assert_eq!(plan.rows.len(), 2);
    assert_eq!(plan.reversal_of, None);
    assert_eq!(plan.quarantine_reason, None);
    Ok(())
}

#[test]
fn r91_fixture_without_parent_is_pending_causal() -> TestResult {
    if !production_fixture::fixture_is_ready() {
        eprintln!(
            "SKIP r91_fixture_without_parent_is_pending_causal: run scripts/gen_6d3_fixture.py first"
        );
        return Ok(());
    }
    let inbox = InboxRow {
        tenant_id: hex_array(production_fixture::TENANT_ID_HEX)?,
        event_id: hex_array(production_fixture::R91_EVENT_ID_HEX)?,
        device_id: hex_array(production_fixture::DEVICE_ID_HEX)?,
        prev_hash: [0u8; 32],
        occurred_at_us: production_fixture::OCCURRED_AT_US,
        payload: hex_vec(production_fixture::R91_PAYLOAD_HEX)?,
        sig_ed25519: hex_array(production_fixture::R91_SIG_DEVICE_HEX)?,
        sig_mldsa65: hex_vec(production_fixture::R91_SIG_MLDSA_HEX)?,
        sig_actor_ed25519: hex_array(production_fixture::R91_SIG_ACTOR_HEX)?,
        approver_actor_id: None,
        sig_approver_ed25519: None,
    };
    let parent = EventId::from_bytes(hex_array(production_fixture::R91_PARENT_ID_HEX)?);
    let material = AdmitMaterial {
        parent: Some(ParentEvidence {
            parent,
            lookup: ParentLookup::NotFound,
        }),
        ..c1_material()?
    };
    let registry = registry()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: production_fixture::OCCURRED_AT_US,
        offline_policy: OfflinePolicy::default(),
    };
    let outcome = admit_with_outcome(&build_admit_input(&inbox, &material, &ctx));
    assert_eq!(outcome.decision, Decision::PendingCausal);

    let plan = match plan_disposition(
        outcome,
        &inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )? {
        Disposition::Apply(plan) => plan,
        Disposition::Reject(code) => return Err(format!("unexpected Reject({code:?})").into()),
    };
    assert_eq!(plan.reversal_of, Some(parent));
    assert!(plan.rows.is_empty());
    Ok(())
}

#[test]
fn payload_hints_of_c1_yield_the_actor_and_no_parent() -> TestResult {
    if !production_fixture::fixture_is_ready() {
        eprintln!(
            "SKIP payload_hints_of_c1_yield_the_actor_and_no_parent: run scripts/gen_6d3_fixture.py first"
        );
        return Ok(());
    }
    let payload = hex_vec(production_fixture::C1_PAYLOAD_HEX)?;
    let hints = payload_hints(&payload);
    let expected = ActorId::from_bytes(hex_array(production_fixture::ACTOR_ID_HEX)?);
    match hints {
        Some(PayloadHints {
            actor_id,
            reversal_parent: None,
        }) if actor_id == expected => {}
        other => return Err(format!("unexpected hints: {other:?}").into()),
    }
    Ok(())
}
