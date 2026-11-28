//! Pure tests for Step 6D-2 (ADR-0084): `payload_hints` and `build_admit_input`. No database.
//!
//! The success path of `admit()` under `Production` needs a valid ML-DSA-65 signature, which
//! this crate cannot sign (ADR-0084 section "Batas bukti"). These tests therefore prove two
//! things: every inbox column lands in the right `AdmitInput` field, and the input reaches the
//! real `admit()` (REJECT paths that need no valid signature).

use atago_admit::admit_input::{build_admit_input, build_admit_input_with_mode, AdmitContext};
use atago_admit::admit_material::{payload_hints, AdmitMaterial, PayloadHints};
use atago_admit::inbox::InboxRow;
use atago_admit::lookup_cert::CertMaterial;
use atago_admit::lookup_device::DeviceLookup;
use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::admit;
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages_decide::ParentEvidence;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{
    KEY_ACTOR_ID, KEY_BODY, KEY_REVERSAL_OF, KEY_SCHEMA, KEY_TYPE, MLDSA65_PUBKEY_LEN,
    MLDSA65_SIG_LEN,
};
use atago_core::decision::{Decision, RejectCode};
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_payload;
use atago_core::reversal_check::ParentLookup;
use atago_core::type_registry::TypeRegistry;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EVENT_TYPE: &str = "test.event";
const SCHEMA: u64 = 1;
const CLOCK_NOW_US: i64 = 1_700_000_000_000_000;
const OCCURRED_AT_US: i64 = 1_700_000_000_000_001;
const INBOX_TENANT: [u8; 16] = [0x01; 16];
const VERIFIED_TENANT: [u8; 16] = [0x02; 16];
const EVENT: [u8; 16] = [0x03; 16];
const DEVICE: [u8; 16] = [0x04; 16];
const ACTOR: [u8; 16] = [0x05; 16];
const APPROVER: [u8; 16] = [0x06; 16];
const PARENT: [u8; 16] = [0x07; 16];
const DEVICE_PREV: [u8; 32] = [0x08; 32];
const DEVICE_HEAD: [u8; 32] = [0x09; 32];
const OWNER_PUB: [u8; 32] = [0x0A; 32];
const SIG_DEVICE: [u8; 64] = [0x0B; 64];
const SIG_ACTOR: [u8; 64] = [0x0C; 64];
const SIG_APPROVER: [u8; 64] = [0x0D; 64];
const SIG_MLDSA_BYTE: u8 = 0x0E;
const CERT_BYTES: [u8; 5] = [1, 2, 3, 4, 5];
const CERT_SIG: [u8; 64] = [0x0F; 64];

fn actor_id() -> ActorId {
    ActorId::from_bytes(ACTOR)
}

fn plain_payload() -> Result<Vec<u8>, atago_core::error::DomainError> {
    encode_payload(SCHEMA, EVENT_TYPE, &actor_id())
}

fn payload_with_reversal(reversal_of: &[u8]) -> Result<Vec<u8>, atago_core::error::DomainError> {
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&ACTOR)),
        (KEY_REVERSAL_OF, CborValue::Bytes(reversal_of)),
    ]);
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(SCHEMA)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE)),
        (KEY_BODY, body),
    ]);
    encode(&root)
}

fn inbox_with(payload: Vec<u8>) -> InboxRow {
    InboxRow {
        tenant_id: INBOX_TENANT,
        event_id: EVENT,
        device_id: DEVICE,
        prev_hash: DEVICE_PREV,
        occurred_at_us: OCCURRED_AT_US,
        payload,
        sig_ed25519: SIG_DEVICE,
        sig_mldsa65: vec![SIG_MLDSA_BYTE; MLDSA65_SIG_LEN],
        sig_actor_ed25519: SIG_ACTOR,
        approver_actor_id: None,
        sig_approver_ed25519: None,
    }
}

fn device_lookup() -> DeviceLookup {
    DeviceLookup {
        record: DeviceRecord {
            device_id: DeviceId::from_bytes(DEVICE),
            status: DeviceStatus::Active,
            ed25519_pub: [0x11; 32],
            mldsa65_pub: [0x22; MLDSA65_PUBKEY_LEN],
        },
        head: Hash32::from_bytes(DEVICE_HEAD),
        last_accepted_occurred_at: None,
    }
}

fn actor_record(id: [u8; 16]) -> ActorRecord {
    ActorRecord {
        actor_id: ActorId::from_bytes(id),
        ed25519_pub: [0x33; 32],
        status: ActorStatus::Active,
    }
}

fn cert() -> CertMaterial {
    CertMaterial {
        cert_cbor: CERT_BYTES.to_vec(),
        owner_sig: CERT_SIG,
        revoked: false,
    }
}

fn empty_material() -> AdmitMaterial {
    AdmitMaterial {
        tenant_id: VERIFIED_TENANT,
        owner_pub: OWNER_PUB,
        device: None,
        actor: None,
        actor_cert: None,
        approver: None,
        parent: None,
    }
}

fn registry_with_type() -> Result<TypeRegistry, atago_core::error::DomainError> {
    let mut registry = TypeRegistry::new();
    registry.register(EVENT_TYPE, &[SCHEMA])?;
    Ok(registry)
}

// ---------- payload_hints ----------

#[test]
fn hints_of_a_valid_payload_give_the_actor_and_no_parent() -> TestResult {
    let hints = payload_hints(&plain_payload()?);
    assert_eq!(
        hints,
        Some(PayloadHints {
            actor_id: actor_id(),
            reversal_parent: None
        })
    );
    Ok(())
}

#[test]
fn hints_of_a_reversal_give_its_parent() -> TestResult {
    let hints = payload_hints(&payload_with_reversal(&PARENT)?);
    assert_eq!(
        hints,
        Some(PayloadHints {
            actor_id: actor_id(),
            reversal_parent: Some(EventId::from_bytes(PARENT))
        })
    );
    Ok(())
}

#[test]
fn a_payload_that_is_not_cbor_gives_no_hints() {
    assert_eq!(payload_hints(&[0xFF, 0x00, 0x13]), None);
    assert_eq!(payload_hints(&[0x00]), None);
}

#[test]
fn a_payload_without_the_required_keys_gives_no_hints() -> TestResult {
    let root = CborValue::Map(vec![(KEY_SCHEMA, CborValue::Uint(SCHEMA))]);
    assert_eq!(payload_hints(&encode(&root)?), None);
    Ok(())
}

#[test]
fn a_reversal_of_that_is_not_16_bytes_keeps_the_actor_and_drops_the_parent() -> TestResult {
    for bad in [&PARENT[..15], &[0x07_u8; 17][..], &[0_u8; 0][..]] {
        let hints = payload_hints(&payload_with_reversal(bad)?);
        assert_eq!(
            hints,
            Some(PayloadHints {
                actor_id: actor_id(),
                reversal_parent: None
            }),
            "reversal_of of {} bytes",
            bad.len()
        );
    }
    Ok(())
}

#[test]
fn a_reversal_of_its_own_event_is_still_read_because_admit_rejects_it() -> TestResult {
    let hints = payload_hints(&payload_with_reversal(&EVENT)?);
    assert_eq!(
        hints.and_then(|found| found.reversal_parent),
        Some(EventId::from_bytes(EVENT))
    );
    Ok(())
}

// ---------- build_admit_input: field mapping ----------

#[test]
fn every_envelope_column_lands_in_its_own_field() -> TestResult {
    let mut inbox = inbox_with(plain_payload()?);
    inbox.approver_actor_id = Some(APPROVER);
    inbox.sig_approver_ed25519 = Some(SIG_APPROVER);
    let material = empty_material();
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let input = build_admit_input(&inbox, &material, &ctx);
    let envelope = input.shape.envelope;
    assert_eq!(envelope.event_id, &EVENT[..]);
    assert_eq!(envelope.device_id, &DEVICE[..]);
    assert_eq!(envelope.device_prev_hash, &DEVICE_PREV[..]);
    assert_eq!(envelope.sig_ed25519, &SIG_DEVICE[..]);
    assert_eq!(envelope.sig_actor_ed25519, &SIG_ACTOR[..]);
    assert_eq!(envelope.sig_mldsa65, inbox.sig_mldsa65.as_slice());
    assert_eq!(envelope.sig_approver_ed25519, Some(&SIG_APPROVER[..]));
    assert_eq!(envelope.approver_actor_id, Some(&APPROVER[..]));
    assert_eq!(input.shape.payload, inbox.payload.as_slice());
    assert_eq!(input.shape.occurred_at_micros, OCCURRED_AT_US);
    assert!(std::ptr::eq(input.shape.registry, &registry));
    assert_eq!(input.authorize.clock_now_micros, CLOCK_NOW_US);
    Ok(())
}

#[test]
fn an_envelope_without_approver_gives_no_approver_fields() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let material = empty_material();
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let input = build_admit_input(&inbox, &material, &ctx);
    assert_eq!(input.shape.envelope.sig_approver_ed25519, None);
    assert_eq!(input.shape.envelope.approver_actor_id, None);
    Ok(())
}

#[test]
fn the_device_chain_position_is_the_inbox_prev_hash_and_the_head_is_the_stored_head() -> TestResult
{
    let inbox = inbox_with(plain_payload()?);
    let mut material = empty_material();
    material.device = Some(device_lookup());
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let input = build_admit_input(&inbox, &material, &ctx);
    assert_eq!(input.shape.envelope.device_prev_hash, &DEVICE_PREV[..]);
    assert_eq!(*input.device.device_head, Hash32::from_bytes(DEVICE_HEAD));
    assert_eq!(
        input.device.device_record,
        material.device.as_ref().map(|found| &found.record)
    );
    Ok(())
}

#[test]
fn a_missing_device_gives_no_record_and_a_zero_head() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let material = empty_material();
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let input = build_admit_input(&inbox, &material, &ctx);
    assert!(input.device.device_record.is_none());
    assert_eq!(*input.device.device_head, Hash32::ZERO);
    Ok(())
}

#[test]
fn the_tenant_comes_from_the_material_and_not_from_the_inbox() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let material = empty_material();
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let input = build_admit_input(&inbox, &material, &ctx);
    assert_eq!(*input.authorize.tenant_id, VERIFIED_TENANT);
    assert_ne!(*input.authorize.tenant_id, inbox.tenant_id);
    assert_eq!(*input.authorize.owner_pub, OWNER_PUB);
    Ok(())
}

#[test]
fn actor_certificate_and_record_are_passed_as_found() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let mut material = empty_material();
    material.actor = Some(actor_record(ACTOR));
    material.actor_cert = Some(cert());
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let input = build_admit_input(&inbox, &material, &ctx);
    assert_eq!(input.device.actor_record, material.actor.as_ref());
    let given = input
        .authorize
        .actor_cert
        .map(|c| (c.bytes.to_vec(), *c.owner_sig));
    assert_eq!(given, Some((CERT_BYTES.to_vec(), CERT_SIG)));
    Ok(())
}

#[test]
fn the_approver_is_passed_only_when_the_material_has_one() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let none = empty_material();
    assert!(build_admit_input(&inbox, &none, &ctx)
        .authorize
        .approver
        .is_none());

    let mut some = empty_material();
    some.approver = Some((actor_record(APPROVER), cert()));
    let input = build_admit_input(&inbox, &some, &ctx);
    let approver = input.authorize.approver;
    assert_eq!(
        approver.map(|a| a.record.actor_id),
        Some(ActorId::from_bytes(APPROVER))
    );
    assert_eq!(
        approver.map(|a| (a.cert.bytes.to_vec(), *a.cert.owner_sig)),
        Some((CERT_BYTES.to_vec(), CERT_SIG))
    );
    Ok(())
}

#[test]
fn parent_evidence_is_passed_as_given_and_absent_stays_absent() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let none = empty_material();
    assert!(build_admit_input(&inbox, &none, &ctx)
        .decide
        .parent_evidence
        .is_none());

    let mut some = empty_material();
    let evidence = ParentEvidence {
        parent: EventId::from_bytes(PARENT),
        lookup: ParentLookup::Found,
    };
    some.parent = Some(evidence);
    let input = build_admit_input(&inbox, &some, &ctx);
    assert_eq!(input.decide.parent_evidence, Some(&evidence));
    Ok(())
}

#[test]
fn the_profile_is_always_production() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let material = empty_material();
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let input = build_admit_input(&inbox, &material, &ctx);
    assert!(matches!(input.profile, AdmitProfile::Production));
    Ok(())
}

// ---------- the input reaches the real admit() under Production ----------

#[test]
fn a_payload_that_is_not_cbor_is_rejected_as_malformed() {
    let inbox = inbox_with(vec![0xFF, 0x00, 0x13]);
    let material = empty_material();
    let registry = TypeRegistry::new();
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let decision = admit(&build_admit_input(&inbox, &material, &ctx));
    assert_eq!(decision, Decision::Reject(RejectCode::Malformed));
}

#[test]
fn an_unregistered_type_is_rejected_as_unknown_type() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let material = empty_material();
    let registry = TypeRegistry::new();
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let decision = admit(&build_admit_input(&inbox, &material, &ctx));
    assert_eq!(decision, Decision::Reject(RejectCode::UnknownType));
    Ok(())
}

#[test]
fn a_missing_device_is_rejected_as_unknown_device() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let material = empty_material();
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let decision = admit(&build_admit_input(&inbox, &material, &ctx));
    assert_eq!(decision, Decision::Reject(RejectCode::UnknownDevice));
    Ok(())
}

#[test]
fn a_registered_device_with_a_bad_device_signature_is_rejected_as_bad_device_sig() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let mut material = empty_material();
    material.device = Some(device_lookup());
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };
    let decision = admit(&build_admit_input(&inbox, &material, &ctx));
    assert_eq!(decision, Decision::Reject(RejectCode::BadDeviceSig));
    Ok(())
}

#[test]
fn prev_device_occurred_at_and_pending_reprocess_mode_are_forwarded() -> TestResult {
    let inbox = inbox_with(plain_payload()?);
    let mut material = empty_material();
    let mut dev = device_lookup();
    dev.last_accepted_occurred_at = Some(OCCURRED_AT_US - 5_000);
    material.device = Some(dev);
    let registry = registry_with_type()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: CLOCK_NOW_US,
        offline_policy: OfflinePolicy::default(),
    };

    let initial = build_admit_input(&inbox, &material, &ctx);
    assert_eq!(
        initial.authorize.admission_mode,
        AdmissionMode::Initial {
            prev_device_occurred_at: Some(OCCURRED_AT_US - 5_000),
        }
    );

    let reprocess = build_admit_input_with_mode(
        &inbox,
        &material,
        &ctx,
        AdmissionMode::PendingReprocess {
            parked_at_micros: OCCURRED_AT_US + 10_000,
        },
    );
    assert_eq!(
        reprocess.authorize.admission_mode,
        AdmissionMode::PendingReprocess {
            parked_at_micros: OCCURRED_AT_US + 10_000,
        }
    );
    Ok(())
}
