//! Contract tests for Fase 12B-4 gamma4 `E-258`:
//! `tender_saga_takeover` closed-key CBOR wire, `bill_snapshot_digest` canonical preimage,
//! `register_12b4_types`, and real `atago_core::admit()` (`Production` profile) verification.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{ApproverMaterial, AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::DecideInput;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{
    APPROVE_SIGNATURE_PREFIX, CAP_CERT_SIGNATURE_PREFIX, GENESIS_DEVICE_HEAD, HASH_LEN,
    KEY_ACTOR_ID, KEY_BODY, KEY_ENTRIES, KEY_EXT, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA,
    KEY_TYPE, UUID_LEN,
};
use atago_core::decision::{Decision, RejectCode};
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::error::DomainError;
use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32, ItemId, LocationId};
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::sale_container::ContainerRow;
use atago_core::sale_pricing::{RoundingDirection, TaxMode};
use atago_core::sale_v2::PriceBookCode;
use atago_core::signer::{
    sign_ed25519_with_seed, DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner,
};
use atago_core::tender_saga_takeover::{
    compute_bill_snapshot_digest, encode_tender_saga_takeover, parse_tender_saga_takeover,
    register_tender_saga_takeover_type, validate_tender_saga_takeover, BillSnapshotInput,
    BillSnapshotLineInput, TenderSagaTakeoverOutcome, TenderSagaTakeoverSpec,
    EVENT_TYPE_TENDER_SAGA_TAKEOVER, EXT_NS_TENDER_SAGA, TENDER_SAGA_TAKEOVER_SCHEMA_VERSION,
};
use atago_core::type_registry::{JournalPolicy, TimePolicy, TypeRegistry};
use atago_core::type_registry_12b4::register_12b4_types;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct DetEntropy(u8);
impl EntropyPort for DetEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        for byte in buf.iter_mut() {
            self.0 = self.0.wrapping_add(17);
            *byte = self.0;
        }
        Ok(())
    }
}

fn sample_bill_snapshot() -> BillSnapshotInput {
    BillSnapshotInput {
        location_id: [0x11; UUID_LEN],
        price_book_code: PriceBookCode::WalkIn,
        customer_id: Some([0x22; UUID_LEN]),
        order_label: "Meja 7".to_owned(),
        tax_mode: TaxMode::Exclusive,
        service_charge_bps: 0,
        service_charge_minor: 0,
        tax_bps: 1_000,
        tax_minor: 5_000,
        manual_discount_minor: 0,
        rounding_direction: RoundingDirection::None,
        rounding_minor: 0,
        container_sales_minor: 0,
        container_deposit_minor: 0,
        net_payable_minor: 55_000,
        lines: vec![BillSnapshotLineInput {
            item_id: ItemId::from_bytes([0x33; UUID_LEN]),
            uom_code: "PCS".to_owned(),
            qty_scaled: 20_000,
            base_qty_scaled: 20_000,
            unit_price_minor: 25_000,
            line_subtotal_minor: 50_000,
            line_discount_minor: 0,
            line_net_minor: 50_000,
            serial_numbers: Vec::new(),
        }],
        containers: vec![ContainerRow {
            container_item_id: ItemId::from_bytes([0x44; UUID_LEN]),
            sold_full_qty_scaled: 10_000,
            empty_returned_qty_scaled: 10_000,
            bought_or_deposit_qty_scaled: 0,
            loan_qty_scaled: 0,
        }],
    }
}

fn sample_takeover_spec(digest: [u8; HASH_LEN]) -> TenderSagaTakeoverSpec {
    TenderSagaTakeoverSpec {
        actor_id: ActorId::from_bytes([0xB2; UUID_LEN]),
        saga_id: [0x55; UUID_LEN],
        location_id: LocationId::from_bytes([0x11; UUID_LEN]),
        from_actor_id: ActorId::from_bytes([0xA1; UUID_LEN]),
        bill_snapshot_digest: digest,
        net_payable_minor: 55_000,
        captured_total_minor: 30_000,
        captured_external_legs_count: 1,
        outcome: TenderSagaTakeoverOutcome::ClaimedForCompletion,
        note: "Pergantian shift sore".to_owned(),
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::TenderSagaTakeover,
            threshold_value: 0,
            observed_value: 30_000,
        },
    }
}

#[test]
fn bill_snapshot_digest_is_deterministic_and_sensitive_to_every_bill_field() -> TestResult {
    let base = sample_bill_snapshot();
    let d1 = compute_bill_snapshot_digest(&base)?;
    let d2 = compute_bill_snapshot_digest(&base)?;
    assert_eq!(d1, d2);
    assert_ne!(d1, [0u8; HASH_LEN]);

    let mut changed_net = base.clone();
    changed_net.net_payable_minor = 56_000;
    assert_ne!(compute_bill_snapshot_digest(&changed_net)?, d1);

    let mut changed_qty = base.clone();
    if let Some(first) = changed_qty.lines.first_mut() {
        first.qty_scaled = 30_000;
    }
    assert_ne!(compute_bill_snapshot_digest(&changed_qty)?, d1);

    let mut changed_label = base.clone();
    changed_label.order_label = "Meja 8".to_owned();
    assert_ne!(compute_bill_snapshot_digest(&changed_label)?, d1);

    let mut changed_customer = base.clone();
    changed_customer.customer_id = None;
    assert_ne!(compute_bill_snapshot_digest(&changed_customer)?, d1);

    let mut nil_loc = base.clone();
    nil_loc.location_id = [0u8; UUID_LEN];
    assert_eq!(
        compute_bill_snapshot_digest(&nil_loc),
        Err(DomainError::InvalidPosPayload)
    );

    let mut empty_lines = base;
    empty_lines.lines.clear();
    assert_eq!(
        compute_bill_snapshot_digest(&empty_lines),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn tender_saga_takeover_roundtrips_both_outcomes_and_rejects_violations() -> TestResult {
    let digest = compute_bill_snapshot_digest(&sample_bill_snapshot())?;
    for outcome in [
        TenderSagaTakeoverOutcome::ClaimedForCompletion,
        TenderSagaTakeoverOutcome::ClaimedForCompensation,
    ] {
        let mut spec = sample_takeover_spec(digest);
        spec.outcome = outcome;
        let encoded = encode_tender_saga_takeover(&spec)?;
        let decoded = parse_tender_saga_takeover(&encoded)?;
        assert_eq!(decoded, spec);
    }

    let mut no_note = sample_takeover_spec(digest);
    no_note.note = String::new();
    let encoded_no_note = encode_tender_saga_takeover(&no_note)?;
    assert_eq!(parse_tender_saga_takeover(&encoded_no_note)?, no_note);

    let mut same_actor = sample_takeover_spec(digest);
    same_actor.from_actor_id = same_actor.actor_id;
    assert_eq!(
        validate_tender_saga_takeover(&same_actor),
        Err(DomainError::InvalidPosPayload)
    );

    let mut wrong_reason = sample_takeover_spec(digest);
    wrong_reason.step_up.reason_code = StepUpReasonCode::SaleReversal;
    assert_eq!(
        validate_tender_saga_takeover(&wrong_reason),
        Err(DomainError::InvalidPosPayload)
    );

    let mut nonzero_threshold = sample_takeover_spec(digest);
    nonzero_threshold.step_up.threshold_value = 1;
    assert_eq!(
        validate_tender_saga_takeover(&nonzero_threshold),
        Err(DomainError::InvalidPosPayload)
    );

    let mut wrong_observed = sample_takeover_spec(digest);
    wrong_observed.step_up.observed_value = 29_999;
    assert_eq!(
        validate_tender_saga_takeover(&wrong_observed),
        Err(DomainError::InvalidPosPayload)
    );

    let mut zero_legs = sample_takeover_spec(digest);
    zero_legs.captured_external_legs_count = 0;
    assert_eq!(
        validate_tender_saga_takeover(&zero_legs),
        Err(DomainError::InvalidPosPayload)
    );

    let mut nine_legs = sample_takeover_spec(digest);
    nine_legs.captured_external_legs_count = 9;
    assert_eq!(
        validate_tender_saga_takeover(&nine_legs),
        Err(DomainError::InvalidPosPayload)
    );

    let mut over_captured = sample_takeover_spec(digest);
    over_captured.captured_total_minor = 55_001;
    over_captured.step_up.observed_value = 55_001;
    assert_eq!(
        validate_tender_saga_takeover(&over_captured),
        Err(DomainError::InvalidPosPayload)
    );

    let with_entries = encode(&CborValue::Map(vec![
        (
            KEY_SCHEMA,
            CborValue::Uint(TENDER_SAGA_TAKEOVER_SCHEMA_VERSION),
        ),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_TENDER_SAGA_TAKEOVER)),
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&[0xB2; UUID_LEN])),
                (KEY_ENTRIES, CborValue::MapList(Vec::new())),
                (
                    KEY_EXT,
                    CborValue::Map(vec![(EXT_NS_TENDER_SAGA, CborValue::Map(Vec::new()))]),
                ),
            ]),
        ),
    ]))?;
    assert_eq!(
        parse_tender_saga_takeover(&with_entries),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn register_12b4_types_and_admit_production_enforce_step_up_and_forbidden_journal() -> TestResult {
    let mut registry = TypeRegistry::new();
    register_12b4_types(&mut registry)?;
    assert!(registry.requires_step_up(EVENT_TYPE_TENDER_SAGA_TAKEOVER));
    assert_eq!(
        registry.journal_policy(EVENT_TYPE_TENDER_SAGA_TAKEOVER),
        JournalPolicy::Forbidden
    );
    assert_eq!(
        registry.time_policy(EVENT_TYPE_TENDER_SAGA_TAKEOVER),
        TimePolicy::OfflinePos
    );

    let mut solo_reg = TypeRegistry::new();
    register_tender_saga_takeover_type(&mut solo_reg)?;
    assert!(solo_reg.requires_step_up(EVENT_TYPE_TENDER_SAGA_TAKEOVER));

    let tenant_id = [0x01; UUID_LEN];
    let device_id = DeviceId::from_bytes([0x02; UUID_LEN]);
    let actor_id = ActorId::from_bytes([0xB2; UUID_LEN]);
    let approver_id = ActorId::from_bytes([0xC3; UUID_LEN]);
    let event_id = EventId::from_bytes([0xE4; UUID_LEN]);
    let now_us: i64 = 1_765_800_000_000_000;

    let owner_seed = [0x10; 32];
    let owner_pub = ed25519_dalek::SigningKey::from_bytes(&owner_seed)
        .verifying_key()
        .to_bytes();
    let dev_ed_seed = [0x20; 32];
    let dev_ed_pub = ed25519_dalek::SigningKey::from_bytes(&dev_ed_seed)
        .verifying_key()
        .to_bytes();
    let mldsa_signer =
        SoftwareMldsa65DeviceSigner::new(device_id, zeroize::Zeroizing::new([0x30; 32]))?;
    let dev_mldsa_pub = mldsa_signer.public_key_bytes();
    let actor_seed = [0x40; 32];
    let actor_pub = ed25519_dalek::SigningKey::from_bytes(&actor_seed)
        .verifying_key()
        .to_bytes();
    let approver_seed = [0x50; 32];
    let approver_pub = ed25519_dalek::SigningKey::from_bytes(&approver_seed)
        .verifying_key()
        .to_bytes();

    let digest = compute_bill_snapshot_digest(&sample_bill_snapshot())?;
    let payload = encode_tender_saga_takeover(&sample_takeover_spec(digest))?;
    let prev_hash = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
    let preimage = device_preimage(&device_id, &event_id, &prev_hash, now_us, &payload);
    let sig_dev_ed = sign_ed25519_with_seed(&dev_ed_seed, &preimage);
    let mut entropy = DetEntropy(9);
    let sig_dev_mldsa = mldsa_signer.sign_device_preimage_mldsa65(&preimage, &mut entropy)?;
    let sig_actor = sign_ed25519_with_seed(&actor_seed, &preimage);
    let mut approve_msg = Vec::with_capacity(APPROVE_SIGNATURE_PREFIX.len() + preimage.len());
    approve_msg.extend_from_slice(APPROVE_SIGNATURE_PREFIX);
    approve_msg.extend_from_slice(&preimage);
    let sig_approver = sign_ed25519_with_seed(&approver_seed, &approve_msg);

    let actor_cert_cbor = encode(&CborValue::Map(vec![
        (
            "actions",
            CborValue::TextList(vec![EVENT_TYPE_TENDER_SAGA_TAKEOVER]),
        ),
        ("actor_id", CborValue::Bytes(actor_id.as_bytes())),
        (
            KEY_NOT_AFTER,
            CborValue::Uint(u64::try_from(now_us + 3_600_000_000)?),
        ),
        (
            KEY_NOT_BEFORE,
            CborValue::Uint(u64::try_from(now_us - 60_000_000)?),
        ),
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&tenant_id)),
    ]))?;
    let mut actor_cert_msg =
        Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + actor_cert_cbor.len());
    actor_cert_msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    actor_cert_msg.extend_from_slice(&actor_cert_cbor);
    let actor_cert_sig = sign_ed25519_with_seed(&owner_seed, &actor_cert_msg);

    let approver_cert_cbor = encode(&CborValue::Map(vec![
        ("actions", CborValue::TextList(vec!["approve"])),
        ("actor_id", CborValue::Bytes(approver_id.as_bytes())),
        (
            KEY_NOT_AFTER,
            CborValue::Uint(u64::try_from(now_us + 3_600_000_000)?),
        ),
        (
            KEY_NOT_BEFORE,
            CborValue::Uint(u64::try_from(now_us - 60_000_000)?),
        ),
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&tenant_id)),
    ]))?;
    let mut approver_cert_msg =
        Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + approver_cert_cbor.len());
    approver_cert_msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    approver_cert_msg.extend_from_slice(&approver_cert_cbor);
    let approver_cert_sig = sign_ed25519_with_seed(&owner_seed, &approver_cert_msg);

    let device_rec = DeviceRecord {
        device_id,
        status: DeviceStatus::Active,
        ed25519_pub: dev_ed_pub,
        mldsa65_pub: dev_mldsa_pub,
    };
    let actor_rec = ActorRecord {
        actor_id,
        status: ActorStatus::Active,
        ed25519_pub: actor_pub,
    };
    let approver_rec = ActorRecord {
        actor_id: approver_id,
        status: ActorStatus::Active,
        ed25519_pub: approver_pub,
    };

    let valid_decision = admit(&AdmitInput {
        profile: AdmitProfile::Production,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id: event_id.as_bytes(),
                device_id: device_id.as_bytes(),
                device_prev_hash: prev_hash.as_bytes(),
                sig_ed25519: &sig_dev_ed,
                sig_mldsa65: &sig_dev_mldsa,
                sig_actor_ed25519: &sig_actor,
                sig_approver_ed25519: Some(&sig_approver),
                approver_actor_id: Some(approver_id.as_bytes()),
            },
            payload: &payload,
            occurred_at_micros: now_us,
            registry: &registry,
        },
        device: DeviceStageInput {
            device_record: Some(&device_rec),
            actor_record: Some(&actor_rec),
            device_head: &prev_hash,
        },
        authorize: AuthorizeInput {
            tenant_id: &tenant_id,
            owner_pub: &owner_pub,
            clock_now_micros: now_us,
            offline_policy: OfflinePolicy::default(),
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: Some(CertificateInput {
                bytes: &actor_cert_cbor,
                owner_sig: &actor_cert_sig,
                revoked: false,
            }),
            approver: Some(ApproverMaterial {
                record: &approver_rec,
                cert: CertificateInput {
                    bytes: &approver_cert_cbor,
                    owner_sig: &approver_cert_sig,
                    revoked: false,
                },
            }),
        },
        decide: DecideInput {
            parent_evidence: None,
        },
    });
    assert_eq!(valid_decision, Decision::AdmitLedger);

    let missing_step_up = admit(&AdmitInput {
        profile: AdmitProfile::Production,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id: event_id.as_bytes(),
                device_id: device_id.as_bytes(),
                device_prev_hash: prev_hash.as_bytes(),
                sig_ed25519: &sig_dev_ed,
                sig_mldsa65: &sig_dev_mldsa,
                sig_actor_ed25519: &sig_actor,
                sig_approver_ed25519: None,
                approver_actor_id: None,
            },
            payload: &payload,
            occurred_at_micros: now_us,
            registry: &registry,
        },
        device: DeviceStageInput {
            device_record: Some(&device_rec),
            actor_record: Some(&actor_rec),
            device_head: &prev_hash,
        },
        authorize: AuthorizeInput {
            tenant_id: &tenant_id,
            owner_pub: &owner_pub,
            clock_now_micros: now_us,
            offline_policy: OfflinePolicy::default(),
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: Some(CertificateInput {
                bytes: &actor_cert_cbor,
                owner_sig: &actor_cert_sig,
                revoked: false,
            }),
            approver: None,
        },
        decide: DecideInput {
            parent_evidence: None,
        },
    });
    assert_eq!(
        missing_step_up,
        Decision::Reject(RejectCode::StepUpRequired)
    );
    Ok(())
}
