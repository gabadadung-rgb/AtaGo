//! Contract tests for `quick_sku_create` (`H2-R1-alpha`, `ADR-0176` Rev. 3 D3d,
//! `ADR-0178` D-2 = (a), decisions D1-D2 & D12).

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit_with_outcome, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::DecideInput;
use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, parse_catalog_item_upsert_payload,
    register_catalog_lww_types, CatalogItemUpsertSpec, EVENT_TYPE_CATALOG_ITEM_UPSERT,
    KEY_COST_PRICE_MINOR, KEY_IS_ACTIVE, KEY_ITEM_ID, KEY_ITEM_NAME, KEY_PAYOUT_MINOR,
    KEY_SELLING_PRICE_MINOR, KEY_SKU, MAX_CATALOG_ITEM_NAME_BYTES,
};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{
    CAP_CERT_SIGNATURE_PREFIX, KEY_ACTIONS, KEY_ACTOR_ID, KEY_BODY, KEY_NOT_AFTER, KEY_NOT_BEFORE,
    KEY_SCHEMA, KEY_TENANT_ID, KEY_TYPE, MAX_AMOUNT_MINOR, MAX_CLOCK_DRIFT_MICROS,
};
use atago_core::decision::{AdmitOutcome, Decision, QuarantineReason, RejectCode};
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32, ItemId};
use atago_core::payload_shape::check_payload_bytes;
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::quick_sku_create::{
    encode_quick_sku_create_body, encode_quick_sku_create_payload, format_quick_sku_code,
    is_valid_quick_sku_code, parse_quick_sku_create_payload, register_quick_sku_create_type,
    QuickSkuCreateSpec, EVENT_TYPE_QUICK_SKU_CREATE, QUICK_SKU_CODE_LEN,
    QUICK_SKU_CREATE_SCHEMA_VERSION, QUICK_SKU_PREFIX,
};
use atago_core::signer::{
    sign_ed25519_with_seed, DeviceMldsaSignerPort, DeviceSignerPort, SoftwareEd25519DeviceSigner,
    SoftwareMldsa65DeviceSigner,
};
use atago_core::type_registry::{JournalPolicy, TimePolicy, TypeRegistry};
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const BASE_NOW_US: i64 = 1_793_491_200_000_000;
const HOUR_US: i64 = 60 * 60 * 1_000_000;
const DAY_US: i64 = 24 * HOUR_US;

struct FixedEntropy(u8);

impl EntropyPort for FixedEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        for b in buf.iter_mut() {
            *b = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

fn id_with(tag: u8, tail: [u8; 4]) -> [u8; 16] {
    let mut out = [tag; 16];
    out[12..16].copy_from_slice(&tail);
    out
}

fn make_cert(
    owner_seed: &[u8; 32],
    tenant_id: &[u8; 16],
    actor_id: &[u8; 16],
) -> TestResult<(Vec<u8>, [u8; 64])> {
    let nb = u64::try_from(BASE_NOW_US - 30 * DAY_US)?;
    let na = u64::try_from(BASE_NOW_US + 30 * DAY_US)?;
    let cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant_id)),
        (
            KEY_ACTIONS,
            CborValue::TextList(vec![
                EVENT_TYPE_QUICK_SKU_CREATE,
                EVENT_TYPE_CATALOG_ITEM_UPSERT,
            ]),
        ),
        (KEY_NOT_BEFORE, CborValue::Uint(nb)),
        (KEY_NOT_AFTER, CborValue::Uint(na)),
    ]))?;
    let mut signed = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cbor.len());
    signed.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    signed.extend_from_slice(&cbor);
    let sig = sign_ed25519_with_seed(owner_seed, &signed);
    Ok((cbor, sig))
}

fn run_real_admit(
    event_type_payload: &[u8],
    occurred_at_us: i64,
    clock_now_us: i64,
    offline_policy: OfflinePolicy,
) -> TestResult<AdmitOutcome> {
    let tenant_id = id_with(0x01, [0, 0, 0, 1]);
    let owner_seed = [0xaa; 32];
    let actor_seed = [0xbb; 32];
    let device_seed = [0xcc; 32];
    let mldsa_seed = [0xdd; 32];
    let owner_pub = SoftwareEd25519DeviceSigner::new(
        DeviceId::from_bytes(id_with(0x09, [0, 0, 0, 1])),
        Zeroizing::new(owner_seed),
    )
    .public_key_bytes();
    let actor_pub = SoftwareEd25519DeviceSigner::new(
        DeviceId::from_bytes(id_with(0x09, [0, 0, 0, 2])),
        Zeroizing::new(actor_seed),
    )
    .public_key_bytes();
    let actor_id = ActorId::from_bytes(id_with(0x11, [0, 0, 0, 1]));
    let device_id = DeviceId::from_bytes(id_with(0x33, [0, 0, 0, 1]));
    let event_id = EventId::from_bytes(id_with(0x44, [0, 0, 0, 1]));
    let dev_signer = SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(device_seed));
    let mldsa_signer = SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new(mldsa_seed))?;
    let prev_hash = Hash32::from_bytes([0u8; 32]);
    let pre = device_preimage(
        &device_id,
        &event_id,
        &prev_hash,
        occurred_at_us,
        event_type_payload,
    );
    let sig_device = dev_signer.sign_device_preimage(&pre)?;
    let mut entropy = FixedEntropy(1);
    let mldsa_sig = mldsa_signer.sign_device_preimage_mldsa65(&pre, &mut entropy)?;
    let sig_actor = sign_ed25519_with_seed(&actor_seed, &pre);
    let (cert_cbor, cert_sig) = make_cert(&owner_seed, &tenant_id, actor_id.as_bytes())?;

    let mut registry = TypeRegistry::new();
    register_catalog_lww_types(&mut registry)?;
    register_quick_sku_create_type(&mut registry)?;
    let dev_rec = DeviceRecord {
        device_id,
        ed25519_pub: dev_signer.public_key_bytes(),
        mldsa65_pub: mldsa_signer.public_key_bytes(),
        status: DeviceStatus::Active,
    };
    let actor_rec = ActorRecord {
        actor_id,
        ed25519_pub: actor_pub,
        status: ActorStatus::Active,
    };
    let env = RawEnvelope {
        event_id: event_id.as_bytes(),
        device_id: device_id.as_bytes(),
        device_prev_hash: prev_hash.as_bytes(),
        sig_ed25519: &sig_device,
        sig_mldsa65: &mldsa_sig,
        sig_actor_ed25519: &sig_actor,
        sig_approver_ed25519: None,
        approver_actor_id: None,
    };
    Ok(admit_with_outcome(&AdmitInput {
        profile: AdmitProfile::Production,
        shape: ShapeInput {
            envelope: env,
            occurred_at_micros: occurred_at_us,
            payload: event_type_payload,
            registry: &registry,
        },
        device: DeviceStageInput {
            device_record: Some(&dev_rec),
            device_head: &prev_hash,
            actor_record: Some(&actor_rec),
        },
        authorize: AuthorizeInput {
            tenant_id: &tenant_id,
            owner_pub: &owner_pub,
            clock_now_micros: clock_now_us,
            offline_policy,
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: Some(CertificateInput {
                bytes: &cert_cbor,
                owner_sig: &cert_sig,
                revoked: false,
            }),
            approver: None,
        },
        decide: DecideInput {
            parent_evidence: None,
        },
    }))
}

#[test]
fn registry_enforces_offline_pos_forbidden_journal_and_no_step_up() -> TestResult {
    let mut registry = TypeRegistry::new();
    register_catalog_lww_types(&mut registry)?;
    register_quick_sku_create_type(&mut registry)?;
    assert!(!registry.requires_step_up(EVENT_TYPE_QUICK_SKU_CREATE));
    assert_eq!(
        registry.time_policy(EVENT_TYPE_QUICK_SKU_CREATE),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        registry.journal_policy(EVENT_TYPE_QUICK_SKU_CREATE),
        JournalPolicy::Forbidden
    );
    assert_eq!(
        registry.time_policy(EVENT_TYPE_CATALOG_ITEM_UPSERT),
        TimePolicy::StrictLww
    );
    assert_eq!(
        register_quick_sku_create_type(&mut registry),
        Err(DomainError::DuplicateTypeRegistration)
    );
    Ok(())
}

#[test]
fn uuidv7_prefix_collision_still_yields_distinct_valid_codes() {
    let a = ItemId::from_bytes(id_with(0x01, [0x0a, 0xbc, 0xde, 0xf0]));
    let b = ItemId::from_bytes(id_with(0x01, [0x0a, 0xbc, 0xde, 0xf1]));
    let code_a = format_quick_sku_code(&a);
    let code_b = format_quick_sku_code(&b);
    assert_eq!(code_a, "QSKU-0ABCDEF0");
    assert_eq!(code_b, "QSKU-0ABCDEF1");
    assert_ne!(code_a, code_b);
    assert_eq!(code_a.len(), QUICK_SKU_CODE_LEN);
    assert!(code_a.starts_with(QUICK_SKU_PREFIX));
    assert!(is_valid_quick_sku_code(&code_a) && is_valid_quick_sku_code(&code_b));
    for bad in [
        "QSKU-0abcdef0",
        "QSKU-1234567",
        "QSKU-123456789",
        "SKU0-12345678",
        "QSKU-1234567G",
        "BRS-5KG",
    ] {
        assert!(!is_valid_quick_sku_code(bad), "{bad} must be invalid");
    }
}

#[test]
fn body_and_payload_roundtrip_and_type_separation() -> TestResult {
    let actor_id = ActorId::from_bytes(id_with(0x11, [0, 0, 0, 1]));
    let item_id = ItemId::from_bytes(id_with(0x22, [0xca, 0xfe, 0xba, 0xbe]));
    let spec = QuickSkuCreateSpec {
        actor_id,
        item_id,
        sku: format_quick_sku_code(&item_id),
        item_name: "Gula Pasir 1 kg".to_owned(),
        selling_price_minor: 18_000,
    };
    let body = encode_quick_sku_create_body(&spec)?;
    assert!(decode_deterministic(&body).is_ok());

    let bytes = encode_quick_sku_create_payload(&spec)?;
    let view = check_payload_bytes(&bytes).map_err(|e| format!("unexpected reject: {e:?}"))?;
    assert_eq!(view.schema, QUICK_SKU_CREATE_SCHEMA_VERSION);
    assert_eq!(view.event_type, EVENT_TYPE_QUICK_SKU_CREATE);
    assert_eq!(view.actor_id, actor_id);
    assert_eq!(parse_quick_sku_create_payload(&bytes)?, spec);
    assert!(parse_catalog_item_upsert_payload(&bytes).is_err());

    let lww = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id,
        item_id,
        sku: Some(format_quick_sku_code(&item_id)),
        item_name: Some("Gula Pasir 1 kg".to_owned()),
        selling_price_minor: Some(18_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;
    assert!(parse_quick_sku_create_payload(&lww).is_err());
    Ok(())
}

#[test]
fn rejects_mismatched_sku_zero_price_and_forbidden_keys() -> TestResult {
    let actor_id = ActorId::from_bytes(id_with(0x11, [0, 0, 0, 2]));
    let item_id = ItemId::from_bytes(id_with(0x22, [0x11, 0x22, 0x33, 0x44]));
    let valid_sku = format_quick_sku_code(&item_id);
    let max_i64 = i64::try_from(MAX_AMOUNT_MINOR)?;

    let mismatch = QuickSkuCreateSpec {
        actor_id,
        item_id,
        sku: "QSKU-DEADBEEF".to_owned(),
        item_name: "Item".to_owned(),
        selling_price_minor: 1_000,
    };
    assert_eq!(
        encode_quick_sku_create_body(&mismatch),
        Err(DomainError::InvalidPosPayload)
    );
    assert_eq!(
        encode_quick_sku_create_payload(&mismatch),
        Err(DomainError::InvalidPosPayload)
    );

    for bad in [
        QuickSkuCreateSpec {
            sku: "QSKU-11223344".to_owned(),
            selling_price_minor: 0,
            ..mismatch.clone()
        },
        QuickSkuCreateSpec {
            sku: valid_sku.clone(),
            selling_price_minor: -1,
            ..mismatch.clone()
        },
        QuickSkuCreateSpec {
            sku: "QSKU-11223344".to_owned(),
            item_name: "  ".to_owned(),
            ..mismatch.clone()
        },
        QuickSkuCreateSpec {
            sku: valid_sku.clone(),
            item_name: "A\nB".to_owned(),
            ..mismatch.clone()
        },
        QuickSkuCreateSpec {
            sku: valid_sku.clone(),
            item_name: "A".repeat(MAX_CATALOG_ITEM_NAME_BYTES + 1),
            ..mismatch.clone()
        },
    ] {
        assert_eq!(
            encode_quick_sku_create_payload(&bad),
            Err(DomainError::InvalidPosPayload)
        );
    }

    let max_ok = encode_quick_sku_create_payload(&QuickSkuCreateSpec {
        actor_id,
        item_id,
        sku: valid_sku.clone(),
        item_name: "Item".to_owned(),
        selling_price_minor: max_i64,
    })?;
    assert!(parse_quick_sku_create_payload(&max_ok).is_ok());

    let raw_payload = |sku: &str, price: u64, extra: Option<&str>| -> TestResult<Vec<u8>> {
        let mut body = vec![
            (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
            (KEY_ITEM_ID, CborValue::Bytes(item_id.as_bytes())),
            (KEY_SKU, CborValue::Text(sku)),
            (KEY_ITEM_NAME, CborValue::Text("Item")),
            (KEY_SELLING_PRICE_MINOR, CborValue::Uint(price)),
        ];
        if let Some(k) = extra {
            body.push((k, CborValue::Uint(1)));
        }
        Ok(encode(&CborValue::Map(vec![
            (KEY_SCHEMA, CborValue::Uint(QUICK_SKU_CREATE_SCHEMA_VERSION)),
            (KEY_TYPE, CborValue::Text(EVENT_TYPE_QUICK_SKU_CREATE)),
            (KEY_BODY, CborValue::Map(body)),
        ]))?)
    };

    for (bad_sku, bad_price) in [
        ("QSKU-DEADBEEF", 1_000u64),
        (valid_sku.as_str(), 0u64),
        (valid_sku.as_str(), MAX_AMOUNT_MINOR.saturating_add(1)),
    ] {
        let raw = raw_payload(bad_sku, bad_price, None)?;
        assert_eq!(
            parse_quick_sku_create_payload(&raw),
            Err(DomainError::InvalidPosPayload)
        );
    }

    for extra_key in [
        KEY_COST_PRICE_MINOR,
        KEY_PAYOUT_MINOR,
        KEY_IS_ACTIVE,
        "note",
        "unit_cost_minor",
        "margin_minor",
    ] {
        let raw = raw_payload(&valid_sku, 1_000, Some(extra_key))?;
        assert_eq!(
            parse_quick_sku_create_payload(&raw),
            Err(DomainError::InvalidPosPayload)
        );
    }
    Ok(())
}

#[test]
fn real_admit_enforces_offline_pos_windows_and_clock_drift() -> TestResult {
    let actor_id = ActorId::from_bytes(id_with(0x11, [0, 0, 0, 1]));
    let item_id = ItemId::from_bytes(id_with(0x22, [0xaa, 0xbb, 0xcc, 0xdd]));
    let sku = format_quick_sku_code(&item_id);
    let quick_bytes = encode_quick_sku_create_payload(&QuickSkuCreateSpec {
        actor_id,
        item_id,
        sku: sku.clone(),
        item_name: "Minyak Goreng".to_owned(),
        selling_price_minor: 20_000,
    })?;
    let lww_bytes = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id,
        item_id,
        sku: Some(sku),
        item_name: Some("Minyak Goreng".to_owned()),
        selling_price_minor: Some(20_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;

    let default_policy = OfflinePolicy::default();
    let max_policy = OfflinePolicy::new(7 * DAY_US, 60 * 1_000_000)?;
    let max_drift = i64::try_from(MAX_CLOCK_DRIFT_MICROS)?;

    // 2h age: quick_sku_create admits; catalog_item_upsert (StrictLww) quarantines.
    assert_eq!(
        run_real_admit(
            &quick_bytes,
            BASE_NOW_US - 2 * HOUR_US,
            BASE_NOW_US,
            default_policy
        )?
        .decision,
        Decision::AdmitLedger
    );
    let lww_out = run_real_admit(
        &lww_bytes,
        BASE_NOW_US - 2 * HOUR_US,
        BASE_NOW_US,
        default_policy,
    )?;
    assert_eq!(lww_out.decision, Decision::Quarantine);
    assert_eq!(
        lww_out.quarantine_reason,
        Some(QuarantineReason::OfflineWindowExceeded)
    );

    // Default 24h boundary.
    assert_eq!(
        run_real_admit(
            &quick_bytes,
            BASE_NOW_US - DAY_US,
            BASE_NOW_US,
            default_policy
        )?
        .decision,
        Decision::AdmitLedger
    );
    let over_24h = run_real_admit(
        &quick_bytes,
        BASE_NOW_US - DAY_US - 1,
        BASE_NOW_US,
        default_policy,
    )?;
    assert_eq!(over_24h.decision, Decision::Quarantine);
    assert_eq!(
        over_24h.quarantine_reason,
        Some(QuarantineReason::OfflineWindowExceeded)
    );

    // Extreme 7-day policy boundary.
    assert_eq!(
        run_real_admit(
            &quick_bytes,
            BASE_NOW_US - 7 * DAY_US,
            BASE_NOW_US,
            max_policy
        )?
        .decision,
        Decision::AdmitLedger
    );
    let over_7d = run_real_admit(
        &quick_bytes,
        BASE_NOW_US - 7 * DAY_US - 1,
        BASE_NOW_US,
        max_policy,
    )?;
    assert_eq!(over_7d.decision, Decision::Quarantine);
    assert_eq!(
        over_7d.quarantine_reason,
        Some(QuarantineReason::OfflineWindowExceeded)
    );

    // Future drift > 15m -> ClockDrift reject.
    assert_eq!(
        run_real_admit(
            &quick_bytes,
            BASE_NOW_US + max_drift + 1,
            BASE_NOW_US,
            default_policy
        )?
        .decision,
        Decision::Reject(RejectCode::ClockDrift)
    );
    Ok(())
}
