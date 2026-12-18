//! Integration tests for Fase 12B-4γ4 (`TenderSaga`, `EdcTerminalPort`, `tender_saga_takeover`,
//! Price Freeze, External-First / Residual-Last, PCI-DSS Zero-Scope, Idle Lock, Shift Change,
//! Compensation, and PIN Wipe).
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

use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use atago_client_engine::{
    pos_type_registry, ActorCredentials, BeginTenderSagaRequest, ClientEngineCore,
    ClientEngineError, EcrApprovedSlip, EcrCardKind, EcrInquiryRequest, EcrSaleRequest,
    EcrTxOutcome, EdcPortError, EdcTerminalPort, EnabledCapabilities, EngineEvent,
    EngineRuntimeConfig, Intent, OperationalAlertKind, PaymentMethodKind, ProvisionVaultRequest,
    RecordCompensationRequest, StandaloneEdcSlipInput, StepUpApproverCredentials,
    TakeoverTenderSagaRequest, TenderCompensationKind, TenderLegStatus, TenderSagaStatus,
    TimeSource, UnlockVaultRequest,
};
use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{ApproverMaterial, AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::DecideInput;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::{AdmissionMode, CertValidityWindow, OfflinePolicy};
use atago_core::constants::{
    APPROVE_ACTION, CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN,
    ED25519_SIG_LEN, KDF_SECRET_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_APPROVER_ACTOR_ID,
    KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE,
    KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SCHEMA, KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519,
    KEY_SIG_ED25519, KEY_SIG_MLDSA65, KEY_TENANT_ID, MICROS_PER_SEC, UUID_LEN,
};
use atago_core::decision::Decision;
use atago_core::device_head::next_device_head;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::preimage::device_preimage;
use atago_core::sale_journal_match::parse_and_validate_sale_v2_with_journal;
use atago_core::sale_pricing::{RoundingDirection, TaxMode};
use atago_core::sale_v2::{PriceBookCode, EVENT_TYPE_SALE_V2};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::tender_saga_takeover::{
    parse_tender_saga_takeover, TenderSagaTakeoverOutcome, EVENT_TYPE_TENDER_SAGA_TAKEOVER,
};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "atago_12b4_g4_saga_{name}_{}_{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct ControlledTime {
    mono_us: Arc<AtomicU64>,
    unix_us: Arc<AtomicI64>,
}

impl ControlledTime {
    fn new(mono: u64, unix: i64) -> Self {
        Self {
            mono_us: Arc::new(AtomicU64::new(mono)),
            unix_us: Arc::new(AtomicI64::new(unix)),
        }
    }

    fn advance_seconds(&self, secs: u64) {
        let delta = secs.saturating_mul(MICROS_PER_SEC);
        self.mono_us.fetch_add(delta, Ordering::SeqCst);
        self.unix_us
            .fetch_add(i64::try_from(delta).unwrap_or(0), Ordering::SeqCst);
    }
}

impl TimeSource for ControlledTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::SeqCst)
    }

    fn now_unix_micros(&self) -> i64 {
        self.unix_us.load(Ordering::SeqCst)
    }
}

struct TestSecret;
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0x5A; KDF_SECRET_LEN]))
    }
}

struct HwSecurity;
impl DeviceSecurityPort for HwSecurity {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Linux
    }
    fn protection_level(&self) -> ProtectionLevel {
        ProtectionLevel::Hardware
    }
    fn passcode_status(&self) -> DevicePasscodeStatus {
        DevicePasscodeStatus::Enabled
    }
    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        })
    }
}

struct DetEntropy(u8);
impl EntropyPort for DetEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        for slot in buf.iter_mut() {
            self.0 = self.0.wrapping_add(29);
            *slot = self.0;
        }
        Ok(())
    }
}

type TestEngine = ClientEngineCore<
    TestSecret,
    HwSecurity,
    SoftwareEd25519DeviceSigner,
    DetEntropy,
    ControlledTime,
>;

fn make_actor(actor_byte: u8, seed_byte: u8) -> Result<ActorCredentials, DomainError> {
    let signer = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes([actor_byte; UUID_LEN]),
        Zeroizing::new([seed_byte; ED25519_SEED_LEN]),
    );
    let cert_validity = CertValidityWindow::new(1_600_000_000_000_000, 1_900_000_000_000_000)?;
    Ok(ActorCredentials {
        signer,
        cert_validity,
    })
}

fn make_supervisor() -> StepUpApproverCredentials {
    StepUpApproverCredentials {
        signer: SoftwareEd25519ActorSigner::new(
            ActorId::from_bytes([0xC3; UUID_LEN]),
            Zeroizing::new([0x63; ED25519_SEED_LEN]),
        ),
    }
}

fn make_signed_cert(
    owner_sk: &SigningKey,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    actions: &[&str],
) -> Result<(Vec<u8>, [u8; ED25519_SIG_LEN]), DomainError> {
    let cbor = encode(&CborValue::Map(vec![
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
        (KEY_NOT_AFTER, CborValue::Uint(1_900_000_000_000_000)),
        (KEY_NOT_BEFORE, CborValue::Uint(1_600_000_000_000_000)),
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant_id)),
    ]))?;
    let mut msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cbor.len());
    msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(&cbor);
    let sig = owner_sk.sign(&msg).to_bytes();
    Ok((cbor, sig))
}

struct SagaHarness {
    _dir: TempDirGuard,
    time: ControlledTime,
    engine: TestEngine,
    item_rice: ItemId,
}

fn setup_engine(tag: &str) -> Result<SagaHarness, Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new(tag)?;
    let time = ControlledTime::new(MICROS_PER_SEC, 1_700_000_000_000_000);
    let device_id = DeviceId::from_bytes([0x10; UUID_LEN]);
    let tenant_id = [0x20; UUID_LEN];
    let location_id = [0x30; UUID_LEN];
    let config = EngineRuntimeConfig::new(
        "Warung Sembako Maju",
        device_id,
        tenant_id,
        dir.0.join("pin_state.bin"),
        dir.0.join("dek.blob"),
        dir.0.join("vault.db"),
    )
    .with_location_id(location_id)
    .with_capabilities(EnabledCapabilities {
        uom_packaging: true,
        fractional_scale_qty: true,
        wholesale_price_tiers: true,
        split_and_credit_payments: true,
        returnable_containers: true,
        ..EnabledCapabilities::default()
    });
    let device_signer =
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x31; ED25519_SEED_LEN]));
    let mut engine = ClientEngineCore::open(
        config,
        TestSecret,
        HwSecurity,
        device_signer,
        DetEntropy(11),
        time.clone(),
    )?;
    engine
        .dispatch_local(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
        }))
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
            actor: make_actor(0xA1, 0x61)?,
        }))
        .map_err(|(e, _)| e)?;

    let item_rice = ItemId::from_bytes([0x81; UUID_LEN]);
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: item_rice,
            sku: Some("BRS-5KG".to_owned()),
            item_name: Some("Beras Premium 5kg".to_owned()),
            selling_price_minor: Some(70_000),
            is_active: Some(true),
        })
        .map_err(|(e, _)| e)?;
    Ok(SagaHarness {
        _dir: dir,
        time,
        engine,
        item_rice,
    })
}

fn default_begin_req(saga_id: [u8; UUID_LEN]) -> BeginTenderSagaRequest {
    BeginTenderSagaRequest {
        saga_id,
        order_label: "MEJA-07".to_owned(),
        price_book_code: PriceBookCode::WalkIn,
        customer_id: None,
        tax_mode: TaxMode::None,
        service_charge_bps: 0,
        tax_bps: 0,
        manual_discount_minor: 0,
        rounding_direction: RoundingDirection::None,
        rounding_minor: 0,
        containers: Vec::new(),
        container_sales_minor: 0,
        container_deposit_minor: 0,
    }
}

fn verify_event_with_admit(
    engine: &mut TestEngine,
    event_id: &EventId,
    actor_byte: u8,
    actor_seed: u8,
    actor_actions: &[&str],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let raw_env = engine
        .read_recorded_envelope(event_id)?
        .ok_or("recorded envelope must exist")?;
    let owner_sk = SigningKey::from_bytes(&[0xEE; ED25519_SEED_LEN]);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let device_pub = SigningKey::from_bytes(&[0x31; ED25519_SEED_LEN])
        .verifying_key()
        .to_bytes();
    let actor_pub = SigningKey::from_bytes(&[actor_seed; ED25519_SEED_LEN])
        .verifying_key()
        .to_bytes();
    let approver_pub = SigningKey::from_bytes(&[0x63; ED25519_SEED_LEN])
        .verifying_key()
        .to_bytes();
    let tenant_id = [0x20; UUID_LEN];
    let mldsa_pub = engine.device_mldsa65_public_key()?;
    let registry = pos_type_registry()?;

    let (actor_cert_cbor, actor_cert_sig) = make_signed_cert(
        &owner_sk,
        &tenant_id,
        &[actor_byte; UUID_LEN],
        actor_actions,
    )?;
    let (approver_cert_cbor, approver_cert_sig) =
        make_signed_cert(&owner_sk, &tenant_id, &[0xC3; UUID_LEN], &[APPROVE_ACTION])?;

    let dev_rec = DeviceRecord {
        device_id: DeviceId::from_bytes([0x10; UUID_LEN]),
        status: DeviceStatus::Active,
        ed25519_pub: device_pub,
        mldsa65_pub: mldsa_pub,
    };
    let actor_rec = ActorRecord {
        actor_id: ActorId::from_bytes([actor_byte; UUID_LEN]),
        status: ActorStatus::Active,
        ed25519_pub: actor_pub,
    };
    let approver_rec = ActorRecord {
        actor_id: ActorId::from_bytes([0xC3; UUID_LEN]),
        status: ActorStatus::Active,
        ed25519_pub: approver_pub,
    };

    let CborValue::Map(entries) = decode_deterministic(&raw_env)? else {
        return Err("envelope must be map".into());
    };
    let get_bytes = |key: &str| -> Result<&[u8], Box<dyn std::error::Error>> {
        entries
            .iter()
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| match v {
                CborValue::Bytes(b) => Some(*b),
                _ => None,
            })
            .ok_or_else(|| format!("missing bytes key {key}").into())
    };
    let occ_u64 = entries
        .iter()
        .find(|(k, _)| *k == KEY_OCCURRED_AT)
        .and_then(|(_, v)| match v {
            CborValue::Uint(u) => Some(*u),
            _ => None,
        })
        .ok_or("missing occurred_at")?;
    let occ = i64::try_from(occ_u64)?;
    let dev_prev = get_bytes(KEY_DEVICE_PREV_HASH)?;
    let payload = get_bytes(KEY_PAYLOAD)?;
    let approver_id = entries
        .iter()
        .find(|(k, _)| *k == KEY_APPROVER_ACTOR_ID)
        .and_then(|(_, v)| match v {
            CborValue::Bytes(b) => Some(*b),
            _ => None,
        });
    let approver_sig = entries
        .iter()
        .find(|(k, _)| *k == KEY_SIG_APPROVER_ED25519)
        .and_then(|(_, v)| match v {
            CborValue::Bytes(b) => Some(*b),
            _ => None,
        });
    let device_head = Hash32::from_bytes(<[u8; 32]>::try_from(dev_prev)?);
    let raw = RawEnvelope {
        device_id: get_bytes(KEY_DEVICE_ID)?,
        event_id: get_bytes(KEY_EVENT_ID)?,
        device_prev_hash: dev_prev,
        sig_ed25519: get_bytes(KEY_SIG_ED25519)?,
        sig_mldsa65: get_bytes(KEY_SIG_MLDSA65)?,
        sig_actor_ed25519: get_bytes(KEY_SIG_ACTOR_ED25519)?,
        approver_actor_id: approver_id,
        sig_approver_ed25519: approver_sig,
    };
    let decision = admit(&AdmitInput {
        profile: AdmitProfile::Production,
        shape: ShapeInput {
            envelope: raw,
            payload,
            occurred_at_micros: occ,
            registry: &registry,
        },
        device: DeviceStageInput {
            device_record: Some(&dev_rec),
            actor_record: Some(&actor_rec),
            device_head: &device_head,
        },
        authorize: AuthorizeInput {
            tenant_id: &tenant_id,
            owner_pub: &owner_pub,
            clock_now_micros: occ,
            offline_policy: OfflinePolicy::default(),
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: Some(CertificateInput {
                bytes: &actor_cert_cbor,
                owner_sig: &actor_cert_sig,
                revoked: false,
            }),
            approver: approver_id.map(|_| ApproverMaterial {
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
    assert_eq!(
        decision,
        Decision::AdmitLedger,
        "event must pass real admit(Production)"
    );
    let pre = device_preimage(
        &DeviceId::from_bytes([0x10; UUID_LEN]),
        event_id,
        &device_head,
        occ,
        payload,
    );
    let _ = next_device_head(&pre)?;
    Ok(payload.to_vec())
}

#[test]
fn offline_split_edc_debit_credit_cash_with_rounding_and_price_freeze(
) -> Result<(), Box<dyn std::error::Error>> {
    let SagaHarness {
        _dir,
        mut engine,
        item_rice,
        ..
    } = setup_engine("split_edc_cash")?;

    // 1x 70_000 with 300 GAIN rounding => net_payable = 70_300 (requires CASH >= 300 headroom).
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    let mut begin = default_begin_req([0x41; UUID_LEN]);
    begin.rounding_direction = RoundingDirection::Gain;
    begin.rounding_minor = 300;
    engine
        .dispatch_local(Intent::BeginTenderSaga(Box::new(begin)))
        .map_err(|(e, _)| e)?;

    // Rounding headroom guard (E-230): external leg leaving < 300 cash headroom must fail.
    let err_headroom = engine
        .dispatch_local(Intent::CaptureStandaloneEdcLeg {
            amount_minor: 70_100,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Debit,
                card_network: "GPN".to_owned(),
                rrn: "123456789012".to_owned(),
                approval_code: "123456".to_owned(),
                batch_no: None,
                trace_no: Some("0001".to_owned()),
            },
        })
        .err()
        .map(|(e, _)| e);
    assert_eq!(err_headroom, Some(ClientEngineError::InvalidPaymentPlan));

    // PCI-DSS Zero-Scope: PAN (16 digits) or Track 1/2 sentinels must be rejected.
    let err_pan = engine
        .dispatch_local(Intent::CaptureStandaloneEdcLeg {
            amount_minor: 30_000,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Debit,
                card_network: "VISA".to_owned(),
                rrn: "4111111111111111".to_owned(),
                approval_code: "123456".to_owned(),
                batch_no: None,
                trace_no: Some("0001".to_owned()),
            },
        })
        .err()
        .map(|(e, _)| e);
    assert_eq!(
        err_pan,
        Some(ClientEngineError::EdcPort(
            EdcPortError::InvalidSlipMetadata
        ))
    );

    // Capture Mode 1 EDC Debit 30_000 + EDC Credit 20_000.
    engine
        .dispatch_local(Intent::CaptureStandaloneEdcLeg {
            amount_minor: 30_000,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Debit,
                card_network: "GPN".to_owned(),
                rrn: "123456789012".to_owned(),
                approval_code: "AB1234".to_owned(),
                batch_no: Some("001".to_owned()),
                trace_no: Some("000123".to_owned()),
            },
        })
        .map_err(|(e, _)| e)?;

    // Price Freeze & No Silent Drop: mutating cart, parking cart, or bypassing CheckoutSale must fail.
    let frozen_add = engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item_rice,
            qty_scaled: QTY_SCALE,
        })
        .err()
        .map(|(e, _)| e);
    assert_eq!(
        frozen_add,
        Some(ClientEngineError::TenderSagaActiveCartFrozen)
    );
    let frozen_clear = engine
        .dispatch_local(Intent::ClearCart)
        .err()
        .map(|(e, _)| e);
    assert_eq!(
        frozen_clear,
        Some(ClientEngineError::TenderSagaActiveCartFrozen)
    );
    let frozen_park = engine
        .dispatch_local(Intent::ParkActiveCart {
            label: Some("Meja 7".to_owned()),
        })
        .err()
        .map(|(e, _)| e);
    assert_eq!(
        frozen_park,
        Some(ClientEngineError::TenderSagaActiveCartFrozen)
    );
    let frozen_direct = engine
        .dispatch_local(Intent::CheckoutSale {
            cash_received_minor: Some(70_000),
        })
        .err()
        .map(|(e, _)| e);
    assert_eq!(
        frozen_direct,
        Some(ClientEngineError::TenderSagaActiveCartFrozen)
    );

    engine
        .dispatch_local(Intent::CaptureStandaloneEdcLeg {
            amount_minor: 20_000,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Credit,
                card_network: "VISA".to_owned(),
                rrn: "987654321098".to_owned(),
                approval_code: "CD5678".to_owned(),
                batch_no: None,
                trace_no: Some("000456".to_owned()),
            },
        })
        .map_err(|(e, _)| e)?;

    // Add residual CASH 20_300 -> ReadyToSeal.
    let out_cash = engine
        .dispatch_local(Intent::AddResidualTenderLeg {
            method: PaymentMethodKind::Cash,
            amount_minor: 20_300,
            external_ref: String::new(),
        })
        .map_err(|(e, _)| e)?;
    let saga_view = out_cash
        .state
        .active_tender_saga
        .as_ref()
        .ok_or("missing active saga view")?;
    assert_eq!(saga_view.status, TenderSagaStatus::ReadyToSeal);
    assert_eq!(saga_view.remaining_payable_minor, 0);
    assert!(saga_view.price_frozen);

    // External-First / Residual-Last: cannot add external leg after CASH residual exists.
    let cash_leg_id = saga_view
        .legs
        .iter()
        .find(|l| l.method == PaymentMethodKind::Cash)
        .ok_or("missing cash leg")?
        .leg_id;
    let err_order = engine
        .dispatch_local(Intent::CaptureStandaloneEdcLeg {
            amount_minor: 1_000,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Debit,
                card_network: "GPN".to_owned(),
                rrn: "111222333444".to_owned(),
                approval_code: "ZZ9999".to_owned(),
                batch_no: None,
                trace_no: Some("000999".to_owned()),
            },
        })
        .err()
        .map(|(e, _)| e);
    assert_eq!(
        err_order,
        Some(ClientEngineError::TenderSagaExternalBeforeResidual)
    );

    // Can remove unsealed local CASH leg, then re-add it cleanly.
    engine
        .dispatch_local(Intent::RemoveUnsealedLocalLeg {
            leg_id: cash_leg_id,
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::AddResidualTenderLeg {
            method: PaymentMethodKind::Cash,
            amount_minor: 20_300,
            external_ref: String::new(),
        })
        .map_err(|(e, _)| e)?;

    // Seal TenderSaga -> emits schema-2 `sale` with EDC_DEBIT + EDC_CREDIT + CASH.
    let out_seal = engine
        .dispatch_local(Intent::SealTenderSaga {
            cash_received_minor: Some(25_000),
            step_up: None,
        })
        .map_err(|(e, _)| e)?;
    assert!(out_seal.state.active_tender_saga.is_none());
    assert!(out_seal.state.cart.lines.is_empty());

    let sale_event_id = out_seal
        .events
        .iter()
        .find_map(|e| match e {
            EngineEvent::ReceiptIssued { receipt, .. } => Some(receipt.receipt_id),
            _ => None,
        })
        .ok_or("missing ReceiptIssued event")?;
    let sale_payload = verify_event_with_admit(
        &mut engine,
        &sale_event_id,
        0xA1,
        0x61,
        &[EVENT_TYPE_SALE_V2],
    )?;
    let (sale, totals, _) =
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &sale_payload)?;
    assert_eq!(sale.payment_legs.len(), 3);
    assert_eq!(totals.net_payable_minor, 70_300);
    Ok(())
}

struct FlakyEcrMock {
    sale_outcome: Mutex<Option<Result<EcrTxOutcome, EdcPortError>>>,
    inquiry_outcome: Mutex<Option<Result<EcrTxOutcome, EdcPortError>>>,
}

impl EdcTerminalPort for FlakyEcrMock {
    fn ecr_sale(&self, _req: &EcrSaleRequest) -> Result<EcrTxOutcome, EdcPortError> {
        self.sale_outcome
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .unwrap_or(Err(EdcPortError::ConnectionInterrupted))
    }

    fn ecr_last_tx_inquiry(&self, _req: &EcrInquiryRequest) -> Result<EcrTxOutcome, EdcPortError> {
        self.inquiry_outcome
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .unwrap_or(Ok(EcrTxOutcome::NotFound))
    }
}

#[test]
fn mode2_ecr_interrupted_blocks_retry_and_abort_until_inquiry_resolves(
) -> Result<(), Box<dyn std::error::Error>> {
    let SagaHarness {
        _dir,
        mut engine,
        item_rice,
        ..
    } = setup_engine("mode2_ecr_inquiry")?;

    let mock = Arc::new(FlakyEcrMock {
        sale_outcome: Mutex::new(Some(Err(EdcPortError::ConnectionInterrupted))),
        inquiry_outcome: Mutex::new(Some(Ok(EcrTxOutcome::Approved(EcrApprovedSlip {
            card_kind: EcrCardKind::Debit,
            card_network: "GPN".to_owned(),
            rrn: "987654321098".to_owned(),
            approval_code: "998877".to_owned(),
            batch_no: Some("002".to_owned()),
            trace_no: Some("000321".to_owned()),
        })))),
    });
    engine.set_edc_terminal_port(mock);

    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::BeginTenderSaga(Box::new(default_begin_req(
            [0x42; UUID_LEN],
        ))))
        .map_err(|(e, _)| e)?;

    // Initial ecr_sale drops connection -> leg persisted as EcrInquiryRequired.
    let err_drop = engine
        .dispatch_local(Intent::CaptureEcrEdcLeg {
            amount_minor: 70_000,
            card_kind: EcrCardKind::Debit,
            ecr_idempotency_key: "ecr:saga42:leg1".to_owned(),
        })
        .err()
        .map(|(e, _)| e);
    assert_eq!(
        err_drop,
        Some(ClientEngineError::EdcPort(
            EdcPortError::ConnectionInterrupted
        ))
    );

    let saga = engine
        .view_state()
        .active_tender_saga
        .ok_or("missing active saga after ECR drop")?;
    let leg = saga.legs.first().ok_or("missing ECR leg")?;
    assert_eq!(leg.status, TenderLegStatus::EcrInquiryRequired);
    let leg_id = leg.leg_id;

    // Blind retry of ecr_sale MUST be blocked (anti-double-charge).
    let err_retry = engine
        .dispatch_local(Intent::CaptureEcrEdcLeg {
            amount_minor: 70_000,
            card_kind: EcrCardKind::Debit,
            ecr_idempotency_key: "ecr:saga42:leg2".to_owned(),
        })
        .err()
        .map(|(e, _)| e);
    assert_eq!(
        err_retry,
        Some(ClientEngineError::EcrInquiryRequiredBeforeRetry)
    );

    // AbortTenderSaga MUST also be blocked until inquiry finishes (Catatan #1 / D2).
    let err_abort = engine
        .dispatch_local(Intent::AbortTenderSaga)
        .err()
        .map(|(e, _)| e);
    assert_eq!(
        err_abort,
        Some(ClientEngineError::EcrInquiryRequiredBeforeRetry)
    );

    // Run inquiry -> Approved -> Captured -> ReadyToSeal -> Seal!
    let out_inq = engine
        .dispatch_local(Intent::InquireLastEcrTx { leg_id })
        .map_err(|(e, _)| e)?;
    let saga_after = out_inq
        .state
        .active_tender_saga
        .ok_or("missing saga after inquiry")?;
    assert_eq!(saga_after.status, TenderSagaStatus::ReadyToSeal);
    assert_eq!(
        saga_after.legs.first().map(|l| l.status),
        Some(TenderLegStatus::Captured)
    );

    engine
        .dispatch_local(Intent::SealTenderSaga {
            cash_received_minor: None,
            step_up: None,
        })
        .map_err(|(e, _)| e)?;
    Ok(())
}

#[test]
fn idle_lock_restores_saga_and_shift_change_enables_supervisor_takeover_and_compensation(
) -> Result<(), Box<dyn std::error::Error>> {
    let SagaHarness {
        _dir,
        time,
        mut engine,
        item_rice,
        ..
    } = setup_engine("idle_takeover_comp")?;

    // 1. Add item, begin saga, capture external EDC leg 40_000 (out of 70_000).
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    let saga_id = [0x43; UUID_LEN];
    engine
        .dispatch_local(Intent::BeginTenderSaga(Box::new(default_begin_req(
            saga_id,
        ))))
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::CaptureStandaloneEdcLeg {
            amount_minor: 40_000,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Debit,
                card_network: "GPN".to_owned(),
                rrn: "555666777888".to_owned(),
                approval_code: "112233".to_owned(),
                batch_no: None,
                trace_no: Some("000077".to_owned()),
            },
        })
        .map_err(|(e, _)| e)?;

    // 2. Idle timeout (301s) -> view is locked & cleared (E-226).
    time.advance_seconds(301);
    let _ = engine.dispatch_local(Intent::CheckIdleTimer);
    let locked_view = engine.view_state();
    assert!(locked_view.active_tender_saga.is_none());
    assert!(locked_view.claimable_tender_sagas.is_empty());

    // 3. Same cashier (0xA1) unlocks -> active_tender_saga restored immediately!
    let out_restore = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
            actor: make_actor(0xA1, 0x61)?,
        }))
        .map_err(|(e, _)| e)?;
    let restored = out_restore
        .state
        .active_tender_saga
        .as_ref()
        .ok_or("saga not restored after idle unlock")?;
    assert_eq!(restored.saga_id, saga_id);
    assert_eq!(restored.captured_total_minor, 40_000);

    // 4. ShiftChange lock -> external-leg saga is preserved (No Silent Drop).
    let _ = engine.lock_shift_change();

    // 5. Next-shift cashier (0xA2) unlocks -> sees saga in claimable_tender_sagas + alert.
    let out_b = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
            actor: make_actor(0xA2, 0x62)?,
        }))
        .map_err(|(e, _)| e)?;
    assert!(out_b.state.active_tender_saga.is_none());
    assert_eq!(out_b.state.claimable_tender_sagas.len(), 1);
    assert!(out_b
        .state
        .operational_alerts
        .iter()
        .any(|a| a.kind == OperationalAlertKind::TenderSagaTakeoverNeeded));

    // 6. Cashier B claims saga with Supervisor Step-Up (`ClaimedForCompensation`).
    let out_takeover = engine
        .dispatch_local(Intent::TakeoverTenderSaga(Box::new(
            TakeoverTenderSagaRequest {
                saga_id,
                outcome: TenderSagaTakeoverOutcome::ClaimedForCompensation,
                approver: make_supervisor(),
                note: "Kasir shift 1 lupa selesaikan EDC".to_owned(),
            },
        )))
        .map_err(|(e, _)| e)?;
    let claimed = out_takeover
        .state
        .active_tender_saga
        .as_ref()
        .ok_or("claimed saga not active")?;
    assert_eq!(claimed.status, TenderSagaStatus::CompensatingRequired);
    let takeover_event_id = claimed
        .takeover_event_id
        .ok_or("missing takeover_event_id")?;
    let edc_leg_id = claimed.legs.first().ok_or("missing edc leg")?.leg_id;

    // 7. Record compensation -> AbortedCompensated, cart cleared, saga closed.
    let out_comp = engine
        .dispatch_local(Intent::RecordTenderLegCompensation(
            RecordCompensationRequest {
                leg_id: edc_leg_id,
                kind: TenderCompensationKind::EdcVoid,
                reference: "VOID-SLIP-000077".to_owned(),
            },
        ))
        .map_err(|(e, _)| e)?;
    assert!(out_comp.state.active_tender_saga.is_none());
    assert!(out_comp.state.claimable_tender_sagas.is_empty());

    // 8. Verify `tender_saga_takeover` envelope via real `atago_core::admit(Production)`!
    let takeover_payload = verify_event_with_admit(
        &mut engine,
        &takeover_event_id,
        0xA2,
        0x62,
        &[EVENT_TYPE_TENDER_SAGA_TAKEOVER],
    )?;
    let parsed_tk = parse_tender_saga_takeover(&takeover_payload)?;
    assert_eq!(parsed_tk.saga_id, saga_id);
    assert_eq!(
        parsed_tk.from_actor_id,
        ActorId::from_bytes([0xA1; UUID_LEN])
    );
    assert_eq!(parsed_tk.actor_id, ActorId::from_bytes([0xA2; UUID_LEN]));
    assert_eq!(
        parsed_tk.outcome,
        TenderSagaTakeoverOutcome::ClaimedForCompensation
    );
    Ok(())
}

#[test]
fn shift_change_cleans_local_only_draft_and_pin_wipe_severs_vault(
) -> Result<(), Box<dyn std::error::Error>> {
    let SagaHarness {
        _dir,
        mut engine,
        item_rice,
        ..
    } = setup_engine("draft_clean_pin_wipe")?;

    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::BeginTenderSaga(Box::new(default_begin_req(
            [0x44; UUID_LEN],
        ))))
        .map_err(|(e, _)| e)?;

    // Local-only draft (0 external legs) MUST be cleaned on ShiftChange.
    let _ = engine.lock_shift_change();
    let out_b = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
            actor: make_actor(0xA2, 0x62)?,
        }))
        .map_err(|(e, _)| e)?;
    assert!(out_b.state.active_tender_saga.is_none());
    assert!(out_b.state.claimable_tender_sagas.is_empty());

    // Begin another saga with EDC leg, lock, then trigger 5 wrong PINs -> PinWipe.
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::BeginTenderSaga(Box::new(default_begin_req(
            [0x45; UUID_LEN],
        ))))
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::CaptureStandaloneEdcLeg {
            amount_minor: 30_000,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Debit,
                card_network: "GPN".to_owned(),
                rrn: "222333444555".to_owned(),
                approval_code: "554433".to_owned(),
                batch_no: None,
                trace_no: Some("000055".to_owned()),
            },
        })
        .map_err(|(e, _)| e)?;
    let _ = engine.lock_shift_change();

    for _ in 0..5 {
        let _ = engine.dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"000000".to_vec()),
            actor: make_actor(0xA2, 0x62)?,
        }));
    }
    let wiped_view = engine.view_state();
    assert!(wiped_view.active_tender_saga.is_none());
    assert!(wiped_view.claimable_tender_sagas.is_empty());
    // Correct PIN can no longer unlock after PinWipe.
    let err_after_wipe = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
            actor: make_actor(0xA2, 0x62)?,
        }))
        .err()
        .map(|(e, _)| e);
    assert!(err_after_wipe.is_some());
    Ok(())
}
