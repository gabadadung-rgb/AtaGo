//! Regressions for Irisan Patch A (`A1`–`A3`) and `B1` (`Dynamic Byte-Budget batching`).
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

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::wire_client::{
    encode_ingest_request_from_stored, select_ingest_batch_prefix,
};
use atago_client_engine::{
    ClientEngineCore, ClientEngineError, CustomerDepositRequest, EngineRuntimeConfig,
    EnrollCashierV2Request, EnrollOwnerV2Request, IndustryPresetId, Intent, OwnerSessionProof,
    PaymentLegInput, PaymentMethodKind, PpobSaleRequest, QuickSkuRequest, ResolveReviewRequest,
    ResolveReviewTarget, ReviewResolutionKind, SaleV2CheckoutRequest, SerialAnomalyKind,
    SerialReviewItem, SerialReviewKey, SerialReviewSource, StepUpApproverCredentials, TimeSource,
    UnlockOwnerVaultV2Request, UnlockVaultV2Request, DEFAULT_ZSTD_LEVEL, MAX_SYNC_BATCH_EVENTS,
    MAX_SYNC_BATCH_UNCOMPRESSED_BYTES, OWNER_HPP_CAPABILITY_ACTION,
    TARGET_SYNC_BATCH_COMPRESSED_BYTES,
};
use atago_core::ar_credit_common::CustomerPaymentMethod;
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, KDF_SECRET_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_APPROVER_ACTOR_ID, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH,
    KEY_EVENT_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SCHEMA,
    KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65,
    KEY_TENANT_ID, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::journal_rows::extract_journal_rows;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::ppob_common::{PpobPaymentMethod, PpobProductKind};
use atago_core::sale_pricing::{RoundingDirection, TaxMode};
use atago_core::sale_v2::PriceBookCode;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_vault_sql::recovery::{OutboxEntry, OutboxStatus, StoredOutboxEnvelope};
use atago_zstd_frame::compress_zstd_dict_or_plain;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

const TENANT_ID: [u8; UUID_LEN] = [0x21; UUID_LEN];
const DEVICE_ID: [u8; UUID_LEN] = [0x22; UUID_LEN];
const LOCATION_ID: [u8; UUID_LEN] = [0x23; UUID_LEN];
const CASHIER_ID: [u8; UUID_LEN] = [0x24; UUID_LEN];
const OWNER_ID: [u8; UUID_LEN] = [0x25; UUID_LEN];
const OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x31; ED25519_SEED_LEN];
const DEVICE_SEED: [u8; ED25519_SEED_LEN] = [0x32; ED25519_SEED_LEN];
const CASHIER_SEED: [u8; ED25519_SEED_LEN] = [0x33; ED25519_SEED_LEN];
const BASE_UNIX_US: i64 = 1_760_000_000_000_000;
const DAY_US: i64 = 86_400_000_000;
const PIN: &[u8] = b"654321";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("atago_patch_ab1_{tag}_{}_{n}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct ControlledClock {
    mono: Arc<AtomicU64>,
    unix: Arc<AtomicI64>,
}

impl ControlledClock {
    fn new(mono_us: u64, unix_us: i64) -> Self {
        Self {
            mono: Arc::new(AtomicU64::new(mono_us)),
            unix: Arc::new(AtomicI64::new(unix_us)),
        }
    }

    fn advance_secs(&self, secs: i64) {
        let delta = secs.saturating_mul(1_000_000);
        self.unix.fetch_add(delta, Ordering::SeqCst);
        if let Ok(u) = u64::try_from(delta) {
            self.mono.fetch_add(u, Ordering::SeqCst);
        }
    }
}

impl TimeSource for ControlledClock {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono.load(Ordering::SeqCst)
    }

    fn now_unix_micros(&self) -> i64 {
        self.unix.load(Ordering::SeqCst)
    }
}

struct TestSecret;
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0xAA; KDF_SECRET_LEN]))
    }
}

struct HwSecurity;
impl DeviceSecurityPort for HwSecurity {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Android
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

struct DetEntropy(u64);
impl EntropyPort for DetEntropy {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), DomainError> {
        for byte in dest.iter_mut() {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *byte = (z ^ (z >> 31)) as u8;
        }
        Ok(())
    }
}

type TestEngine = ClientEngineCore<
    TestSecret,
    HwSecurity,
    SoftwareEd25519DeviceSigner,
    DetEntropy,
    ControlledClock,
>;

fn open_engine(
    root: &Path,
    clock: ControlledClock,
    seed: u64,
) -> Result<TestEngine, Box<dyn std::error::Error>> {
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let device_id = DeviceId::from_bytes(DEVICE_ID);
    let cfg = EngineRuntimeConfig::new(
        "Toko Patch AB1",
        device_id,
        TENANT_ID,
        root.join("pin.bin"),
        root.join("dek.bin"),
        root.join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub)
    .with_location_id(LOCATION_ID);
    let fast = KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier());
    let mut engine = ClientEngineCore::open(
        cfg,
        TestSecret,
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED)),
        DetEntropy(seed),
        clock,
    )?
    .with_vault_v2_expected_kdf(fast);
    engine
        .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ID),
            owner_pin: Zeroizing::new(PIN.to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast,
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        }))
        .map_err(|(e, _)| e)?;
    unlock_owner(&mut engine)?;
    engine
        .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(CASHIER_ID),
            cashier_pin: Zeroizing::new(b"112233".to_vec()),
            cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
            kdf_params: fast,
        }))
        .map_err(|(e, _)| e)?;
    let _ = engine.lock_shift_change();
    Ok(engine)
}

fn sign_owner_cert(actions: Vec<&str>) -> Result<(Vec<u8>, [u8; 64]), Box<dyn std::error::Error>> {
    let owner_sk = SigningKey::from_bytes(&OWNER_SEED);
    let not_after = u64::try_from(BASE_UNIX_US + 30 * DAY_US)?;
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&OWNER_ID)),
        (KEY_ACTIONS, CborValue::TextList(actions)),
        (KEY_NOT_BEFORE, CborValue::Uint(0)),
        (KEY_NOT_AFTER, CborValue::Uint(not_after)),
    ]))?;
    let mut msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(&cert_cbor);
    Ok((cert_cbor, owner_sk.sign(&msg).to_bytes()))
}

fn unlock_owner(engine: &mut TestEngine) -> Result<(), Box<dyn std::error::Error>> {
    let validity = CertValidityWindow::new(0, BASE_UNIX_US + 30 * DAY_US)?;
    let (cert_cbor, owner_sig_ed25519) = sign_owner_cert(vec![
        "sale",
        "catalog_item_upsert",
        OWNER_HPP_CAPABILITY_ACTION,
    ])?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ID),
            pin: Zeroizing::new(PIN.to_vec()),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor,
                owner_sig_ed25519,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(e, _)| e)?;
    Ok(())
}

fn unlock_cashier_with_window(
    engine: &mut TestEngine,
    validity: CertValidityWindow,
) -> Result<(), Box<dyn std::error::Error>> {
    engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ID),
            pin: Zeroizing::new(b"112233".to_vec()),
            cert_validity: validity,
        }))
        .map_err(|(e, _)| e)?;
    Ok(())
}

fn assert_event_entries_uuidv7(
    engine: &mut TestEngine,
    event_id: EventId,
    expected_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload = engine
        .read_recorded_payload(&event_id)?
        .ok_or("missing recorded event payload")?;
    let root = decode_deterministic(&payload)?;
    let rows = extract_journal_rows(&root)
        .map_err(|code| format!("extract_journal_rows gagal: {code:?}"))?;
    assert!(rows.len() >= 2);
    for row in rows {
        let id = row.entry_id;
        assert_eq!(id.get(6).map(|b| b & 0xf0), Some(0x70), "expected UUIDv7");
        assert_eq!(
            id.get(8).map(|b| b & 0xc0),
            Some(0x80),
            "expected RFC variant"
        );
        let mut ms_bytes = [0u8; 8];
        if let (Some(dst), Some(src)) = (ms_bytes.get_mut(2..8), id.get(..6)) {
            dst.copy_from_slice(src);
        }
        assert_eq!(u64::from_be_bytes(ms_bytes), expected_ms);
    }
    Ok(())
}

fn approver_owner() -> StepUpApproverCredentials {
    StepUpApproverCredentials {
        signer: SoftwareEd25519ActorSigner::new(
            ActorId::from_bytes(OWNER_ID),
            Zeroizing::new(OWNER_SEED),
        ),
    }
}

#[test]
fn a1_journal_entry_ids_are_uuidv7_across_v1_v2_void_deposit_and_ppob(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("a1_uuidv7")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let mut engine = open_engine(&tmp.0, clock.clone(), 101)?;
    unlock_owner(&mut engine)?;
    let item = ItemId::from_bytes([0x51; UUID_LEN]);
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: item,
            sku: Some("BERAS".to_owned()),
            item_name: Some("Beras 5kg".to_owned()),
            selling_price_minor: Some(70_000),
            is_active: Some(true),
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    let validity = CertValidityWindow::new(0, BASE_UNIX_US + 30 * DAY_US)?;
    unlock_cashier_with_window(&mut engine, validity)?;

    // 1. Sale v1 + Void v1
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item,
            qty_scaled: 10_000,
        })
        .map_err(|(e, _)| e)?;
    let out1 = engine
        .dispatch_local(Intent::CheckoutSale {
            cash_received_minor: Some(70_000),
        })
        .map_err(|(e, _)| e)?;
    let sale1_id = out1.state.last_receipt.ok_or("missing sale1")?.receipt_id;
    assert_event_entries_uuidv7(&mut engine, sale1_id, u64::try_from(BASE_UNIX_US / 1_000)?)?;

    clock.advance_secs(2);
    let out_void1 = engine
        .dispatch_local(Intent::VoidSale {
            parent_event_id: sale1_id,
            approver: approver_owner(),
        })
        .map_err(|(e, _)| e)?;
    let void1_id = out_void1
        .state
        .last_receipt
        .ok_or("missing void1")?
        .receipt_id;
    assert_event_entries_uuidv7(
        &mut engine,
        void1_id,
        u64::try_from(clock.now_unix_micros() / 1_000)?,
    )?;

    // 2. Sale v2 + Void v2
    clock.advance_secs(2);
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item,
            qty_scaled: 10_000,
        })
        .map_err(|(e, _)| e)?;
    let out2 = engine
        .dispatch_local(Intent::CheckoutSaleV2(Box::new(SaleV2CheckoutRequest {
            client_intent_id: [0x61; UUID_LEN],
            order_label: String::new(),
            price_book_code: PriceBookCode::WalkIn,
            customer_id: None,
            tax_mode: TaxMode::None,
            service_charge_bps: 0,
            tax_bps: 0,
            manual_discount_minor: 0,
            rounding_direction: RoundingDirection::None,
            rounding_minor: 0,
            cash_received_minor: Some(70_000),
            payment_legs: vec![PaymentLegInput {
                method: PaymentMethodKind::Cash,
                amount_minor: 70_000,
            }],
            containers: Vec::new(),
            container_sales_minor: 0,
            container_deposit_minor: 0,
            step_up: None,
        })))
        .map_err(|(e, _)| e)?;
    let sale2_id = out2.state.last_receipt.ok_or("missing sale2")?.receipt_id;
    assert_event_entries_uuidv7(
        &mut engine,
        sale2_id,
        u64::try_from(clock.now_unix_micros() / 1_000)?,
    )?;

    clock.advance_secs(2);
    let out_void2 = engine
        .dispatch_local(Intent::VoidSale {
            parent_event_id: sale2_id,
            approver: approver_owner(),
        })
        .map_err(|(e, _)| e)?;
    let void2_id = out_void2
        .state
        .last_receipt
        .ok_or("missing void2")?
        .receipt_id;
    assert_event_entries_uuidv7(
        &mut engine,
        void2_id,
        u64::try_from(clock.now_unix_micros() / 1_000)?,
    )?;

    // 3. CustomerDeposit (3F) + PpobSale (12B-4)
    clock.advance_secs(2);
    let out_dep = engine
        .dispatch_local(Intent::RecordCustomerDeposit(CustomerDepositRequest {
            customer_id: [0x71; UUID_LEN],
            amount_minor: 50_000,
            method: CustomerPaymentMethod::Cash,
            note: "DP".to_owned(),
        }))
        .map_err(|(e, _)| e)?;
    let dep_id = out_dep.state.last_receipt.ok_or("missing dep")?.receipt_id;
    assert_event_entries_uuidv7(
        &mut engine,
        dep_id,
        u64::try_from(clock.now_unix_micros() / 1_000)?,
    )?;

    clock.advance_secs(2);
    let out_ppob = engine
        .dispatch_local(Intent::RecordPpobSale(Box::new(PpobSaleRequest {
            location_id: LOCATION_ID,
            intent_id: [0x81; UUID_LEN],
            product_code: "PLN20".to_owned(),
            product_name: "Token 20k".to_owned(),
            product_kind: PpobProductKind::Prepaid,
            raw_customer_target: "53000012345".to_owned(),
            payment_method: PpobPaymentMethod::Cash,
            payment_external_ref: String::new(),
            sell_price_minor: 22_000,
            customer_admin_minor: 2_000,
            bill_amount_minor: Some(20_000),
            cash_received_minor: Some(25_000),
        })))
        .map_err(|(e, _)| e)?;
    let ppob_id = out_ppob
        .state
        .last_receipt
        .ok_or("missing ppob")?
        .receipt_id;
    assert_event_entries_uuidv7(
        &mut engine,
        ppob_id,
        u64::try_from(clock.now_unix_micros() / 1_000)?,
    )?;
    Ok(())
}

#[test]
fn a2_quick_sku_atomic_rolls_back_provisional_row_when_event_signing_fails(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("a2_atomic")?;
    let clock = ControlledClock::new(20_000_000, BASE_UNIX_US);
    let mut engine = open_engine(&tmp.0, clock, 202)?;
    unlock_owner(&mut engine)?;
    engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)?;
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;

    // Expired cert window forces record_signed_in_tx to fail after provisional_sku insert.
    let expired = CertValidityWindow::new(0, BASE_UNIX_US - 1)?;
    unlock_cashier_with_window(&mut engine, expired)?;
    let before_outbox = engine.view_state().outbox.pending_count;
    let res = engine.create_quick_sku(QuickSkuRequest {
        sku: Some("Q-FAIL".to_owned()),
        item_name: "Item Gagal Cert".to_owned(),
        selling_price_minor: 10_000,
        duplicate_check_acknowledged: true,
    });
    assert!(res.is_err());
    assert_eq!(engine.view_state().outbox.pending_count, before_outbox);

    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_owner(&mut engine)?;
    let inbox = engine.owner_review_inbox()?;
    assert!(
        inbox.quick_skus.is_empty(),
        "rolled-back quick sku must leave zero provisional_skus rows"
    );
    Ok(())
}

struct FailingSerialSource {
    items: Vec<SerialReviewItem>,
}

impl SerialReviewSource for FailingSerialSource {
    fn pending_serial_reviews(
        &self,
        _tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<SerialReviewItem>, ClientEngineError> {
        Ok(self.items.clone())
    }

    fn resolve_serial_review(
        &mut self,
        _tenant_id: &[u8; UUID_LEN],
        _key: &SerialReviewKey,
        _resolution: ReviewResolutionKind,
    ) -> Result<(), ClientEngineError> {
        Err(ClientEngineError::HttpTransportFailed)
    }
}

#[test]
fn a3_recurring_oversell_resurfaces_and_upstream_serial_error_keeps_item_pending(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("a3_inbox")?;
    let clock = ControlledClock::new(30_000_000, BASE_UNIX_US);
    let mut engine = open_engine(&tmp.0, clock.clone(), 303)?;
    unlock_owner(&mut engine)?;
    let item = ItemId::from_bytes([0x91; UUID_LEN]);
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: item,
            sku: Some("GULA-1".to_owned()),
            item_name: Some("Gula 1kg".to_owned()),
            selling_price_minor: Some(16_000),
            is_active: Some(true),
        })
        .map_err(|(e, _)| e)?;

    // First oversell: stock 0 -> -10_000.
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    let validity = CertValidityWindow::new(0, BASE_UNIX_US + 30 * DAY_US)?;
    unlock_cashier_with_window(&mut engine, validity)?;
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item,
            qty_scaled: 10_000,
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::CheckoutSale {
            cash_received_minor: Some(20_000),
        })
        .map_err(|(e, _)| e)?;

    // Owner resolves first oversell.
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_owner(&mut engine)?;
    assert_eq!(engine.owner_review_inbox()?.oversells.len(), 1);
    engine.owner_resolve_review_item(ResolveReviewRequest {
        target: ResolveReviewTarget::Oversell { item_id: item },
        resolution: ReviewResolutionKind::Reviewed,
    })?;
    assert!(engine.owner_review_inbox()?.oversells.is_empty());

    // Second oversell on the same item: stock -10_000 -> -20_000 must resurface!
    clock.advance_secs(5);
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_cashier_with_window(&mut engine, validity)?;
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item,
            qty_scaled: 10_000,
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::CheckoutSale {
            cash_received_minor: Some(20_000),
        })
        .map_err(|(e, _)| e)?;

    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_owner(&mut engine)?;
    let inbox = engine.owner_review_inbox()?;
    assert_eq!(inbox.oversells.len(), 1);
    let first = inbox
        .oversells
        .first()
        .ok_or("missing resurfaced oversell")?;
    assert_eq!(first.stock_qty_scaled, -20_000);

    // Upstream SerialReviewSource failure must NOT hide the serial anomaly locally.
    let sn_key = SerialReviewKey {
        item_id: item,
        serial_number: "SN-FAIL-01".to_owned(),
    };
    let mut failing = FailingSerialSource {
        items: vec![SerialReviewItem {
            key: sn_key.clone(),
            kind: SerialAnomalyKind::DuplicateInbound,
            detected_at_micros: BASE_UNIX_US,
        }],
    };
    assert_eq!(
        engine.owner_resolve_review_item_with(
            ResolveReviewRequest {
                target: ResolveReviewTarget::SerialAnomaly { key: sn_key },
                resolution: ReviewResolutionKind::Reviewed,
            },
            &mut failing,
        ),
        Err(ClientEngineError::HttpTransportFailed)
    );
    assert_eq!(
        engine
            .owner_review_inbox_with(&failing)?
            .serial_anomalies
            .len(),
        1
    );
    Ok(())
}

fn make_stored_envelope(
    seq: u64,
    payload_len: usize,
    rng: &mut DetEntropy,
) -> Result<StoredOutboxEnvelope, Box<dyn std::error::Error>> {
    let mut event_id = [0u8; UUID_LEN];
    rng.fill(&mut event_id)?;
    let mut payload = vec![0u8; payload_len];
    rng.fill(&mut payload)?;
    let mut sig_mldsa = vec![0u8; 3309];
    rng.fill(&mut sig_mldsa)?;
    let mut sig_ed = [0u8; 64];
    rng.fill(&mut sig_ed)?;
    let mut sig_actor = [0u8; 64];
    rng.fill(&mut sig_actor)?;
    let mut sig_app = [0u8; 64];
    rng.fill(&mut sig_app)?;
    let env_cbor = encode(&CborValue::Map(vec![
        (KEY_APPROVER_ACTOR_ID, CborValue::Bytes(&OWNER_ID)),
        (KEY_DEVICE_ID, CborValue::Bytes(&DEVICE_ID)),
        (KEY_DEVICE_PREV_HASH, CborValue::Bytes(&[0x42; 32])),
        (KEY_EVENT_ID, CborValue::Bytes(&event_id)),
        (
            KEY_OCCURRED_AT,
            CborValue::Uint(1_760_000_000_000_000 + seq),
        ),
        (KEY_PAYLOAD, CborValue::Bytes(&payload)),
        (KEY_SIG_ACTOR_ED25519, CborValue::Bytes(&sig_actor)),
        (KEY_SIG_APPROVER_ED25519, CborValue::Bytes(&sig_app)),
        (KEY_SIG_ED25519, CborValue::Bytes(&sig_ed)),
        (KEY_SIG_MLDSA65, CborValue::Bytes(&sig_mldsa)),
    ]))?;
    let occurred_at_micros = BASE_UNIX_US + i64::try_from(seq)?;
    Ok(StoredOutboxEnvelope {
        event_id: EventId::from_bytes(event_id),
        outbox: OutboxEntry {
            event_id: EventId::from_bytes(event_id),
            status: OutboxStatus::Pending,
            retry_count: 0,
            reject_code: None,
            superseded_by: None,
        },
        occurred_at_micros,
        envelope_cbor: env_cbor,
    })
}

#[test]
fn b1_dynamic_byte_budget_splits_large_batches_and_keeps_normal_250_batch(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = DetEntropy(909);
    // 250 small envelopes fit cleanly in one batch (< 1.5 MiB compressed).
    let mut small = Vec::with_capacity(MAX_SYNC_BATCH_EVENTS);
    for seq in 0..u64::try_from(MAX_SYNC_BATCH_EVENTS)? {
        small.push(make_stored_envelope(seq, 256, &mut rng)?);
    }
    let selected_small = select_ingest_batch_prefix(&small, None)?;
    assert_eq!(selected_small.len(), MAX_SYNC_BATCH_EVENTS);

    // 250 incompressible 60 KiB envelopes must split below 12 MiB raw and 1.5 MiB compressed.
    let mut large = Vec::with_capacity(MAX_SYNC_BATCH_EVENTS);
    for seq in 0..u64::try_from(MAX_SYNC_BATCH_EVENTS)? {
        large.push(make_stored_envelope(seq, 60 * 1024, &mut rng)?);
    }
    let selected_large = select_ingest_batch_prefix(&large, None)?;
    assert!(!selected_large.is_empty());
    assert!(selected_large.len() < MAX_SYNC_BATCH_EVENTS);
    let raw = encode_ingest_request_from_stored(selected_large)?;
    assert!(raw.len() <= MAX_SYNC_BATCH_UNCOMPRESSED_BYTES);
    let compressed = compress_zstd_dict_or_plain(&raw, None, DEFAULT_ZSTD_LEVEL)?;
    assert!(compressed.len() <= TARGET_SYNC_BATCH_COMPRESSED_BYTES);
    Ok(())
}
