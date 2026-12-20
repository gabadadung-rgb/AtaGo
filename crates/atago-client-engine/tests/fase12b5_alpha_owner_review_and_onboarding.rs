//! Integration tests for Fase 12B-5 alpha Blok 2D (`ADR-0174`, `ADR-0175`, `SPEC-12B1B-006`):
//! - `owner_merge_quick_sku` (append-only deactivation, dual-store neuro alias, idempotency,
//!   conflict/inactive guards, `stock_review_needed`, fail-open on bad `neuro_dir`)
//! - `OwnerReviewInbox` (3 queues: Quick SKU, Oversell, Serial Anomaly + persistent resolution)
//! - `owner_onboarding_progress` & `owner_advance_onboarding` (4 stages, draft validation, idempotent `Done`)
//! - Fail-closed `OwnerRoleRequired` (Cashier) & `VaultLocked` guards across all 5 Owner methods.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    ClientEngineCore, ClientEngineError, EnrollCashierV2Request, EnrollOwnerV2Request,
    IndustryPresetId, Intent, MergeQuickSkuRequest, OnboardingStepKind, OnboardingStepStatus,
    OwnerSessionProof, QuickSkuRequest, ResolveReviewRequest, ResolveReviewTarget,
    ReviewResolutionKind, SerialAnomalyKind, SerialReviewItem, SerialReviewKey, SerialReviewSource,
    TimeSource, UnlockOwnerVaultV2Request, UnlockVaultV2Request, OWNER_HPP_CAPABILITY_ACTION,
};
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, KDF_SECRET_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{DeviceId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

const TENANT_ID: [u8; UUID_LEN] = [0x33; UUID_LEN];
const DEVICE_ID_BYTES: [u8; UUID_LEN] = [0x44; UUID_LEN];
const LOCATION_ID_BYTES: [u8; UUID_LEN] = [0x99; UUID_LEN];
const CASHIER_ACTOR_BYTES: [u8; UUID_LEN] = [0x55; UUID_LEN];
const OWNER_ACTOR_BYTES: [u8; UUID_LEN] = [0x66; UUID_LEN];
const OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x11; ED25519_SEED_LEN];
const DEVICE_SEED: [u8; ED25519_SEED_LEN] = [0x22; ED25519_SEED_LEN];
const CASHIER_SEED: [u8; ED25519_SEED_LEN] = [0x77; ED25519_SEED_LEN];
const BASE_UNIX_US: i64 = 1_750_000_000_000_000;
const DAY_US: i64 = 86_400_000_000;
const QTY_ONE_SCALED: u64 = 10_000;
const PIN_BYTES: &[u8] = b"123456";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("atago_12b5a_2d_{tag}_{}_{n}", std::process::id()));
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

struct TestSecret([u8; KDF_SECRET_LEN]);

impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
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

fn sign_cert(
    owner_sk: &SigningKey,
    actor_id: [u8; UUID_LEN],
    actions: Vec<&str>,
) -> Result<(Vec<u8>, [u8; 64]), Box<dyn std::error::Error>> {
    let not_after = u64::try_from(BASE_UNIX_US + 30 * DAY_US)?;
    let map = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions)),
        (KEY_NOT_BEFORE, CborValue::Uint(0)),
        (KEY_NOT_AFTER, CborValue::Uint(not_after)),
    ]);
    let cert_cbor = encode(&map)?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = owner_sk.sign(&preimage).to_bytes();
    Ok((cert_cbor, sig))
}

fn open_engine(
    root: &Path,
    clock: ControlledClock,
    neuro_dir: Option<PathBuf>,
    provision: bool,
    entropy_seed: u64,
) -> Result<TestEngine, Box<dyn std::error::Error>> {
    let owner_sk = SigningKey::from_bytes(&OWNER_SEED);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let device_id = DeviceId::from_bytes(DEVICE_ID_BYTES);
    let mut cfg = atago_client_engine::EngineRuntimeConfig::new(
        "Toko Sembako 2D",
        device_id,
        TENANT_ID,
        root.join("pin.bin"),
        root.join("dek.bin"),
        root.join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub)
    .with_location_id(LOCATION_ID_BYTES);
    if let Some(dir) = neuro_dir {
        cfg = cfg.with_neuro_dir(dir);
    }
    let mut engine = ClientEngineCore::open(
        cfg,
        TestSecret([0xAA; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED)),
        DetEntropy(entropy_seed),
        clock,
    )?
    .with_vault_v2_expected_kdf(
        KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier()),
    );
    if provision {
        let fast = KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier());
        engine
            .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
                owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
                owner_pin: Zeroizing::new(PIN_BYTES.to_vec()),
                owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
                kdf_params: fast,
                tier_policy: VaultTierPolicy::Standard,
                requested_policy: RequestedPinPolicy::BackoffOnly,
            }))
            .map_err(|(e, _)| e)?;
        unlock_owner(&mut engine)?;
        engine
            .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
                cashier_actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
                cashier_pin: Zeroizing::new(b"112233".to_vec()),
                cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
                kdf_params: fast,
            }))
            .map_err(|(e, _)| e)?;
        let _ = engine.lock_shift_change();
    }
    Ok(engine)
}

fn unlock_cashier(engine: &mut TestEngine) -> Result<(), Box<dyn std::error::Error>> {
    let validity = CertValidityWindow::new(0, BASE_UNIX_US + 30 * DAY_US)?;
    engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: Zeroizing::new(b"112233".to_vec()),
            cert_validity: validity,
        }))
        .map_err(|(e, _)| e)?;
    Ok(())
}

fn unlock_owner(engine: &mut TestEngine) -> Result<(), Box<dyn std::error::Error>> {
    let owner_sk = SigningKey::from_bytes(&OWNER_SEED);
    let validity = CertValidityWindow::new(0, BASE_UNIX_US + 30 * DAY_US)?;
    let (cert_cbor, owner_sig_ed25519) = sign_cert(
        &owner_sk,
        OWNER_ACTOR_BYTES,
        vec!["sale", "catalog_item_upsert", OWNER_HPP_CAPABILITY_ACTION],
    )?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(PIN_BYTES.to_vec()),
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

struct MockSerialSource {
    items: Vec<SerialReviewItem>,
    resolved: BTreeSet<Vec<u8>>,
}

impl MockSerialSource {
    fn new(items: Vec<SerialReviewItem>) -> Self {
        Self {
            items,
            resolved: BTreeSet::new(),
        }
    }
}

impl SerialReviewSource for MockSerialSource {
    fn pending_serial_reviews(
        &self,
        _tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<SerialReviewItem>, ClientEngineError> {
        let mut out = Vec::new();
        for item in &self.items {
            let key = item.key.to_storage_key()?;
            if !self.resolved.contains(&key) {
                out.push(item.clone());
            }
        }
        Ok(out)
    }

    fn resolve_serial_review(
        &mut self,
        _tenant_id: &[u8; UUID_LEN],
        key: &SerialReviewKey,
        _resolution: ReviewResolutionKind,
    ) -> Result<(), ClientEngineError> {
        self.resolved.insert(key.to_storage_key()?);
        Ok(())
    }
}

#[test]
fn owner_merge_quick_sku_deactivates_append_only_writes_dual_alias_and_is_idempotent(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("merge_ok")?;
    let neuro_dir = tmp.0.join("neuro");
    fs::create_dir_all(&neuro_dir)?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let mut engine = open_engine(&tmp.0, clock.clone(), Some(neuro_dir), true, 11)?;

    unlock_owner(&mut engine)?;
    engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)?;

    let canonical_id = ItemId::from_bytes([0xC1; UUID_LEN]);
    let other_canonical_id = ItemId::from_bytes([0xC2; UUID_LEN]);
    let inactive_id = ItemId::from_bytes([0xC3; UUID_LEN]);
    for (id, sku, name, price, active) in [
        (canonical_id, "BM-1L", "Minyak Bimoli 1L", 18_500, true),
        (
            other_canonical_id,
            "BM-2L",
            "Minyak Bimoli 2L",
            36_000,
            true,
        ),
        (inactive_id, "OLD-1", "Barang Nonaktif", 5_000, false),
    ] {
        engine
            .dispatch_local(Intent::UpsertCatalogItem {
                item_id: id,
                sku: Some(sku.to_owned()),
                item_name: Some(name.to_owned()),
                selling_price_minor: Some(price),
                is_active: Some(active),
            })
            .map_err(|(e, _)| e)?;
    }

    // Cashier creates a provisional Quick SKU during rush hour.
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_cashier(&mut engine)?;
    let quick = engine.create_quick_sku(QuickSkuRequest {
        item_name: "Minyak Bimoli Refill Promo".to_owned(),
        sku: Some("Q-BM-PR".to_owned()),
        selling_price_minor: 18_500,
        duplicate_check_acknowledged: true,
    })?;

    // Owner sees it in OwnerReviewInbox and merges into canonical_id.
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_owner(&mut engine)?;

    assert_eq!(
        engine.owner_merge_quick_sku(MergeQuickSkuRequest {
            provisional_item_id: ItemId::from_bytes([0xEE; UUID_LEN]),
            canonical_item_id: canonical_id,
            alias_text: None,
            alias_weight_bps: None,
        }),
        Err(ClientEngineError::QuickSkuNotFound)
    );
    assert_eq!(
        engine.owner_merge_quick_sku(MergeQuickSkuRequest {
            provisional_item_id: quick.item_id,
            canonical_item_id: inactive_id,
            alias_text: None,
            alias_weight_bps: None,
        }),
        Err(ClientEngineError::CanonicalSkuNotActive)
    );

    let before_outbox = engine.view_state().outbox.pending_count;
    let outcome = engine.owner_merge_quick_sku(MergeQuickSkuRequest {
        provisional_item_id: quick.item_id,
        canonical_item_id: canonical_id,
        alias_text: None,
        alias_weight_bps: None,
    })?;
    assert!(!outcome.already_merged);
    assert!(outcome.alias_persisted);
    assert!(!outcome.stock_review_needed);
    assert_eq!(outcome.provisional_stock_qty_scaled, 0);

    // Append-only: one catalog_item_upsert(is_active=false) appended; provisional absent from active catalog.
    let view = engine.view_state();
    assert_eq!(view.outbox.pending_count, before_outbox + 1);
    assert!(view.catalog.iter().all(|c| c.item_id != quick.item_id));

    // Idempotent replay with same target produces zero extra ledger events.
    let replay = engine.owner_merge_quick_sku(MergeQuickSkuRequest {
        provisional_item_id: quick.item_id,
        canonical_item_id: canonical_id,
        alias_text: None,
        alias_weight_bps: None,
    })?;
    assert!(replay.already_merged);
    assert_eq!(engine.view_state().outbox.pending_count, before_outbox + 1);

    // Conflicting merge target is rejected fail-closed.
    assert_eq!(
        engine.owner_merge_quick_sku(MergeQuickSkuRequest {
            provisional_item_id: quick.item_id,
            canonical_item_id: other_canonical_id,
            alias_text: None,
            alias_weight_bps: None,
        }),
        Err(ClientEngineError::QuickSkuAlreadyResolved)
    );

    // Cashier duplicate check now catches the merged alias via cashier_alias_edges!
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_cashier(&mut engine)?;
    let suggestions = engine.suggest_duplicate_skus("Minyak Bimoli Refill Promo")?;
    let top = suggestions
        .first()
        .ok_or("expected canonical alias suggestion for cashier")?;
    assert_eq!(top.item_id, canonical_id);
    Ok(())
}

#[test]
fn owner_merge_flags_non_zero_stock_and_fail_opens_on_unwritable_neuro_dir(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("merge_stock")?;
    let bad_neuro_path = tmp.0.join("not_a_directory");
    fs::write(&bad_neuro_path, b"blocker")?;
    let clock = ControlledClock::new(20_000_000, BASE_UNIX_US);
    let mut engine = open_engine(&tmp.0, clock, Some(bad_neuro_path), true, 22)?;

    unlock_owner(&mut engine)?;
    engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)?;
    let canonical_id = ItemId::from_bytes([0xB1; UUID_LEN]);
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: canonical_id,
            sku: Some("GULA-1KG".to_owned()),
            item_name: Some("Gula Pasir 1kg".to_owned()),
            selling_price_minor: Some(17_000),
            is_active: Some(true),
        })
        .map_err(|(e, _)| e)?;

    // Cashier creates Quick SKU and sells 1 unit -> stock becomes -10_000 (oversold).
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_cashier(&mut engine)?;
    let quick = engine.create_quick_sku(QuickSkuRequest {
        item_name: "Gula Kiloan Curah".to_owned(),
        sku: None,
        selling_price_minor: 17_000,
        duplicate_check_acknowledged: true,
    })?;
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: quick.item_id,
            qty_scaled: QTY_ONE_SCALED,
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::CheckoutSale {
            cash_received_minor: Some(20_000),
        })
        .map_err(|(e, _)| e)?;

    // Owner merges despite unwritable neuro_dir -> succeeds fail-open with stock_review_needed = true.
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_owner(&mut engine)?;
    let outcome = engine.owner_merge_quick_sku(MergeQuickSkuRequest {
        provisional_item_id: quick.item_id,
        canonical_item_id: canonical_id,
        alias_text: Some("Gula Curah".to_owned()),
        alias_weight_bps: None,
    })?;
    assert!(!outcome.alias_persisted);
    assert!(outcome.stock_review_needed);
    assert_eq!(
        outcome.provisional_stock_qty_scaled,
        -i64::try_from(QTY_ONE_SCALED)?
    );
    Ok(())
}

#[test]
fn owner_review_inbox_aggregates_three_queues_and_persists_resolutions_across_reopen(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("inbox_3q")?;
    let clock = ControlledClock::new(30_000_000, BASE_UNIX_US);
    let mut engine = open_engine(&tmp.0, clock.clone(), None, true, 33)?;

    unlock_owner(&mut engine)?;
    engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)?;
    let oversell_item_id = ItemId::from_bytes([0xD1; UUID_LEN]);
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: oversell_item_id,
            sku: Some("BERAS-5KG".to_owned()),
            item_name: Some("Beras Rojolele 5kg".to_owned()),
            selling_price_minor: Some(72_000),
            is_active: Some(true),
        })
        .map_err(|(e, _)| e)?;

    // Cashier creates 1 Quick SKU and sells 1 unit of Beras (stock=0 -> oversell_flag=true).
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_cashier(&mut engine)?;
    let quick = engine.create_quick_sku(QuickSkuRequest {
        item_name: "Kopi Sachet Baru".to_owned(),
        sku: Some("KOPI-Q".to_owned()),
        selling_price_minor: 2_500,
        duplicate_check_acknowledged: true,
    })?;
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: oversell_item_id,
            qty_scaled: QTY_ONE_SCALED,
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::CheckoutSale {
            cash_received_minor: Some(75_000),
        })
        .map_err(|(e, _)| e)?;

    let sn_1 = SerialReviewKey {
        item_id: ItemId::from_bytes([0xE1; UUID_LEN]),
        serial_number: "IMEI-001".to_owned(),
    };
    let sn_2 = SerialReviewKey {
        item_id: ItemId::from_bytes([0xE2; UUID_LEN]),
        serial_number: "IMEI-002".to_owned(),
    };
    let all_serials = vec![
        SerialReviewItem {
            key: sn_1.clone(),
            kind: SerialAnomalyKind::DuplicateInbound,
            detected_at_micros: BASE_UNIX_US,
        },
        SerialReviewItem {
            key: sn_2.clone(),
            kind: SerialAnomalyKind::OutboundWithoutPriorInbound,
            detected_at_micros: BASE_UNIX_US + 1,
        },
    ];
    let mut serial_source = MockSerialSource::new(all_serials.clone());

    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    unlock_owner(&mut engine)?;

    let inbox = engine.owner_review_inbox_with(&serial_source)?;
    assert_eq!(inbox.quick_skus.len(), 1);
    assert_eq!(inbox.oversells.len(), 1);
    assert_eq!(inbox.serial_anomalies.len(), 2);
    assert_eq!(inbox.total_pending(), 4);

    // Invalid serial key rejected fail-closed.
    assert_eq!(
        engine.owner_resolve_review_item_with(
            ResolveReviewRequest {
                target: ResolveReviewTarget::SerialAnomaly {
                    key: SerialReviewKey {
                        item_id: ItemId::from_bytes([0xE1; UUID_LEN]),
                        serial_number: "BAD\nSN".to_owned(),
                    },
                },
                resolution: ReviewResolutionKind::Reviewed,
            },
            &mut serial_source,
        ),
        Err(ClientEngineError::InvalidReviewKey)
    );

    // Resolve Quick SKU (dismiss), Oversell (reviewed), and sn_1 (reviewed).
    clock.advance_secs(5);
    engine.owner_resolve_review_item_with(
        ResolveReviewRequest {
            target: ResolveReviewTarget::QuickSkuDismiss {
                item_id: quick.item_id,
            },
            resolution: ReviewResolutionKind::Dismissed,
        },
        &mut serial_source,
    )?;
    engine.owner_resolve_review_item_with(
        ResolveReviewRequest {
            target: ResolveReviewTarget::Oversell {
                item_id: oversell_item_id,
            },
            resolution: ReviewResolutionKind::Reviewed,
        },
        &mut serial_source,
    )?;
    engine.owner_resolve_review_item_with(
        ResolveReviewRequest {
            target: ResolveReviewTarget::SerialAnomaly { key: sn_1 },
            resolution: ReviewResolutionKind::Reviewed,
        },
        &mut serial_source,
    )?;

    // Lock, reopen engine from disk, and pass an UNFILTERED serial feed: local resolutions persist!
    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    drop(engine);

    clock.advance_secs(5);
    let mut reopened = open_engine(&tmp.0, clock, None, false, 44)?;
    unlock_owner(&mut reopened)?;
    let fresh_unfiltered_feed = MockSerialSource::new(all_serials);
    let after = reopened.owner_review_inbox_with(&fresh_unfiltered_feed)?;
    assert!(after.quick_skus.is_empty());
    assert!(after.oversells.is_empty());
    assert_eq!(after.serial_anomalies.len(), 1);
    assert_eq!(after.total_pending(), 1);
    let remaining = after
        .serial_anomalies
        .first()
        .ok_or("expected remaining unresolved serial anomaly")?;
    assert_eq!(remaining.key, sn_2);
    Ok(())
}

#[test]
fn owner_onboarding_advances_four_stages_validates_draft_and_is_idempotent(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("onboarding")?;
    let clock = ControlledClock::new(40_000_000, BASE_UNIX_US);
    let mut engine = open_engine(&tmp.0, clock.clone(), None, true, 55)?;
    unlock_owner(&mut engine)?;

    let initial = engine.owner_onboarding_progress()?;
    assert_eq!(initial.total_steps, 4);
    assert_eq!(initial.completed_count, 0);
    assert_eq!(initial.steps.len(), 4);

    assert_eq!(
        engine.owner_advance_onboarding(
            OnboardingStepKind::InitialStock,
            OnboardingStepStatus::Done,
            Some([0u8; UUID_LEN]),
        ),
        Err(ClientEngineError::InvalidOnboardingDraft)
    );

    let p1 = engine.owner_advance_onboarding(
        OnboardingStepKind::OpeningCash,
        OnboardingStepStatus::Done,
        None,
    )?;
    assert_eq!(p1.completed_count, 1);

    let draft_stock = [0xD1; UUID_LEN];
    let p2 = engine.owner_advance_onboarding(
        OnboardingStepKind::InitialStock,
        OnboardingStepStatus::Done,
        Some(draft_stock),
    )?;
    assert_eq!(p2.completed_count, 2);

    // Done is final & idempotent: attempting to revert OpeningCash to Pending keeps it Done.
    let p_idem = engine.owner_advance_onboarding(
        OnboardingStepKind::OpeningCash,
        OnboardingStepStatus::Pending,
        None,
    )?;
    assert_eq!(p_idem.completed_count, 2);

    let _ = engine.owner_advance_onboarding(
        OnboardingStepKind::OpeningAr,
        OnboardingStepStatus::Done,
        Some([0xD2; UUID_LEN]),
    )?;
    let p4 = engine.owner_advance_onboarding(
        OnboardingStepKind::OpeningAp,
        OnboardingStepStatus::Done,
        None,
    )?;
    assert_eq!(p4.completed_count, 4);

    engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| e)?;
    drop(engine);

    clock.advance_secs(5);
    let mut reopened = open_engine(&tmp.0, clock, None, false, 66)?;
    unlock_owner(&mut reopened)?;
    let persisted = reopened.owner_onboarding_progress()?;
    assert_eq!(persisted.completed_count, 4);
    let stock_step = persisted
        .steps
        .iter()
        .find(|s| s.step == OnboardingStepKind::InitialStock)
        .ok_or("missing InitialStock step")?;
    assert_eq!(stock_step.draft_id, Some(draft_stock));
    Ok(())
}

#[test]
fn cashier_and_locked_sessions_are_rejected_fail_closed_on_review_and_onboarding(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("role_gate")?;
    let clock = ControlledClock::new(50_000_000, BASE_UNIX_US);
    let mut engine = open_engine(&tmp.0, clock, None, true, 77)?;

    let merge_req = MergeQuickSkuRequest {
        provisional_item_id: ItemId::from_bytes([0xA1; UUID_LEN]),
        canonical_item_id: ItemId::from_bytes([0xA2; UUID_LEN]),
        alias_text: None,
        alias_weight_bps: None,
    };
    let resolve_req = ResolveReviewRequest {
        target: ResolveReviewTarget::Oversell {
            item_id: ItemId::from_bytes([0xA3; UUID_LEN]),
        },
        resolution: ReviewResolutionKind::Reviewed,
    };

    // Locked vault -> VaultLocked on every Owner method.
    assert_eq!(
        engine.owner_merge_quick_sku(merge_req.clone()),
        Err(ClientEngineError::VaultLocked)
    );
    assert_eq!(
        engine.owner_review_inbox(),
        Err(ClientEngineError::VaultLocked)
    );
    assert_eq!(
        engine.owner_resolve_review_item(resolve_req.clone()),
        Err(ClientEngineError::VaultLocked)
    );
    assert_eq!(
        engine.owner_onboarding_progress(),
        Err(ClientEngineError::VaultLocked)
    );
    assert_eq!(
        engine.owner_advance_onboarding(
            OnboardingStepKind::OpeningCash,
            OnboardingStepStatus::Done,
            None,
        ),
        Err(ClientEngineError::VaultLocked)
    );

    // Cashier session -> OwnerRoleRequired on every Owner method.
    unlock_cashier(&mut engine)?;
    assert_eq!(
        engine.owner_merge_quick_sku(merge_req),
        Err(ClientEngineError::OwnerRoleRequired)
    );
    assert_eq!(
        engine.owner_review_inbox(),
        Err(ClientEngineError::OwnerRoleRequired)
    );
    assert_eq!(
        engine.owner_resolve_review_item(resolve_req),
        Err(ClientEngineError::OwnerRoleRequired)
    );
    assert_eq!(
        engine.owner_onboarding_progress(),
        Err(ClientEngineError::OwnerRoleRequired)
    );
    assert_eq!(
        engine.owner_advance_onboarding(
            OnboardingStepKind::OpeningCash,
            OnboardingStepStatus::Done,
            None,
        ),
        Err(ClientEngineError::OwnerRoleRequired)
    );
    Ok(())
}
