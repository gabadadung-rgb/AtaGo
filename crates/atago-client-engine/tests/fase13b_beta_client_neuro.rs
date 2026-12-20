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

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    ClientEngineCore, ClientEngineError, CropAssistCorrectionRequest, DraftApplyOutcome,
    EngineRuntimeConfig, EnqueueDeferredVlmRequest, EnrollCashierV2Request, EnrollOwnerV2Request,
    Intent, OwnerSessionProof, TimeSource, UnlockOwnerVaultV2Request, UnlockVaultV2Request,
    OWNER_HPP_CAPABILITY_ACTION,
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
use atago_core::pos_m1::EVENT_TYPE_SALE;
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_neuro_core::{
    BootstrapItemDraft, CropBbox, DraftLine, DraftTicket, DraftTotals, FieldProof, LinePricing,
    MatchedSku, SourceTier, TypedHole, TypedHoleKind,
};
use atago_neuro_memory::{CASHIER_DB_FILENAME, OWNER_DB_FILENAME};
use atago_neuro_runtime::{
    BoundedRedactedCrop, NeuroOperatingMode, NormalizedBox, ReceiptZoneInput, ReceiptZoneRow,
};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(1);
const TENANT_ID: [u8; UUID_LEN] = [0x33; UUID_LEN];
const DEVICE_ID_BYTES: [u8; UUID_LEN] = [0x44; UUID_LEN];
const CASHIER_ACTOR_BYTES: [u8; UUID_LEN] = [0x55; UUID_LEN];
const OWNER_ACTOR_BYTES: [u8; UUID_LEN] = [0x66; UUID_LEN];
const OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x11; ED25519_SEED_LEN];
const DEVICE_SEED: [u8; ED25519_SEED_LEN] = [0x22; ED25519_SEED_LEN];
const CASHIER_SEED: [u8; ED25519_SEED_LEN] = [0x77; ED25519_SEED_LEN];
const BASE_UNIX_US: i64 = 1_750_000_000_000_000;
const DAY_US: i64 = 86_400_000_000;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("atago_13bb_ce_{tag}_{}_{n}", std::process::id()));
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
    mono_us: Arc<AtomicU64>,
    unix_us: Arc<AtomicI64>,
}

impl ControlledClock {
    fn new(mono: u64, unix: i64) -> Self {
        Self {
            mono_us: Arc::new(AtomicU64::new(mono)),
            unix_us: Arc::new(AtomicI64::new(unix)),
        }
    }

    fn tick(&self) {
        self.mono_us.fetch_add(1_000, Ordering::SeqCst);
        self.unix_us.fetch_add(1_000, Ordering::SeqCst);
    }
}

impl TimeSource for ControlledClock {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::SeqCst)
    }

    fn now_unix_micros(&self) -> i64 {
        self.unix_us.load(Ordering::SeqCst)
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
            self.0 = self.0.wrapping_add(17);
            *slot = self.0;
        }
        Ok(())
    }
}

fn sign_cert(
    owner_sk: &SigningKey,
    actor_id: [u8; UUID_LEN],
    actions: Vec<&str>,
) -> Result<(Vec<u8>, [u8; 64]), Box<dyn std::error::Error>> {
    let map = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions)),
        (KEY_NOT_BEFORE, CborValue::Uint(0)),
        (
            KEY_NOT_AFTER,
            CborValue::Uint((BASE_UNIX_US + 30 * DAY_US) as u64),
        ),
    ]);
    let cert_cbor = encode(&map)?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = owner_sk.sign(&preimage).to_bytes();
    Ok((cert_cbor, sig))
}

#[test]
fn cashier_and_owner_neuro_isolation_idempotency_crop_assist_deferred_vlm_and_pin_wipe(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("full_flow")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let owner_sk = SigningKey::from_bytes(&OWNER_SEED);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let device_id = DeviceId::from_bytes(DEVICE_ID_BYTES);
    let validity = CertValidityWindow::new(0, BASE_UNIX_US + 30 * DAY_US)?;
    let mono_ms = Arc::new(AtomicU64::new(1_000));
    struct TestMonoMs(Arc<AtomicU64>);
    impl atago_core::vault_v2::ports::MonotonicClockPort for TestMonoMs {
        fn now_mono_ms(&self) -> Result<u64, atago_core::vault_v2::error::ClockError> {
            Ok(self.0.load(Ordering::Relaxed))
        }
    }

    let cfg = EngineRuntimeConfig::new(
        "Warung Neuro",
        device_id,
        TENANT_ID,
        tmp.0.join("pin.bin"),
        tmp.0.join("dek.bin"),
        tmp.0.join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub)
    .with_location_id([0x99; 16]);

    let fast = KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier());
    let mut engine = ClientEngineCore::open(
        cfg,
        TestSecret([0xAA; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED)),
        DetEntropy(3),
        clock.clone(),
    )?
    .with_monotonic_clock(Arc::new(TestMonoMs(Arc::clone(&mono_ms))))
    .with_vault_v2_expected_kdf(fast);

    engine
        .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast,
            tier_policy: VaultTierPolicy::HighValue,
            requested_policy: RequestedPinPolicy::WipeAfter(5),
        }))
        .map_err(|(e, _)| e)?;

    let (init_cert, init_sig) = sign_cert(
        &owner_sk,
        OWNER_ACTOR_BYTES,
        vec![EVENT_TYPE_SALE, OWNER_HPP_CAPABILITY_ACTION],
    )?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"123456".to_vec()),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: init_cert,
                owner_sig_ed25519: init_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            cashier_pin: Zeroizing::new(b"112233".to_vec()),
            cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
            kdf_params: fast,
        }))
        .map_err(|(e, _)| e)?;
    let _ = engine.lock_shift_change();

    // 1. Unlock Cashier & create 1 active + 1 inactive catalog item via Intent::UpsertCatalogItem.
    engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: Zeroizing::new(b"112233".to_vec()),
            cert_validity: validity,
        }))
        .map_err(|(e, _)| e)?;

    let active_item_id = ItemId::from_bytes([0xA1; 16]);
    let inactive_item_id = ItemId::from_bytes([0xA2; 16]);
    clock.tick();
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: active_item_id,
            sku: Some("IND-01".to_owned()),
            item_name: Some("Indomie Goreng".to_owned()),
            selling_price_minor: Some(3_500),
            is_active: Some(true),
        })
        .map_err(|(e, _)| e)?;
    clock.tick();
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: inactive_item_id,
            sku: Some("OLD-02".to_owned()),
            item_name: Some("Produk Nonaktif".to_owned()),
            selling_price_minor: Some(5_000),
            is_active: Some(false),
        })
        .map_err(|(e, _)| e)?;

    let snap_hash = engine.current_neuro_catalog_snapshot_hash()?;
    let cashier_epoch = engine.active_neuro_epoch();
    let proof = FieldProof::new(
        CropBbox::new(100, 100, 2000, 400)?,
        SourceTier::Tier0Exact,
        9_800,
        cashier_epoch,
        snap_hash,
    )?;

    // 2. Cashier stages & confirms SaleCart; double-tap is strictly idempotent.
    let sale_line = DraftLine::new(
        MatchedSku::catalog_item(*active_item_id.as_bytes())?,
        20_000,
        "pcs".to_owned(),
        LinePricing {
            unit_price_minor: 3_500,
            line_discount_minor: 0,
            line_total_minor: 7_000,
        },
        false,
        proof,
    )?;
    let totals = DraftTotals::new(7_000, 0, 0, 0, 0, 7_000)?;
    let draft_id = [0xD1; 16];
    let staged_view = engine.stage_neuro_draft_ticket(
        draft_id,
        DraftTicket::SaleCart {
            lines: vec![sale_line],
            totals,
            ticket_proof: proof,
        },
    )?;
    assert_eq!(staged_view.grand_total_minor, 7_000);
    assert!(matches!(
        engine.confirm_draft_ticket(draft_id, cashier_epoch, false),
        Err(ClientEngineError::NeuroDraftConfirmationRequired)
    ));
    let first = engine.confirm_draft_ticket(draft_id, cashier_epoch, true)?;
    assert_eq!(
        first,
        DraftApplyOutcome::SaleCartStaged {
            draft_id,
            added_lines: 1,
            grand_total_minor: 7_000,
            idempotent_replay: false,
        }
    );
    let second = engine.confirm_draft_ticket(draft_id, cashier_epoch, true)?;
    assert_eq!(
        second,
        DraftApplyOutcome::SaleCartStaged {
            draft_id,
            added_lines: 1,
            grand_total_minor: 7_000,
            idempotent_replay: true,
        }
    );
    let view = engine.view_state();
    assert_eq!(view.cart.lines.len(), 1);
    assert_eq!(view.cart.lines.first().map(|l| l.qty_scaled), Some(20_000));

    // 3. Cashier Crop-Assist rejects unknown/inactive SKU and writes alias to cashier DB only.
    let hole = TypedHole::new(
        1,
        TypedHoleKind::UnresolvedSku,
        CropBbox::new(100, 200, 1000, 300)?,
        "indomi grg".to_owned(),
        proof,
    )?;
    let hole_draft_id = [0xD2; 16];
    engine.stage_neuro_draft_ticket(
        hole_draft_id,
        DraftTicket::ClarificationRequired {
            holes: vec![hole],
            ticket_proof: proof,
        },
    )?;
    assert!(matches!(
        engine.apply_crop_assist_correction(CropAssistCorrectionRequest {
            draft_id: hole_draft_id,
            hole_id: 1,
            expected_epoch: cashier_epoch,
            corrected_text: "indomi grg".to_owned(),
            matched_item_id: Some(*inactive_item_id.as_bytes()),
            alias_weight_bps: 9_000,
            crystallize: None,
        }),
        Err(ClientEngineError::ItemInactive)
    ));
    assert!(matches!(
        engine.apply_crop_assist_correction(CropAssistCorrectionRequest {
            draft_id: hole_draft_id,
            hole_id: 1,
            expected_epoch: cashier_epoch,
            corrected_text: "indomi grg".to_owned(),
            matched_item_id: Some([0xEE; 16]),
            alias_weight_bps: 9_000,
            crystallize: None,
        }),
        Err(ClientEngineError::ItemNotFound)
    ));
    let crop_out = engine.apply_crop_assist_correction(CropAssistCorrectionRequest {
        draft_id: hole_draft_id,
        hole_id: 1,
        expected_epoch: cashier_epoch,
        corrected_text: "indomi grg".to_owned(),
        matched_item_id: Some(*active_item_id.as_bytes()),
        alias_weight_bps: 9_500,
        crystallize: None,
    })?;
    assert!(crop_out.alias_persisted);
    assert_eq!(crop_out.remaining_holes, 0);
    assert!(tmp.0.join(CASHIER_DB_FILENAME).exists());
    assert!(!tmp.0.join(OWNER_DB_FILENAME).exists());

    // 4. Cashier denied Owner-only Deferred VLM Inbox & PII preview.
    let zone = ReceiptZoneInput {
        line_zone_y_min: 1_000,
        line_zone_y_max: 8_000,
        rows: vec![ReceiptZoneRow {
            row_index: 0,
            bbox: NormalizedBox::new(100, 2_000, 7_000, 500)?,
            item_text: "Semen 50kg 081234567890".to_owned(),
            qty_text: "10".to_owned(),
            uom_text: "sak".to_owned(),
            price_text: "65000".to_owned(),
        }],
        crops: vec![BoundedRedactedCrop {
            hole_id: 1,
            bbox: NormalizedBox::new(100, 2_000, 2_000, 500)?,
            luma_bytes: vec![0x33; 32],
        }],
    };
    assert!(matches!(
        engine.preview_vlm_redaction([0xE1; 16], &zone),
        Err(ClientEngineError::OwnerRoleRequired)
    ));
    assert!(matches!(
        engine.list_deferred_vlm_inbox(10),
        Err(ClientEngineError::OwnerRoleRequired)
    ));

    // 5. Switch to Owner -> BootstrapAndStockIn handoff + XChaCha20-Poly1305 Deferred VLM Inbox.
    let _ = engine.lock_shift_change();
    let (owner_cert, owner_sig) = sign_cert(
        &owner_sk,
        OWNER_ACTOR_BYTES,
        vec![EVENT_TYPE_SALE, OWNER_HPP_CAPABILITY_ACTION],
    )?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"123456".to_vec()),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: owner_cert,
                owner_sig_ed25519: owner_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(e, _)| e)?;

    let owner_epoch = engine.active_neuro_epoch();
    assert!(owner_epoch > cashier_epoch);
    let owner_proof = FieldProof::new(
        CropBbox::new(100, 100, 2000, 400)?,
        SourceTier::Tier0Exact,
        9_500,
        owner_epoch,
        snap_hash,
    )?;
    let boot_item = BootstrapItemDraft::new(
        "Semen Tiga Roda 50kg".to_owned(),
        "sak".to_owned(),
        72_000,
        100_000,
        Some(65_000),
        owner_proof,
    )?;
    let boot_id = [0xD3; 16];
    engine.stage_neuro_draft_ticket(
        boot_id,
        DraftTicket::BootstrapAndStockIn {
            supplier_label: Some("TB Jaya".to_owned()),
            items: vec![boot_item],
            totals: DraftTotals::new(650_000, 0, 0, 0, 0, 650_000)?,
            ticket_proof: owner_proof,
        },
    )?;
    assert_eq!(
        engine.confirm_draft_ticket(boot_id, owner_epoch, true)?,
        DraftApplyOutcome::OwnerBootstrapHandoff {
            draft_id: boot_id,
            supplier_label: Some("TB Jaya".to_owned()),
            item_count: 1,
            grand_total_minor: 650_000,
            idempotent_replay: false,
        }
    );

    let prev = engine.preview_vlm_redaction([0xE2; 16], &zone)?;
    assert_eq!(prev.redaction_count, 1);
    let qid = [0xF1; 16];
    let queued = engine.enqueue_deferred_vlm_confirmed(EnqueueDeferredVlmRequest {
        preview_id: [0xE2; 16],
        queue_id: qid,
        expected_epoch: owner_epoch,
        cloud_opt_in_enabled: true,
        confirmed_by_human: true,
        confirmed_preview_digest: prev.preview_digest,
    })?;
    assert_eq!(queued.queue_id, qid);
    assert!(tmp.0.join(OWNER_DB_FILENAME).exists());

    // Raw neuro_owner.db on disk must never contain plaintext item text.
    let raw_db = fs::read(tmp.0.join(OWNER_DB_FILENAME))?;
    assert!(!raw_db.windows(5).any(|w| w == b"Semen"));

    // Owner unseals XChaCha20-Poly1305 entry cleanly.
    let opened = engine.open_deferred_vlm_payload(qid)?;
    assert_eq!(opened.lines().len(), 1);
    assert!(opened
        .lines()
        .first()
        .is_some_and(|l| !l.item_text.contains("081234567890")));

    // 6. Downgrade Owner -> Cashier, verify 2x crash guard, then trigger PinWipe (5x bad PIN).
    engine
        .dispatch_local(Intent::DowngradeToCashier)
        .map_err(|(e, _)| e)?;
    assert!(engine.active_neuro_epoch() > owner_epoch);
    assert!(matches!(
        engine.list_deferred_vlm_inbox(10),
        Err(ClientEngineError::OwnerRoleRequired)
    ));
    assert_eq!(
        engine.record_neuro_worker_crash(),
        NeuroOperatingMode::Active
    );
    assert_eq!(
        engine.record_neuro_worker_crash(),
        NeuroOperatingMode::DegradedManualTier0
    );

    for i in 0..5u64 {
        mono_ms.store(10_000 + i * 600_000, Ordering::Relaxed);
        let _ = engine.dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: Zeroizing::new(b"000000".to_vec()),
            cert_validity: validity,
        }));
    }
    // Physical PinWipe removes BOTH neuro_cashier.db AND neuro_owner.db even after downgrade.
    assert!(!tmp.0.join(CASHIER_DB_FILENAME).exists());
    assert!(!tmp.0.join(OWNER_DB_FILENAME).exists());
    Ok(())
}
