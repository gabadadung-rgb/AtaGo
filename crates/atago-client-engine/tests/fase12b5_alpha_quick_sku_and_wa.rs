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

mod support_12b5a;

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use atago_client_engine::{
    ClientEngineCore, ClientEngineError, EngineRuntimeConfig, EnrollCashierV2Request,
    EnrollOwnerV2Request, IndustryPresetId, Intent, QuickSkuRequest,
    QUICK_SKU_DAILY_QUOTA_PER_ACTOR,
};
use atago_core::argon2id::KdfParams;
use atago_core::constants::{KDF_SECRET_LEN, UUID_LEN};
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;

const QTY_SCALE_U64: u64 = 10_000;
use atago_core::ids::{DeviceId, ItemId};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_neuro_core::{
    CropBbox, DraftLine, DraftTicket, DraftTotals, FieldProof, LinePricing, MatchedSku, SourceTier,
};
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use support_12b5a::{
    open_provisioned_engine, unlock_cashier, unlock_owner, ControlledClock, DetEntropy, HwSecurity,
    TempDirGuard, TestEngine, TestSecret, BASE_UNIX_US, DAY_US, DEVICE_ID_BYTES, DEVICE_SEED,
    OWNER_SEED, TENANT_ID,
};

fn upsert_item(
    engine: &mut TestEngine,
    item_id: ItemId,
    sku: &str,
    name: &str,
    price_minor: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id,
            sku: Some(sku.to_owned()),
            item_name: Some(name.to_owned()),
            selling_price_minor: Some(price_minor),
            is_active: Some(true),
        })
        .map_err(|(err, _)| err)?;
    Ok(())
}

#[test]
fn suggest_duplicate_skus_matches_catalog_and_fail_opens_with_bad_neuro_dir(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("dup_suggest")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let device_id = DeviceId::from_bytes(DEVICE_ID_BYTES);
    let cfg = EngineRuntimeConfig::new(
        "Toko FailOpen",
        device_id,
        TENANT_ID,
        tmp.0.join("pin.bin"),
        tmp.0.join("dek.bin"),
        tmp.0.join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub)
    .with_location_id([0x99; UUID_LEN])
    .with_neuro_dir(PathBuf::from("/nonexistent_atago_neuro_dir_12b5a/sub"));

    let fast = KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier());
    let mut engine = ClientEngineCore::open(
        cfg,
        TestSecret([0xAA; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED)),
        DetEntropy(9),
        clock,
    )?
    .with_vault_v2_expected_kdf(fast);
    engine
        .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(support_12b5a::OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast,
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        }))
        .map_err(|(err, _)| err)?;
    unlock_owner(&mut engine)?;
    engine
        .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(support_12b5a::CASHIER_ACTOR_BYTES),
            cashier_pin: Zeroizing::new(b"112233".to_vec()),
            cashier_ed25519_seed: Zeroizing::new(support_12b5a::CASHIER_SEED),
            kdf_params: fast,
        }))
        .map_err(|(err, _)| err)?;
    let _ = engine.lock_shift_change();

    unlock_cashier(&mut engine)?;
    let bimoli_id = ItemId::from_bytes([0xB1; UUID_LEN]);
    upsert_item(
        &mut engine,
        bimoli_id,
        "MGR-BML-2L",
        "Minyak Goreng Bimoli 2L",
        36_000,
    )?;

    let hits = engine.suggest_duplicate_skus("Minyak Goreng Bimoli 2L")?;
    assert_eq!(hits.len(), 1);
    let first = hits.first().ok_or("missing suggestion")?;
    assert_eq!(first.item_id, bimoli_id);
    assert_eq!(first.score_bps, 10_000);
    assert_eq!(first.selling_price_minor, Some(36_000));

    let empty = engine.suggest_duplicate_skus("produk_asing_tidak_terdaftar_999")?;
    assert!(empty.is_empty());
    let blank = engine.suggest_duplicate_skus("   ")?;
    assert!(blank.is_empty());
    Ok(())
}

#[test]
fn create_quick_sku_guards_capability_ack_and_persists_across_reopen(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("quick_sku_guards")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&tmp, clock)?;

    unlock_cashier(&mut engine)?;
    let disabled_err = engine.create_quick_sku(QuickSkuRequest {
        sku: Some("QSKU-001".to_owned()),
        item_name: "Gula Pasir Curah".to_owned(),
        selling_price_minor: 17_500,
        duplicate_check_acknowledged: true,
    });
    assert_eq!(disabled_err, Err(ClientEngineError::QuickSkuDisabled));

    let _ = engine.lock_shift_change();
    unlock_owner(&mut engine)?;
    let _ = engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)?;
    let _ = engine.lock_shift_change();

    unlock_cashier(&mut engine)?;
    let unacked_err = engine.create_quick_sku(QuickSkuRequest {
        sku: Some("QSKU-001".to_owned()),
        item_name: "Gula Pasir Curah".to_owned(),
        selling_price_minor: 17_500,
        duplicate_check_acknowledged: false,
    });
    assert_eq!(
        unacked_err,
        Err(ClientEngineError::QuickSkuDuplicateCheckRequired)
    );

    let created = engine.create_quick_sku(QuickSkuRequest {
        sku: Some("QSKU-001".to_owned()),
        item_name: "Gula Pasir Curah".to_owned(),
        selling_price_minor: 17_500,
        duplicate_check_acknowledged: true,
    })?;
    assert_eq!(created.used_today, 1);
    assert_eq!(created.daily_quota, QUICK_SKU_DAILY_QUOTA_PER_ACTOR);

    let _ = engine.lock_shift_change();
    unlock_cashier(&mut engine)?;
    let found = engine
        .view_state()
        .catalog
        .into_iter()
        .find(|item| item.item_id == created.item_id)
        .ok_or("quick sku missing after reopen")?;
    assert_eq!(found.item_name.as_deref(), Some("Gula Pasir Curah"));
    assert_eq!(found.selling_price_minor, 17_500);
    assert!(found.is_active);
    Ok(())
}

#[test]
fn create_quick_sku_enforces_quota_20_anti_clock_rewind_and_zero_extra_events(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("quick_sku_quota")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&tmp, clock.clone())?;

    unlock_owner(&mut engine)?;
    let _ = engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)?;
    let _ = engine.lock_shift_change();

    unlock_cashier(&mut engine)?;
    for idx in 1..=QUICK_SKU_DAILY_QUOTA_PER_ACTOR {
        let out = engine.create_quick_sku(QuickSkuRequest {
            sku: Some(format!("Q-{idx:02}")),
            item_name: format!("Barang Cepat {idx}"),
            selling_price_minor: 5_000 + i64::from(idx) * 100,
            duplicate_check_acknowledged: true,
        })?;
        assert_eq!(out.used_today, idx);
    }

    let outbox_before = engine.view_state().outbox.pending_count;
    let err_21 = engine.create_quick_sku(QuickSkuRequest {
        sku: Some("Q-21".to_owned()),
        item_name: "Barang Ke 21".to_owned(),
        selling_price_minor: 9_000,
        duplicate_check_acknowledged: true,
    });
    assert_eq!(
        err_21,
        Err(ClientEngineError::QuickSkuQuotaExceeded {
            used: QUICK_SKU_DAILY_QUOTA_PER_ACTOR,
            quota: QUICK_SKU_DAILY_QUOTA_PER_ACTOR,
        })
    );
    assert_eq!(engine.view_state().outbox.pending_count, outbox_before);

    // Rewinding device clock backwards must not reset the quota or emit events.
    clock
        .unix
        .store(BASE_UNIX_US - 2 * DAY_US, Ordering::Relaxed);
    let err_rewind = engine.create_quick_sku(QuickSkuRequest {
        sku: Some("Q-REWIND".to_owned()),
        item_name: "Barang Mundur Jam".to_owned(),
        selling_price_minor: 9_000,
        duplicate_check_acknowledged: true,
    });
    assert_eq!(
        err_rewind,
        Err(ClientEngineError::QuickSkuQuotaExceeded {
            used: QUICK_SKU_DAILY_QUOTA_PER_ACTOR,
            quota: QUICK_SKU_DAILY_QUOTA_PER_ACTOR,
        })
    );
    assert_eq!(engine.view_state().outbox.pending_count, outbox_before);

    // Next UTC day unlocks fresh quota.
    clock.unix.store(BASE_UNIX_US + DAY_US, Ordering::Relaxed);
    let next_day = engine.create_quick_sku(QuickSkuRequest {
        sku: Some("Q-NEXT".to_owned()),
        item_name: "Barang Hari Berikutnya".to_owned(),
        selling_price_minor: 11_000,
        duplicate_check_acknowledged: true,
    })?;
    assert_eq!(next_day.used_today, 1);
    Ok(())
}

#[test]
fn stage_order_draft_to_parked_cart_writes_zero_ledger_events_and_validates_ticket(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("wa_parked")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&tmp, clock)?;

    unlock_cashier(&mut engine)?;
    let item_a = ItemId::from_bytes([0xC1; UUID_LEN]);
    let item_b = ItemId::from_bytes([0xC2; UUID_LEN]);
    upsert_item(&mut engine, item_a, "BRS-5KG", "Beras Ramos 5kg", 72_000)?;
    upsert_item(&mut engine, item_b, "MIE-DUS", "Mie Instan 1 Dus", 112_000)?;

    let outbox_before = engine.view_state().outbox.pending_count;
    let epoch = engine.active_neuro_epoch();
    let snap = engine.current_neuro_catalog_snapshot_hash()?;
    let bbox = CropBbox::new(100, 100, 500, 200)?;
    let proof = FieldProof::new(bbox, SourceTier::Tier0Exact, 9_800, epoch, snap)?;

    let line_a = DraftLine::new(
        MatchedSku::CatalogItem(*item_a.as_bytes()),
        2 * (QTY_SCALE_U64),
        "krg".to_owned(),
        LinePricing {
            unit_price_minor: 72_000,
            line_discount_minor: 0,
            line_total_minor: 144_000,
        },
        false,
        proof,
    )?;
    let line_b = DraftLine::new(
        MatchedSku::CatalogItem(*item_b.as_bytes()),
        QTY_SCALE_U64,
        "dus".to_owned(),
        LinePricing {
            unit_price_minor: 112_000,
            line_discount_minor: 0,
            line_total_minor: 112_000,
        },
        false,
        proof,
    )?;
    let totals = DraftTotals::new(256_000, 0, 0, 0, 0, 256_000)?;
    let sale_draft_id = [0xD1; UUID_LEN];
    let _ = engine.stage_neuro_draft_ticket(
        sale_draft_id,
        DraftTicket::SaleCart {
            lines: vec![line_a, line_b],
            totals,
            ticket_proof: proof,
        },
    )?;

    assert_eq!(
        engine.stage_order_draft_to_parked_cart(sale_draft_id, epoch + 9, "WA Ibu Sari"),
        Err(ClientEngineError::NeuroDraftEpochMismatch)
    );
    assert_eq!(
        engine.stage_order_draft_to_parked_cart(sale_draft_id, epoch, "WA\nBad"),
        Err(ClientEngineError::InvalidParkedCartLabel)
    );

    let staged = engine.stage_order_draft_to_parked_cart(sale_draft_id, epoch, "WA Ibu Sari")?;
    assert_eq!(staged.draft_id, sale_draft_id);
    assert_eq!(staged.label, "WA Ibu Sari");
    assert_eq!(staged.line_count, 2);
    assert_eq!(staged.total_minor, 256_000);

    // Crucial invariant: 0 new ledger events written; parked cart is visible for cashier checkout.
    let view = engine.view_state();
    assert_eq!(view.outbox.pending_count, outbox_before);
    assert_eq!(view.parked_carts.len(), 1);
    let parked = view.parked_carts.first().ok_or("missing parked cart")?;
    assert_eq!(parked.cart_id, staged.parked_cart_id);
    assert_eq!(parked.label, "WA Ibu Sari");
    assert_eq!(parked.total_minor, 256_000);
    Ok(())
}
