//! Scenario 33 parts (a) and (b): Onboarding Preset `SembakoGrosir` (S1), Quick SKU merge,
//! Live Margin Gravity & Dual-Basis Commodity Shield (S2), Supplier Guard v3 (S3), and
//! Zero-Downtime Rolling Audit (S5).

use atago_client_engine::grosir::{MarginPolicy, PriceTargetKind};
use atago_client_engine::{
    preset_spec, IndustryPresetId, Intent, MergeQuickSkuRequest, OwnerRepriceQuery,
    OwnerRollingAuditInput, QuickSkuRequest, RecordRollingAuditCountRequest,
    SupplierReceiptEvalRequest,
};
use atago_core::ids::ItemId;
use atago_sim::error::SimError;

const QTY_SCALE_I64: i64 = 10_000;

use crate::harness::{
    approver_credentials, map_engine_err, seed_owner_snapshot, unlock_owner, S33Harness,
    BASE_WALL_MICROS,
};

pub struct OnboardingGrosirSummary {
    pub uom_template_count: usize,
    pub cash_payout_preset_count: usize,
    pub quick_sku_merged: bool,
    pub reprice_draft_count: usize,
    pub reprice_emitted_count: usize,
    pub supplier_price_creep_flagged: bool,
    pub supplier_missing_bonus_flagged: bool,
    pub rolling_audit_count: usize,
    pub variance_draft_emitted: bool,
}

fn run_onboarding_and_quick_sku(h: &mut S33Harness) -> Result<(usize, usize, bool), SimError> {
    let spec = preset_spec(IndustryPresetId::SembakoGrosir);
    assert!(
        !spec.capabilities.ppob_enabled,
        "Option B: PPOB off by default"
    );
    assert_eq!(spec.cash_payout_presets.len(), 4);
    assert_eq!(spec.uom_templates.len(), 18);

    h.engine
        .owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)
        .map_err(map_engine_err)?;
    assert_eq!(
        h.engine.active_preset_id(),
        Some(IndustryPresetId::SembakoGrosir)
    );
    assert!(!h.engine.show_ppob_tab());

    let official_id = ItemId::from_bytes(h.rng.derive_uuid(b"s33_item_beras_5kg"));
    h.engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: official_id,
            sku: Some("BRS-5KG".to_owned()),
            item_name: Some("Beras Premium 5kg".to_owned()),
            selling_price_minor: Some(72_000),
            is_active: Some(true),
        })
        .map_err(|(e, _)| map_engine_err(e))?;

    let qsku = h
        .engine
        .create_quick_sku(QuickSkuRequest {
            sku: None,
            item_name: "Gula Curah 1kg Sementara".to_owned(),
            selling_price_minor: 18_500,
            duplicate_check_acknowledged: true,
        })
        .map_err(map_engine_err)?;
    assert_eq!(qsku.used_today, 1);

    let inbox = h.engine.owner_review_inbox().map_err(map_engine_err)?;
    assert!(
        inbox.quick_skus.iter().any(|q| q.item_id == qsku.item_id),
        "Quick SKU must surface in OwnerReviewInbox"
    );
    let merged = h
        .engine
        .owner_merge_quick_sku(MergeQuickSkuRequest {
            provisional_item_id: qsku.item_id,
            canonical_item_id: official_id,
            alias_text: Some("gula curah".to_owned()),
            alias_weight_bps: Some(10_000),
        })
        .map_err(map_engine_err)?;
    assert_eq!(merged.canonical_item_id, official_id);
    Ok((
        spec.uom_templates.len(),
        spec.cash_payout_presets.len(),
        true,
    ))
}

fn run_s2_margin_and_reprice(
    h: &mut S33Harness,
    item_volatile: ItemId,
    item_loss: ItemId,
    item_emergency: ItemId,
) -> Result<(usize, usize), SimError> {
    seed_owner_snapshot(
        h,
        &[
            (item_volatile, 9_800, Some(10_200)),
            (item_loss, 10_000, Some(9_500)),
            (item_emergency, 10_000, Some(10_100)),
        ],
    )?;
    let mut pol_vol = MarginPolicy::default_for(item_volatile, BASE_WALL_MICROS)
        .map_err(|e| SimError::Invariant(format!("pol_vol: {e:?}")))?;
    pol_vol.volatile_commodity = true;
    pol_vol.min_margin_bps = 300;
    pol_vol.rounding_step_minor = 500;
    h.engine
        .owner_save_margin_policy(pol_vol)
        .map_err(map_engine_err)?;

    let mut pol_loss = MarginPolicy::default_for(item_loss, BASE_WALL_MICROS)
        .map_err(|e| SimError::Invariant(format!("pol_loss: {e:?}")))?;
    pol_loss.allow_loss_leader = true;
    h.engine
        .owner_save_margin_policy(pol_loss)
        .map_err(map_engine_err)?;

    let floor_eval = h
        .engine
        .owner_evaluate_cost_floor(item_volatile, Some(10_000))
        .map_err(map_engine_err)?;
    assert_eq!(floor_eval.cost_floor_minor, 10_000);
    assert!(floor_eval.used_last_supplier_cost);
    assert!(!format!("{floor_eval:?}").contains("10000"));

    let draft = h
        .engine
        .owner_build_batch_reprice_draft(&[
            OwnerRepriceQuery {
                item_id: item_volatile,
                target_kind: PriceTargetKind::GeneralWholesale,
                last_supplier_cost_minor: Some(10_000),
                current_selling_price_minor: Some(10_200),
                kulakan_darurat: false,
            },
            OwnerRepriceQuery {
                item_id: item_loss,
                target_kind: PriceTargetKind::GeneralWholesale,
                last_supplier_cost_minor: None,
                current_selling_price_minor: Some(9_500),
                kulakan_darurat: false,
            },
            OwnerRepriceQuery {
                item_id: item_emergency,
                target_kind: PriceTargetKind::GeneralWholesale,
                last_supplier_cost_minor: Some(12_000),
                current_selling_price_minor: Some(10_100),
                kulakan_darurat: true,
            },
        ])
        .map_err(map_engine_err)?;
    assert_eq!(draft.skipped_loss_leader, 1);
    assert_eq!(draft.skipped_emergency_buy, 1);
    assert_eq!(draft.price_book_drafts.len(), 1);

    h.engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: item_volatile,
            sku: Some("MIN-1L".to_owned()),
            item_name: Some("Minyak Goreng 1L".to_owned()),
            selling_price_minor: Some(10_200),
            is_active: Some(true),
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    let approver = approver_credentials(h)?;
    let emitted = h
        .engine
        .owner_commit_batch_reprice_draft(&draft, &approver)
        .map_err(map_engine_err)?;
    assert_eq!(emitted, 1);
    Ok((draft.price_book_drafts.len(), emitted))
}

fn run_s3_supplier_guard(h: &mut S33Harness) -> Result<(bool, bool), SimError> {
    let item = ItemId::from_bytes(h.rng.derive_uuid(b"s33_supplier_item"));
    let supplier = h.rng.derive_uuid(b"s33_supplier_id");
    let ev1 = h.rng.derive_uuid(b"s33_supplier_ev1");
    let ev2 = h.rng.derive_uuid(b"s33_supplier_ev2");
    let first = h
        .engine
        .owner_evaluate_and_record_supplier_receipt(SupplierReceiptEvalRequest {
            stock_in_event_id: ev1,
            item_id: item,
            supplier_id: supplier,
            line_total_minor: 120_000,
            base_qty_scaled: 40 * QTY_SCALE_I64,
            bonus_qty_scaled: 2 * QTY_SCALE_I64,
            receipt_artifact: Some(b"nota-dus-40-indomie"),
        })
        .map_err(map_engine_err)?;
    assert!(first.memory_persisted);
    assert!(!first.evaluation.is_price_creep());
    assert!(
        h.engine
            .owner_evaluate_and_record_supplier_receipt(SupplierReceiptEvalRequest {
                stock_in_event_id: ev1,
                item_id: item,
                supplier_id: supplier,
                line_total_minor: 120_000,
                base_qty_scaled: 40 * QTY_SCALE_I64,
                bonus_qty_scaled: 2 * QTY_SCALE_I64,
                receipt_artifact: Some(b"tampered-nota"),
            })
            .is_err(),
        "write-once receipt BLAKE3 must reject tampered replay"
    );

    h.time
        .unix_us
        .fetch_add(86_400_000_000, std::sync::atomic::Ordering::SeqCst);
    let second = h
        .engine
        .owner_evaluate_and_record_supplier_receipt(SupplierReceiptEvalRequest {
            stock_in_event_id: ev2,
            item_id: item,
            supplier_id: supplier,
            line_total_minor: 62_000,
            base_qty_scaled: 20 * QTY_SCALE_I64,
            bonus_qty_scaled: 0,
            receipt_artifact: Some(b"nota-bal-20-indomie"),
        })
        .map_err(map_engine_err)?;
    assert!(second.evaluation.is_price_creep());
    assert!(second.evaluation.missing_bonus);
    assert!(!format!("{second:?}").contains("3100"));
    Ok((
        second.evaluation.is_price_creep(),
        second.evaluation.missing_bonus,
    ))
}

fn run_s5_rolling_audit(
    h: &mut S33Harness,
    item_volatile: ItemId,
) -> Result<(usize, bool), SimError> {
    let day_bucket = h.time.unix_us.load(std::sync::atomic::Ordering::SeqCst) / 86_400_000_000;
    let plan = h
        .engine
        .owner_build_and_save_daily_rolling_audit(
            day_bucket,
            &[OwnerRollingAuditInput {
                item_id: item_volatile,
                oversell_flag: true,
                primary_qty_scaled: 10 * QTY_SCALE_I64,
                last_audited_at_us: None,
                is_factory_sealed_no_waste: true,
            }],
        )
        .map_err(map_engine_err)?;
    assert_eq!(plan.items.len(), 1);
    let outcome = h
        .engine
        .owner_record_rolling_audit_count(RecordRollingAuditCountRequest {
            utc_day_bucket: day_bucket,
            item_id: item_volatile,
            system_qty_scaled: 10 * QTY_SCALE_I64,
            counted_qty_scaled: 9 * QTY_SCALE_I64,
            mark_skipped: false,
        })
        .map_err(map_engine_err)?;
    assert!(outcome.status_updated);
    assert!(outcome.variance_draft.is_some());
    Ok((plan.items.len(), outcome.variance_draft.is_some()))
}

pub fn run_onboarding_and_grosir_flows(
    h: &mut S33Harness,
) -> Result<OnboardingGrosirSummary, SimError> {
    unlock_owner(&mut h.engine, h.tenant_id, &h.owner, h.cert_window)?;
    let (uom_template_count, cash_payout_preset_count, quick_sku_merged) =
        run_onboarding_and_quick_sku(h)?;
    let item_volatile = ItemId::from_bytes(h.rng.derive_uuid(b"s33_item_volatile"));
    let item_loss = ItemId::from_bytes(h.rng.derive_uuid(b"s33_item_loss"));
    let item_emergency = ItemId::from_bytes(h.rng.derive_uuid(b"s33_item_emergency"));
    let (reprice_draft_count, reprice_emitted_count) =
        run_s2_margin_and_reprice(h, item_volatile, item_loss, item_emergency)?;
    let (supplier_price_creep_flagged, supplier_missing_bonus_flagged) = run_s3_supplier_guard(h)?;
    let (rolling_audit_count, variance_draft_emitted) = run_s5_rolling_audit(h, item_volatile)?;
    Ok(OnboardingGrosirSummary {
        uom_template_count,
        cash_payout_preset_count,
        quick_sku_merged,
        reprice_draft_count,
        reprice_emitted_count,
        supplier_price_creep_flagged,
        supplier_missing_bonus_flagged,
        rolling_audit_count,
        variance_draft_emitted,
    })
}
