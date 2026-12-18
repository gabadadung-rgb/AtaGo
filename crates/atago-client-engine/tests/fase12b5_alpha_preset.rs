//! Fase 12B-5 alpha: read-only industry preset spec, the `SembakoGrosir` profile, and the three
//! additive capability flags (`RFC 12B-5 P1/S1`, `ADR-0174`, `ADR-0175`).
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

use std::collections::BTreeSet;

use atago_client_engine::industry_preset::{
    is_valid_cash_rounding_step, preset_spec, IndustryPresetId, DEFAULT_CASH_ROUNDING_STEP_MINOR,
    QUICK_SKU_DAILY_QUOTA_PER_ACTOR, WIDE_CASH_ROUNDING_STEP_MINOR,
};
use atago_client_engine::types::{EnabledCapabilities, QtyInputRule};
use atago_neuro_core::BusinessCluster;

const EXPECTED_WHOLE_CODES: [&str; 14] = [
    "pcs", "bks", "btl", "sct", "rcg", "pak", "slop", "lsn", "dus", "krt", "bal", "krg", "peti",
    "krat",
];
const EXPECTED_SCALED_CODES: [&str; 4] = ["kg", "ons", "gr", "ltr"];
const EXPECTED_PAYOUT_PRESETS: [&str; 4] = [
    "Kuli Bongkar",
    "Plastik/Rafia",
    "Uang Jalan Sopir",
    "Tukar Receh",
];
const EXPECTED_UOM_TOTAL: usize = 18;

#[test]
fn default_capabilities_keep_every_flag_off_including_the_three_new_ones() {
    let c = EnabledCapabilities::default();
    assert!(!c.uom_packaging);
    assert!(!c.fractional_scale_qty);
    assert!(!c.wholesale_price_tiers);
    assert!(!c.split_and_credit_payments);
    assert!(!c.returnable_containers);
    assert!(!c.ppob_enabled);
    assert!(!c.fulfillment_picking_slip);
    assert!(!c.quick_sku_enabled);
}

#[test]
fn sembako_grosir_capability_flags_match_rfc_s1_exactly() {
    let c = preset_spec(IndustryPresetId::SembakoGrosir).capabilities;
    assert!(c.uom_packaging);
    assert!(c.fractional_scale_qty);
    assert!(c.wholesale_price_tiers);
    assert!(c.split_and_credit_payments);
    assert!(c.returnable_containers);
    assert!(c.fulfillment_picking_slip);
    assert!(c.quick_sku_enabled);
    // Option B: PPOB stays hidden until the Owner enables and configures it.
    assert!(!c.ppob_enabled);
}

#[test]
fn sembako_grosir_policy_defaults_follow_the_contract() {
    let spec = preset_spec(IndustryPresetId::SembakoGrosir);
    assert!(!spec.tax_enabled);
    assert_eq!(
        spec.cash_rounding_step_minor,
        DEFAULT_CASH_ROUNDING_STEP_MINOR
    );
    assert_eq!(DEFAULT_CASH_ROUNDING_STEP_MINOR, 100);
    assert_eq!(WIDE_CASH_ROUNDING_STEP_MINOR, 500);
    assert!(is_valid_cash_rounding_step(100));
    assert!(is_valid_cash_rounding_step(500));
    for bad in [0, 1, 50, 200, 1_000, -100] {
        assert!(!is_valid_cash_rounding_step(bad));
    }
    assert_eq!(spec.transfer_check_threshold_minor, None);
    assert_eq!(
        spec.quick_sku_daily_quota_per_actor,
        QUICK_SKU_DAILY_QUOTA_PER_ACTOR
    );
    assert_eq!(QUICK_SKU_DAILY_QUOTA_PER_ACTOR, 20);
    assert!(matches!(
        spec.clusters,
        [
            BusinessCluster::Sembako,
            BusinessCluster::ReturnableContainer
        ]
    ));
}

#[test]
fn uom_templates_are_dual_mode_with_the_exact_rfc_codes() {
    let spec = preset_spec(IndustryPresetId::SembakoGrosir);
    assert_eq!(spec.uom_templates.len(), EXPECTED_UOM_TOTAL);
    let whole: Vec<&str> = spec
        .uom_templates
        .iter()
        .filter(|t| t.rule == QtyInputRule::WholeUnitOnly)
        .map(|t| t.code)
        .collect();
    assert_eq!(whole, EXPECTED_WHOLE_CODES.to_vec());
    assert!(spec
        .uom_templates
        .iter()
        .filter(|t| t.rule == QtyInputRule::WholeUnitOnly)
        .all(|t| t.auto_unpack_from_parent));
    let scaled: Vec<&str> = spec
        .uom_templates
        .iter()
        .filter(|t| {
            matches!(
                t.rule,
                QtyInputRule::FractionalScaled { min_step_scaled: 1 }
            )
        })
        .map(|t| t.code)
        .collect();
    assert_eq!(scaled, EXPECTED_SCALED_CODES.to_vec());
    assert!(spec
        .uom_templates
        .iter()
        .filter(|t| t.rule != QtyInputRule::WholeUnitOnly)
        .all(|t| !t.auto_unpack_from_parent));
    let unique: BTreeSet<&str> = spec.uom_templates.iter().map(|t| t.code).collect();
    assert_eq!(unique.len(), EXPECTED_UOM_TOTAL);
}

#[test]
fn cash_payout_presets_are_the_four_drawer_categories_in_order() {
    let spec = preset_spec(IndustryPresetId::SembakoGrosir);
    assert_eq!(spec.cash_payout_presets, EXPECTED_PAYOUT_PRESETS.as_slice());
}

#[test]
fn preset_id_round_trips_and_rejects_unknown_ids() {
    let id = IndustryPresetId::SembakoGrosir;
    assert_eq!(id.as_str(), "SEMBAKO_GROSIR");
    assert_eq!(IndustryPresetId::from_id_str("SEMBAKO_GROSIR"), Some(id));
    assert_eq!(IndustryPresetId::from_id_str("sembako_grosir"), None);
    assert_eq!(IndustryPresetId::from_id_str(""), None);
    assert_eq!(preset_spec(id).id, id);
}
