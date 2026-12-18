//! UniFFI boundary contract tests for Fase 12B-5 alpha (`ADR-0174`, `ADR-0175`, Zero-HPP).

use atago_client_engine::{
    preset_spec, DuplicateSuggestion, EnabledCapabilities, IndustryPresetId,
};
use atago_core::ids::ItemId;
use atago_ffi::preset_convert::{
    default_ffi_capabilities, from_engine_capabilities, from_engine_duplicate_suggestion,
    from_engine_preset_spec, industry_preset_summary,
};
use atago_ffi::preset_types::FfiIndustryPresetId;
use atago_ffi::types::FfiQtyInputRule;

#[test]
fn ffi_capabilities_mirror_all_eight_flags_including_new_12b5a_flags() {
    let off = default_ffi_capabilities();
    assert!(!off.uom_packaging);
    assert!(!off.fractional_scale_qty);
    assert!(!off.wholesale_price_tiers);
    assert!(!off.split_and_credit_payments);
    assert!(!off.returnable_containers);
    assert!(!off.ppob_enabled);
    assert!(!off.fulfillment_picking_slip);
    assert!(!off.quick_sku_enabled);

    let engine_caps = EnabledCapabilities {
        uom_packaging: true,
        fractional_scale_qty: false,
        wholesale_price_tiers: true,
        split_and_credit_payments: false,
        returnable_containers: true,
        ppob_enabled: true,
        fulfillment_picking_slip: true,
        quick_sku_enabled: true,
    };
    let mirrored = from_engine_capabilities(engine_caps);
    assert_eq!(mirrored.uom_packaging, engine_caps.uom_packaging);
    assert_eq!(
        mirrored.fractional_scale_qty,
        engine_caps.fractional_scale_qty
    );
    assert_eq!(
        mirrored.wholesale_price_tiers,
        engine_caps.wholesale_price_tiers
    );
    assert_eq!(
        mirrored.split_and_credit_payments,
        engine_caps.split_and_credit_payments
    );
    assert_eq!(
        mirrored.returnable_containers,
        engine_caps.returnable_containers
    );
    assert_eq!(mirrored.ppob_enabled, engine_caps.ppob_enabled);
    assert_eq!(
        mirrored.fulfillment_picking_slip,
        engine_caps.fulfillment_picking_slip
    );
    assert_eq!(mirrored.quick_sku_enabled, engine_caps.quick_sku_enabled);
}

#[test]
fn ffi_industry_preset_summary_exposes_sembako_grosir_s1_contract_zero_hpp() {
    let via_export = industry_preset_summary(FfiIndustryPresetId::SembakoGrosir);
    let via_engine = from_engine_preset_spec(IndustryPresetId::SembakoGrosir);
    assert_eq!(via_export, via_engine);

    let spec = preset_spec(IndustryPresetId::SembakoGrosir);
    assert_eq!(via_export.preset_id_code, "SEMBAKO_GROSIR");
    assert!(!via_export.tax_enabled);
    assert!(!via_export.capabilities.ppob_enabled);
    assert!(via_export.capabilities.fulfillment_picking_slip);
    assert!(via_export.capabilities.quick_sku_enabled);
    assert!(via_export.capabilities.uom_packaging);
    assert!(via_export.capabilities.fractional_scale_qty);
    assert!(via_export.capabilities.wholesale_price_tiers);
    assert!(via_export.capabilities.split_and_credit_payments);
    assert!(via_export.capabilities.returnable_containers);
    assert_eq!(via_export.cash_rounding_step_minor, 100);
    assert_eq!(via_export.transfer_check_threshold_minor, None);
    assert_eq!(via_export.quick_sku_daily_quota_per_actor, 20);
    assert_eq!(via_export.uom_templates.len(), spec.uom_templates.len());
    assert!(via_export
        .uom_templates
        .iter()
        .any(|u| matches!(u.qty_rule, FfiQtyInputRule::WholeUnitOnly)));
    assert!(via_export
        .uom_templates
        .iter()
        .any(|u| matches!(u.qty_rule, FfiQtyInputRule::FractionalScaled { .. })));
    assert_eq!(
        via_export.cash_payout_presets,
        vec![
            "Kuli Bongkar".to_owned(),
            "Plastik/Rafia".to_owned(),
            "Uang Jalan Sopir".to_owned(),
            "Tukar Receh".to_owned(),
        ]
    );
}

#[test]
fn ffi_duplicate_suggestion_conversion_formats_idr_and_hex_id() {
    let raw = DuplicateSuggestion {
        item_id: ItemId::from_bytes([0xAB; 16]),
        sku: Some("BM-1L".to_owned()),
        item_name: Some("Minyak Bimoli 1L".to_owned()),
        selling_price_minor: Some(18_500),
        score_bps: 9_500,
    };
    let ffi = from_engine_duplicate_suggestion(&raw);
    assert_eq!(ffi.item_id_hex, "abababababababababababababababab");
    assert_eq!(ffi.sku.as_deref(), Some("BM-1L"));
    assert_eq!(ffi.item_name.as_deref(), Some("Minyak Bimoli 1L"));
    assert_eq!(ffi.selling_price_minor, Some(18_500));
    assert!(ffi.selling_price_formatted.is_some());
    assert_eq!(ffi.score_bps, 9_500);
}
