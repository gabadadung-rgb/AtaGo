//! Pure conversion helpers between `atago-client-engine` preset/Quick-SKU views and UniFFI DTOs
//! (`RFC 12B-5 P1/P2`, Zero-HPP).

use std::fmt::Write;

use atago_client_engine::{
    preset_spec, DuplicateSuggestion, EnabledCapabilities, IndustryPresetId, QtyInputRule,
    UomTemplate,
};

use crate::formatting::format_idr_minor;
use crate::preset_types::{
    FfiDuplicateSuggestionView, FfiIndustryPresetId, FfiIndustryPresetSummaryView,
    FfiUomTemplateView,
};
use crate::types::{FfiEnabledCapabilities, FfiQtyInputRule};

/// Default all-off capability flags for unprovisioned/initial thin-client view states.
pub const fn default_ffi_capabilities() -> FfiEnabledCapabilities {
    FfiEnabledCapabilities {
        uom_packaging: false,
        fractional_scale_qty: false,
        wholesale_price_tiers: false,
        split_and_credit_payments: false,
        returnable_containers: false,
        ppob_enabled: false,
        fulfillment_picking_slip: false,
        quick_sku_enabled: false,
    }
}

/// Maps all eight engine capability flags 1:1 to UniFFI.
pub const fn from_engine_capabilities(cap: EnabledCapabilities) -> FfiEnabledCapabilities {
    FfiEnabledCapabilities {
        uom_packaging: cap.uom_packaging,
        fractional_scale_qty: cap.fractional_scale_qty,
        wholesale_price_tiers: cap.wholesale_price_tiers,
        split_and_credit_payments: cap.split_and_credit_payments,
        returnable_containers: cap.returnable_containers,
        ppob_enabled: cap.ppob_enabled,
        fulfillment_picking_slip: cap.fulfillment_picking_slip,
        quick_sku_enabled: cap.quick_sku_enabled,
    }
}

/// Converts a UniFFI preset identifier into the engine identifier.
pub const fn to_engine_preset_id(id: FfiIndustryPresetId) -> IndustryPresetId {
    match id {
        FfiIndustryPresetId::SembakoGrosir => IndustryPresetId::SembakoGrosir,
    }
}

/// Converts an engine preset identifier into the UniFFI identifier.
pub const fn from_engine_preset_id(id: IndustryPresetId) -> FfiIndustryPresetId {
    match id {
        IndustryPresetId::SembakoGrosir => FfiIndustryPresetId::SembakoGrosir,
    }
}

const fn map_qty_rule(rule: QtyInputRule) -> FfiQtyInputRule {
    match rule {
        QtyInputRule::WholeUnitOnly => FfiQtyInputRule::WholeUnitOnly,
        QtyInputRule::FractionalScaled { min_step_scaled } => {
            FfiQtyInputRule::FractionalScaled { min_step_scaled }
        }
    }
}

/// Converts one preset UoM template into its UniFFI view.
pub fn from_engine_uom_template(tpl: &UomTemplate) -> FfiUomTemplateView {
    FfiUomTemplateView {
        code: tpl.code.to_owned(),
        qty_rule: map_qty_rule(tpl.rule),
        auto_unpack_from_parent: tpl.auto_unpack_from_parent,
    }
}

/// Builds the Zero-HPP UniFFI summary of a built-in industry preset.
pub fn from_engine_preset_spec(id: IndustryPresetId) -> FfiIndustryPresetSummaryView {
    let spec = preset_spec(id);
    FfiIndustryPresetSummaryView {
        id: from_engine_preset_id(spec.id),
        preset_id_code: spec.id.as_str().to_owned(),
        capabilities: from_engine_capabilities(spec.capabilities),
        tax_enabled: spec.tax_enabled,
        cash_rounding_step_minor: spec.cash_rounding_step_minor,
        cash_rounding_step_formatted: format_idr_minor(spec.cash_rounding_step_minor),
        transfer_check_threshold_minor: spec.transfer_check_threshold_minor,
        transfer_check_threshold_formatted: spec
            .transfer_check_threshold_minor
            .map(format_idr_minor),
        uom_templates: spec
            .uom_templates
            .iter()
            .map(from_engine_uom_template)
            .collect(),
        cash_payout_presets: spec
            .cash_payout_presets
            .iter()
            .map(|label| (*label).to_owned())
            .collect(),
        quick_sku_daily_quota_per_actor: spec.quick_sku_daily_quota_per_actor,
    }
}

/// UniFFI-exported read-only lookup of a built-in industry preset summary.
#[uniffi::export]
pub fn industry_preset_summary(preset: FfiIndustryPresetId) -> FfiIndustryPresetSummaryView {
    from_engine_preset_spec(to_engine_preset_id(preset))
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Converts one engine duplicate SKU suggestion into a Cashier-safe UniFFI view.
pub fn from_engine_duplicate_suggestion(
    suggestion: &DuplicateSuggestion,
) -> FfiDuplicateSuggestionView {
    FfiDuplicateSuggestionView {
        item_id_hex: encode_lower_hex(suggestion.item_id.as_bytes()),
        sku: suggestion.sku.clone(),
        item_name: suggestion.item_name.clone(),
        selling_price_minor: suggestion.selling_price_minor,
        selling_price_formatted: suggestion.selling_price_minor.map(format_idr_minor),
        score_bps: suggestion.score_bps,
    }
}
