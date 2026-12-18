//! Cashier-safe (Zero-HPP) UniFFI mirror DTOs for Industry Presets & duplicate SKU suggestions
//! (`RFC 12B-5 P1/P2`, `ADR-0174`, `ADR-0175`).

use crate::types::{FfiEnabledCapabilities, FfiQtyInputRule};

/// UniFFI mirror of `IndustryPresetId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiIndustryPresetId {
    SembakoGrosir,
}

/// UniFFI mirror of one preset unit-of-measure template (`dual-mode`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiUomTemplateView {
    pub code: String,
    pub qty_rule: FfiQtyInputRule,
    pub auto_unpack_from_parent: bool,
}

/// Read-only Zero-HPP summary of a built-in industry preset for thin clients.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiIndustryPresetSummaryView {
    pub id: FfiIndustryPresetId,
    pub preset_id_code: String,
    pub capabilities: FfiEnabledCapabilities,
    pub tax_enabled: bool,
    pub cash_rounding_step_minor: i64,
    pub cash_rounding_step_formatted: String,
    pub transfer_check_threshold_minor: Option<i64>,
    pub transfer_check_threshold_formatted: Option<String>,
    pub uom_templates: Vec<FfiUomTemplateView>,
    pub cash_payout_presets: Vec<String>,
    pub quick_sku_daily_quota_per_actor: u32,
}

/// Cashier-safe duplicate SKU suggestion surfaced prior to Quick SKU creation.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDuplicateSuggestionView {
    pub item_id_hex: String,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub selling_price_formatted: Option<String>,
    pub score_bps: u16,
}
