//! Read-only industry preset specification (`RFC 12B-5 P1`, `ADR-0174`).
//!
//! A preset only supplies defaults. The Owner can still flip every capability flag later without
//! changing the preset id, and a preset never carries cost (HPP) data. Each vertical lives in its
//! own submodule so future verticals plug in without touching the others.

mod sembako_grosir;
mod uom_templates;

use atago_neuro_core::BusinessCluster;

use crate::types::{EnabledCapabilities, QtyInputRule};

/// Stable persisted identifier of the `SembakoGrosir` preset.
pub const PRESET_ID_SEMBAKO_GROSIR: &str = "SEMBAKO_GROSIR";
/// Default cash rounding step in minor units (IDR: Rp 100).
pub const DEFAULT_CASH_ROUNDING_STEP_MINOR: i64 = 100;
/// Wider cash rounding step the Owner may choose (IDR: Rp 500).
pub const WIDE_CASH_ROUNDING_STEP_MINOR: i64 = 500;
/// Quick/provisional SKU quota per cashier per UTC day (`RFC 12B-5 P2`).
pub const QUICK_SKU_DAILY_QUOTA_PER_ACTOR: u32 = 20;

/// Identifier of a built-in industry preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndustryPresetId {
    SembakoGrosir,
}

impl IndustryPresetId {
    /// Every built-in preset.
    pub const ALL: [Self; 1] = [Self::SembakoGrosir];

    /// Stable identifier stored in `tenant_preset_state.preset_id`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SembakoGrosir => PRESET_ID_SEMBAKO_GROSIR,
        }
    }

    /// Parses a stored identifier; unknown ids yield `None` (never a guessed preset).
    pub fn from_id_str(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|id| id.as_str() == raw)
    }
}

/// One unit-of-measure template shipped with a preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UomTemplate {
    pub code: &'static str,
    pub rule: QtyInputRule,
    pub auto_unpack_from_parent: bool,
}

/// Read-only defaults of one industry preset.
pub struct IndustryPresetSpec {
    pub id: IndustryPresetId,
    pub capabilities: EnabledCapabilities,
    pub clusters: &'static [BusinessCluster],
    pub tax_enabled: bool,
    pub cash_rounding_step_minor: i64,
    pub transfer_check_threshold_minor: Option<i64>,
    pub uom_templates: &'static [UomTemplate],
    pub cash_payout_presets: &'static [&'static str],
    pub quick_sku_daily_quota_per_actor: u32,
}

/// Returns the built-in spec of `id`.
pub const fn preset_spec(id: IndustryPresetId) -> &'static IndustryPresetSpec {
    match id {
        IndustryPresetId::SembakoGrosir => &sembako_grosir::SEMBAKO_GROSIR_SPEC,
    }
}

/// Whether `step_minor` is an allowed cash rounding step (100 or 500).
pub const fn is_valid_cash_rounding_step(step_minor: i64) -> bool {
    step_minor == DEFAULT_CASH_ROUNDING_STEP_MINOR || step_minor == WIDE_CASH_ROUNDING_STEP_MINOR
}
