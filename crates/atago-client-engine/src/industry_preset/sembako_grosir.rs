//! Flagship `SembakoGrosir` profile (`RFC 12B-5 S1`, `ADR-0175`).

use super::uom_templates::SEMBAKO_GROSIR_UOM_TEMPLATES;
use super::{
    BusinessCluster, IndustryPresetId, IndustryPresetSpec, DEFAULT_CASH_ROUNDING_STEP_MINOR,
    QUICK_SKU_DAILY_QUOTA_PER_ACTOR,
};
use crate::types::EnabledCapabilities;

const CLUSTERS: [BusinessCluster; 2] = [
    BusinessCluster::Sembako,
    BusinessCluster::ReturnableContainer,
];

/// The four one-tap drawer `cash_payout` categories used every day.
const CASH_PAYOUT_PRESETS: [&str; 4] = [
    "Kuli Bongkar",
    "Plastik/Rafia",
    "Uang Jalan Sopir",
    "Tukar Receh",
];

pub(super) static SEMBAKO_GROSIR_SPEC: IndustryPresetSpec = IndustryPresetSpec {
    id: IndustryPresetId::SembakoGrosir,
    capabilities: EnabledCapabilities {
        uom_packaging: true,
        fractional_scale_qty: true,
        wholesale_price_tiers: true,
        split_and_credit_payments: true,
        returnable_containers: true,
        // Option B: PPOB stays hidden until the Owner enables and configures it.
        ppob_enabled: false,
        fulfillment_picking_slip: true,
        quick_sku_enabled: true,
    },
    clusters: &CLUSTERS,
    tax_enabled: false,
    cash_rounding_step_minor: DEFAULT_CASH_ROUNDING_STEP_MINOR,
    transfer_check_threshold_minor: None,
    uom_templates: &SEMBAKO_GROSIR_UOM_TEMPLATES,
    cash_payout_presets: &CASH_PAYOUT_PRESETS,
    quick_sku_daily_quota_per_actor: QUICK_SKU_DAILY_QUOTA_PER_ACTOR,
};
