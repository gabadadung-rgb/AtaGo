//! Zero-HPP UniFFI record and enum mirrors for Fase 13B neuro draft previews (ADR-0173).
//!
//! Strictly contains zero HPP, cost, margin, or payout fields.

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNeuroDraftKind {
    SaleCart,
    StockIn,
    BootstrapAndStockIn,
    ClarificationRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNeuroFsmState {
    Idle,
    SensorActive,
    SensorDropped,
    HeavyActive,
    Evicted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNeuroOperatingMode {
    Active,
    DegradedManualTier0,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiCropBbox {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiNeuroDraftLineView {
    pub item_id_hex: Option<String>,
    pub unmapped_suggested_name: Option<String>,
    pub qty_scaled: u64,
    pub qty_formatted: String,
    pub uom_code: String,
    pub unit_price_minor: i64,
    pub line_discount_minor: i64,
    pub line_total_minor: i64,
    pub line_total_formatted: String,
    pub needs_attention: bool,
    pub bbox: FfiCropBbox,
    pub confidence_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiNeuroTypedHoleView {
    pub hole_id: u32,
    pub kind_code: String,
    pub bbox: FfiCropBbox,
    pub untrusted_snippet: String,
    pub confidence_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiNeuroDraftView {
    pub draft_id_hex: String,
    pub kind: FfiNeuroDraftKind,
    pub epoch_session_gen: u64,
    pub requires_owner_role: bool,
    pub supplier_label: Option<String>,
    pub lines: Vec<FfiNeuroDraftLineView>,
    pub holes: Vec<FfiNeuroTypedHoleView>,
    pub grand_total_minor: i64,
    pub grand_total_formatted: String,
    pub confirmed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiNeuroRuntimeStatusView {
    pub fsm_state: FfiNeuroFsmState,
    pub operating_mode: FfiNeuroOperatingMode,
    pub epoch_session_gen: u64,
    pub consecutive_crashes: u8,
    pub degraded_to_manual: bool,
}
