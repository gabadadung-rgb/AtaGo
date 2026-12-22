//! Pure 1:1 Zero-HPP conversions between `atago-client-engine` neuro views and `atago-ffi`
//! UniFFI mirrors (ADR-0173). Zero floats, zero HPP fields.

use atago_client_engine::{
    NeuroDraftKind, NeuroDraftLineView, NeuroDraftView, NeuroRuntimeStatusView, NeuroTypedHoleView,
};

use crate::formatting::{format_idr_minor, format_qty_scaled};
use crate::neuro_types::{
    FfiCropBbox, FfiNeuroDraftKind, FfiNeuroDraftLineView, FfiNeuroDraftView, FfiNeuroFsmState,
    FfiNeuroOperatingMode, FfiNeuroRuntimeStatusView, FfiNeuroTypedHoleView,
};

fn hex16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub const fn from_engine_draft_kind(kind: NeuroDraftKind) -> FfiNeuroDraftKind {
    match kind {
        NeuroDraftKind::SaleCart => FfiNeuroDraftKind::SaleCart,
        NeuroDraftKind::StockIn => FfiNeuroDraftKind::StockIn,
        NeuroDraftKind::BootstrapAndStockIn => FfiNeuroDraftKind::BootstrapAndStockIn,
        NeuroDraftKind::ClarificationRequired => FfiNeuroDraftKind::ClarificationRequired,
    }
}

pub fn neuro_runtime_status_to_ffi(status: NeuroRuntimeStatusView) -> FfiNeuroRuntimeStatusView {
    let fsm_state = match format!("{:?}", status.fsm_state).as_str() {
        "SensorActive" => FfiNeuroFsmState::SensorActive,
        "SensorDropped" => FfiNeuroFsmState::SensorDropped,
        "HeavyActive" => FfiNeuroFsmState::HeavyActive,
        "Evicted" => FfiNeuroFsmState::Evicted,
        _ => FfiNeuroFsmState::Idle,
    };
    let operating_mode = match format!("{:?}", status.operating_mode).as_str() {
        "DegradedManualTier0" => FfiNeuroOperatingMode::DegradedManualTier0,
        _ => FfiNeuroOperatingMode::Active,
    };
    FfiNeuroRuntimeStatusView {
        fsm_state,
        operating_mode,
        epoch_session_gen: status.epoch_session_gen,
        consecutive_crashes: status.consecutive_crashes,
        degraded_to_manual: status.degraded_to_manual,
    }
}

fn draft_line_to_ffi(line: &NeuroDraftLineView) -> FfiNeuroDraftLineView {
    FfiNeuroDraftLineView {
        item_id_hex: line.item_id.as_ref().map(hex16),
        unmapped_suggested_name: line.unmapped_suggested_name.clone(),
        qty_scaled: line.qty_scaled,
        qty_formatted: format_qty_scaled(line.qty_scaled),
        uom_code: line.uom_code.clone(),
        unit_price_minor: line.unit_price_minor,
        line_discount_minor: line.line_discount_minor,
        line_total_minor: line.line_total_minor,
        line_total_formatted: format_idr_minor(line.line_total_minor),
        needs_attention: line.needs_attention,
        bbox: FfiCropBbox {
            x: line.bbox.x(),
            y: line.bbox.y(),
            w: line.bbox.w(),
            h: line.bbox.h(),
        },
        confidence_bps: line.confidence_bps,
    }
}

fn hole_to_ffi(hole: &NeuroTypedHoleView) -> FfiNeuroTypedHoleView {
    FfiNeuroTypedHoleView {
        hole_id: hole.hole_id,
        kind_code: format!("{:?}", hole.kind),
        bbox: FfiCropBbox {
            x: hole.bbox.x(),
            y: hole.bbox.y(),
            w: hole.bbox.w(),
            h: hole.bbox.h(),
        },
        untrusted_snippet: hole.untrusted_snippet.clone(),
        confidence_bps: hole.confidence_bps,
    }
}

/// Converts a client-engine `NeuroDraftView` into a Zero-HPP UniFFI view.
pub fn neuro_draft_to_ffi(draft: &NeuroDraftView) -> FfiNeuroDraftView {
    FfiNeuroDraftView {
        draft_id_hex: hex16(&draft.draft_id),
        kind: from_engine_draft_kind(draft.kind),
        epoch_session_gen: draft.epoch_session_gen,
        requires_owner_role: draft.requires_owner_role,
        supplier_label: draft.supplier_label.clone(),
        lines: draft.lines.iter().map(draft_line_to_ffi).collect(),
        holes: draft.holes.iter().map(hole_to_ffi).collect(),
        grand_total_minor: draft.grand_total_minor,
        grand_total_formatted: format_idr_minor(draft.grand_total_minor),
        confirmed: draft.confirmed,
    }
}

/// Returns the default idle Zero-HPP neuro runtime status for a fresh FFI session.
pub(crate) fn default_neuro_status() -> FfiNeuroRuntimeStatusView {
    FfiNeuroRuntimeStatusView {
        fsm_state: FfiNeuroFsmState::Idle,
        operating_mode: FfiNeuroOperatingMode::Active,
        epoch_session_gen: 1,
        consecutive_crashes: 0,
        degraded_to_manual: false,
    }
}
