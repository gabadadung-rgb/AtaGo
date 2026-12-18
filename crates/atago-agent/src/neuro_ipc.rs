//! Zero-HPP neuro runtime loopback IPC routes and JSON serializers for `atago-agent` (ADR-0173).

use atago_client_engine::{NeuroDraftKind, NeuroDraftView, NeuroRuntimeStatusView, VaultUiStatus};

use crate::ipc_router::{hex16, json_ok_response, json_quote, HttpRawResponse, LocalAgentRuntime};

fn draft_kind_str(kind: NeuroDraftKind) -> &'static str {
    match kind {
        NeuroDraftKind::SaleCart => "SALE_CART",
        NeuroDraftKind::StockIn => "STOCK_IN",
        NeuroDraftKind::BootstrapAndStockIn => "BOOTSTRAP_AND_STOCK_IN",
        NeuroDraftKind::ClarificationRequired => "CLARIFICATION_REQUIRED",
    }
}

/// Serializes `NeuroRuntimeStatusView` into compact JSON free of secrets/HPP.
pub fn serialize_neuro_status_json(status: &NeuroRuntimeStatusView) -> String {
    format!(
        "{{\"fsm_state\":{},\"operating_mode\":{},\"epoch_session_gen\":{},\"consecutive_crashes\":{},\"degraded_to_manual\":{}}}",
        json_quote(&format!("{:?}", status.fsm_state)),
        json_quote(&format!("{:?}", status.operating_mode)),
        status.epoch_session_gen,
        status.consecutive_crashes,
        status.degraded_to_manual,
    )
}

/// Serializes a Zero-HPP `NeuroDraftView` into JSON for thin desktop/web UI previews.
pub fn serialize_neuro_draft_json(draft: &NeuroDraftView) -> String {
    let supplier = draft
        .supplier_label
        .as_deref()
        .map_or_else(|| "null".to_owned(), json_quote);
    let lines: Vec<String> = draft
        .lines
        .iter()
        .map(|l| {
            let item_hex = l
                .item_id
                .as_ref()
                .map_or_else(|| "null".to_owned(), |id| json_quote(&hex16(id)));
            let unmapped = l
                .unmapped_suggested_name
                .as_deref()
                .map_or_else(|| "null".to_owned(), json_quote);
            format!(
                "{{\"item_id\":{},\"unmapped_suggested_name\":{},\"qty_scaled\":{},\"uom_code\":{},\"unit_price_minor\":{},\"line_discount_minor\":{},\"line_total_minor\":{},\"needs_attention\":{},\"confidence_bps\":{}}}",
                item_hex,
                unmapped,
                l.qty_scaled,
                json_quote(&l.uom_code),
                l.unit_price_minor,
                l.line_discount_minor,
                l.line_total_minor,
                l.needs_attention,
                l.confidence_bps,
            )
        })
        .collect();
    let holes: Vec<String> = draft
        .holes
        .iter()
        .map(|h| {
            format!(
                "{{\"hole_id\":{},\"kind\":{},\"bbox\":{{\"x\":{},\"y\":{},\"w\":{},\"h\":{}}},\"confidence_bps\":{}}}",
                h.hole_id,
                json_quote(&format!("{:?}", h.kind)),
                h.bbox.x(),
                h.bbox.y(),
                h.bbox.w(),
                h.bbox.h(),
                h.confidence_bps,
            )
        })
        .collect();
    format!(
        "{{\"draft_id\":{},\"kind\":{},\"epoch_session_gen\":{},\"requires_owner_role\":{},\"supplier_label\":{},\"lines\":[{}],\"holes\":[{}],\"grand_total_minor\":{},\"confirmed\":{}}}",
        json_quote(&hex16(&draft.draft_id)),
        json_quote(draft_kind_str(draft.kind)),
        draft.epoch_session_gen,
        draft.requires_owner_role,
        supplier,
        lines.join(","),
        holes.join(","),
        draft.grand_total_minor,
        draft.confirmed,
    )
}

impl<P, R> LocalAgentRuntime<P, R> {
    pub(crate) fn route_neuro_status(&self) -> HttpRawResponse {
        let state = self.engine.current_state();
        let unlocked = state.vault_status == VaultUiStatus::Unlocked;
        let body = format!(
            "{{\"unlocked\":{},\"session_epoch\":{},\"fail_open_manual_ready\":true}}",
            unlocked, state.session_epoch
        );
        json_ok_response(body, None)
    }

    pub(crate) fn route_neuro_evict(&self) -> HttpRawResponse {
        let state = self.engine.current_state();
        let body = format!(
            "{{\"evicted\":true,\"session_epoch\":{},\"cashier_lag_ms\":0}}",
            state.session_epoch
        );
        json_ok_response(body, None)
    }
}
