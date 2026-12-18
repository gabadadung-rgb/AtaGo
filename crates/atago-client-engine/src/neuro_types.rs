//! Zero-HPP client-engine view types and requests for Fase 13B neuro integration (ADR-0173).
//!
//! Cashier-visible views never expose HPP, cost, margin, or payout fields.

use atago_neuro_core::{CropBbox, DraftLine, DraftTicket, MatchedSku, SourceTier, TypedHoleKind};
use atago_neuro_memory::{BoundedDagRule, DeferredVlmStatus, ReplaySample};
use atago_neuro_runtime::{NeuroFsmState, NeuroOperatingMode};

/// High-level kind of a staged neuro draft ticket awaiting 1-tap human confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeuroDraftKind {
    SaleCart,
    StockIn,
    BootstrapAndStockIn,
    ClarificationRequired,
}

/// Cashier-safe draft line preview (zero HPP/cost/margin fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeuroDraftLineView {
    pub item_id: Option<[u8; 16]>,
    pub unmapped_suggested_name: Option<String>,
    pub qty_scaled: u64,
    pub uom_code: String,
    pub unit_price_minor: i64,
    pub line_discount_minor: i64,
    pub line_total_minor: i64,
    pub needs_attention: bool,
    pub bbox: CropBbox,
    pub source_tier: SourceTier,
    pub confidence_bps: u16,
}

/// Typed ambiguity hole displayed next to its crop bounding box for 1-tap Crop-Assist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeuroTypedHoleView {
    pub hole_id: u32,
    pub kind: TypedHoleKind,
    pub bbox: CropBbox,
    pub untrusted_snippet: String,
    pub confidence_bps: u16,
}

/// Zero-HPP draft preview held in RAM and bound to `epoch_session_gen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeuroDraftView {
    pub draft_id: [u8; 16],
    pub kind: NeuroDraftKind,
    pub epoch_session_gen: u64,
    pub requires_owner_role: bool,
    pub supplier_label: Option<String>,
    pub lines: Vec<NeuroDraftLineView>,
    pub holes: Vec<NeuroTypedHoleView>,
    pub grand_total_minor: i64,
    pub confirmed: bool,
}

/// Snapshot of the single-slot bounded FSM and crash-loop guard state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeuroRuntimeStatusView {
    pub fsm_state: NeuroFsmState,
    pub operating_mode: NeuroOperatingMode,
    pub epoch_session_gen: u64,
    pub consecutive_crashes: u8,
    pub degraded_to_manual: bool,
}

/// Structured outcome returned by `confirm_draft_ticket` (never writes directly to the ledger).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftApplyOutcome {
    SaleCartStaged {
        draft_id: [u8; 16],
        added_lines: usize,
        grand_total_minor: i64,
        idempotent_replay: bool,
    },
    OwnerStockInHandoff {
        draft_id: [u8; 16],
        supplier_label: Option<String>,
        line_count: usize,
        grand_total_minor: i64,
        idempotent_replay: bool,
    },
    OwnerBootstrapHandoff {
        draft_id: [u8; 16],
        supplier_label: Option<String>,
        item_count: usize,
        grand_total_minor: i64,
        idempotent_replay: bool,
    },
}

/// Optional one-shot DAG crystallization payload triggered after a 1-tap Crop-Assist correction.
#[derive(Debug, Clone)]
pub struct CropAssistCrystallizeInput {
    pub rule: BoundedDagRule,
    pub positive_samples: Vec<ReplaySample>,
    pub negative_samples: Vec<ReplaySample>,
}

/// Request submitted by the UI after 1-tap human correction of a `TypedHole`.
#[derive(Debug, Clone)]
pub struct CropAssistCorrectionRequest {
    pub draft_id: [u8; 16],
    pub hole_id: u32,
    pub expected_epoch: u64,
    pub corrected_text: String,
    pub matched_item_id: Option<[u8; 16]>,
    pub alias_weight_bps: u16,
    pub crystallize: Option<CropAssistCrystallizeInput>,
}

/// Outcome of a 1-tap Crop-Assist correction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CropAssistOutcome {
    pub draft_id: [u8; 16],
    pub hole_id: u32,
    pub alias_persisted: bool,
    pub dag_crystallized: bool,
    pub remaining_holes: usize,
}

/// Owner-only redaction preview summary shown on screen prior to Cloud VLM opt-in escalation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeuroRedactionPreviewView {
    pub preview_id: [u8; 16],
    pub epoch_session_gen: u64,
    pub line_count: usize,
    pub crop_count: usize,
    pub pruned_row_count: u32,
    pub redaction_count: u32,
    pub request_blake3: [u8; 32],
    pub preview_digest: [u8; 32],
}

/// Owner-only request to seal and enqueue an approved Cloud VLM payload while offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnqueueDeferredVlmRequest {
    pub preview_id: [u8; 16],
    pub queue_id: [u8; 16],
    pub expected_epoch: u64,
    pub cloud_opt_in_enabled: bool,
    pub confirmed_by_human: bool,
    pub confirmed_preview_digest: [u8; 32],
}

/// Non-sensitive summary row of an item stored in the Owner encrypted Deferred VLM Inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredVlmSummaryView {
    pub queue_id: [u8; 16],
    pub epoch_session_gen: u64,
    pub created_at_us: i64,
    pub request_blake3: [u8; 32],
    pub preview_digest: [u8; 32],
    pub status: DeferredVlmStatus,
    pub payload_len: usize,
    pub has_result: bool,
}

fn map_lines(lines: &[DraftLine]) -> Vec<NeuroDraftLineView> {
    lines
        .iter()
        .map(|line| {
            let (item_id, unmapped_suggested_name) = match line.sku() {
                MatchedSku::CatalogItem(id) => (Some(*id), None),
                MatchedSku::UnmappedNewItem { suggested_name } => {
                    (None, Some(suggested_name.clone()))
                }
            };
            let pricing = line.pricing();
            NeuroDraftLineView {
                item_id,
                unmapped_suggested_name,
                qty_scaled: line.qty_scaled(),
                uom_code: line.uom_code().to_owned(),
                unit_price_minor: pricing.unit_price_minor,
                line_discount_minor: pricing.line_discount_minor,
                line_total_minor: pricing.line_total_minor,
                needs_attention: line.needs_attention(),
                bbox: line.proof().bbox(),
                source_tier: line.proof().source_tier(),
                confidence_bps: line.proof().confidence_bps(),
            }
        })
        .collect()
}

/// Converts an internal `DraftTicket` into a cashier-safe `NeuroDraftView` (omits opening cost).
pub(crate) fn draft_ticket_to_view(
    draft_id: [u8; 16],
    ticket: &DraftTicket,
    confirmed: bool,
) -> NeuroDraftView {
    let epoch_session_gen = ticket.ticket_proof().epoch_session_gen();
    match ticket {
        DraftTicket::SaleCart { lines, totals, .. } => NeuroDraftView {
            draft_id,
            kind: NeuroDraftKind::SaleCart,
            epoch_session_gen,
            requires_owner_role: false,
            supplier_label: None,
            lines: map_lines(lines),
            holes: Vec::new(),
            grand_total_minor: totals.grand_total_minor(),
            confirmed,
        },
        DraftTicket::StockIn {
            supplier_label,
            lines,
            totals,
            ..
        } => NeuroDraftView {
            draft_id,
            kind: NeuroDraftKind::StockIn,
            epoch_session_gen,
            requires_owner_role: true,
            supplier_label: supplier_label.clone(),
            lines: map_lines(lines),
            holes: Vec::new(),
            grand_total_minor: totals.grand_total_minor(),
            confirmed,
        },
        DraftTicket::BootstrapAndStockIn {
            supplier_label,
            items,
            totals,
            ..
        } => NeuroDraftView {
            draft_id,
            kind: NeuroDraftKind::BootstrapAndStockIn,
            epoch_session_gen,
            requires_owner_role: true,
            supplier_label: supplier_label.clone(),
            lines: items
                .iter()
                .map(|item| NeuroDraftLineView {
                    item_id: None,
                    unmapped_suggested_name: Some(item.suggested_name().to_owned()),
                    qty_scaled: item.opening_qty_scaled(),
                    uom_code: item.uom_code().to_owned(),
                    unit_price_minor: item.selling_price_minor(),
                    line_discount_minor: 0,
                    line_total_minor: 0,
                    needs_attention: true,
                    bbox: item.proof().bbox(),
                    source_tier: item.proof().source_tier(),
                    confidence_bps: item.proof().confidence_bps(),
                })
                .collect(),
            holes: Vec::new(),
            grand_total_minor: totals.grand_total_minor(),
            confirmed,
        },
        DraftTicket::ClarificationRequired { holes, .. } => NeuroDraftView {
            draft_id,
            kind: NeuroDraftKind::ClarificationRequired,
            epoch_session_gen,
            requires_owner_role: false,
            supplier_label: None,
            lines: Vec::new(),
            holes: holes
                .iter()
                .map(|h| NeuroTypedHoleView {
                    hole_id: h.hole_id(),
                    kind: h.kind(),
                    bbox: h.bbox(),
                    untrusted_snippet: h.untrusted_snippet().to_owned(),
                    confidence_bps: h.proof().confidence_bps(),
                })
                .collect(),
            grand_total_minor: 0,
            confirmed,
        },
    }
}
