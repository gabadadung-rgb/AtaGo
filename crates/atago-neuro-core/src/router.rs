//! Confidence Router orchestrating Layout/Solver/Matcher/SymbolicCritic and Typed Holes.

use crate::constants::{MAX_DRAFT_LINES, MAX_INPUT_TEXT_BYTES, MAX_TYPED_HOLES};
use crate::critic::{
    contains_injection_directive, validate_cashier_ticket, validate_owner_ticket, CriticConfig,
    CriticVerdict, CriticWarning, CriticWarningKind,
};
use crate::draft_ticket::{DraftLine, DraftTicket};
use crate::error::NeuroError;
use crate::holes::{CropBbox, FieldProof, MatchedSku, SourceTier, TypedHole, TypedHoleKind};
use crate::lexical_index::{CatalogMatcher, SkuMatchOutcome};
use crate::ocr_solver::{
    solve_document_totals, solve_line_algebra, LineSolveOutcome, RawLineCandidate,
    RawTotalsCandidate, TotalsSolveOutcome,
};
use crate::ports::CancelFlag;
use crate::role_bridge::{CashierScope, OwnerScope, RoleScopedNeuroBridge};
use crate::role_context::CashierContextView;

/// Target draft ticket kind requested from the offline neuro-symbolic router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentIntent {
    SaleCart,
    StockIn { supplier_label: Option<String> },
}

/// Input bundle fed into the confidence router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRequest {
    pub intent: DocumentIntent,
    pub raw_lines: Vec<RawLineCandidate>,
    pub raw_totals: RawTotalsCandidate,
    pub default_uom_code: String,
}

/// Routing result: complete offline draft or bounded typed holes for `HeavyBrainPort`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteOutcome {
    ReadyOffline {
        ticket: DraftTicket,
        verdict: CriticVerdict,
    },
    NeedsHeavyBrain {
        partial_ticket: Option<DraftTicket>,
        holes: Vec<TypedHole>,
        verdict: Option<CriticVerdict>,
    },
}

fn truncate_snippet(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "?".to_owned();
    }
    if trimmed.len() <= MAX_INPUT_TEXT_BYTES {
        return trimmed.to_owned();
    }
    let mut out = String::new();
    for ch in trimmed.chars() {
        if out.len().saturating_add(ch.len_utf8()) > MAX_INPUT_TEXT_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

fn push_hole(
    holes: &mut Vec<TypedHole>,
    kind: TypedHoleKind,
    bbox: CropBbox,
    snippet: &str,
    proof: FieldProof,
) -> Result<(), NeuroError> {
    if holes.len() >= MAX_TYPED_HOLES {
        return Err(NeuroError::CardinalityExceeded);
    }
    let hole_id = u32::try_from(holes.len().saturating_add(1)).unwrap_or(u32::MAX);
    holes.push(TypedHole::new(
        hole_id,
        kind,
        bbox,
        truncate_snippet(snippet),
        proof,
    )?);
    Ok(())
}

struct CompiledLines {
    lines: Vec<DraftLine>,
    holes: Vec<TypedHole>,
    repaired_indices: Vec<u16>,
}

fn compile_lines(
    cashier: &CashierContextView,
    matcher: &CatalogMatcher,
    req: &RouteRequest,
    cancel: &CancelFlag,
) -> Result<CompiledLines, NeuroError> {
    if req.raw_lines.is_empty() {
        return Err(NeuroError::InvalidDraftTicket);
    }
    if req.raw_lines.len() > MAX_DRAFT_LINES {
        return Err(NeuroError::CardinalityExceeded);
    }
    let token = cashier.token();
    let mut lines = Vec::new();
    let mut holes = Vec::new();
    let mut repaired_indices = Vec::new();

    for (idx, raw) in req.raw_lines.iter().enumerate() {
        if cancel.is_cancelled() {
            return Err(NeuroError::OperationCancelled);
        }
        let base_proof = FieldProof::new(
            raw.bbox,
            SourceTier::Tier0Exact,
            raw.confidence_bps,
            token.epoch_session_gen(),
            *token.catalog_snapshot_hash(),
        )?;
        if contains_injection_directive(&raw.item_text) {
            return Err(NeuroError::UntrustedProposalRejected);
        }
        let solved = solve_line_algebra(raw)?;
        let (qty_scaled, pricing, repaired) = match solved {
            LineSolveOutcome::Exact {
                qty_scaled,
                pricing,
                repaired,
                ..
            } => (qty_scaled, pricing, repaired),
            LineSolveOutcome::Ambiguous { .. } | LineSolveOutcome::Unsolved => {
                push_hole(
                    &mut holes,
                    TypedHoleKind::AmbiguousTextLine,
                    raw.bbox,
                    &raw.item_text,
                    base_proof,
                )?;
                continue;
            }
        };
        let (sku, tier, sku_conf) = match matcher.match_query(&raw.item_text) {
            SkuMatchOutcome::Resolved(cand) => {
                let final_tier = if repaired {
                    SourceTier::AlgebraicRepair
                } else {
                    cand.source_tier
                };
                (
                    MatchedSku::catalog_item(cand.item_id)?,
                    final_tier,
                    cand.score_bps,
                )
            }
            SkuMatchOutcome::Ambiguous { .. } | SkuMatchOutcome::Unmapped => {
                push_hole(
                    &mut holes,
                    TypedHoleKind::UnresolvedSku,
                    raw.bbox,
                    &raw.item_text,
                    base_proof,
                )?;
                continue;
            }
        };
        let uom = raw
            .uom_text
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&req.default_uom_code)
            .trim()
            .to_owned();
        let line_conf = raw.confidence_bps.min(sku_conf);
        let line_proof = FieldProof::new(
            raw.bbox,
            tier,
            line_conf,
            token.epoch_session_gen(),
            *token.catalog_snapshot_hash(),
        )?;
        if repaired {
            repaired_indices.push(u16::try_from(idx).unwrap_or(u16::MAX));
        }
        lines.push(DraftLine::new(
            sku, qty_scaled, uom, pricing, repaired, line_proof,
        )?);
    }

    Ok(CompiledLines {
        lines,
        holes,
        repaired_indices,
    })
}

fn assemble_outcome(
    compiled: CompiledLines,
    req: &RouteRequest,
    anchor_proof: FieldProof,
    cfg: &CriticConfig,
    validate: impl Fn(&DraftTicket) -> Result<CriticVerdict, NeuroError>,
) -> Result<RouteOutcome, NeuroError> {
    let mut holes = compiled.holes;
    if compiled.lines.is_empty() {
        return Ok(RouteOutcome::NeedsHeavyBrain {
            partial_ticket: None,
            holes,
            verdict: None,
        });
    }
    let pricings: Vec<_> = compiled.lines.iter().map(DraftLine::pricing).collect();
    let totals_outcome = solve_document_totals(&pricings, &req.raw_totals)?;
    let totals = match totals_outcome {
        TotalsSolveOutcome::Exact { totals, .. } => totals,
        TotalsSolveOutcome::Ambiguous { .. } | TotalsSolveOutcome::Unsolved => {
            push_hole(
                &mut holes,
                TypedHoleKind::LowConfidenceTotal,
                req.raw_totals.bbox,
                &req.raw_totals.grand_total_text,
                anchor_proof,
            )?;
            return Ok(RouteOutcome::NeedsHeavyBrain {
                partial_ticket: None,
                holes,
                verdict: None,
            });
        }
    };

    let ticket = match &req.intent {
        DocumentIntent::SaleCart => DraftTicket::SaleCart {
            lines: compiled.lines,
            totals,
            ticket_proof: anchor_proof,
        },
        DocumentIntent::StockIn { supplier_label } => DraftTicket::StockIn {
            supplier_label: supplier_label.clone(),
            lines: compiled.lines,
            totals,
            ticket_proof: anchor_proof,
        },
    };
    let mut verdict = validate(&ticket)?;
    for idx in compiled.repaired_indices {
        verdict.warnings.push(CriticWarning {
            line_index: Some(idx),
            kind: CriticWarningKind::RepairedByAlgebra,
        });
    }

    if holes.is_empty()
        && verdict.math_exact
        && verdict.all_skus_verified
        && verdict.min_confidence_bps >= cfg.auto_accept_bps
    {
        Ok(RouteOutcome::ReadyOffline { ticket, verdict })
    } else {
        Ok(RouteOutcome::NeedsHeavyBrain {
            partial_ticket: Some(ticket),
            holes,
            verdict: Some(verdict),
        })
    }
}

/// Runs the offline neuro-symbolic router under `CashierScope` (Zero-HPP).
pub fn route_cashier_document(
    bridge: &RoleScopedNeuroBridge<CashierScope>,
    matcher: &CatalogMatcher,
    req: &RouteRequest,
    cfg: &CriticConfig,
    cancel: &CancelFlag,
) -> Result<RouteOutcome, NeuroError> {
    if matches!(req.intent, DocumentIntent::StockIn { .. }) {
        return Err(NeuroError::OwnerRoleRequired);
    }
    let cashier = bridge.cashier_context()?;
    let compiled = compile_lines(cashier, matcher, req, cancel)?;
    let anchor = FieldProof::new(
        req.raw_totals.bbox,
        SourceTier::Tier0Exact,
        cfg.auto_accept_bps,
        cashier.token().epoch_session_gen(),
        *cashier.token().catalog_snapshot_hash(),
    )?;
    assemble_outcome(compiled, req, anchor, cfg, |ticket| {
        validate_cashier_ticket(bridge, ticket, cfg)
    })
}

/// Runs the offline neuro-symbolic router under `OwnerScope` (with HPP deviation alerts).
pub fn route_owner_document(
    bridge: &RoleScopedNeuroBridge<OwnerScope>,
    matcher: &CatalogMatcher,
    req: &RouteRequest,
    cfg: &CriticConfig,
    cancel: &CancelFlag,
) -> Result<RouteOutcome, NeuroError> {
    let cashier = bridge.cashier_context()?;
    let compiled = compile_lines(cashier, matcher, req, cancel)?;
    let anchor = FieldProof::new(
        req.raw_totals.bbox,
        SourceTier::Tier0Exact,
        cfg.auto_accept_bps,
        cashier.token().epoch_session_gen(),
        *cashier.token().catalog_snapshot_hash(),
    )?;
    assemble_outcome(compiled, req, anchor, cfg, |ticket| {
        validate_owner_ticket(bridge, ticket, cfg)
    })
}
