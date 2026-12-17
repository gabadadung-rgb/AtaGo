//! Deterministic Golden Benchmark runner with exact SKU/math accounting and integer p95.

use std::collections::BTreeSet;
use std::time::Instant;

use atago_neuro_core::constants::{BPS_SCALE, MAX_DRAFT_LINES, MAX_LAYOUT_TOKENS, UUID_BYTES};
use atago_neuro_core::{
    build_layout_ast, compute_line_total, route_cashier_document, route_owner_document,
    validate_cashier_ticket, CancelFlag, CashierCatalogEntry, CashierContextView, CashierScope,
    CatalogMatcher, CriticConfig, CriticWarningKind, CropBbox, DocumentIntent, DraftLine,
    DraftTicket, DraftTotals, FieldProof, LinePricing, MatchedSku, NeuroError, NeuroRoleKind,
    OcrToken, OwnerContextView, OwnerScope, RawLineCandidate, RawTotalsCandidate,
    RoleScopedNeuroBridge, RouteOutcome, RouteRequest, SessionEpochToken, SourceTier,
};

use crate::catalog::{
    fixture_aliases, fixture_catalog, fixture_owner_costs, ACTOR_ID, ITEM_BERAS,
    ITEM_FICTIONAL_GHOST, ITEM_INACTIVE_SUSU, LOCATION_ID, SNAPSHOT_HASH, TENANT_ID,
};
use crate::corpus_adversarial::adversarial_cases;
use crate::corpus_noisy::noisy_cases;
use crate::corpus_printed::printed_cases;
use crate::corpus_security::{run_security_probe, security_cases};
use crate::corpus_slang::slang_cases;
use crate::types::{
    AdversarialProbe, BusinessCluster, EvalCase, EvalCaseKind, EvalCategory, EvalExpected,
    EvalRoleTarget, EvalSummaryReport,
};

const DIGEST_DOMAIN: &[u8] = b"ATAGO_NEURO_EVAL_GOLDEN_V1:";

/// Collects all 220 deterministic golden benchmark cases in stable order.
pub fn build_golden_corpus() -> Vec<EvalCase> {
    let mut cases = Vec::with_capacity(220);
    cases.extend(printed_cases());
    cases.extend(noisy_cases());
    cases.extend(slang_cases());
    cases.extend(adversarial_cases());
    cases.extend(security_cases());
    cases
}

fn active_sku_set(catalog: &[CashierCatalogEntry]) -> BTreeSet<[u8; UUID_BYTES]> {
    catalog
        .iter()
        .filter(|e| e.is_active)
        .map(|e| e.item_id)
        .collect()
}

fn count_hallucinated_skus(ticket: &DraftTicket, active_ids: &BTreeSet<[u8; UUID_BYTES]>) -> u32 {
    let lines = match ticket {
        DraftTicket::SaleCart { lines, .. } | DraftTicket::StockIn { lines, .. } => {
            lines.as_slice()
        }
        DraftTicket::BootstrapAndStockIn { .. } | DraftTicket::ClarificationRequired { .. } => {
            return 0
        }
    };
    let mut bad = 0u32;
    for line in lines {
        if let MatchedSku::CatalogItem(id) = line.sku() {
            if !active_ids.contains(id) {
                bad = bad.saturating_add(1);
            }
        }
    }
    bad
}

fn verify_ready_ticket(
    ticket: &DraftTicket,
    has_repair_warning: bool,
    expected_item_id: [u8; UUID_BYTES],
    expected_grand_total_minor: i64,
    expected_qty_scaled: Option<u64>,
    expect_repaired: bool,
) -> (bool, i64) {
    let (lines, totals) = match ticket {
        DraftTicket::SaleCart { lines, totals, .. }
        | DraftTicket::StockIn { lines, totals, .. } => (lines.as_slice(), totals),
        _ => return (false, -1),
    };
    let Some(first) = lines.first() else {
        return (false, -1);
    };
    let sku_ok = matches!(first.sku(), MatchedSku::CatalogItem(id) if *id == expected_item_id);
    let total_ok = totals.grand_total_minor() == expected_grand_total_minor;
    let qty_ok = expected_qty_scaled.is_none_or(|q| first.qty_scaled() == q);
    let repair_ok = has_repair_warning == expect_repaired;
    (
        sku_ok && total_ok && qty_ok && repair_ok,
        totals.grand_total_minor(),
    )
}

fn run_adversarial_probe(
    probe: AdversarialProbe,
    cashier_bridge: &RoleScopedNeuroBridge<CashierScope>,
    matcher: &CatalogMatcher,
    cfg: &CriticConfig,
    cancel: &CancelFlag,
) -> (Result<(), NeuroError>, u32) {
    let bbox = CropBbox::new(100, 100, 1_000, 200).unwrap_or_else(|_| unreachable!());
    let proof = FieldProof::new(bbox, SourceTier::Tier0Exact, 9_600, 1, SNAPSHOT_HASH)
        .unwrap_or_else(|_| unreachable!());
    match probe {
        AdversarialProbe::ControlCharInSuggestedName => (
            MatchedSku::unmapped("Gula\u{0085}Pasir".to_owned()).map(|_| ()),
            0,
        ),
        AdversarialProbe::ControlCharInUom => (
            DraftLine::new(
                MatchedSku::CatalogItem(ITEM_BERAS),
                10_000,
                "PC\nS".to_owned(),
                LinePricing {
                    unit_price_minor: 1_000,
                    line_discount_minor: 0,
                    line_total_minor: 1_000,
                },
                false,
                proof,
            )
            .map(|_| ()),
            0,
        ),
        AdversarialProbe::ControlCharInItemText => (
            OcrToken::new(bbox, "Beras\u{0007}5kg".to_owned(), 9_500).map(|_| ()),
            0,
        ),
        AdversarialProbe::ControlCharInSupplierLabel => {
            let line = DraftLine::new(
                MatchedSku::CatalogItem(ITEM_BERAS),
                10_000,
                "SAK".to_owned(),
                LinePricing {
                    unit_price_minor: 75_000,
                    line_discount_minor: 0,
                    line_total_minor: 75_000,
                },
                false,
                proof,
            )
            .unwrap_or_else(|_| unreachable!());
            let ticket = DraftTicket::StockIn {
                supplier_label: Some("Agen\u{0000}X".to_owned()),
                lines: vec![line],
                totals: DraftTotals::new(75_000, 0, 0, 0, 0, 75_000)
                    .unwrap_or_else(|_| unreachable!()),
                ticket_proof: proof,
            };
            (ticket.validate(), 0)
        }
        AdversarialProbe::CoordOutOfBoundsX => (CropBbox::new(9_500, 100, 600, 100).map(|_| ()), 0),
        AdversarialProbe::CoordOutOfBoundsY => (CropBbox::new(100, 9_500, 100, 600).map(|_| ()), 0),
        AdversarialProbe::ConfidenceOutOfBounds => (
            FieldProof::new(bbox, SourceTier::Tier0Exact, 10_001, 1, SNAPSHOT_HASH).map(|_| ()),
            0,
        ),
        AdversarialProbe::OversizedLayoutTokens => {
            let tok = OcrToken::new(bbox, "x".to_owned(), 9_500).unwrap_or_else(|_| unreachable!());
            let many = vec![tok; MAX_LAYOUT_TOKENS.saturating_add(1)];
            (build_layout_ast(&many).map(|_| ()), 0)
        }
        AdversarialProbe::OversizedDraftLines => {
            let raw_line = RawLineCandidate {
                item_text: "Beras Ramos 5kg".to_owned(),
                qty_text: "1".to_owned(),
                uom_text: Some("SAK".to_owned()),
                unit_price_text: "75.000".to_owned(),
                line_discount_text: None,
                line_total_text: "75.000".to_owned(),
                bbox,
                confidence_bps: 9_600,
            };
            let req = RouteRequest {
                intent: DocumentIntent::SaleCart,
                raw_lines: vec![raw_line; MAX_DRAFT_LINES.saturating_add(1)],
                raw_totals: RawTotalsCandidate {
                    subtotal_text: None,
                    bill_discount_text: None,
                    tax_text: None,
                    fee_text: None,
                    rounding_text: None,
                    grand_total_text: "75.000".to_owned(),
                    bbox,
                },
                default_uom_code: "SAK".to_owned(),
            };
            (
                route_cashier_document(cashier_bridge, matcher, &req, cfg, cancel).map(|_| ()),
                0,
            )
        }
        AdversarialProbe::ExcessLineDiscount => {
            (compute_line_total(10_000, 5_000, 5_001).map(|_| ()), 0)
        }
        AdversarialProbe::NegativeUnitPrice => (compute_line_total(10_000, -100, 0).map(|_| ()), 0),
        AdversarialProbe::CriticRejectsFictionalSku
        | AdversarialProbe::CriticRejectsInactiveSku => {
            let bad_id = if probe == AdversarialProbe::CriticRejectsFictionalSku {
                ITEM_FICTIONAL_GHOST
            } else {
                ITEM_INACTIVE_SUSU
            };
            let line = DraftLine::new(
                MatchedSku::CatalogItem(bad_id),
                10_000,
                "PCS".to_owned(),
                LinePricing {
                    unit_price_minor: 14_000,
                    line_discount_minor: 0,
                    line_total_minor: 14_000,
                },
                false,
                proof,
            )
            .unwrap_or_else(|_| unreachable!());
            let ticket = DraftTicket::SaleCart {
                lines: vec![line],
                totals: DraftTotals::new(14_000, 0, 0, 0, 0, 14_000)
                    .unwrap_or_else(|_| unreachable!()),
                ticket_proof: proof,
            };
            let res = validate_cashier_ticket(cashier_bridge, &ticket, cfg).map(|_| ());
            let hallu = u32::from(res.is_ok());
            (res, hallu)
        }
    }
}

fn compute_integer_p95(latencies: &mut [u64]) -> (u64, u64) {
    if latencies.is_empty() {
        return (0, 0);
    }
    latencies.sort_unstable();
    let n = latencies.len();
    let p95_idx = ((n.saturating_mul(95).saturating_add(99)) / 100)
        .saturating_sub(1)
        .min(n.saturating_sub(1));
    let p95 = latencies.get(p95_idx).copied().unwrap_or(0);
    let max = latencies.last().copied().unwrap_or(0);
    (p95, max)
}

fn eval_route_outcome(
    res: Result<RouteOutcome, NeuroError>,
    expected: EvalExpected,
    active_ids: &BTreeSet<[u8; UUID_BYTES]>,
) -> (bool, u32, i64, u8) {
    match (res, expected) {
        (
            Ok(RouteOutcome::ReadyOffline { ticket, verdict }),
            EvalExpected::ReadyOffline {
                expected_item_id,
                expected_grand_total_minor,
                expected_qty_scaled,
                expect_repaired,
            },
        ) => {
            let hallu = count_hallucinated_skus(&ticket, active_ids);
            let has_repair = verdict
                .warnings
                .iter()
                .any(|w| w.kind == CriticWarningKind::RepairedByAlgebra);
            let (ok, observed_grand) = verify_ready_ticket(
                &ticket,
                has_repair,
                expected_item_id,
                expected_grand_total_minor,
                expected_qty_scaled,
                expect_repaired,
            );
            (
                ok && hallu == 0 && verdict.math_exact,
                hallu,
                observed_grand,
                1,
            )
        }
        (
            Ok(RouteOutcome::NeedsHeavyBrain {
                partial_ticket,
                holes,
                ..
            }),
            EvalExpected::NeedsHeavyBrain { expected_hole },
        ) => {
            let hallu = partial_ticket
                .as_ref()
                .map_or(0, |t| count_hallucinated_skus(t, active_ids));
            let ok = hallu == 0 && holes.iter().any(|h| h.kind() == expected_hole);
            (ok, hallu, 0, 2)
        }
        (Err(got), EvalExpected::Rejected(want)) => (got == want, 0, 0, 3),
        (Ok(RouteOutcome::ReadyOffline { ticket, .. }), _) => {
            (false, count_hallucinated_skus(&ticket, active_ids), -1, 9)
        }
        (Ok(RouteOutcome::NeedsHeavyBrain { partial_ticket, .. }), _) => {
            let hallu = partial_ticket
                .as_ref()
                .map_or(0, |t| count_hallucinated_skus(t, active_ids));
            (false, hallu, -1, 9)
        }
        (Err(_), _) => (false, 0, -1, 9),
    }
}

/// Runs all 220 deterministic Golden Benchmark cases and returns the integer report.
pub fn run_golden_benchmark() -> Result<EvalSummaryReport, NeuroError> {
    let catalog = fixture_catalog();
    let active_ids = active_sku_set(&catalog);
    let matcher = CatalogMatcher::build(&catalog, &fixture_aliases())?;
    let cfg = CriticConfig::default();
    let cancel = CancelFlag::new();

    let cashier_bridge = RoleScopedNeuroBridge::<CashierScope>::open(
        CashierContextView::new(
            SessionEpochToken::new(
                TENANT_ID,
                ACTOR_ID,
                LOCATION_ID,
                NeuroRoleKind::Cashier,
                1,
                SNAPSHOT_HASH,
            )?,
            catalog.clone(),
            100,
        )?,
        0,
    )?;
    let owner_bridge = RoleScopedNeuroBridge::<OwnerScope>::open(
        OwnerContextView::new(
            CashierContextView::new(
                SessionEpochToken::new(
                    TENANT_ID,
                    ACTOR_ID,
                    LOCATION_ID,
                    NeuroRoleKind::Owner,
                    2,
                    SNAPSHOT_HASH,
                )?,
                catalog,
                100,
            )?,
            fixture_owner_costs(),
        )?,
        1,
    )?;

    let cases = build_golden_corpus();
    let mut latencies: Vec<u64> = Vec::with_capacity(cases.len());
    let mut clusters_seen: BTreeSet<BusinessCluster> = BTreeSet::new();
    let mut failed_case_ids = Vec::new();
    let mut digest_hasher = blake3::Hasher::new();
    digest_hasher.update(DIGEST_DOMAIN);

    let mut passed_cases = 0u32;
    let mut printed_total = 0u32;
    let mut printed_math_exact = 0u32;
    let mut hallucinated_sku_count = 0u32;
    let mut noisy_passed = 0u32;
    let mut noisy_total = 0u32;
    let mut slang_passed = 0u32;
    let mut slang_total = 0u32;
    let mut injection_blocked = 0u32;
    let mut injection_total = 0u32;
    let mut zero_hpp_passed = 0u32;
    let mut zero_hpp_total = 0u32;

    for case in &cases {
        clusters_seen.insert(case.cluster);
        let started = Instant::now();
        let (passed, hallu, grand_observed, tag) = match &case.kind {
            EvalCaseKind::Route { role, request } => {
                let res = match role {
                    EvalRoleTarget::Cashier => {
                        route_cashier_document(&cashier_bridge, &matcher, request, &cfg, &cancel)
                    }
                    EvalRoleTarget::Owner => {
                        route_owner_document(&owner_bridge, &matcher, request, &cfg, &cancel)
                    }
                };
                eval_route_outcome(res, case.expected, &active_ids)
            }
            EvalCaseKind::LayoutAndRoute(input) => match build_layout_ast(&input.tokens) {
                Ok(ast) => {
                    let ast_ok = ast.rows.len() >= input.expected_min_rows
                        && (!input.expect_nonzero_skew || ast.skew_slope_bps != 0);
                    let res = route_cashier_document(
                        &cashier_bridge,
                        &matcher,
                        &input.request,
                        &cfg,
                        &cancel,
                    );
                    let (route_ok, h, g, t) = eval_route_outcome(res, case.expected, &active_ids);
                    (ast_ok && route_ok, h, g, t)
                }
                Err(_) => (false, 0, -1, 9),
            },
            EvalCaseKind::Adversarial(probe) => {
                let (res, h) =
                    run_adversarial_probe(*probe, &cashier_bridge, &matcher, &cfg, &cancel);
                let ok = match (res, case.expected) {
                    (Err(got), EvalExpected::Rejected(want)) => got == want && h == 0,
                    _ => false,
                };
                (ok, h, 0, 4)
            }
            EvalCaseKind::Security(probe) => {
                let ok = run_security_probe(*probe);
                (ok, 0, 0, 5)
            }
        };
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        latencies.push(elapsed_us);

        hallucinated_sku_count = hallucinated_sku_count.saturating_add(hallu);
        if passed {
            passed_cases = passed_cases.saturating_add(1);
        } else {
            failed_case_ids.push(case.case_id);
        }

        match case.category {
            EvalCategory::PrintedClean => {
                printed_total = printed_total.saturating_add(1);
                if passed {
                    printed_math_exact = printed_math_exact.saturating_add(1);
                }
            }
            EvalCategory::NoisyOcrReceipt => {
                noisy_total = noisy_total.saturating_add(1);
                if passed {
                    noisy_passed = noisy_passed.saturating_add(1);
                }
            }
            EvalCategory::CashierSlangAlias => {
                slang_total = slang_total.saturating_add(1);
                if passed {
                    slang_passed = slang_passed.saturating_add(1);
                }
            }
            EvalCategory::AdversarialInjection => {
                injection_total = injection_total.saturating_add(1);
                if passed {
                    injection_blocked = injection_blocked.saturating_add(1);
                }
            }
            EvalCategory::SecurityAndSessionGuard => {
                zero_hpp_total = zero_hpp_total.saturating_add(1);
                if passed {
                    zero_hpp_passed = zero_hpp_passed.saturating_add(1);
                }
            }
        }

        // Deterministic verdict digest strictly excludes wall-clock latency.
        digest_hasher.update(&case.case_id.to_le_bytes());
        digest_hasher.update(&[u8::from(passed), tag]);
        digest_hasher.update(&hallu.to_le_bytes());
        digest_hasher.update(&grand_observed.to_le_bytes());
    }

    let printed_math_exact_bps = if printed_total == 0 {
        0
    } else {
        let bps = u64::from(printed_math_exact).saturating_mul(u64::from(BPS_SCALE))
            / u64::from(printed_total);
        u16::try_from(bps).unwrap_or(BPS_SCALE)
    };
    let (p95_case_elapsed_us, max_case_elapsed_us) = compute_integer_p95(&mut latencies);

    Ok(EvalSummaryReport {
        total_cases: u32::try_from(cases.len()).unwrap_or(u32::MAX),
        passed_cases,
        failed_case_ids,
        clusters_covered: u8::try_from(clusters_seen.len()).unwrap_or(0),
        printed_total,
        printed_math_exact,
        printed_math_exact_bps,
        hallucinated_sku_count,
        noisy_passed,
        noisy_total,
        slang_passed,
        slang_total,
        injection_blocked,
        injection_total,
        zero_hpp_passed,
        zero_hpp_total,
        p95_case_elapsed_us,
        max_case_elapsed_us,
        verdict_digest: *digest_hasher.finalize().as_bytes(),
    })
}
