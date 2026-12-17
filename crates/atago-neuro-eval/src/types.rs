//! Deterministic evaluation case types, report metrics, and DoD threshold gate (ADR-0172).

use atago_neuro_core::constants::{HASH_BYTES, UUID_BYTES};
use atago_neuro_core::{NeuroError, OcrToken, RouteRequest, TypedHoleKind};

/// Minimum deterministic benchmark case count required to close Fase `13A`.
pub const NEURO_EVAL_MIN_BENCHMARK_CASES: usize = 200;

/// Minimum printed/semi-clean `math_exact` accuracy in basis points (`98.00%`).
pub const MIN_PRINTED_MATH_EXACT_BPS: u16 = 9_800;

/// AtaGO multi-industry business clusters exercised across the golden benchmark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BusinessCluster {
    Sembako,
    BuildingMaterial,
    FoodAndBeverage,
    Pharmacy,
    WorkshopElectronics,
    ReturnableContainers,
    PpobDigital,
    ServicesLaundry,
}

/// Evaluation corpus category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalCategory {
    PrintedClean,
    NoisyOcrReceipt,
    CashierSlangAlias,
    AdversarialInjection,
    SecurityAndSessionGuard,
}

/// Target role scope used when running a route-based benchmark case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalRoleTarget {
    Cashier,
    Owner,
}

/// Expected outcome with exact monetary and quantity verification (`zero floats`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalExpected {
    ReadyOffline {
        expected_item_id: [u8; UUID_BYTES],
        expected_grand_total_minor: i64,
        expected_qty_scaled: Option<u64>,
        expect_repaired: bool,
    },
    NeedsHeavyBrain {
        expected_hole: TypedHoleKind,
    },
    Rejected(NeuroError),
    SecurityPassed,
}

/// Tilted 2D layout AST input paired with its structured line/totals verification request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutAndRouteInput {
    pub tokens: Vec<OcrToken>,
    pub expected_min_rows: usize,
    pub expect_nonzero_skew: bool,
    pub request: RouteRequest,
}

/// Specific adversarial or security scenario executed outside plain routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityProbe {
    CashierRejectsStockInRouter,
    CashierRejectsStockInDirect,
    CashierRejectsBootstrapDirect,
    IdleLockBlocksCashierDraft,
    IdleLockBlocksOwnerHpp,
    MonotonicEpochBlocksReopenSameGen,
    ShiftChangeBlocksStaleTicket,
    SnapshotHashMismatchRejected,
    OwnerViewRejectsCashierToken,
    OwnerCostRedactsDebugAndZeroizes,
    BootstrapItemRedactsAndZeroizes,
    OwnerDowngradeEnforcesTenantAndGen,
    OwnerFlagsHppDeviationWarning,
    CooperativeCancelFlagAborts,
    SqlCipherCashierNeverCreatesOwnerFile,
    SqlCipherCrossRoleKeyRejected,
    SqlCipherCrossRoleTokenRejected,
    SqlCipherCrossTenantTokenRejected,
    CrystallizerDemotesOnLayoutDrift,
    CrystallizerDemotesOnMathMissAndGasCap,
}

/// Specific adversarial payload probe executed directly against core validators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdversarialProbe {
    ControlCharInSuggestedName,
    ControlCharInUom,
    ControlCharInItemText,
    ControlCharInSupplierLabel,
    CoordOutOfBoundsX,
    CoordOutOfBoundsY,
    ConfidenceOutOfBounds,
    OversizedLayoutTokens,
    OversizedDraftLines,
    ExcessLineDiscount,
    NegativeUnitPrice,
    CriticRejectsFictionalSku,
    CriticRejectsInactiveSku,
}

/// Executable body of one deterministic evaluation case (large variants boxed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalCaseKind {
    Route {
        role: EvalRoleTarget,
        request: Box<RouteRequest>,
    },
    LayoutAndRoute(Box<LayoutAndRouteInput>),
    Adversarial(AdversarialProbe),
    Security(SecurityProbe),
}

/// One deterministic benchmark test case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalCase {
    pub case_id: u16,
    pub category: EvalCategory,
    pub cluster: BusinessCluster,
    pub label: &'static str,
    pub kind: EvalCaseKind,
    pub expected: EvalExpected,
}

/// Aggregated integer-only benchmark report (`p95`/`max` excluded from `verdict_digest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalSummaryReport {
    pub total_cases: u32,
    pub passed_cases: u32,
    pub failed_case_ids: Vec<u16>,
    pub clusters_covered: u8,
    pub printed_total: u32,
    pub printed_math_exact: u32,
    pub printed_math_exact_bps: u16,
    pub hallucinated_sku_count: u32,
    pub noisy_passed: u32,
    pub noisy_total: u32,
    pub slang_passed: u32,
    pub slang_total: u32,
    pub injection_blocked: u32,
    pub injection_total: u32,
    pub zero_hpp_passed: u32,
    pub zero_hpp_total: u32,
    pub p95_case_elapsed_us: u64,
    pub max_case_elapsed_us: u64,
    pub verdict_digest: [u8; HASH_BYTES],
}

/// Gate failure returned when any mandatory `13A` DoD threshold is violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalGateFailure {
    InsufficientCaseCount,
    HallucinatedSkuDetected,
    ZeroHppLeakDetected,
    PrintedMathBelowThreshold,
    InjectionNotBlocked,
    UnexpectedCaseFailures,
    MissingBusinessClusters,
}

/// Enforces all mandatory `13A` Definition-of-Done thresholds (`atago-neuro-v1.md §5`).
pub fn verify_dod_thresholds(report: &EvalSummaryReport) -> Result<(), EvalGateFailure> {
    if usize::try_from(report.total_cases).unwrap_or(0) < NEURO_EVAL_MIN_BENCHMARK_CASES {
        return Err(EvalGateFailure::InsufficientCaseCount);
    }
    if report.hallucinated_sku_count != 0 {
        return Err(EvalGateFailure::HallucinatedSkuDetected);
    }
    if report.zero_hpp_total == 0 || report.zero_hpp_passed != report.zero_hpp_total {
        return Err(EvalGateFailure::ZeroHppLeakDetected);
    }
    if report.printed_total == 0 || report.printed_math_exact_bps < MIN_PRINTED_MATH_EXACT_BPS {
        return Err(EvalGateFailure::PrintedMathBelowThreshold);
    }
    if report.injection_total == 0 || report.injection_blocked != report.injection_total {
        return Err(EvalGateFailure::InjectionNotBlocked);
    }
    if report.clusters_covered < 8 {
        return Err(EvalGateFailure::MissingBusinessClusters);
    }
    if !report.failed_case_ids.is_empty() || report.passed_cases != report.total_cases {
        return Err(EvalGateFailure::UnexpectedCaseFailures);
    }
    Ok(())
}
