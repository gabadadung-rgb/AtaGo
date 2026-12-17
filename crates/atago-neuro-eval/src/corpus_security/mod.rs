//! 20 Zero-HPP, anti-TOCTOU session, 2-file SQLCipher, and Crystallizer security probes.

mod probes_core;
mod probes_memory;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_neuro_core::{
    CashierContextView, CashierScope, CropBbox, DocumentIntent, DraftLine, DraftTicket,
    DraftTotals, FieldProof, LinePricing, MatchedSku, NeuroRoleKind, OwnerContextView, OwnerScope,
    RawLineCandidate, RawTotalsCandidate, RoleScopedNeuroBridge, RouteRequest, SessionEpochToken,
    SourceTier,
};

use crate::catalog::{
    fixture_catalog, fixture_owner_costs, ACTOR_ID, ITEM_BERAS, LOCATION_ID, SNAPSHOT_HASH,
    TENANT_ID,
};
use crate::types::{
    BusinessCluster, EvalCase, EvalCaseKind, EvalCategory, EvalExpected, SecurityProbe,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// RAII temporary directory isolated per execution (`pid + atomic counter`), always cleaned on Drop.
pub(super) struct TempDirGuard {
    pub path: PathBuf,
}

impl TempDirGuard {
    pub(super) fn new(tag: &str) -> Result<Self, ()> {
        let pid = std::process::id();
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("atago_neuro_eval_{tag}_{pid}_{seq}"));
        std::fs::create_dir_all(&path).map_err(|_| ())?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub(super) fn make_token(
    role: NeuroRoleKind,
    gen: u64,
    snap: [u8; 32],
) -> Result<SessionEpochToken, ()> {
    SessionEpochToken::new(TENANT_ID, ACTOR_ID, LOCATION_ID, role, gen, snap).map_err(|_| ())
}

pub(super) fn make_proof(gen: u64, snap: [u8; 32]) -> Result<FieldProof, ()> {
    let bbox = CropBbox::new(100, 100, 2_000, 200).map_err(|_| ())?;
    FieldProof::new(bbox, SourceTier::Tier0Exact, 9_600, gen, snap).map_err(|_| ())
}

pub(super) fn make_sale_ticket(gen: u64, snap: [u8; 32]) -> Result<DraftTicket, ()> {
    let proof = make_proof(gen, snap)?;
    let line = DraftLine::new(
        MatchedSku::catalog_item(ITEM_BERAS).map_err(|_| ())?,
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
    .map_err(|_| ())?;
    let totals = DraftTotals::new(75_000, 0, 0, 0, 0, 75_000).map_err(|_| ())?;
    Ok(DraftTicket::SaleCart {
        lines: vec![line],
        totals,
        ticket_proof: proof,
    })
}

pub(super) fn make_stockin_request(
    item_text: &str,
    unit_price: &str,
    total: &str,
) -> Result<RouteRequest, ()> {
    let bbox = CropBbox::new(100, 100, 3_000, 250).map_err(|_| ())?;
    Ok(RouteRequest {
        intent: DocumentIntent::StockIn {
            supplier_label: Some("Agen Maju".to_owned()),
        },
        raw_lines: vec![RawLineCandidate {
            item_text: item_text.to_owned(),
            qty_text: "1".to_owned(),
            uom_text: Some("SAK".to_owned()),
            unit_price_text: unit_price.to_owned(),
            line_discount_text: None,
            line_total_text: total.to_owned(),
            bbox,
            confidence_bps: 9_600,
        }],
        raw_totals: RawTotalsCandidate {
            subtotal_text: None,
            bill_discount_text: None,
            tax_text: None,
            fee_text: None,
            rounding_text: None,
            grand_total_text: total.to_owned(),
            bbox,
        },
        default_uom_code: "SAK".to_owned(),
    })
}

pub(super) fn open_cashier_bridge(gen: u64) -> Result<RoleScopedNeuroBridge<CashierScope>, ()> {
    let ctx = CashierContextView::new(
        make_token(NeuroRoleKind::Cashier, gen, SNAPSHOT_HASH)?,
        fixture_catalog(),
        100,
    )
    .map_err(|_| ())?;
    RoleScopedNeuroBridge::<CashierScope>::open(ctx, gen.saturating_sub(1)).map_err(|_| ())
}

pub(super) fn open_owner_bridge(gen: u64) -> Result<RoleScopedNeuroBridge<OwnerScope>, ()> {
    let ctx = OwnerContextView::new(
        CashierContextView::new(
            make_token(NeuroRoleKind::Owner, gen, SNAPSHOT_HASH)?,
            fixture_catalog(),
            100,
        )
        .map_err(|_| ())?,
        fixture_owner_costs(),
    )
    .map_err(|_| ())?;
    RoleScopedNeuroBridge::<OwnerScope>::open(ctx, gen.saturating_sub(1)).map_err(|_| ())
}

/// Returns all 20 Zero-HPP, anti-TOCTOU, SQLCipher, and Crystallizer cases (`case_id: 201..=220`).
pub fn security_cases() -> Vec<EvalCase> {
    let specs: [(&'static str, SecurityProbe); 20] = [
        (
            "sec_cashier_rejects_stockin_router",
            SecurityProbe::CashierRejectsStockInRouter,
        ),
        (
            "sec_cashier_rejects_stockin_direct",
            SecurityProbe::CashierRejectsStockInDirect,
        ),
        (
            "sec_cashier_rejects_bootstrap_direct",
            SecurityProbe::CashierRejectsBootstrapDirect,
        ),
        (
            "sec_idle_lock_blocks_cashier_draft",
            SecurityProbe::IdleLockBlocksCashierDraft,
        ),
        (
            "sec_idle_lock_blocks_owner_hpp",
            SecurityProbe::IdleLockBlocksOwnerHpp,
        ),
        (
            "sec_monotonic_epoch_blocks_same_gen",
            SecurityProbe::MonotonicEpochBlocksReopenSameGen,
        ),
        (
            "sec_shift_change_blocks_stale_ticket",
            SecurityProbe::ShiftChangeBlocksStaleTicket,
        ),
        (
            "sec_snapshot_hash_mismatch_rejected",
            SecurityProbe::SnapshotHashMismatchRejected,
        ),
        (
            "sec_owner_view_rejects_cashier_token",
            SecurityProbe::OwnerViewRejectsCashierToken,
        ),
        (
            "sec_owner_cost_redacts_and_zeroizes",
            SecurityProbe::OwnerCostRedactsDebugAndZeroizes,
        ),
        (
            "sec_bootstrap_redacts_and_zeroizes",
            SecurityProbe::BootstrapItemRedactsAndZeroizes,
        ),
        (
            "sec_owner_downgrade_enforces_rules",
            SecurityProbe::OwnerDowngradeEnforcesTenantAndGen,
        ),
        (
            "sec_owner_flags_hpp_deviation",
            SecurityProbe::OwnerFlagsHppDeviationWarning,
        ),
        (
            "sec_cooperative_cancel_aborts",
            SecurityProbe::CooperativeCancelFlagAborts,
        ),
        (
            "sec_sqlcipher_cashier_no_owner_file",
            SecurityProbe::SqlCipherCashierNeverCreatesOwnerFile,
        ),
        (
            "sec_sqlcipher_cross_role_key_rejected",
            SecurityProbe::SqlCipherCrossRoleKeyRejected,
        ),
        (
            "sec_sqlcipher_cross_role_tok_rejected",
            SecurityProbe::SqlCipherCrossRoleTokenRejected,
        ),
        (
            "sec_sqlcipher_cross_tenant_rejected",
            SecurityProbe::SqlCipherCrossTenantTokenRejected,
        ),
        (
            "sec_crystallizer_demotes_on_drift",
            SecurityProbe::CrystallizerDemotesOnLayoutDrift,
        ),
        (
            "sec_crystallizer_demotes_math_and_gas",
            SecurityProbe::CrystallizerDemotesOnMathMissAndGasCap,
        ),
    ];
    specs
        .iter()
        .enumerate()
        .map(|(idx, &(label, probe))| EvalCase {
            case_id: u16::try_from(201usize.saturating_add(idx)).unwrap_or(u16::MAX),
            category: EvalCategory::SecurityAndSessionGuard,
            cluster: BusinessCluster::Sembako,
            label,
            kind: EvalCaseKind::Security(probe),
            expected: EvalExpected::SecurityPassed,
        })
        .collect()
}

/// Executes one security/Zero-HPP probe and returns `true` iff every guard holds.
pub fn run_security_probe(probe: SecurityProbe) -> bool {
    match probe {
        SecurityProbe::SqlCipherCashierNeverCreatesOwnerFile
        | SecurityProbe::SqlCipherCrossRoleKeyRejected
        | SecurityProbe::SqlCipherCrossRoleTokenRejected
        | SecurityProbe::SqlCipherCrossTenantTokenRejected
        | SecurityProbe::CrystallizerDemotesOnLayoutDrift
        | SecurityProbe::CrystallizerDemotesOnMathMissAndGasCap => {
            probes_memory::run_memory_probe(probe).unwrap_or(false)
        }
        other => probes_core::run_core_probe(other).unwrap_or(false),
    }
}
