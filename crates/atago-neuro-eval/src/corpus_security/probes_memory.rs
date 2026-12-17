//! SQLCipher 2-file isolation and Vanishing AI Crystallizer auto-demote security probes.

use atago_neuro_core::constants::MAX_DAG_STEPS;
use atago_neuro_core::{
    CancelFlag, CriticConfig, CropBbox, DocumentIntent, NeuroRoleKind, RawLineCandidate,
    RawTotalsCandidate, RouteRequest, SessionEpochToken,
};
use atago_neuro_memory::{
    crystallize_cashier_rule, evaluate_and_guard_cashier_rule, execute_bounded_dag,
    get_cashier_rule_meta, BoundedDagRule, CashierMemoryStore, DagEvalInput, DagNode, DagOp,
    DagRowInput, DagRuleStatus, DemoteReason, GuardEvalOutcome, NeuroMemoryError, OwnerMemoryStore,
    ReplaySample, AUTO_VACUUM_INCREMENTAL_MODE, DAG_HALT,
};

use crate::catalog::{ACTOR_ID, LOCATION_ID, OTHER_TENANT_ID, SNAPSHOT_HASH, TENANT_ID};
use crate::types::SecurityProbe;

use super::{make_token, open_cashier_bridge, TempDirGuard};

const MASTER_KEY: [u8; 32] = [0x6D; 32];
const RULE_ID: [u8; 16] = [0xE1; 16];
const SIG_A: [u8; 32] = [0x41; 32];
const SIG_B: [u8; 32] = [0x42; 32];

pub(super) fn run_memory_probe(probe: SecurityProbe) -> Result<bool, ()> {
    match probe {
        SecurityProbe::SqlCipherCashierNeverCreatesOwnerFile => {
            let dir = TempDirGuard::new("cashier_only")?;
            let c_path = dir.path.join("neuro_cashier.db");
            let o_path = dir.path.join("neuro_owner.db");
            let store =
                CashierMemoryStore::open(&c_path, &MASTER_KEY, TENANT_ID).map_err(|_| ())?;
            let mode = store.auto_vacuum_mode().map_err(|_| ())?;
            Ok(c_path.exists() && !o_path.exists() && mode == AUTO_VACUUM_INCREMENTAL_MODE)
        }
        SecurityProbe::SqlCipherCrossRoleKeyRejected => {
            let dir = TempDirGuard::new("cross_key")?;
            let c_path = dir.path.join("neuro_cashier.db");
            let store =
                CashierMemoryStore::open(&c_path, &MASTER_KEY, TENANT_ID).map_err(|_| ())?;
            drop(store);
            Ok(
                OwnerMemoryStore::open(&c_path, &MASTER_KEY, TENANT_ID).err()
                    == Some(NeuroMemoryError::DatabaseWrongKey),
            )
        }
        SecurityProbe::SqlCipherCrossRoleTokenRejected => {
            let dir = TempDirGuard::new("cross_tok")?;
            let c_store = CashierMemoryStore::open(&dir.path.join("c.db"), &MASTER_KEY, TENANT_ID)
                .map_err(|_| ())?;
            let o_store = OwnerMemoryStore::open(&dir.path.join("o.db"), &MASTER_KEY, TENANT_ID)
                .map_err(|_| ())?;
            let c_tok = make_token(NeuroRoleKind::Cashier, 1, SNAPSHOT_HASH)?;
            let o_tok = make_token(NeuroRoleKind::Owner, 2, SNAPSHOT_HASH)?;
            Ok(
                c_store.list_aliases(&o_tok) == Err(NeuroMemoryError::RoleViolation)
                    && o_store.list_aliases(&c_tok) == Err(NeuroMemoryError::RoleViolation),
            )
        }
        SecurityProbe::SqlCipherCrossTenantTokenRejected => {
            let dir = TempDirGuard::new("cross_tenant")?;
            let c_store = CashierMemoryStore::open(&dir.path.join("c.db"), &MASTER_KEY, TENANT_ID)
                .map_err(|_| ())?;
            let foreign = SessionEpochToken::new(
                OTHER_TENANT_ID,
                ACTOR_ID,
                LOCATION_ID,
                NeuroRoleKind::Cashier,
                1,
                SNAPSHOT_HASH,
            )
            .map_err(|_| ())?;
            Ok(c_store.list_aliases(&foreign) == Err(NeuroMemoryError::TenantMismatch))
        }
        SecurityProbe::CrystallizerDemotesOnLayoutDrift => run_crystallizer_probe(true),
        SecurityProbe::CrystallizerDemotesOnMathMissAndGasCap => run_crystallizer_probe(false),
        _ => Ok(false),
    }
}

fn run_crystallizer_probe(test_drift: bool) -> Result<bool, ()> {
    let dir = TempDirGuard::new(if test_drift {
        "crys_drift"
    } else {
        "crys_miss"
    })?;
    let store =
        CashierMemoryStore::open(&dir.path.join("c.db"), &MASTER_KEY, TENANT_ID).map_err(|_| ())?;
    let bridge = open_cashier_bridge(1)?;
    let tok = *bridge.cashier_context().map_err(|_| ())?.token();
    let cfg = CriticConfig::default();
    let cancel = CancelFlag::new();
    let rule = BoundedDagRule {
        rule_id: RULE_ID,
        layout_signature: SIG_A,
        max_steps: 64,
        nodes: vec![
            DagNode {
                op: DagOp::RewriteToken {
                    find: "rms_tag".to_owned(),
                    replace: "Beras Ramos 5kg".to_owned(),
                },
                next_on_match: 1,
                next_on_miss: 1,
            },
            DagNode {
                op: DagOp::RequireAlgebraExact,
                next_on_match: DAG_HALT,
                next_on_miss: DAG_HALT,
            },
        ],
    };
    let bbox = CropBbox::new(100, 100, 3_000, 250).map_err(|_| ())?;
    let make_sale = |tot: &str| RouteRequest {
        intent: DocumentIntent::SaleCart,
        raw_lines: vec![RawLineCandidate {
            item_text: "rms_tag".to_owned(),
            qty_text: "1".to_owned(),
            uom_text: Some("SAK".to_owned()),
            unit_price_text: "75.000".to_owned(),
            line_discount_text: None,
            line_total_text: tot.to_owned(),
            bbox,
            confidence_bps: 9_600,
        }],
        raw_totals: RawTotalsCandidate {
            subtotal_text: None,
            bill_discount_text: None,
            tax_text: None,
            fee_text: None,
            rounding_text: None,
            grand_total_text: tot.to_owned(),
            bbox,
        },
        default_uom_code: "SAK".to_owned(),
    };
    let pos = ReplaySample {
        layout_signature: SIG_A,
        request: make_sale("75.000"),
    };
    crystallize_cashier_rule(
        &store,
        &bridge,
        &rule,
        std::slice::from_ref(&pos),
        &[],
        &cfg,
    )
    .map_err(|_| ())?;

    if test_drift {
        let out = evaluate_and_guard_cashier_rule(
            &store,
            &bridge,
            &RULE_ID,
            SIG_B,
            &pos.request,
            &cfg,
            &cancel,
        )
        .map_err(|_| ())?;
        let meta = get_cashier_rule_meta(&store, &tok, &RULE_ID).map_err(|_| ())?;
        return Ok(out
            == GuardEvalOutcome::DemotedToSuspect {
                reason: DemoteReason::LayoutSignatureDrift,
            }
            && meta.status == DagRuleStatus::Suspect);
    }

    let out = evaluate_and_guard_cashier_rule(
        &store,
        &bridge,
        &RULE_ID,
        SIG_A,
        &make_sale("999.000"),
        &cfg,
        &cancel,
    )
    .map_err(|_| ())?;
    let meta = get_cashier_rule_meta(&store, &tok, &RULE_ID).map_err(|_| ())?;
    let gas_nodes: Vec<DagNode> = (0u16..64)
        .map(|i| DagNode {
            op: DagOp::RequireAlgebraExact,
            next_on_match: if i == 63 { DAG_HALT } else { i + 1 },
            next_on_miss: DAG_HALT,
        })
        .collect();
    let gas_rule = BoundedDagRule {
        rule_id: RULE_ID,
        layout_signature: SIG_A,
        max_steps: MAX_DAG_STEPS,
        nodes: gas_nodes,
    };
    let rows_over: Vec<DagRowInput> = (0..65)
        .map(|_| DagRowInput {
            x_center: 500,
            item_text: "x".to_owned(),
            uom_text: None,
        })
        .collect();
    let gas_blocked = execute_bounded_dag(
        &gas_rule,
        &DagEvalInput {
            layout_signature: SIG_A,
            rows: rows_over,
        },
    ) == Err(NeuroMemoryError::GasLimitExceeded);

    Ok(out
        == GuardEvalOutcome::DemotedToSuspect {
            reason: DemoteReason::MathOrCriticFailed,
        }
        && meta.status == DagRuleStatus::Suspect
        && gas_blocked)
}
