//! Tests for Vanishing AI Crystallizer replay gating and single-miss auto-demote (`13A-gamma`).

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_neuro_core::{
    CancelFlag, CashierCatalogEntry, CashierContextView, CashierScope, CriticConfig, CropBbox,
    DocumentIntent, NeuroRoleKind, OwnerContextView, OwnerCostEntry, OwnerScope, RawLineCandidate,
    RawTotalsCandidate, RoleScopedNeuroBridge, RouteOutcome, RouteRequest, SessionEpochToken,
};
use atago_neuro_memory::{
    crystallize_cashier_rule, crystallize_owner_rule, evaluate_and_guard_cashier_rule,
    evaluate_and_guard_owner_rule, get_cashier_rule_meta, get_owner_rule_meta, BoundedDagRule,
    CashierMemoryStore, DagNode, DagOp, DagRuleStatus, DemoteReason, GuardEvalOutcome,
    NeuroMemoryError, OwnerMemoryStore, ReplaySample, DAG_HALT,
};

const TENANT: [u8; 16] = [0x11; 16];
const ACTOR: [u8; 16] = [0x33; 16];
const LOC: [u8; 16] = [0x44; 16];
const ITEM_BERAS: [u8; 16] = [0xA1; 16];
const RULE_ID: [u8; 16] = [0xD1; 16];
const SNAP: [u8; 32] = [0xAA; 32];
const SIG_SUPPLIER_A: [u8; 32] = [0x5A; 32];
const SIG_SUPPLIER_B: [u8; 32] = [0x5B; 32];
const MASTER_KEY: [u8; 32] = [0x77; 32];

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("atago_neuro_13ag_{tag}_{nanos}"));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn catalog() -> Vec<CashierCatalogEntry> {
    vec![CashierCatalogEntry {
        item_id: ITEM_BERAS,
        base_uom_code: "SAK".to_owned(),
        sku: Some("BRS-5KG".to_owned()),
        item_name: Some("Beras Ramos 5kg".to_owned()),
        selling_price_minor: Some(75_000),
        stock_qty_scaled: 100_000,
        oversell_flag: false,
        is_active: true,
    }]
}

fn sample_request(
    item_text: &str,
    price: &str,
    total: &str,
    intent: DocumentIntent,
) -> RouteRequest {
    let bbox = CropBbox::new(100, 100, 3_000, 250).expect("valid bbox");
    RouteRequest {
        intent,
        raw_lines: vec![RawLineCandidate {
            item_text: item_text.to_owned(),
            qty_text: "2".to_owned(),
            uom_text: None,
            unit_price_text: price.to_owned(),
            line_discount_text: None,
            line_total_text: total.to_owned(),
            bbox,
            confidence_bps: 9_600,
        }],
        raw_totals: RawTotalsCandidate {
            subtotal_text: None,
            bill_discount_text: None,
            tax_text: Some("0".to_owned()),
            fee_text: None,
            rounding_text: None,
            grand_total_text: total.to_owned(),
            bbox,
        },
        default_uom_code: "PCS".to_owned(),
    }
}

fn sample_dag_rule() -> BoundedDagRule {
    BoundedDagRule {
        rule_id: RULE_ID,
        layout_signature: SIG_SUPPLIER_A,
        max_steps: 64,
        nodes: vec![
            DagNode {
                op: DagOp::RewriteToken {
                    find: "brs rms5".to_owned(),
                    replace: "Beras Ramos 5kg".to_owned(),
                },
                next_on_match: 1,
                next_on_miss: 1,
            },
            DagNode {
                op: DagOp::EmitDefaultUom {
                    uom_code: "SAK".to_owned(),
                },
                next_on_match: 2,
                next_on_miss: 2,
            },
            DagNode {
                op: DagOp::RequireAlgebraExact,
                next_on_match: DAG_HALT,
                next_on_miss: DAG_HALT,
            },
        ],
    }
}

#[test]
fn cashier_crystallizer_enforces_replay_and_auto_demotes_on_layout_drift() {
    let dir = unique_temp_dir("crys_cashier");
    let cashier_store = CashierMemoryStore::open(&dir.join("cashier.db"), &MASTER_KEY, TENANT)
        .expect("open cashier");
    let cashier_tok =
        SessionEpochToken::new(TENANT, ACTOR, LOC, NeuroRoleKind::Cashier, 1, SNAP).expect("tok");
    let cashier_bridge = RoleScopedNeuroBridge::<CashierScope>::open(
        CashierContextView::new(cashier_tok, catalog(), 100).expect("ctx"),
        0,
    )
    .expect("bridge");

    let cfg = CriticConfig::default();
    let cancel = CancelFlag::new();
    let rule = sample_dag_rule();
    let pos_cashier = ReplaySample {
        layout_signature: SIG_SUPPLIER_A,
        request: sample_request("brs rms5", "75.000", "150.000", DocumentIntent::SaleCart),
    };
    let bad_pos_cashier = ReplaySample {
        layout_signature: SIG_SUPPLIER_A,
        request: sample_request("brs rms5", "75.000", "999.000", DocumentIntent::SaleCart),
    };
    assert_eq!(
        crystallize_cashier_rule(
            &cashier_store,
            &cashier_bridge,
            &rule,
            &[bad_pos_cashier],
            &[],
            &cfg
        ),
        Err(NeuroMemoryError::ReplayRegression)
    );

    crystallize_cashier_rule(
        &cashier_store,
        &cashier_bridge,
        &rule,
        std::slice::from_ref(&pos_cashier),
        &[],
        &cfg,
    )
    .expect("crystallize cashier ok");
    assert_eq!(
        get_cashier_rule_meta(&cashier_store, &cashier_tok, &RULE_ID)
            .expect("meta")
            .status,
        DagRuleStatus::Active
    );

    let applied = evaluate_and_guard_cashier_rule(
        &cashier_store,
        &cashier_bridge,
        &RULE_ID,
        SIG_SUPPLIER_A,
        &pos_cashier.request,
        &cfg,
        &cancel,
    )
    .expect("eval ok");
    match applied {
        GuardEvalOutcome::Applied {
            outcome,
            steps_used,
        } => {
            assert_eq!(steps_used, 3);
            assert!(matches!(*outcome, RouteOutcome::ReadyOffline { .. }));
        }
        other => panic!("expected Applied, got {other:?}"),
    }

    let drifted = evaluate_and_guard_cashier_rule(
        &cashier_store,
        &cashier_bridge,
        &RULE_ID,
        SIG_SUPPLIER_B,
        &pos_cashier.request,
        &cfg,
        &cancel,
    )
    .expect("drift handled");
    assert_eq!(
        drifted,
        GuardEvalOutcome::DemotedToSuspect {
            reason: DemoteReason::LayoutSignatureDrift
        }
    );
    let meta_after = get_cashier_rule_meta(&cashier_store, &cashier_tok, &RULE_ID).expect("meta");
    assert_eq!(meta_after.status, DagRuleStatus::Suspect);
    assert_eq!(meta_after.hit_count, 1);
    assert_eq!(meta_after.miss_count, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn owner_crystallizer_auto_demotes_immediately_on_first_math_miss() {
    let dir = unique_temp_dir("crys_owner");
    let owner_store =
        OwnerMemoryStore::open(&dir.join("owner.db"), &MASTER_KEY, TENANT).expect("open owner");
    let owner_tok =
        SessionEpochToken::new(TENANT, ACTOR, LOC, NeuroRoleKind::Owner, 2, SNAP).expect("tok");
    let owner_bridge = RoleScopedNeuroBridge::<OwnerScope>::open(
        OwnerContextView::new(
            CashierContextView::new(owner_tok, catalog(), 100).expect("ctx"),
            vec![OwnerCostEntry::new(
                ITEM_BERAS,
                Some(65_000),
                Some(75_000),
                Some(10_000),
                75_000,
                1,
            )
            .expect("cost")],
        )
        .expect("owner ctx"),
        1,
    )
    .expect("owner bridge");

    let cfg = CriticConfig::default();
    let cancel = CancelFlag::new();
    let rule = sample_dag_rule();
    let pos_owner = ReplaySample {
        layout_signature: SIG_SUPPLIER_A,
        request: sample_request(
            "brs rms5",
            "66.000",
            "132.000",
            DocumentIntent::StockIn {
                supplier_label: Some("Agen Maju".to_owned()),
            },
        ),
    };
    crystallize_owner_rule(&owner_store, &owner_bridge, &rule, &[pos_owner], &[], &cfg)
        .expect("crystallize owner ok");

    let math_fail_req = sample_request(
        "brs rms5",
        "66.000",
        "999.000",
        DocumentIntent::StockIn {
            supplier_label: Some("Agen Maju".to_owned()),
        },
    );
    let demoted = evaluate_and_guard_owner_rule(
        &owner_store,
        &owner_bridge,
        &RULE_ID,
        SIG_SUPPLIER_A,
        &math_fail_req,
        &cfg,
        &cancel,
    )
    .expect("eval miss handled");
    assert_eq!(
        demoted,
        GuardEvalOutcome::DemotedToSuspect {
            reason: DemoteReason::MathOrCriticFailed
        }
    );
    assert_eq!(
        get_owner_rule_meta(&owner_store, &owner_tok, &RULE_ID)
            .expect("meta")
            .status,
        DagRuleStatus::Suspect
    );

    let _ = std::fs::remove_dir_all(&dir);
}
