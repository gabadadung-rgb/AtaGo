//! End-to-end `S2` tests: margin policies, Dual-Basis Commodity Shield, and Batch Reprice.

use atago_client_engine::grosir::{MarginPolicy, PriceTargetKind};
use atago_client_engine::{Intent, OwnerRepriceQuery};
use atago_core::ids::ItemId;

use crate::harness::{
    approver_credentials, enroll_and_unlock_owner, make_engine, seed_owner_snapshot, unlock_owner,
    TempDir, BASE_UNIX_US,
};

#[test]
fn s2_policies_dual_basis_shield_batch_reprice_and_commit() {
    let dir = TempDir::new("atago_g3b_s2");
    let (mut engine, _mono, _unix) = make_engine(&dir);
    enroll_and_unlock_owner(&mut engine);

    let item_volatile = ItemId::from_bytes([0x01; 16]);
    let item_loss_leader = ItemId::from_bytes([0x02; 16]);
    let item_emergency = ItemId::from_bytes([0x03; 16]);

    // Seed Owner-only MAC snapshots directly in owner_vault.db.
    seed_owner_snapshot(
        &dir.0,
        &[
            (item_volatile, 9_800, Some(10_200)),
            (item_loss_leader, 10_000, Some(9_500)),
            (item_emergency, 10_000, Some(10_100)),
        ],
    );

    let mut pol_volatile = MarginPolicy::default_for(item_volatile, BASE_UNIX_US).unwrap();
    pol_volatile.volatile_commodity = true;
    pol_volatile.min_margin_bps = 300;
    pol_volatile.rounding_step_minor = 500;
    engine.owner_save_margin_policy(pol_volatile).unwrap();

    let mut pol_loss = MarginPolicy::default_for(item_loss_leader, BASE_UNIX_US).unwrap();
    pol_loss.allow_loss_leader = true;
    engine.owner_save_margin_policy(pol_loss).unwrap();

    assert_eq!(
        engine.owner_load_margin_policy(item_volatile).unwrap(),
        Some(pol_volatile)
    );
    assert_eq!(engine.owner_list_margin_policies().unwrap().len(), 2);

    // Dual-Basis Commodity Shield: volatile rising supplier cost becomes the floor.
    let floor_eval = engine
        .owner_evaluate_cost_floor(item_volatile, Some(10_000))
        .unwrap();
    assert_eq!(floor_eval.cost_floor_minor, 10_000);
    assert!(floor_eval.used_last_supplier_cost);
    assert!(!format!("{floor_eval:?}").contains("10000"));

    // Build Batch Reprice draft honoring loss-leader and kulakan_darurat skips.
    let draft = engine
        .owner_build_batch_reprice_draft(&[
            OwnerRepriceQuery {
                item_id: item_volatile,
                target_kind: PriceTargetKind::GeneralWholesale,
                last_supplier_cost_minor: Some(10_000),
                current_selling_price_minor: Some(10_200),
                kulakan_darurat: false,
            },
            OwnerRepriceQuery {
                item_id: item_loss_leader,
                target_kind: PriceTargetKind::GeneralWholesale,
                last_supplier_cost_minor: None,
                current_selling_price_minor: Some(9_500),
                kulakan_darurat: false,
            },
            OwnerRepriceQuery {
                item_id: item_emergency,
                target_kind: PriceTargetKind::GeneralWholesale,
                last_supplier_cost_minor: Some(12_000),
                current_selling_price_minor: Some(10_100),
                kulakan_darurat: true,
            },
        ])
        .unwrap();
    assert_eq!(draft.skipped_loss_leader, 1);
    assert_eq!(draft.skipped_emergency_buy, 1);
    assert_eq!(draft.price_book_drafts.len(), 1);
    assert_eq!(draft.price_book_drafts[0].new_selling_price_minor, 10_500);

    // Upsert catalog item so signed catalog_price_update emission updates selling price cleanly.
    let approver = approver_credentials();
    let _ = engine.dispatch_local(Intent::UpsertCatalogItem {
        item_id: item_volatile,
        sku: Some("BRS-5KG".to_owned()),
        item_name: Some("Beras 5kg".to_owned()),
        selling_price_minor: Some(10_200),
        is_active: Some(true),
    });
    let emitted = engine
        .owner_commit_batch_reprice_draft(&draft, &approver)
        .unwrap();
    assert_eq!(emitted, 1);

    // Reopen engine and confirm margin policy persists in owner_vault.db.
    drop(engine);
    let (mut reopened, _m2, _u2) = make_engine(&dir);
    unlock_owner(&mut reopened);
    assert_eq!(
        reopened.owner_load_margin_policy(item_volatile).unwrap(),
        Some(pol_volatile)
    );
}
