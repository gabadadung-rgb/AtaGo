//! End-to-end `S5` + `SPEC-12B5-003` tests: daily rolling audit queue and variance drafts.

use atago_client_engine::grosir::{AuditPriorityTier, STALE_AUDIT_WINDOW_MICROS};
use atago_client_engine::{OwnerRollingAuditInput, RecordRollingAuditCountRequest};
use atago_core::ids::ItemId;
use atago_core::pos_m1::QTY_SCALE;
use atago_vault_sql::owner_audit_queue::{StoredAuditStatus, StoredAuditUomMode};

use crate::harness::{
    enroll_and_unlock_owner, make_engine, seed_owner_snapshot, unlock_owner, TempDir, BASE_UNIX_US,
};

#[test]
fn s5_rolling_audit_queue_variance_draft_persistence_and_spec_12b5_003() {
    let dir = TempDir::new("atago_g3b_s5");
    let (mut engine, _mono, _unix) = make_engine(&dir);
    enroll_and_unlock_owner(&mut engine);

    let q = i64::try_from(QTY_SCALE).unwrap();
    let day = 20_441i64;
    let stale_ts = Some(BASE_UNIX_US - STALE_AUDIT_WINDOW_MICROS - 10_000);
    let fresh_ts = Some(BASE_UNIX_US - 1_000);

    let oversell_item = ItemId::from_bytes([0x01; 16]);
    let low_water_item = ItemId::from_bytes([0x02; 16]);
    let stale_hi = ItemId::from_bytes([0x03; 16]);
    let stale_mid = ItemId::from_bytes([0x04; 16]);
    let stale_lo = ItemId::from_bytes([0x05; 16]);
    let stale_drop = ItemId::from_bytes([0x06; 16]);

    seed_owner_snapshot(
        &dir.0,
        &[
            (oversell_item, 10_000, None),
            (low_water_item, 10_000, None),
            (stale_hi, 50_000, None),
            (stale_mid, 20_000, None),
            (stale_lo, 5_000, None),
            (stale_drop, 1_000, None),
        ],
    );

    let plan = engine
        .owner_build_and_save_daily_rolling_audit(
            day,
            &[
                OwnerRollingAuditInput {
                    item_id: stale_drop,
                    oversell_flag: false,
                    primary_qty_scaled: 10 * q,
                    last_audited_at_us: stale_ts,
                    is_factory_sealed_no_waste: true,
                },
                OwnerRollingAuditInput {
                    item_id: stale_lo,
                    oversell_flag: false,
                    primary_qty_scaled: 10 * q,
                    last_audited_at_us: stale_ts,
                    is_factory_sealed_no_waste: false,
                },
                OwnerRollingAuditInput {
                    item_id: stale_mid,
                    oversell_flag: false,
                    primary_qty_scaled: 10 * q,
                    last_audited_at_us: stale_ts,
                    is_factory_sealed_no_waste: true,
                },
                OwnerRollingAuditInput {
                    item_id: stale_hi,
                    oversell_flag: false,
                    primary_qty_scaled: 10 * q,
                    last_audited_at_us: stale_ts,
                    is_factory_sealed_no_waste: false,
                },
                OwnerRollingAuditInput {
                    item_id: low_water_item,
                    oversell_flag: false,
                    primary_qty_scaled: 2 * q,
                    last_audited_at_us: fresh_ts,
                    is_factory_sealed_no_waste: true,
                },
                OwnerRollingAuditInput {
                    item_id: oversell_item,
                    oversell_flag: true,
                    primary_qty_scaled: -q,
                    last_audited_at_us: fresh_ts,
                    is_factory_sealed_no_waste: true,
                },
            ],
        )
        .unwrap();
    assert_eq!(plan.items.len(), 5);
    assert_eq!(plan.items[0].priority, AuditPriorityTier::Oversell);
    assert_eq!(plan.items[0].item_id, oversell_item);
    assert_eq!(plan.items[1].priority, AuditPriorityTier::LowWater);
    assert_eq!(plan.items[1].item_id, low_water_item);
    assert_eq!(plan.items[2].item_id, stale_hi);

    // Record physical count with shortage -> produces deterministic StockAdjustmentDraft.
    let outcome = engine
        .owner_record_rolling_audit_count(RecordRollingAuditCountRequest {
            utc_day_bucket: day,
            item_id: low_water_item,
            system_qty_scaled: 2 * q,
            counted_qty_scaled: q,
            mark_skipped: false,
        })
        .unwrap();
    assert!(outcome.status_updated);
    assert_eq!(outcome.variance_draft.map(|d| d.qty_delta_scaled), Some(-q));

    // SPEC-12B5-003 helper: zero stock => None, non-zero => deterministic draft.
    assert_eq!(
        engine
            .owner_quick_sku_variance_draft(oversell_item, 0)
            .unwrap(),
        None
    );
    assert_eq!(
        engine
            .owner_quick_sku_variance_draft(oversell_item, 3 * q)
            .unwrap()
            .map(|d| d.qty_delta_scaled),
        Some(3 * q)
    );

    // Persist across reopen.
    drop(engine);
    let (mut reopened, _m2, _u2) = make_engine(&dir);
    unlock_owner(&mut reopened);
    let rows = reopened.owner_list_daily_rolling_audit(day).unwrap();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[1].status, StoredAuditStatus::Done);
    assert_eq!(rows[2].uom_mode, StoredAuditUomMode::StockAssemblyWaste);
    assert_eq!(rows[0].uom_mode, StoredAuditUomMode::AutoUnpack);
}
