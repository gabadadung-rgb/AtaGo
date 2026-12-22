//! End-to-end `S3` tests: supplier price-creep, missing-bonus, BLAKE3 write-once, and 365d prune.

use atago_client_engine::SupplierReceiptEvalRequest;
use atago_core::ids::ItemId;
use atago_neuro_memory::SUPPLIER_PRICE_HISTORY_RETENTION_MICROS;

use crate::harness::{enroll_and_unlock_owner, make_engine, TempDir, BASE_UNIX_US};

#[test]
fn s3_supplier_creep_missing_bonus_blake3_idempotency_and_prune() {
    let dir = TempDir::new("atago_g3b_s3");
    let (mut engine, _mono, unix_us) = make_engine(&dir);
    enroll_and_unlock_owner(&mut engine);

    let item = ItemId::from_bytes([0x05; 16]);
    let supplier = [0x09; 16];
    let ev1 = [0x11; 16];
    let ev2 = [0x22; 16];
    let artifact1 = b"nota-dus-40-indomie";
    let artifact2 = b"nota-bal-20-indomie";

    // First invoice: 1 dus (40 pcs) = Rp 120.000 => Rp 3.000/pcs, bonus 2 pcs.
    let first = engine
        .owner_evaluate_and_record_supplier_receipt(SupplierReceiptEvalRequest {
            stock_in_event_id: ev1,
            item_id: item,
            supplier_id: supplier,
            line_total_minor: 120_000,
            base_qty_scaled: 40 * 10_000,
            bonus_qty_scaled: 2 * 10_000,
            receipt_artifact: Some(artifact1),
        })
        .unwrap();
    assert!(first.memory_persisted);
    assert_eq!(first.evaluation.cost_per_base_minor, 3_000);
    assert!(!first.evaluation.is_price_creep());
    assert!(!first.evaluation.missing_bonus);

    // Idempotent replay with identical artifact succeeds.
    let replay = engine
        .owner_evaluate_and_record_supplier_receipt(SupplierReceiptEvalRequest {
            stock_in_event_id: ev1,
            item_id: item,
            supplier_id: supplier,
            line_total_minor: 120_000,
            base_qty_scaled: 40 * 10_000,
            bonus_qty_scaled: 2 * 10_000,
            receipt_artifact: Some(artifact1),
        })
        .unwrap();
    assert_eq!(replay.receipt_blake3, first.receipt_blake3);

    // Conflicting artifact for same stock_in_event_id MUST fail closed (write-once BLAKE3).
    assert!(engine
        .owner_evaluate_and_record_supplier_receipt(SupplierReceiptEvalRequest {
            stock_in_event_id: ev1,
            item_id: item,
            supplier_id: supplier,
            line_total_minor: 120_000,
            base_qty_scaled: 40 * 10_000,
            bonus_qty_scaled: 2 * 10_000,
            receipt_artifact: Some(b"tampered-nota"),
        })
        .is_err());

    // Second invoice 1 day later: 1 bal (20 pcs) = Rp 62.000 => Rp 3.100/pcs, no bonus.
    unix_us.store(
        BASE_UNIX_US + 86_400_000_000,
        std::sync::atomic::Ordering::Relaxed,
    );
    let second = engine
        .owner_evaluate_and_record_supplier_receipt(SupplierReceiptEvalRequest {
            stock_in_event_id: ev2,
            item_id: item,
            supplier_id: supplier,
            line_total_minor: 62_000,
            base_qty_scaled: 20 * 10_000,
            bonus_qty_scaled: 0,
            receipt_artifact: Some(artifact2),
        })
        .unwrap();
    assert!(second.memory_persisted);
    assert_eq!(second.evaluation.cost_per_base_minor, 3_100);
    assert!(second.evaluation.is_price_creep());
    assert!(second.evaluation.missing_bonus);
    let dbg = format!("{second:?}");
    assert!(!dbg.contains("3100"));

    // Dismiss bonus alert -> next evaluation no longer flags missing_bonus.
    engine
        .owner_dismiss_supplier_bonus_guard(supplier, item)
        .unwrap();
    let ev3 = [0x33; 16];
    let third = engine
        .owner_evaluate_and_record_supplier_receipt(SupplierReceiptEvalRequest {
            stock_in_event_id: ev3,
            item_id: item,
            supplier_id: supplier,
            line_total_minor: 60_000,
            base_qty_scaled: 20 * 10_000,
            bonus_qty_scaled: 0,
            receipt_artifact: None,
        })
        .unwrap();
    assert!(!third.evaluation.missing_bonus);

    // Advance beyond 365 days + 2 days -> prune removes all 3 old price history rows without deleting receipts.
    unix_us.store(
        BASE_UNIX_US + SUPPLIER_PRICE_HISTORY_RETENTION_MICROS + 2 * 86_400_000_000,
        std::sync::atomic::Ordering::Relaxed,
    );
    let deleted = engine.owner_prune_supplier_price_history().unwrap();
    assert_eq!(deleted, 3);
}
