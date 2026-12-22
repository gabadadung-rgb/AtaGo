//! Fail-closed role/session isolation and Zero-HPP `vault.db` audit tests for `12B-5γ3b`.

use std::sync::atomic::Ordering;

use atago_client_engine::grosir::MarginPolicy;
use atago_client_engine::{
    ClientEngineError, RecordRollingAuditCountRequest, SupplierReceiptEvalRequest,
};
use atago_core::ids::ItemId;
use atago_vault_sql::inspect_query_text;

use crate::harness::{
    enroll_and_unlock_owner, enroll_cashier_v2, make_engine, read_owner_deks, unlock_cashier_v2,
    TempDir, BASE_MONO_US, BASE_UNIX_US,
};

fn assert_all_grosir_ops_rejected(
    engine: &mut crate::harness::TestEngine,
    expected: ClientEngineError,
) {
    let item = ItemId::from_bytes([0x44; 16]);
    let pol = MarginPolicy::default_for(item, BASE_UNIX_US).unwrap();
    assert_eq!(engine.owner_save_margin_policy(pol), Err(expected.clone()));
    assert_eq!(engine.owner_load_margin_policy(item), Err(expected.clone()));
    assert_eq!(engine.owner_list_margin_policies(), Err(expected.clone()));
    assert_eq!(
        engine.owner_evaluate_cost_floor(item, Some(1_000)),
        Err(expected.clone())
    );
    assert_eq!(
        engine.owner_build_batch_reprice_draft(&[]),
        Err(expected.clone())
    );
    assert_eq!(
        engine
            .owner_evaluate_and_record_supplier_receipt(SupplierReceiptEvalRequest {
                stock_in_event_id: [0x11; 16],
                item_id: item,
                supplier_id: [0x22; 16],
                line_total_minor: 10_000,
                base_qty_scaled: 10_000,
                bonus_qty_scaled: 0,
                receipt_artifact: None,
            })
            .unwrap_err(),
        expected
    );
    assert_eq!(
        engine.owner_dismiss_supplier_bonus_guard([0x22; 16], item),
        Err(expected.clone())
    );
    assert_eq!(
        engine.owner_prune_supplier_price_history(),
        Err(expected.clone())
    );
    assert_eq!(
        engine.owner_build_and_save_daily_rolling_audit(1, &[]),
        Err(expected.clone())
    );
    assert_eq!(
        engine.owner_list_daily_rolling_audit(1),
        Err(expected.clone())
    );
    assert_eq!(
        engine.owner_record_rolling_audit_count(RecordRollingAuditCountRequest {
            utc_day_bucket: 1,
            item_id: item,
            system_qty_scaled: 10_000,
            counted_qty_scaled: 10_000,
            mark_skipped: false,
        }),
        Err(expected.clone())
    );
    assert_eq!(
        engine.owner_quick_sku_variance_draft(item, 10_000),
        Err(expected)
    );
}

fn assert_locked_err<T: std::fmt::Debug>(res: Result<T, ClientEngineError>) {
    assert!(
        matches!(
            res,
            Err(ClientEngineError::VaultLocked
                | ClientEngineError::SessionLocked(_)
                | ClientEngineError::PinWipeRequired)
        ),
        "expected locked error, got {res:?}"
    );
}

fn assert_all_grosir_ops_locked(engine: &mut crate::harness::TestEngine) {
    let item = ItemId::from_bytes([0x44; 16]);
    let pol = MarginPolicy::default_for(item, BASE_UNIX_US).unwrap();
    assert_locked_err(engine.owner_save_margin_policy(pol));
    assert_locked_err(engine.owner_load_margin_policy(item));
    assert_locked_err(engine.owner_list_margin_policies());
    assert_locked_err(engine.owner_evaluate_cost_floor(item, Some(1_000)));
    assert_locked_err(engine.owner_build_batch_reprice_draft(&[]));
    assert_locked_err(engine.owner_evaluate_and_record_supplier_receipt(
        SupplierReceiptEvalRequest {
            stock_in_event_id: [0x11; 16],
            item_id: item,
            supplier_id: [0x22; 16],
            line_total_minor: 10_000,
            base_qty_scaled: 10_000,
            bonus_qty_scaled: 0,
            receipt_artifact: None,
        },
    ));
    assert_locked_err(engine.owner_dismiss_supplier_bonus_guard([0x22; 16], item));
    assert_locked_err(engine.owner_prune_supplier_price_history());
    assert_locked_err(engine.owner_build_and_save_daily_rolling_audit(1, &[]));
    assert_locked_err(engine.owner_list_daily_rolling_audit(1));
    assert_locked_err(
        engine.owner_record_rolling_audit_count(RecordRollingAuditCountRequest {
            utc_day_bucket: 1,
            item_id: item,
            system_qty_scaled: 10_000,
            counted_qty_scaled: 10_000,
            mark_skipped: false,
        }),
    );
    assert_locked_err(engine.owner_quick_sku_variance_draft(item, 10_000));
}

#[test]
fn locked_cashier_and_idle_lock_120s_fail_closed() {
    let dir = TempDir::new("atago_g3b_iso");
    let (mut engine, mono_us, _unix) = make_engine(&dir);

    // 1. Locked vault rejects every Owner grosir method.
    assert_all_grosir_ops_rejected(&mut engine, ClientEngineError::VaultLocked);

    // 2. Cashier session rejects every Owner grosir method (including post-shift-change lock).
    enroll_and_unlock_owner(&mut engine);
    enroll_cashier_v2(&mut engine);
    engine.lock_shift_change();
    unlock_cashier_v2(&mut engine);
    assert_all_grosir_ops_rejected(&mut engine, ClientEngineError::OwnerRoleRequired);

    // 3. Reopen and unlock Owner, then advance monotonic clock past 120s idle timeout.
    drop(engine);
    let (mut owner_engine, mono2, _unix2) = make_engine(&dir);
    crate::harness::unlock_owner(&mut owner_engine);
    mono2.store(BASE_MONO_US + 121_000_000, Ordering::Relaxed);
    assert_all_grosir_ops_locked(&mut owner_engine);
    let _ = mono_us;
}

#[test]
fn vault_db_contains_zero_owner_tables_after_grosir_flows() {
    let dir = TempDir::new("atago_g3b_zerohpp");
    let (mut engine, _mono, _unix) = make_engine(&dir);
    enroll_and_unlock_owner(&mut engine);

    let item = ItemId::from_bytes([0x77; 16]);
    let pol = MarginPolicy::default_for(item, BASE_UNIX_US).unwrap();
    engine.owner_save_margin_policy(pol).unwrap();
    let _ = engine
        .owner_build_and_save_daily_rolling_audit(20_441, &[])
        .unwrap();
    drop(engine);

    let (dek_main, _dek_owner) = read_owner_deks(&dir.0);
    let count = inspect_query_text(
        &dir.0.join("vault.db"),
        &dek_main,
        "SELECT CAST(COUNT(*) AS TEXT) FROM sqlite_master \
         WHERE type = 'table' AND ( \
            name LIKE 'owner_%' \
            OR name LIKE '%margin_policy%' \
            OR name LIKE '%supplier_receipt%' \
         );",
    )
    .unwrap();
    assert_eq!(
        count.as_deref(),
        Some("0"),
        "vault.db MUST contain 0 Owner/HPP tables"
    );
}
