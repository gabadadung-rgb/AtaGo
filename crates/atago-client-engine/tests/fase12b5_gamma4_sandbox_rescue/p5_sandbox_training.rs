//! `P5` Sandbox Training Mode tests: physical isolation, mandatory watermarks,
//! fail-closed blocking of all 7 external side effects, anti-traversal/symlink,
//! and 3-path auto-cleanup (normal exit, crash startup, `PinWipe`/`RecoveryWipe`).

use std::fs;
use std::path::PathBuf;

use atago_client_engine::sandbox::{
    cleanup_sandbox_dir_safely, validate_sandbox_dir_path, SandboxBlockedSideEffect,
    SANDBOX_DB_FILE_NAME, SANDBOX_DIR_NAME, SANDBOX_WATERMARK,
};
use atago_client_engine::{
    ClientEngineError, Intent, PickingSlipInput, PickingSlipItemInput, WarehouseZone,
};
use atago_core::fulfillment::{
    compute_receipt_qr_commitment, FulfillmentStatus, PrintCopyCounter, ReceiptQrCommitmentInput,
};
use atago_core::ids::ItemId;
use atago_core::pos_m1::QTY_SCALE;
use atago_vault_sql::inspect_query_text;

use crate::harness::{enroll_and_unlock_owner, make_engine, read_dek_main, TempDir, TENANT_ID};

#[test]
fn p5_sandbox_watermark_isolation_side_effect_block_and_normal_exit() {
    let dir = TempDir::new("atago_g4_p5");
    let (mut engine, _mono, _unix) = make_engine(&dir);
    enroll_and_unlock_owner(&mut engine);

    let item = ItemId::from_bytes([0x07; 16]);
    let _ = engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: item,
            sku: Some("MIN-2L".to_owned()),
            item_name: Some("Minyak 2L".to_owned()),
            selling_price_minor: Some(36_000),
            is_active: Some(true),
        })
        .unwrap();

    let dek_main = read_dek_main(&dir.0);
    let events_before = inspect_query_text(
        &dir.0.join("vault.db"),
        &dek_main,
        "SELECT CAST(COUNT(*) AS TEXT) FROM local_events;",
    )
    .unwrap();
    let outbox_before = inspect_query_text(
        &dir.0.join("vault.db"),
        &dek_main,
        "SELECT CAST(COUNT(*) AS TEXT) FROM sync_outbox;",
    )
    .unwrap();

    let loaded = engine.enter_sandbox_mode().unwrap();
    assert_eq!(loaded, 1);
    assert!(engine.sandbox_active());
    assert!(dir
        .0
        .join(SANDBOX_DIR_NAME)
        .join(SANDBOX_DB_FILE_NAME)
        .exists());

    // Training sale produces mandatory header + footer watermark.
    let receipt = engine
        .sandbox_record_training_sale(&[(item, QTY_SCALE)], 50_000)
        .unwrap();
    assert_eq!(receipt.total_minor, 36_000);
    assert_eq!(receipt.change_minor, Some(14_000));
    assert_eq!(
        receipt.escpos_lines.first().map(String::as_str),
        Some(SANDBOX_WATERMARK)
    );
    assert_eq!(
        receipt.escpos_lines.last().map(String::as_str),
        Some(SANDBOX_WATERMARK)
    );

    // Picking slip also carries mandatory header + footer watermark.
    let qr = compute_receipt_qr_commitment(&ReceiptQrCommitmentInput {
        tenant_id: &TENANT_ID,
        sale_id: &[0x22; 16],
        total_minor: 36_000,
        sig_ed25519: &[0x77; 64],
    });
    let slips = engine
        .sandbox_build_picking_slips(PickingSlipInput {
            ticket_id: [0x11; 16],
            sale_id: [0x22; 16],
            store_name: "Warung Pilot".to_owned(),
            status: FulfillmentStatus::PendingPickup,
            items: vec![PickingSlipItemInput {
                item_id: item,
                item_name: "Minyak 2L".to_owned(),
                qty_ordered_scaled: 10_000,
                qty_collected_scaled: 0,
                unit_label: "pch".to_owned(),
                zone: WarehouseZone::HeavyWarehouse,
                koli_count: 1,
            }],
            qr_commitment: &qr,
            print_copy_counts: &PrintCopyCounter::new(),
        })
        .unwrap();
    assert_eq!(slips.len(), 1);
    assert_eq!(
        slips[0].escpos_lines.first().map(String::as_str),
        Some(SANDBOX_WATERMARK)
    );
    assert_eq!(
        slips[0].escpos_lines.last().map(String::as_str),
        Some(SANDBOX_WATERMARK)
    );

    // All 7 external/monetary side effects are blocked fail-closed.
    for effect in [
        SandboxBlockedSideEffect::PaymentGateway,
        SandboxBlockedSideEffect::EdcTerminal,
        SandboxBlockedSideEffect::PpobBiller,
        SandboxBlockedSideEffect::CashDrawerRj11,
        SandboxBlockedSideEffect::ServerSync,
        SandboxBlockedSideEffect::LanPeerSync,
        SandboxBlockedSideEffect::ProductionLedgerWrite,
    ] {
        assert_eq!(
            engine.guard_no_sandbox_side_effect(effect),
            Err(ClientEngineError::SandboxSideEffectBlocked(effect))
        );
    }

    // Zero writes to production vault.db local_events / sync_outbox.
    let events_after = inspect_query_text(
        &dir.0.join("vault.db"),
        &dek_main,
        "SELECT CAST(COUNT(*) AS TEXT) FROM local_events;",
    )
    .unwrap();
    let outbox_after = inspect_query_text(
        &dir.0.join("vault.db"),
        &dek_main,
        "SELECT CAST(COUNT(*) AS TEXT) FROM sync_outbox;",
    )
    .unwrap();
    assert_eq!(events_before, events_after);
    assert_eq!(outbox_before, outbox_after);

    // Path 1 auto-cleanup: normal exit removes sandbox directory completely.
    assert!(engine.exit_sandbox_mode().unwrap());
    assert!(!engine.sandbox_active());
    assert!(!dir.0.join(SANDBOX_DIR_NAME).exists());
    // Idempotent second call.
    assert!(!engine.exit_sandbox_mode().unwrap());
}

#[test]
fn p5_startup_crash_recovery_and_pin_wipe_cleanup() {
    let dir = TempDir::new("atago_g4_p5_clean");
    let sb = dir.0.join(SANDBOX_DIR_NAME);
    fs::create_dir_all(&sb).unwrap();
    fs::write(sb.join(SANDBOX_DB_FILE_NAME), b"stale").unwrap();
    fs::write(sb.join(format!("{SANDBOX_DB_FILE_NAME}-wal")), b"wal").unwrap();
    fs::write(sb.join(format!("{SANDBOX_DB_FILE_NAME}-shm")), b"shm").unwrap();

    // Path 2 auto-cleanup: startup crash recovery sweeps leftover files + -wal/-shm.
    let (mut engine, _mono, _unix) = make_engine(&dir);
    assert!(!sb.exists(), "startup must sweep crashed sandbox leftovers");

    // Path 3 auto-cleanup: lock/PinWipe clears active sandbox directory.
    enroll_and_unlock_owner(&mut engine);
    let _ = engine.enter_sandbox_mode().unwrap();
    assert!(sb.exists());
    engine.lock_shift_change();
    assert!(!engine.sandbox_active());
    assert!(!sb.exists());
}

#[test]
fn p5_rejects_parent_traversal_and_symlink_paths() {
    let traversal = PathBuf::from("/tmp/atago/../evil");
    assert_eq!(
        validate_sandbox_dir_path(&traversal),
        Err(ClientEngineError::SandboxPathInvalid)
    );
    assert_eq!(
        cleanup_sandbox_dir_safely(&traversal),
        Err(ClientEngineError::SandboxPathInvalid)
    );

    #[cfg(unix)]
    {
        let dir = TempDir::new("atago_g4_p5_sym");
        let target = dir.0.join("real_target");
        fs::create_dir_all(&target).unwrap();
        let link = dir.0.join(SANDBOX_DIR_NAME);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            validate_sandbox_dir_path(&dir.0),
            Err(ClientEngineError::SandboxPathInvalid)
        );
    }
}
