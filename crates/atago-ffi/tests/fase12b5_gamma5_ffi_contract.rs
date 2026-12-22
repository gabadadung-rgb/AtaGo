//! UniFFI boundary contract tests for Fase 12B-5γ5 Zero-HPP fulfillment, zone-split picking
//! slips, Sandbox Training Mode, and 90-Second Phone Rescue (`ADR-0174`, `ADR-0171`).

use std::sync::Arc;

use atago_client_engine::sandbox::{SandboxBlockedSideEffect, SANDBOX_WATERMARK};
use atago_client_engine::{
    build_zone_split_picking_slips, compute_receipt_qr_commitment, evaluate_handover_progress,
    FulfillmentStatus, PhoneRescueReport, PickingSlipInput, PickingSlipItemInput, PrintCopyCounter,
    ReceiptQrCommitmentInput, StoredFulfillmentTicket, WarehouseZone,
    PHONE_RESCUE_LOCAL_ONLY_NOTICE,
};
use atago_core::ids::ItemId;
use atago_ffi::fulfillment_sandbox_convert::{
    build_ffi_sandbox_status, from_engine_handover_progress, from_engine_phone_rescue_report,
    from_engine_sandbox_blocked_effect, from_engine_zone_picking_slip,
    from_stored_fulfillment_ticket,
};
use atago_ffi::fulfillment_sandbox_types::{
    FfiFulfillmentStatus, FfiGamma5SnapshotView, FfiSandboxBlockedSideEffect, FfiWarehouseZone,
};
use atago_ffi::types::{FfiEngineEvent, FfiProtectionLevel, FfiSessionLockReason, FfiVaultStatus};
use atago_ffi::{FfiClientError, FfiEngineHandle, FfiEngineObserver};

struct NoopObserver;
impl FfiEngineObserver for NoopObserver {
    fn on_event(&self, _event: FfiEngineEvent) {}
}

fn assert_zero_hpp_and_zero_pii(label: &str, text: &str) {
    let forbidden = [
        "cost_price",
        "unit_cost",
        "margin_minor",
        "min_margin_bps",
        "mac_cost",
        "owner_vault",
        "OwnerVault",
        "DEK_owner",
        "081234567890",
        "Budi Santoso",
        "Jl. Sudirman",
        "Rp ",
    ];
    for token in forbidden {
        assert!(
            !text.contains(token),
            "{label} leaked forbidden token `{token}`:\n{text}"
        );
    }
}

#[test]
fn ffi_fulfillment_ticket_handover_and_zone_split_picking_slip_round_trip(
) -> Result<(), Box<dyn std::error::Error>> {
    let ticket_id = [0x11; 16];
    let sale_id = [0x22; 16];
    let tenant_id = [0x33; 16];
    let mut copies = PrintCopyCounter::new();
    let _ = copies.increment([0x44; 16])?;
    let _ = copies.increment([0x44; 16])?;

    let stored = StoredFulfillmentTicket {
        ticket_id,
        tenant_id,
        sale_id: Some(sale_id),
        parked_cart_id: Some([0x55; 16]),
        status: FulfillmentStatus::PartiallyCollected,
        qty_ordered_scaled: 50_000,
        over_collected: false,
        print_copy_counts: copies.clone(),
        release_owner_actor_id: None,
        release_approved_at_us: None,
        release_sig_ed25519: None,
        created_at_us: 1_000_000,
        updated_at_us: 2_000_000,
    };
    let summary = from_stored_fulfillment_ticket(&stored);
    assert_eq!(summary.status, FfiFulfillmentStatus::PartiallyCollected);
    assert_eq!(summary.qty_ordered_scaled, 50_000);
    assert!(!summary.over_collected);
    assert_eq!(summary.total_print_copies, 2);

    let progress = evaluate_handover_progress(50_000, [20_000, 10_000])?;
    let ffi_progress = from_engine_handover_progress(&progress);
    assert_eq!(ffi_progress.qty_remaining_scaled, 20_000);
    assert_eq!(
        ffi_progress.status,
        FfiFulfillmentStatus::PartiallyCollected
    );

    let qr = compute_receipt_qr_commitment(&ReceiptQrCommitmentInput {
        tenant_id: &tenant_id,
        sale_id: &sale_id,
        total_minor: 150_000,
        sig_ed25519: &[0x77; 64],
    });
    let slips = build_zone_split_picking_slips(PickingSlipInput {
        ticket_id,
        sale_id,
        store_name: "Toko Sembako Jaya".to_owned(),
        status: FulfillmentStatus::PartiallyCollected,
        items: vec![
            PickingSlipItemInput {
                item_id: ItemId::from_bytes([0x01; 16]),
                item_name: "Beras 50kg".to_owned(),
                qty_ordered_scaled: 30_000,
                qty_collected_scaled: 10_000,
                unit_label: "karung".to_owned(),
                zone: WarehouseZone::HeavyWarehouse,
                koli_count: 3,
            },
            PickingSlipItemInput {
                item_id: ItemId::from_bytes([0x02; 16]),
                item_name: "Minyak 2L".to_owned(),
                qty_ordered_scaled: 20_000,
                qty_collected_scaled: 10_000,
                unit_label: "karton".to_owned(),
                zone: WarehouseZone::HighValueCounter,
                koli_count: 2,
            },
        ],
        qr_commitment: &qr,
        print_copy_counts: &copies,
    })?;
    assert_eq!(slips.len(), 2);

    let ffi_slips: Vec<_> = slips.iter().map(from_engine_zone_picking_slip).collect();
    assert_eq!(ffi_slips[0].zone, FfiWarehouseZone::HeavyWarehouse);
    assert_eq!(ffi_slips[1].zone, FfiWarehouseZone::HighValueCounter);
    for slip in &ffi_slips {
        assert_eq!(slip.copy_stamp.as_deref(), Some("[SALINAN #2]"));
        assert!(slip.has_titip_sisa);
        assert!(slip.escpos_text.contains("TOTAL KOLI"));
        assert!(slip.escpos_text.contains("ATAGO_RECEIPT_QR_V1:"));
        assert!(slip.escpos_text.contains("[SALINAN #2]"));
        assert_zero_hpp_and_zero_pii("picking_slip", &slip.escpos_text);
    }
    Ok(())
}

#[test]
fn ffi_sandbox_and_phone_rescue_mirrors_enforce_honest_zero_hpp_contract() {
    let active = build_ffi_sandbox_status(true, 12, 3);
    assert!(active.active);
    assert_eq!(active.watermark.as_deref(), Some(SANDBOX_WATERMARK));
    let inactive = build_ffi_sandbox_status(false, 0, 0);
    assert!(!inactive.active);
    assert!(inactive.watermark.is_none());
    assert_eq!(
        from_engine_sandbox_blocked_effect(SandboxBlockedSideEffect::CashDrawerRj11),
        FfiSandboxBlockedSideEffect::CashDrawerRj11
    );

    let report = PhoneRescueReport {
        restored_catalog_items: 4,
        active_roster_seq: 9,
        offline_sales_ready_0ms: true,
        owner_vault_untouched: true,
        vault_recovery_bin_separate: true,
        parked_carts_recovered: false,
        has_unsynced_local_parked_carts_hint: true,
        honest_notice: PHONE_RESCUE_LOCAL_ONLY_NOTICE.to_owned(),
    };
    let ffi_report = from_engine_phone_rescue_report(&report);
    assert_eq!(ffi_report.restored_catalog_items, 4);
    assert_eq!(ffi_report.active_roster_seq, 9);
    assert!(ffi_report.offline_sales_ready_0ms);
    assert!(!ffi_report.parked_carts_recovered);
    assert!(ffi_report.has_unsynced_local_parked_carts_hint);
    assert!(ffi_report.honest_notice.contains("parked_carts"));
    assert_zero_hpp_and_zero_pii("phone_rescue.honest_notice", &ffi_report.honest_notice);
}

#[test]
fn ffi_lock_session_and_pin_wipe_clear_gamma5_view_state() -> Result<(), FfiClientError> {
    let handle = FfiEngineHandle::new(
        "Warung Gamma5".to_owned(),
        "aa".repeat(16),
        FfiProtectionLevel::Hardware,
        Arc::new(NoopObserver),
    )?;
    handle.provision_vault(b"123456".to_vec())?;
    handle.unlock_with_pin(b"123456".to_vec(), "bb".repeat(16))?;

    let ticket = from_stored_fulfillment_ticket(&StoredFulfillmentTicket {
        ticket_id: [0x11; 16],
        tenant_id: [0x33; 16],
        sale_id: Some([0x22; 16]),
        parked_cart_id: None,
        status: FulfillmentStatus::PendingPickup,
        qty_ordered_scaled: 10_000,
        over_collected: false,
        print_copy_counts: PrintCopyCounter::new(),
        release_owner_actor_id: None,
        release_approved_at_us: None,
        release_sig_ed25519: None,
        created_at_us: 1,
        updated_at_us: 1,
    });
    let report = from_engine_phone_rescue_report(&PhoneRescueReport {
        restored_catalog_items: 2,
        active_roster_seq: 1,
        offline_sales_ready_0ms: true,
        owner_vault_untouched: true,
        vault_recovery_bin_separate: true,
        parked_carts_recovered: false,
        has_unsynced_local_parked_carts_hint: false,
        honest_notice: PHONE_RESCUE_LOCAL_ONLY_NOTICE.to_owned(),
    });

    let snap = FfiGamma5SnapshotView {
        active_fulfillment_ticket: Some(ticket),
        last_picking_slips: Vec::new(),
        sandbox_status: Some(build_ffi_sandbox_status(true, 2, 1)),
        last_phone_rescue: Some(report),
    };
    handle.stage_gamma5_snapshot(snap.clone())?;
    let loaded = handle.gamma5_snapshot()?;
    assert!(loaded.active_fulfillment_ticket.is_some());
    assert!(loaded.sandbox_status.is_some());
    assert!(loaded.last_phone_rescue.is_some());

    handle.lock_session(FfiSessionLockReason::IdleTimeout)?;
    let after_lock = handle.gamma5_snapshot()?;
    assert!(after_lock.active_fulfillment_ticket.is_none());
    assert!(after_lock.last_picking_slips.is_empty());
    assert!(after_lock.sandbox_status.is_none());
    assert!(after_lock.last_phone_rescue.is_none());

    handle.unlock_with_pin(b"123456".to_vec(), "bb".repeat(16))?;
    handle.stage_gamma5_snapshot(snap)?;
    handle.lock_session(FfiSessionLockReason::PinWipe)?;
    assert_eq!(
        handle.current_state()?.vault_status,
        FfiVaultStatus::WipedLocked
    );
    let after_wipe = handle.gamma5_snapshot()?;
    assert!(after_wipe.active_fulfillment_ticket.is_none());
    assert!(after_wipe.sandbox_status.is_none());
    assert!(after_wipe.last_phone_rescue.is_none());
    Ok(())
}
