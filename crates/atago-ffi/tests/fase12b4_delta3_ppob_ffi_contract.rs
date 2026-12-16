//! UniFFI contract tests for Fase 12B-4δ3: Zero-HPP PPOB views, `FfiReceiptKind::PpobReceipt`,
//! integer-only formatting, and session-lock state clearing (`E-226`).

use std::sync::{Arc, Mutex};

use atago_client_engine::{
    evaluate_roster_freshness, AppViewState, CartViewState, ClientPpobBillerStatus,
    ClientPpobIntentSnapshot, EnabledCapabilities, OutboxSummaryView, ReceiptKind,
    ReceiptPaymentLegView, ReceiptPpobDetailsView, ReceiptViewState, VaultUiStatus,
};
use atago_core::ids::{ActorId, DeviceId, EventId};
use atago_core::ppob_common::PpobProductKind;
use atago_ffi::convert::{
    from_engine_app_view_state, from_engine_receipt_kind, from_engine_receipt_view,
};
use atago_ffi::ppob_types::{FfiPpobBillerStatus, FfiPpobProductKind};
use atago_ffi::types::{FfiEngineEvent, FfiProtectionLevel, FfiReceiptKind, FfiSessionLockReason};
use atago_ffi::{FfiEngineHandle, FfiEngineObserver};

struct CapturingObserver {
    events: Mutex<Vec<FfiEngineEvent>>,
}

impl CapturingObserver {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }
}

impl FfiEngineObserver for CapturingObserver {
    fn on_event(&self, event: FfiEngineEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}

#[test]
fn ffi_converts_ppob_receipt_and_active_intent_with_zero_hpp() -> Result<(), String> {
    assert_eq!(
        from_engine_receipt_kind(ReceiptKind::PpobReceipt),
        FfiReceiptKind::PpobReceipt
    );

    let intent = ClientPpobIntentSnapshot {
        intent_id: [0x11; 16],
        profile_id: [0x22; 16],
        location_id: [0x33; 16],
        biller_provider_code: "mock_ppob".to_owned(),
        external_ref: "atg_ppob_01".to_owned(),
        product_code: "PLN_TOKEN_50K".to_owned(),
        product_kind: PpobProductKind::Prepaid,
        customer_target_masked: "5123****8901".to_owned(),
        bill_amount_minor: 50_000,
        customer_admin_minor: 2_500,
        sell_price_minor: 52_500,
        inquiry_ref: None,
        biller_status: ClientPpobBillerStatus::Success,
        serial_or_token: Some("1234-5678-9012-3456-7890".to_owned()),
        expires_at_us: 1_700_000_900_000_000,
        settled_event_id: Some([0x99; 16]),
        needs_review: false,
        hold_reason: None,
        server_now_micros: 1_700_000_000_000_000,
    };

    let receipt = ReceiptViewState {
        receipt_id: EventId::from_bytes([0x51; 16]),
        kind: ReceiptKind::PpobReceipt,
        store_name: "Warung Berkah".to_owned(),
        occurred_at_micros: 1_700_000_000_000_000,
        cashier_actor_id: ActorId::from_bytes([0x44; 16]),
        approver_actor_id: None,
        reversal_of: None,
        receipt_seq: Some(12),
        order_label: None,
        lines: Vec::new(),
        discount_minor: 0,
        service_charge_minor: 0,
        tax_minor: 0,
        rounding_minor: 0,
        total_minor: 52_500,
        payment_legs: vec![ReceiptPaymentLegView {
            method_label: "TUNAI".to_owned(),
            amount_minor: 52_500,
        }],
        container_summary: Vec::new(),
        ppob_details: Some(ReceiptPpobDetailsView {
            product_code: "PLN_TOKEN_50K".to_owned(),
            product_name: "Token PLN 50K".to_owned(),
            product_kind: PpobProductKind::Prepaid,
            customer_target_masked: "5123****8901".to_owned(),
            bill_amount_minor: 50_000,
            customer_admin_minor: 2_500,
            biller_status: ClientPpobBillerStatus::Success,
            serial_or_token: Some("1234-5678-9012-3456-7890".to_owned()),
            biller_ref: Some("atg_ppob_01".to_owned()),
        }),
        note: None,
        cash_received_minor: Some(100_000),
        change_minor: Some(47_500),
        escpos_lines: vec!["STRUK TRANSAKSI PPOB".to_owned()],
        escpos_text: "STRUK TRANSAKSI PPOB".to_owned(),
    };

    let ffi_rcpt = from_engine_receipt_view(&receipt);
    assert_eq!(ffi_rcpt.kind, FfiReceiptKind::PpobReceipt);
    assert!(!ffi_rcpt.is_reversal);
    let details = ffi_rcpt
        .ppob_details
        .as_ref()
        .ok_or("missing ppob_details")?;
    assert_eq!(details.product_code, "PLN_TOKEN_50K");
    assert_eq!(details.product_kind, FfiPpobProductKind::Prepaid);
    assert_eq!(details.biller_status, FfiPpobBillerStatus::Success);
    assert_eq!(details.bill_amount_formatted, "Rp 50.000");
    assert_eq!(details.customer_admin_formatted, "Rp 2.500");
    assert_eq!(
        details.serial_or_token.as_deref(),
        Some("1234-5678-9012-3456-7890")
    );

    let app_state = AppViewState {
        session_epoch: 5,
        capabilities: EnabledCapabilities::default(),
        vault_status: VaultUiStatus::Unlocked,
        lock_reason: None,
        protection_level: None,
        protection_label: None,
        memlock_status: None,
        active_actor_id: Some(ActorId::from_bytes([0x44; 16])),
        store_name: "Warung Berkah".to_owned(),
        device_id: DeviceId::from_bytes([0x10; 16]),
        server_anchor: None,
        catalog: Vec::new(),
        cart: CartViewState::default(),
        parked_carts: Vec::new(),
        active_tender_saga: None,
        claimable_tender_sagas: Vec::new(),
        active_ppob_intent: Some(intent),
        selected_customer: None,
        last_receipt: Some(receipt),
        outbox: OutboxSummaryView::default(),
        operational_alerts: Vec::new(),
        last_sync_error: None,
        roster_status: evaluate_roster_freshness(None, 0),
    };

    let ffi_state = from_engine_app_view_state(&app_state);
    let ffi_intent = ffi_state
        .active_ppob_intent
        .as_ref()
        .ok_or("missing active_ppob_intent")?;
    assert_eq!(ffi_intent.product_code, "PLN_TOKEN_50K");
    assert_eq!(ffi_intent.sell_price_formatted, "Rp 52.500");
    assert_eq!(ffi_intent.biller_status, FfiPpobBillerStatus::Success);
    let debug_dump = format!("{ffi_state:?}").to_lowercase();
    for forbidden in ["biller_cost", "margin", "hpp", "owner_report"] {
        assert!(!debug_dump.contains(forbidden), "leaked {forbidden}");
    }
    Ok(())
}

#[test]
fn ffi_handle_clears_active_ppob_intent_on_session_lock() -> Result<(), String> {
    let observer = Arc::new(CapturingObserver::new());
    let handle = FfiEngineHandle::new(
        "Warung Berkah".to_owned(),
        "10101010101010101010101010101010".to_owned(),
        FfiProtectionLevel::Hardware,
        observer,
    )
    .map_err(|e| e.to_string())?;
    handle
        .provision_vault(b"123456".to_vec())
        .map_err(|e| e.to_string())?;
    handle
        .unlock_with_pin(
            b"123456".to_vec(),
            "44444444444444444444444444444444".to_owned(),
        )
        .map_err(|e| e.to_string())?;
    handle
        .lock_session(FfiSessionLockReason::ShiftChange)
        .map_err(|e| e.to_string())?;
    let locked = handle.current_state().map_err(|e| e.to_string())?;
    assert!(locked.active_ppob_intent.is_none());
    assert!(locked.last_receipt.is_none());
    Ok(())
}
