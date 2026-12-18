//! TDD Red/Green contract tests for Fase 12B-3I-gamma (`atago-ffi` UniFFI mirror sync, Zero-HPP).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use std::sync::{Arc, Mutex};

use atago_client_engine::{
    build_operational_alerts, evaluate_roster_freshness, AppViewState, CartLineView, CartViewState,
    CatalogItemView, EnabledCapabilities, OperationalAlertCounts, OperationalAlertKind,
    OutboxSummaryView, ParkedCartSummaryView, PaymentMethodKind, ReceiptContainerSummaryView,
    ReceiptKind, ReceiptLineView, ReceiptPaymentLegView, ReceiptViewState, RecoveryActionKind,
    StepUpReason, VaultUiStatus,
};
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::vault_policy::ProtectionLevel;
use atago_ffi::convert::{
    from_engine_app_view_state, from_engine_payment_method, from_engine_receipt_kind,
    from_engine_receipt_view, from_engine_step_up_reason, to_engine_payment_method,
    to_engine_step_up_reason,
};
use atago_ffi::types::{
    FfiEngineEvent, FfiOperationalAlertKind, FfiPaymentMethodKind, FfiProtectionLevel,
    FfiReceiptKind, FfiRecoveryActionKind, FfiSessionLockReason, FfiStepUpReason,
};
use atago_ffi::{FfiClientError, FfiEngineHandle, FfiEngineObserver};

#[derive(Default)]
struct RecordingObserver {
    events: Mutex<Vec<FfiEngineEvent>>,
}

impl FfiEngineObserver for RecordingObserver {
    fn on_event(&self, event: FfiEngineEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}

fn sample_receipt(kind: ReceiptKind) -> ReceiptViewState {
    ReceiptViewState {
        receipt_id: EventId::from_bytes([0x11; 16]),
        kind,
        store_name: "Warung Sembako Maju".to_owned(),
        occurred_at_micros: 1_700_000_000_000_000,
        cashier_actor_id: ActorId::from_bytes([0xA1; 16]),
        approver_actor_id: Some(ActorId::from_bytes([0xC3; 16])),
        reversal_of: (kind == ReceiptKind::SaleReversal).then(|| EventId::from_bytes([0x09; 16])),
        receipt_seq: Some(42),
        order_label: Some("Meja 4".to_owned()),
        lines: vec![ReceiptLineView {
            item_id: ItemId::from_bytes([0x81; 16]),
            sku: Some("LPG-3KG".to_owned()),
            item_name: "Gas LPG 3kg".to_owned(),
            qty_scaled: 2 * QTY_SCALE,
            unit_price_minor: 25_000,
            subtotal_minor: 50_000,
        }],
        discount_minor: 5_000,
        service_charge_minor: 0,
        tax_minor: 4_500,
        rounding_minor: 500,
        total_minor: 50_000,
        payment_legs: vec![
            ReceiptPaymentLegView {
                method_label: "Tunai".to_owned(),
                amount_minor: 30_000,
            },
            ReceiptPaymentLegView {
                method_label: "Uang Muka".to_owned(),
                amount_minor: 20_000,
            },
        ],
        ppob_details: None,
        container_summary: vec![ReceiptContainerSummaryView {
            container_item_id: ItemId::from_bytes([0x82; 16]),
            item_name: "Tabung 3kg".to_owned(),
            sold_full_qty_scaled: 2 * QTY_SCALE,
            empty_returned_qty_scaled: QTY_SCALE,
            bought_or_deposit_qty_scaled: QTY_SCALE,
            loan_qty_scaled: 0,
        }],
        note: Some("Tukar 1 kosong".to_owned()),
        cash_received_minor: Some(50_000),
        change_minor: Some(20_000),
        escpos_lines: vec!["STRUK PENJUALAN".to_owned(), "TOTAL Rp50.000".to_owned()],
        escpos_text: "STRUK PENJUALAN\nTOTAL Rp50.000".to_owned(),
    }
}

#[test]
fn ffi_enums_roundtrip_all_payment_methods_step_up_reasons_and_eight_receipt_kinds() {
    let methods = [
        (PaymentMethodKind::Cash, FfiPaymentMethodKind::Cash),
        (PaymentMethodKind::BankQris, FfiPaymentMethodKind::BankQris),
        (
            PaymentMethodKind::BankTransfer,
            FfiPaymentMethodKind::BankTransfer,
        ),
        (PaymentMethodKind::ArCredit, FfiPaymentMethodKind::ArCredit),
        (
            PaymentMethodKind::CustomerAdvance,
            FfiPaymentMethodKind::CustomerAdvance,
        ),
    ];
    for (eng, ffi) in methods {
        assert_eq!(from_engine_payment_method(eng), ffi);
        assert_eq!(to_engine_payment_method(ffi), eng);
    }

    let reasons = [
        (
            StepUpReason::DiscountOverThreshold,
            FfiStepUpReason::DiscountOverThreshold,
        ),
        (
            StepUpReason::OpenPriceBelowMin,
            FfiStepUpReason::OpenPriceBelowMin,
        ),
        (
            StepUpReason::RoundingOverThreshold,
            FfiStepUpReason::RoundingOverThreshold,
        ),
        (
            StepUpReason::CreditLimitExceeded,
            FfiStepUpReason::CreditLimitExceeded,
        ),
        (
            StepUpReason::OverdueAccountOverride,
            FfiStepUpReason::OverdueAccountOverride,
        ),
        (
            StepUpReason::NegativeStockOverride,
            FfiStepUpReason::NegativeStockOverride,
        ),
        (
            StepUpReason::ContainerLoanOverThreshold,
            FfiStepUpReason::ContainerLoanOverThreshold,
        ),
        (
            StepUpReason::StockAdjustmentOverThreshold,
            FfiStepUpReason::StockAdjustmentOverThreshold,
        ),
    ];
    for (eng, ffi) in reasons {
        assert_eq!(from_engine_step_up_reason(eng), ffi);
        assert_eq!(to_engine_step_up_reason(ffi), eng);
    }

    let kinds = [
        (ReceiptKind::Sale, FfiReceiptKind::Sale, false),
        (
            ReceiptKind::SaleReversal,
            FfiReceiptKind::SaleReversal,
            true,
        ),
        (ReceiptKind::SalesReturn, FfiReceiptKind::SalesReturn, false),
        (
            ReceiptKind::CustomerDeposit,
            FfiReceiptKind::CustomerDeposit,
            false,
        ),
        (
            ReceiptKind::DebtSettlement,
            FfiReceiptKind::DebtSettlement,
            false,
        ),
        (
            ReceiptKind::ContainerLoanReturn,
            FfiReceiptKind::ContainerLoanReturn,
            false,
        ),
        (
            ReceiptKind::ContainerDepositRefund,
            FfiReceiptKind::ContainerDepositRefund,
            false,
        ),
        (
            ReceiptKind::SupplierContainerExchange,
            FfiReceiptKind::SupplierContainerExchange,
            false,
        ),
    ];
    for (eng_kind, ffi_kind, expected_reversal) in kinds {
        assert_eq!(from_engine_receipt_kind(eng_kind), ffi_kind);
        let mapped = from_engine_receipt_view(&sample_receipt(eng_kind));
        assert_eq!(mapped.kind, ffi_kind);
        assert_eq!(mapped.is_reversal, expected_reversal);
    }
}

#[test]
fn ffi_app_view_state_conversion_carries_parked_carts_alerts_receipt_and_zero_hpp() {
    let alerts = build_operational_alerts(OperationalAlertCounts {
        recovery_needed_count: 1,
        quarantine_count: 2,
        pending_causal_count: 3,
        oversell_item_count: 4,
    });
    assert_eq!(alerts.len(), 4);
    assert_eq!(
        alerts.first().map(|a| a.kind),
        Some(OperationalAlertKind::QueueRecoveryNeeded)
    );
    assert_eq!(
        alerts.first().map(|a| a.action),
        Some(RecoveryActionKind::ResignOrAbandonRecovery)
    );

    let engine_state = AppViewState {
        session_epoch: 7,
        capabilities: EnabledCapabilities {
            uom_packaging: true,
            fractional_scale_qty: true,
            wholesale_price_tiers: true,
            split_and_credit_payments: true,
            returnable_containers: true,
            ..EnabledCapabilities::default()
        },
        vault_status: VaultUiStatus::Unlocked,
        lock_reason: None,
        protection_level: Some(ProtectionLevel::Hardware),
        protection_label: Some("StrongBox/TEE".to_owned()),
        memlock_status: None,
        active_actor_id: Some(ActorId::from_bytes([0xA1; 16])),
        store_name: "Warung Sembako Maju".to_owned(),
        device_id: DeviceId::from_bytes([0x10; 16]),
        server_anchor: None,
        catalog: vec![CatalogItemView {
            item_id: ItemId::from_bytes([0x81; 16]),
            base_uom_code: "PCS".to_owned(),
            sku: Some("LPG-3KG".to_owned()),
            item_name: Some("Gas LPG 3kg".to_owned()),
            selling_price_minor: 25_000,
            stock_qty_scaled: -i64::try_from(QTY_SCALE).unwrap_or(0),
            available_stock_scaled: -i64::try_from(QTY_SCALE).unwrap_or(0),
            oversell_flag: true,
            is_active: true,
            uom_options: Vec::new(),
        }],
        cart: CartViewState {
            lines: vec![CartLineView {
                item_id: ItemId::from_bytes([0x81; 16]),
                sku: Some("LPG-3KG".to_owned()),
                uom_code: "PCS".to_owned(),
                item_name: "Gas LPG 3kg".to_owned(),
                qty_scaled: QTY_SCALE,
                unit_price_minor: 25_000,
                subtotal_minor: 25_000,
            }],
            total_minor: 25_000,
            total_lines: 1,
        },
        parked_carts: vec![ParkedCartSummaryView {
            cart_id: [0x55; 16],
            label: "Antrean 2".to_owned(),
            total_lines: 2,
            total_minor: 75_000,
            updated_at_micros: 1_700_000_000_000_000,
        }],
        active_tender_saga: None,
        claimable_tender_sagas: Vec::new(),
        active_ppob_intent: None,
        selected_customer: None,
        last_receipt: Some(sample_receipt(ReceiptKind::Sale)),
        outbox: OutboxSummaryView {
            pending_count: 1,
            sent_count: 0,
            acked_count: 5,
            rejected_count: 0,
            superseded_count: 0,
            needs_recovery_count: 1,
            chain_blocked: true,
            recoverable_events: Vec::new(),
        },
        operational_alerts: alerts,
        last_sync_error: None,
        roster_status: evaluate_roster_freshness(None, 0),
    };

    let ffi = from_engine_app_view_state(&engine_state);
    assert_eq!(ffi.session_epoch, 7);
    assert!(ffi.capabilities.returnable_containers);
    assert_eq!(ffi.parked_carts.len(), 1);
    assert_eq!(
        ffi.parked_carts.first().map(|c| c.label.as_str()),
        Some("Antrean 2")
    );
    assert_eq!(
        ffi.parked_carts.first().map(|c| c.total_formatted.as_str()),
        Some("Rp 75.000")
    );
    assert_eq!(ffi.operational_alerts.len(), 4);
    assert!(ffi.operational_alerts.iter().any(|a| {
        a.kind == FfiOperationalAlertKind::QueueRecoveryNeeded
            && a.action == FfiRecoveryActionKind::ResignOrAbandonRecovery
            && a.affected_count == 1
    }));
    assert!(ffi.operational_alerts.iter().any(|a| {
        a.kind == FfiOperationalAlertKind::OwnerReviewQuarantine
            && a.action == FfiRecoveryActionKind::NotifyOwnerForReview
            && a.affected_count == 2
    }));
    assert!(ffi.operational_alerts.iter().any(|a| {
        a.kind == FfiOperationalAlertKind::PendingCausalReversal
            && a.action == FfiRecoveryActionKind::SyncNow
            && a.affected_count == 3
    }));
    assert!(ffi.operational_alerts.iter().any(|a| {
        a.kind == FfiOperationalAlertKind::StockOversellDetected
            && a.action == FfiRecoveryActionKind::ScheduleStockCheck
            && a.affected_count == 4
    }));

    let receipt = ffi.last_receipt.as_ref();
    assert_eq!(receipt.map(|r| r.kind), Some(FfiReceiptKind::Sale));
    assert_eq!(receipt.and_then(|r| r.receipt_seq), Some(42));
    assert_eq!(
        receipt.and_then(|r| r.order_label.as_deref()),
        Some("Meja 4")
    );
    assert_eq!(receipt.map(|r| r.payment_legs.len()), Some(2));
    assert_eq!(receipt.map(|r| r.container_summary.len()), Some(1));

    // Zero-HPP & zero raw technical jargon check across entire FfiAppViewState debug output.
    let dump = format!("{ffi:?}");
    for forbidden in ["HPP", "hpp", "modal", "margin", "cost_price", "COGS"] {
        assert!(!dump.contains(forbidden), "FFI state leaked {forbidden}");
    }
    for alert in &ffi.operational_alerts {
        for raw in [
            "QUARANTINE",
            "NEEDS_RECOVERY",
            "PENDING_CAUSAL",
            "oversell_flag",
        ] {
            assert!(!alert.title.contains(raw));
            assert!(!alert.message.contains(raw));
            assert!(!alert.action_label.contains(raw));
        }
    }
}

#[test]
fn ffi_handle_lock_session_clears_sensitive_view_slices() -> Result<(), FfiClientError> {
    let observer = Arc::new(RecordingObserver::default());
    let handle = FfiEngineHandle::new(
        "Warung Android".to_owned(),
        "0123456789abcdef0123456789abcdef".to_owned(),
        FfiProtectionLevel::Hardware,
        observer,
    )?;
    handle.provision_vault(b"123456".to_vec())?;
    handle.unlock_with_pin(
        b"123456".to_vec(),
        "fedcba9876543210fedcba9876543210".to_owned(),
    )?;
    handle.lock_session(FfiSessionLockReason::IdleTimeout)?;
    let locked = handle.current_state()?;
    assert!(locked.cart.lines.is_empty());
    assert!(locked.parked_carts.is_empty());
    assert!(locked.operational_alerts.is_empty());
    assert!(locked.last_receipt.is_none());
    Ok(())
}
