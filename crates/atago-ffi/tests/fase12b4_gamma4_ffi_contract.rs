//! UniFFI contract tests for Fase 12B-4γ4 (`TenderSaga`, digital clearing & EDC payment methods,
//! takeover alert, Zero-HPP isolation, and locked-state clearing per `E-226`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

use atago_client_engine::{
    evaluate_roster_freshness, AppViewState, CartViewState, ClaimableTenderSagaView,
    EnabledCapabilities, OperationalAlertKind, OperationalAlertView, OutboxSummaryView,
    PaymentMethodKind, RecoveryActionKind, TenderCompensationKind, TenderLegStatus, TenderLegView,
    TenderSagaStatus, TenderSagaView, VaultUiStatus,
};
use atago_core::ids::{ActorId, DeviceId, EventId};
use atago_ffi::convert::{
    from_engine_alert_kind, from_engine_app_view_state, from_engine_payment_method,
    from_engine_recovery_action, to_engine_payment_method,
};
use atago_ffi::types::{
    FfiOperationalAlertKind, FfiPaymentMethodKind, FfiRecoveryActionKind,
    FfiTenderCompensationKind, FfiTenderLegStatus, FfiTenderSagaStatus,
};

#[test]
fn payment_method_and_takeover_alert_roundtrip_12b4_gamma4() {
    let methods = [
        (
            PaymentMethodKind::DigitalClearing,
            FfiPaymentMethodKind::DigitalClearing,
        ),
        (PaymentMethodKind::EdcDebit, FfiPaymentMethodKind::EdcDebit),
        (
            PaymentMethodKind::EdcCredit,
            FfiPaymentMethodKind::EdcCredit,
        ),
    ];
    for (eng, ffi) in methods {
        assert_eq!(from_engine_payment_method(eng), ffi);
        assert_eq!(to_engine_payment_method(ffi), eng);
    }
    assert_eq!(
        from_engine_alert_kind(OperationalAlertKind::TenderSagaTakeoverNeeded),
        FfiOperationalAlertKind::TenderSagaTakeoverNeeded
    );
    assert_eq!(
        from_engine_recovery_action(RecoveryActionKind::TakeoverTenderSaga),
        FfiRecoveryActionKind::TakeoverTenderSaga
    );
}

#[test]
fn ffi_app_view_state_carries_tender_saga_claimable_list_and_enforces_zero_hpp(
) -> Result<(), Box<dyn std::error::Error>> {
    let active_saga = TenderSagaView {
        saga_id: [0x11; 16],
        owner_actor_id: ActorId::from_bytes([0x22; 16]),
        status: TenderSagaStatus::CollectingTenders,
        bill_snapshot_digest: [0x33; 32],
        net_payable_minor: 120_000,
        captured_total_minor: 70_000,
        remaining_payable_minor: 50_000,
        captured_external_legs_count: 1,
        pending_external_legs_count: 1,
        price_frozen: true,
        legs: vec![
            TenderLegView {
                leg_id: [0x44; 16],
                method: PaymentMethodKind::EdcDebit,
                amount_minor: 70_000,
                external_ref: "EDC:GPN:123456789012:AB1234".to_owned(),
                status: TenderLegStatus::Captured,
                payment_instruction: None,
                expires_at_us: None,
                va_invoice_authorized: false,
                compensation_kind: Some(TenderCompensationKind::EdcVoid),
                compensation_reference: Some("VOID-001".to_owned()),
            },
            TenderLegView {
                leg_id: [0x55; 16],
                method: PaymentMethodKind::DigitalClearing,
                amount_minor: 50_000,
                external_ref: "atg_00112233445566778899aabbccddeeff".to_owned(),
                status: TenderLegStatus::PendingGatewayPayment,
                payment_instruction: Some("000201010212MOCKQRIS".to_owned()),
                expires_at_us: Some(1_800_000_900_000_000),
                va_invoice_authorized: false,
                compensation_kind: None,
                compensation_reference: None,
            },
        ],
        sealed_sale_event_id: None,
        takeover_event_id: Some(EventId::from_bytes([0x66; 16])),
    };

    let claimable = ClaimableTenderSagaView {
        saga_id: [0x77; 16],
        from_actor_id: ActorId::from_bytes([0x88; 16]),
        status: TenderSagaStatus::CollectingTenders,
        net_payable_minor: 95_000,
        captured_total_minor: 45_000,
        captured_external_legs_count: 1,
        pending_external_legs_count: 0,
        updated_at_micros: 1_800_000_000_000_000,
    };

    let state = AppViewState {
        session_epoch: 12,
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
        protection_level: None,
        protection_label: None,
        memlock_status: None,
        active_actor_id: Some(ActorId::from_bytes([0x22; 16])),
        store_name: "Warung Digital".to_owned(),
        device_id: DeviceId::from_bytes([0x10; 16]),
        server_anchor: None,
        catalog: Vec::new(),
        cart: CartViewState::default(),
        parked_carts: Vec::new(),
        active_tender_saga: Some(active_saga),
        claimable_tender_sagas: vec![claimable],
        active_ppob_intent: None,
        selected_customer: None,
        last_receipt: None,
        outbox: OutboxSummaryView::default(),
        operational_alerts: vec![OperationalAlertView {
            kind: OperationalAlertKind::TenderSagaTakeoverNeeded,
            title: "Transaksi shift sebelumnya perlu dilanjutkan".to_owned(),
            message: "Ada 1 transaksi dengan pembayaran non-tunai yang belum selesai.".to_owned(),
            action: RecoveryActionKind::TakeoverTenderSaga,
            action_label: "Ambil Alih dengan Persetujuan Supervisor".to_owned(),
            affected_count: 1,
        }],
        last_sync_error: None,
        roster_status: evaluate_roster_freshness(None, 0),
    };

    let ffi = from_engine_app_view_state(&state);
    let ffi_saga = ffi
        .active_tender_saga
        .as_ref()
        .ok_or("active_tender_saga must be present")?;
    assert_eq!(ffi_saga.status, FfiTenderSagaStatus::CollectingTenders);
    assert_eq!(ffi_saga.net_payable_formatted, "Rp 120.000");
    assert_eq!(ffi_saga.captured_total_formatted, "Rp 70.000");
    assert_eq!(ffi_saga.remaining_payable_formatted, "Rp 50.000");
    assert_eq!(ffi_saga.bill_snapshot_digest_hex.len(), 64);
    assert!(ffi_saga.price_frozen);
    assert_eq!(ffi_saga.legs.len(), 2);
    assert_eq!(
        ffi_saga.legs.first().map(|l| l.status),
        Some(FfiTenderLegStatus::Captured)
    );
    assert_eq!(
        ffi_saga.legs.first().and_then(|l| l.compensation_kind),
        Some(FfiTenderCompensationKind::EdcVoid)
    );
    assert_eq!(ffi.claimable_tender_sagas.len(), 1);
    assert_eq!(
        ffi.claimable_tender_sagas
            .first()
            .map(|c| c.captured_total_formatted.as_str()),
        Some("Rp 45.000")
    );

    // Zero-HPP isolation check across entire FfiAppViewState debug output.
    let dump = format!("{ffi:?}");
    for forbidden in ["HPP", "hpp", "modal", "margin", "cost_price", "COGS"] {
        assert!(!dump.contains(forbidden), "FFI view leaked {forbidden}");
    }
    Ok(())
}
