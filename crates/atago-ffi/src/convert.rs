//! Pure 1:1 conversions between `atago-client-engine` view types and `atago-ffi` UniFFI mirrors
//! (`SAD §6.2, §8.2; ADR-0169` 3I-gamma). Strictly Zero-HPP and zero floating-point arithmetic.

use atago_client_engine::{
    AppViewState, CartLineView, CartViewState, CatalogItemView, ClaimableTenderSagaView,
    OperationalAlertKind, OperationalAlertView, OutboxSummaryView, ParkedCartSummaryView,
    PaymentMethodKind, QtyInputRule, ReceiptContainerSummaryView, ReceiptKind, ReceiptLineView,
    ReceiptPaymentLegView, ReceiptViewState, RecoveryActionKind, SessionLockReason, StepUpReason,
    TenderCompensationKind, TenderLegStatus, TenderLegView, TenderSagaStatus, TenderSagaView,
    UomOptionView, VaultUiStatus,
};
use atago_core::vault_policy::ProtectionLevel;

use crate::formatting::{format_idr_minor, format_qty_scaled, format_signed_qty_scaled};
use crate::types::{
    FfiAppViewState, FfiCartLineView, FfiCartViewState, FfiCatalogItemView,
    FfiClaimableTenderSagaView, FfiOperationalAlertKind, FfiOperationalAlertView,
    FfiOutboxSummaryView, FfiParkedCartSummaryView, FfiPaymentMethodKind, FfiProtectionLevel,
    FfiQtyInputRule, FfiReceiptContainerSummaryView, FfiReceiptKind, FfiReceiptLineView,
    FfiReceiptPaymentLegView, FfiReceiptViewState, FfiRecoveryActionKind, FfiSessionLockReason,
    FfiStepUpReason, FfiTenderCompensationKind, FfiTenderLegStatus, FfiTenderLegView,
    FfiTenderSagaStatus, FfiTenderSagaView, FfiUomOptionView, FfiVaultStatus,
};

pub const fn from_engine_payment_method(method: PaymentMethodKind) -> FfiPaymentMethodKind {
    match method {
        PaymentMethodKind::Cash => FfiPaymentMethodKind::Cash,
        PaymentMethodKind::BankQris => FfiPaymentMethodKind::BankQris,
        PaymentMethodKind::BankTransfer => FfiPaymentMethodKind::BankTransfer,
        PaymentMethodKind::ArCredit => FfiPaymentMethodKind::ArCredit,
        PaymentMethodKind::CustomerAdvance => FfiPaymentMethodKind::CustomerAdvance,
        PaymentMethodKind::DigitalClearing => FfiPaymentMethodKind::DigitalClearing,
        PaymentMethodKind::EdcDebit => FfiPaymentMethodKind::EdcDebit,
        PaymentMethodKind::EdcCredit => FfiPaymentMethodKind::EdcCredit,
    }
}

pub const fn to_engine_payment_method(method: FfiPaymentMethodKind) -> PaymentMethodKind {
    match method {
        FfiPaymentMethodKind::Cash => PaymentMethodKind::Cash,
        FfiPaymentMethodKind::BankQris => PaymentMethodKind::BankQris,
        FfiPaymentMethodKind::BankTransfer => PaymentMethodKind::BankTransfer,
        FfiPaymentMethodKind::ArCredit => PaymentMethodKind::ArCredit,
        FfiPaymentMethodKind::CustomerAdvance => PaymentMethodKind::CustomerAdvance,
        FfiPaymentMethodKind::DigitalClearing => PaymentMethodKind::DigitalClearing,
        FfiPaymentMethodKind::EdcDebit => PaymentMethodKind::EdcDebit,
        FfiPaymentMethodKind::EdcCredit => PaymentMethodKind::EdcCredit,
    }
}

pub const fn from_engine_step_up_reason(reason: StepUpReason) -> FfiStepUpReason {
    match reason {
        StepUpReason::DiscountOverThreshold => FfiStepUpReason::DiscountOverThreshold,
        StepUpReason::OpenPriceBelowMin => FfiStepUpReason::OpenPriceBelowMin,
        StepUpReason::RoundingOverThreshold => FfiStepUpReason::RoundingOverThreshold,
        StepUpReason::CreditLimitExceeded => FfiStepUpReason::CreditLimitExceeded,
        StepUpReason::OverdueAccountOverride => FfiStepUpReason::OverdueAccountOverride,
        StepUpReason::NegativeStockOverride => FfiStepUpReason::NegativeStockOverride,
        StepUpReason::ContainerLoanOverThreshold => FfiStepUpReason::ContainerLoanOverThreshold,
        StepUpReason::StockAdjustmentOverThreshold => FfiStepUpReason::StockAdjustmentOverThreshold,
    }
}

pub const fn to_engine_step_up_reason(reason: FfiStepUpReason) -> StepUpReason {
    match reason {
        FfiStepUpReason::DiscountOverThreshold => StepUpReason::DiscountOverThreshold,
        FfiStepUpReason::OpenPriceBelowMin => StepUpReason::OpenPriceBelowMin,
        FfiStepUpReason::RoundingOverThreshold => StepUpReason::RoundingOverThreshold,
        FfiStepUpReason::CreditLimitExceeded => StepUpReason::CreditLimitExceeded,
        FfiStepUpReason::OverdueAccountOverride => StepUpReason::OverdueAccountOverride,
        FfiStepUpReason::NegativeStockOverride => StepUpReason::NegativeStockOverride,
        FfiStepUpReason::ContainerLoanOverThreshold => StepUpReason::ContainerLoanOverThreshold,
        FfiStepUpReason::StockAdjustmentOverThreshold => StepUpReason::StockAdjustmentOverThreshold,
    }
}

pub const fn from_engine_receipt_kind(kind: ReceiptKind) -> FfiReceiptKind {
    match kind {
        ReceiptKind::Sale => FfiReceiptKind::Sale,
        ReceiptKind::SaleReversal => FfiReceiptKind::SaleReversal,
        ReceiptKind::SalesReturn => FfiReceiptKind::SalesReturn,
        ReceiptKind::CustomerDeposit => FfiReceiptKind::CustomerDeposit,
        ReceiptKind::DebtSettlement => FfiReceiptKind::DebtSettlement,
        ReceiptKind::ContainerLoanReturn => FfiReceiptKind::ContainerLoanReturn,
        ReceiptKind::ContainerDepositRefund => FfiReceiptKind::ContainerDepositRefund,
        ReceiptKind::SupplierContainerExchange => FfiReceiptKind::SupplierContainerExchange,
        ReceiptKind::PpobReceipt => FfiReceiptKind::PpobReceipt,
    }
}

pub const fn from_engine_alert_kind(kind: OperationalAlertKind) -> FfiOperationalAlertKind {
    match kind {
        OperationalAlertKind::QueueRecoveryNeeded => FfiOperationalAlertKind::QueueRecoveryNeeded,
        OperationalAlertKind::OwnerReviewQuarantine => {
            FfiOperationalAlertKind::OwnerReviewQuarantine
        }
        OperationalAlertKind::PendingCausalReversal => {
            FfiOperationalAlertKind::PendingCausalReversal
        }
        OperationalAlertKind::StockOversellDetected => {
            FfiOperationalAlertKind::StockOversellDetected
        }
        OperationalAlertKind::TenderSagaTakeoverNeeded => {
            FfiOperationalAlertKind::TenderSagaTakeoverNeeded
        }
        OperationalAlertKind::PinBackoffActive => FfiOperationalAlertKind::PinBackoffActive,
        OperationalAlertKind::SyncOverdue => FfiOperationalAlertKind::SyncOverdue,
    }
}

pub const fn from_engine_sync_overdue_severity(
    severity: atago_client_engine::SyncOverdueSeverity,
) -> crate::types::FfiSyncOverdueSeverity {
    match severity {
        atago_client_engine::SyncOverdueSeverity::Warning => {
            crate::types::FfiSyncOverdueSeverity::Warning
        }
        atago_client_engine::SyncOverdueSeverity::Urgent => {
            crate::types::FfiSyncOverdueSeverity::Urgent
        }
        atago_client_engine::SyncOverdueSeverity::Overdue => {
            crate::types::FfiSyncOverdueSeverity::Overdue
        }
    }
}

pub const fn from_engine_sync_overdue_status(
    status: atago_client_engine::SyncOverdueStatus,
) -> crate::types::FfiSyncOverdueStatus {
    crate::types::FfiSyncOverdueStatus {
        severity: from_engine_sync_overdue_severity(status.severity),
        notify_owner_recommended: status.notify_owner_recommended,
        oldest_strict_lww_age_us: status.oldest_strict_lww_age_us,
        oldest_offline_pos_age_us: status.oldest_offline_pos_age_us,
    }
}

pub const fn from_engine_outbox_drain_status(
    status: atago_client_engine::OutboxDrainStatus,
) -> crate::types::FfiOutboxDrainStatus {
    crate::types::FfiOutboxDrainStatus {
        pending_count: status.pending_count as u64,
        sent_count: status.sent_count as u64,
        unrecoverable_needs_recovery_count: status.unrecoverable_needs_recovery_count as u64,
        is_outbox_drained: status.is_outbox_drained(),
    }
}

pub fn from_engine_purged_tender_warning(
    warning: &atago_client_engine::PurgedExternalTenderWarning,
) -> crate::types::FfiPurgedExternalTenderWarning {
    crate::types::FfiPurgedExternalTenderWarning {
        saga_id_hex: encode_hex_16(&warning.saga_id),
        actor_id_hex: encode_hex_16(&warning.owner_actor_id),
        status: from_engine_tender_saga_status(warning.status),
        net_payable_minor: warning.net_payable_minor,
        net_payable_formatted: format_idr_minor(warning.net_payable_minor),
        captured_external_leg_count: warning.captured_external_leg_count as u64,
        pending_external_leg_count: warning.pending_external_leg_count as u64,
    }
}

pub const fn from_engine_recovery_action(action: RecoveryActionKind) -> FfiRecoveryActionKind {
    match action {
        RecoveryActionKind::ResignOrAbandonRecovery => {
            FfiRecoveryActionKind::ResignOrAbandonRecovery
        }
        RecoveryActionKind::NotifyOwnerForReview => FfiRecoveryActionKind::NotifyOwnerForReview,
        RecoveryActionKind::SyncNow => FfiRecoveryActionKind::SyncNow,
        RecoveryActionKind::ScheduleStockCheck => FfiRecoveryActionKind::ScheduleStockCheck,
        RecoveryActionKind::TakeoverTenderSaga => FfiRecoveryActionKind::TakeoverTenderSaga,
        RecoveryActionKind::WaitForPinBackoff => FfiRecoveryActionKind::WaitForPinBackoff,
    }
}

pub fn from_engine_operational_alert(alert: &OperationalAlertView) -> FfiOperationalAlertView {
    FfiOperationalAlertView {
        kind: from_engine_alert_kind(alert.kind),
        title: alert.title.clone(),
        message: alert.message.clone(),
        action: from_engine_recovery_action(alert.action),
        action_label: alert.action_label.clone(),
        affected_count: usize_to_u64(alert.affected_count),
    }
}

pub fn from_engine_parked_cart_summary(cart: &ParkedCartSummaryView) -> FfiParkedCartSummaryView {
    FfiParkedCartSummaryView {
        cart_id_hex: encode_hex_16(&cart.cart_id),
        label: cart.label.clone(),
        total_lines: usize_to_u64(cart.total_lines),
        total_minor: cart.total_minor,
        total_formatted: format_idr_minor(cart.total_minor),
        updated_at_micros: cart.updated_at_micros,
    }
}

pub fn from_engine_receipt_view(receipt: &ReceiptViewState) -> FfiReceiptViewState {
    FfiReceiptViewState {
        event_id_hex: encode_hex_16(receipt.receipt_id.as_bytes()),
        kind: from_engine_receipt_kind(receipt.kind),
        store_name: receipt.store_name.clone(),
        cashier_actor_id_hex: encode_hex_16(receipt.cashier_actor_id.as_bytes()),
        approver_actor_id_hex: receipt
            .approver_actor_id
            .as_ref()
            .map(|id| encode_hex_16(id.as_bytes())),
        reversal_of_hex: receipt
            .reversal_of
            .as_ref()
            .map(|id| encode_hex_16(id.as_bytes())),
        receipt_seq: receipt.receipt_seq,
        order_label: receipt.order_label.clone(),
        occurred_at_display: receipt.occurred_at_micros.to_string(),
        lines: receipt.lines.iter().map(from_engine_receipt_line).collect(),
        discount_minor: receipt.discount_minor,
        discount_formatted: format_idr_minor(receipt.discount_minor),
        service_charge_minor: receipt.service_charge_minor,
        service_charge_formatted: format_idr_minor(receipt.service_charge_minor),
        tax_minor: receipt.tax_minor,
        tax_formatted: format_idr_minor(receipt.tax_minor),
        rounding_minor: receipt.rounding_minor,
        rounding_formatted: format_idr_minor(receipt.rounding_minor),
        total_minor: receipt.total_minor,
        total_formatted: format_idr_minor(receipt.total_minor),
        payment_legs: receipt
            .payment_legs
            .iter()
            .map(from_engine_receipt_leg)
            .collect(),
        container_summary: receipt
            .container_summary
            .iter()
            .map(from_engine_receipt_container)
            .collect(),
        ppob_details: crate::ppob_convert::opt_details(&receipt.ppob_details),
        note: receipt.note.clone(),
        cash_received_minor: receipt.cash_received_minor,
        cash_received_formatted: receipt.cash_received_minor.map(format_idr_minor),
        change_minor: receipt.change_minor,
        change_formatted: receipt.change_minor.map(format_idr_minor),
        is_reversal: receipt.kind == ReceiptKind::SaleReversal,
        escpos_lines: receipt.escpos_lines.clone(),
    }
}

pub fn from_engine_app_view_state(state: &AppViewState) -> FfiAppViewState {
    FfiAppViewState {
        session_epoch: state.session_epoch,
        capabilities: crate::preset_convert::from_engine_capabilities(state.capabilities),
        vault_status: from_engine_vault_status(state.vault_status),
        lock_reason: state.lock_reason.map(from_engine_lock_reason),
        protection_level: state.protection_level.map(from_engine_protection_level),
        protection_label: state.protection_label.clone(),
        active_actor_id_hex: state
            .active_actor_id
            .as_ref()
            .map(|id| encode_hex_16(id.as_bytes())),
        store_name: state.store_name.clone(),
        device_id_hex: encode_hex_16(state.device_id.as_bytes()),
        catalog: state.catalog.iter().map(from_engine_catalog_item).collect(),
        cart: from_engine_cart_view(&state.cart),
        parked_carts: state
            .parked_carts
            .iter()
            .map(from_engine_parked_cart_summary)
            .collect(),
        active_tender_saga: state
            .active_tender_saga
            .as_ref()
            .map(from_engine_tender_saga_view),
        claimable_tender_sagas: state
            .claimable_tender_sagas
            .iter()
            .map(from_engine_claimable_tender_saga)
            .collect(),
        active_ppob_intent: crate::ppob_convert::opt_intent(&state.active_ppob_intent),
        last_receipt: state.last_receipt.as_ref().map(from_engine_receipt_view),
        outbox: from_engine_outbox_summary(&state.outbox),
        operational_alerts: state
            .operational_alerts
            .iter()
            .map(from_engine_operational_alert)
            .collect(),
        last_sync_error: state.last_sync_error.clone(),
    }
}

const fn from_engine_vault_status(status: VaultUiStatus) -> FfiVaultStatus {
    match status {
        VaultUiStatus::NotProvisioned => FfiVaultStatus::NotProvisioned,
        VaultUiStatus::Locked => FfiVaultStatus::Locked,
        VaultUiStatus::Unlocked => FfiVaultStatus::Unlocked,
        VaultUiStatus::WipedLocked => FfiVaultStatus::WipedLocked,
        VaultUiStatus::RecoveryDrainOnly => FfiVaultStatus::RecoveryDrainOnly,
        VaultUiStatus::ReEnrollRequired => FfiVaultStatus::ReEnrollRequired,
    }
}

const fn from_engine_lock_reason(reason: SessionLockReason) -> FfiSessionLockReason {
    match reason {
        SessionLockReason::IdleTimeout => FfiSessionLockReason::IdleTimeout,
        SessionLockReason::ClockRollback => FfiSessionLockReason::ClockRollback,
        SessionLockReason::ShiftChange => FfiSessionLockReason::ShiftChange,
        SessionLockReason::PinWipe => FfiSessionLockReason::PinWipe,
        SessionLockReason::RecoveryWipe => FfiSessionLockReason::RecoveryWipe,
    }
}

const fn from_engine_protection_level(level: ProtectionLevel) -> FfiProtectionLevel {
    match level {
        ProtectionLevel::Hardware => FfiProtectionLevel::Hardware,
        ProtectionLevel::Software => FfiProtectionLevel::Software,
        // Fail-closed for `Unavailable` and any future `#[non_exhaustive]` variant.
        _ => FfiProtectionLevel::Unavailable,
    }
}

const fn from_engine_qty_rule(rule: QtyInputRule) -> FfiQtyInputRule {
    match rule {
        QtyInputRule::WholeUnitOnly => FfiQtyInputRule::WholeUnitOnly,
        QtyInputRule::FractionalScaled { min_step_scaled } => {
            FfiQtyInputRule::FractionalScaled { min_step_scaled }
        }
    }
}

fn from_engine_uom_option(opt: &UomOptionView) -> FfiUomOptionView {
    FfiUomOptionView {
        uom_code: opt.uom_code.clone(),
        barcode: opt.barcode.clone(),
        base_units_per_unit_scaled: opt.base_units_per_unit_scaled,
        qty_rule: from_engine_qty_rule(opt.qty_rule),
        unit_price_minor: opt.unit_price_minor,
        unit_price_formatted: format_idr_minor(opt.unit_price_minor),
        auto_unpack_from_parent: opt.auto_unpack_from_parent,
    }
}

fn from_engine_catalog_item(item: &CatalogItemView) -> FfiCatalogItemView {
    FfiCatalogItemView {
        item_id_hex: encode_hex_16(item.item_id.as_bytes()),
        base_uom_code: item.base_uom_code.clone(),
        sku: item.sku.clone(),
        item_name: item.item_name.clone(),
        selling_price_minor: item.selling_price_minor,
        selling_price_formatted: format_idr_minor(item.selling_price_minor),
        stock_qty_scaled: item.stock_qty_scaled,
        stock_qty_formatted: format_signed_qty_scaled(item.stock_qty_scaled),
        available_stock_scaled: item.available_stock_scaled,
        available_stock_formatted: format_signed_qty_scaled(item.available_stock_scaled),
        oversell_flag: item.oversell_flag,
        is_active: item.is_active,
        uom_options: item
            .uom_options
            .iter()
            .map(from_engine_uom_option)
            .collect(),
    }
}

fn from_engine_cart_line(line: &CartLineView) -> FfiCartLineView {
    FfiCartLineView {
        item_id_hex: encode_hex_16(line.item_id.as_bytes()),
        sku: line.sku.clone(),
        uom_code: line.uom_code.clone(),
        item_name: line.item_name.clone(),
        qty_scaled: line.qty_scaled,
        qty_formatted: format_qty_scaled(line.qty_scaled),
        unit_price_minor: line.unit_price_minor,
        unit_price_formatted: format_idr_minor(line.unit_price_minor),
        subtotal_minor: line.subtotal_minor,
        subtotal_formatted: format_idr_minor(line.subtotal_minor),
    }
}

fn from_engine_cart_view(cart: &CartViewState) -> FfiCartViewState {
    FfiCartViewState {
        lines: cart.lines.iter().map(from_engine_cart_line).collect(),
        total_minor: cart.total_minor,
        total_formatted: format_idr_minor(cart.total_minor),
        total_lines: usize_to_u64(cart.total_lines),
    }
}

fn from_engine_receipt_line(line: &ReceiptLineView) -> FfiReceiptLineView {
    FfiReceiptLineView {
        item_name: line.item_name.clone(),
        qty_formatted: format_qty_scaled(line.qty_scaled),
        unit_price_formatted: format_idr_minor(line.unit_price_minor),
        subtotal_formatted: format_idr_minor(line.subtotal_minor),
    }
}

fn from_engine_receipt_leg(leg: &ReceiptPaymentLegView) -> FfiReceiptPaymentLegView {
    FfiReceiptPaymentLegView {
        method_label: leg.method_label.clone(),
        amount_minor: leg.amount_minor,
        amount_formatted: format_idr_minor(leg.amount_minor),
    }
}

fn from_engine_receipt_container(
    row: &ReceiptContainerSummaryView,
) -> FfiReceiptContainerSummaryView {
    FfiReceiptContainerSummaryView {
        container_item_id_hex: encode_hex_16(row.container_item_id.as_bytes()),
        item_name: row.item_name.clone(),
        sold_full_qty_scaled: row.sold_full_qty_scaled,
        sold_full_qty_formatted: format_qty_scaled(row.sold_full_qty_scaled),
        empty_returned_qty_scaled: row.empty_returned_qty_scaled,
        empty_returned_qty_formatted: format_qty_scaled(row.empty_returned_qty_scaled),
        bought_or_deposit_qty_scaled: row.bought_or_deposit_qty_scaled,
        bought_or_deposit_qty_formatted: format_qty_scaled(row.bought_or_deposit_qty_scaled),
        loan_qty_scaled: row.loan_qty_scaled,
        loan_qty_formatted: format_qty_scaled(row.loan_qty_scaled),
    }
}

fn from_engine_outbox_summary(outbox: &OutboxSummaryView) -> FfiOutboxSummaryView {
    FfiOutboxSummaryView {
        pending_count: usize_to_u64(outbox.pending_count),
        sent_count: usize_to_u64(outbox.sent_count),
        acked_count: usize_to_u64(outbox.acked_count),
        rejected_count: usize_to_u64(outbox.rejected_count),
        superseded_count: usize_to_u64(outbox.superseded_count),
        needs_recovery_count: usize_to_u64(outbox.needs_recovery_count),
        chain_blocked: outbox.chain_blocked,
    }
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

pub const fn from_engine_tender_saga_status(status: TenderSagaStatus) -> FfiTenderSagaStatus {
    match status {
        TenderSagaStatus::DraftCart => FfiTenderSagaStatus::DraftCart,
        TenderSagaStatus::CollectingTenders => FfiTenderSagaStatus::CollectingTenders,
        TenderSagaStatus::ReadyToSeal => FfiTenderSagaStatus::ReadyToSeal,
        TenderSagaStatus::Sealed => FfiTenderSagaStatus::Sealed,
        TenderSagaStatus::CompensatingRequired => FfiTenderSagaStatus::CompensatingRequired,
        TenderSagaStatus::AbortedCompensated => FfiTenderSagaStatus::AbortedCompensated,
    }
}

pub const fn from_engine_tender_leg_status(status: TenderLegStatus) -> FfiTenderLegStatus {
    match status {
        TenderLegStatus::PendingGatewayCreate => FfiTenderLegStatus::PendingGatewayCreate,
        TenderLegStatus::PendingGatewayPayment => FfiTenderLegStatus::PendingGatewayPayment,
        TenderLegStatus::EcrInquiryRequired => FfiTenderLegStatus::EcrInquiryRequired,
        TenderLegStatus::Captured => FfiTenderLegStatus::Captured,
        TenderLegStatus::Cancelled => FfiTenderLegStatus::Cancelled,
        TenderLegStatus::Compensated => FfiTenderLegStatus::Compensated,
    }
}

pub const fn from_engine_compensation_kind(
    kind: TenderCompensationKind,
) -> FfiTenderCompensationKind {
    match kind {
        TenderCompensationKind::EdcVoid => FfiTenderCompensationKind::EdcVoid,
        TenderCompensationKind::CustomerDepositConversion => {
            FfiTenderCompensationKind::CustomerDepositConversion
        }
        TenderCompensationKind::ManualRefund => FfiTenderCompensationKind::ManualRefund,
    }
}

pub fn from_engine_tender_leg_view(leg: &TenderLegView) -> FfiTenderLegView {
    FfiTenderLegView {
        leg_id_hex: encode_hex_16(&leg.leg_id),
        method: from_engine_payment_method(leg.method),
        amount_minor: leg.amount_minor,
        amount_formatted: format_idr_minor(leg.amount_minor),
        external_ref: leg.external_ref.clone(),
        status: from_engine_tender_leg_status(leg.status),
        payment_instruction: leg.payment_instruction.clone(),
        expires_at_us: leg.expires_at_us,
        va_invoice_authorized: leg.va_invoice_authorized,
        compensation_kind: leg.compensation_kind.map(from_engine_compensation_kind),
        compensation_reference: leg.compensation_reference.clone(),
    }
}

pub fn from_engine_tender_saga_view(saga: &TenderSagaView) -> FfiTenderSagaView {
    FfiTenderSagaView {
        saga_id_hex: encode_hex_16(&saga.saga_id),
        owner_actor_id_hex: encode_hex_16(saga.owner_actor_id.as_bytes()),
        status: from_engine_tender_saga_status(saga.status),
        bill_snapshot_digest_hex: encode_hex_bytes(&saga.bill_snapshot_digest),
        net_payable_minor: saga.net_payable_minor,
        net_payable_formatted: format_idr_minor(saga.net_payable_minor),
        captured_total_minor: saga.captured_total_minor,
        captured_total_formatted: format_idr_minor(saga.captured_total_minor),
        remaining_payable_minor: saga.remaining_payable_minor,
        remaining_payable_formatted: format_idr_minor(saga.remaining_payable_minor),
        captured_external_legs_count: usize_to_u64(saga.captured_external_legs_count),
        pending_external_legs_count: usize_to_u64(saga.pending_external_legs_count),
        price_frozen: saga.price_frozen,
        legs: saga.legs.iter().map(from_engine_tender_leg_view).collect(),
        sealed_sale_event_id_hex: saga
            .sealed_sale_event_id
            .as_ref()
            .map(|id| encode_hex_16(id.as_bytes())),
        takeover_event_id_hex: saga
            .takeover_event_id
            .as_ref()
            .map(|id| encode_hex_16(id.as_bytes())),
    }
}

pub fn from_engine_claimable_tender_saga(
    saga: &ClaimableTenderSagaView,
) -> FfiClaimableTenderSagaView {
    FfiClaimableTenderSagaView {
        saga_id_hex: encode_hex_16(&saga.saga_id),
        from_actor_id_hex: encode_hex_16(saga.from_actor_id.as_bytes()),
        status: from_engine_tender_saga_status(saga.status),
        net_payable_minor: saga.net_payable_minor,
        net_payable_formatted: format_idr_minor(saga.net_payable_minor),
        captured_total_minor: saga.captured_total_minor,
        captured_total_formatted: format_idr_minor(saga.captured_total_minor),
        captured_external_legs_count: usize_to_u64(saga.captured_external_legs_count),
        pending_external_legs_count: usize_to_u64(saga.pending_external_legs_count),
        updated_at_micros: saga.updated_at_micros,
    }
}

fn encode_hex_16(bytes: &[u8; 16]) -> String {
    encode_hex_bytes(bytes)
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if let Some(hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(*hi));
        }
        if let Some(lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(char::from(*lo));
        }
    }
    out
}
