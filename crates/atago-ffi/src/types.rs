use zeroize::Zeroizing;

use crate::ppob_types::{FfiPpobIntentView, FfiReceiptPpobDetailsView};

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiVaultStatus {
    NotProvisioned,
    Locked,
    Unlocked,
    WipedLocked,
    RecoveryDrainOnly,
    ReEnrollRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSessionLockReason {
    IdleTimeout,
    ClockRollback,
    ShiftChange,
    PinWipe,
    RecoveryWipe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiProtectionLevel {
    Hardware,
    Software,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiQtyInputRule {
    WholeUnitOnly,
    FractionalScaled { min_step_scaled: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPaymentMethodKind {
    Cash,
    BankQris,
    BankTransfer,
    ArCredit,
    CustomerAdvance,
    DigitalClearing,
    EdcDebit,
    EdcCredit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiStepUpReason {
    DiscountOverThreshold,
    OpenPriceBelowMin,
    RoundingOverThreshold,
    CreditLimitExceeded,
    OverdueAccountOverride,
    NegativeStockOverride,
    ContainerLoanOverThreshold,
    StockAdjustmentOverThreshold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiReceiptKind {
    Sale,
    SaleReversal,
    SalesReturn,
    CustomerDeposit,
    DebtSettlement,
    ContainerLoanReturn,
    ContainerDepositRefund,
    SupplierContainerExchange,
    PpobReceipt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiOperationalAlertKind {
    QueueRecoveryNeeded,
    OwnerReviewQuarantine,
    PendingCausalReversal,
    StockOversellDetected,
    TenderSagaTakeoverNeeded,
    PinBackoffActive,
    SyncOverdue,
}

/// Non-blocking overdue sync severity tiers (Zero-HPP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSyncOverdueSeverity {
    Warning,
    Urgent,
    Overdue,
}

/// Evaluated non-blocking overdue sync status (integer-only, Zero-HPP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncOverdueStatus {
    pub severity: FfiSyncOverdueSeverity,
    pub notify_owner_recommended: bool,
    pub oldest_strict_lww_age_us: Option<u64>,
    pub oldest_offline_pos_age_us: Option<u64>,
}

/// Summary of local outbox drain progress reported during recovery drain (Zero-HPP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiOutboxDrainStatus {
    pub pending_count: u64,
    pub sent_count: u64,
    pub unrecoverable_needs_recovery_count: u64,
    pub is_outbox_drained: bool,
}

/// Warning record for a purged non-terminal multi-payment saga with external legs (Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPurgedExternalTenderWarning {
    pub saga_id_hex: String,
    pub actor_id_hex: String,
    pub status: FfiTenderSagaStatus,
    pub net_payable_minor: i64,
    pub net_payable_formatted: String,
    pub captured_external_leg_count: u64,
    pub pending_external_leg_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRecoveryActionKind {
    ResignOrAbandonRecovery,
    NotifyOwnerForReview,
    SyncNow,
    ScheduleStockCheck,
    TakeoverTenderSaga,
    WaitForPinBackoff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiTenderSagaStatus {
    DraftCart,
    CollectingTenders,
    ReadyToSeal,
    Sealed,
    CompensatingRequired,
    AbortedCompensated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiTenderLegStatus {
    PendingGatewayCreate,
    PendingGatewayPayment,
    EcrInquiryRequired,
    Captured,
    Cancelled,
    Compensated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiTenderCompensationKind {
    EdcVoid,
    CustomerDepositConversion,
    ManualRefund,
}

/// Cashier-safe view of a single tender leg inside an active `TenderSaga` (Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiTenderLegView {
    pub leg_id_hex: String,
    pub method: FfiPaymentMethodKind,
    pub amount_minor: i64,
    pub amount_formatted: String,
    pub external_ref: String,
    pub status: FfiTenderLegStatus,
    pub payment_instruction: Option<String>,
    pub expires_at_us: Option<i64>,
    pub va_invoice_authorized: bool,
    pub compensation_kind: Option<FfiTenderCompensationKind>,
    pub compensation_reference: Option<String>,
}

/// Cashier-safe view of the active multi-payment `TenderSaga` (Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiTenderSagaView {
    pub saga_id_hex: String,
    pub owner_actor_id_hex: String,
    pub status: FfiTenderSagaStatus,
    pub bill_snapshot_digest_hex: String,
    pub net_payable_minor: i64,
    pub net_payable_formatted: String,
    pub captured_total_minor: i64,
    pub captured_total_formatted: String,
    pub remaining_payable_minor: i64,
    pub remaining_payable_formatted: String,
    pub captured_external_legs_count: u64,
    pub pending_external_legs_count: u64,
    pub price_frozen: bool,
    pub legs: Vec<FfiTenderLegView>,
    pub sealed_sale_event_id_hex: Option<String>,
    pub takeover_event_id_hex: Option<String>,
}

/// Summary of an unfinished `TenderSaga` from a prior shift requiring supervisor takeover.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiClaimableTenderSagaView {
    pub saga_id_hex: String,
    pub from_actor_id_hex: String,
    pub status: FfiTenderSagaStatus,
    pub net_payable_minor: i64,
    pub net_payable_formatted: String,
    pub captured_total_minor: i64,
    pub captured_total_formatted: String,
    pub captured_external_legs_count: u64,
    pub pending_external_legs_count: u64,
    pub updated_at_micros: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiEnabledCapabilities {
    pub uom_packaging: bool,
    pub fractional_scale_qty: bool,
    pub wholesale_price_tiers: bool,
    pub split_and_credit_payments: bool,
    pub returnable_containers: bool,
    pub ppob_enabled: bool,
    pub fulfillment_picking_slip: bool,
    pub quick_sku_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiUomOptionView {
    pub uom_code: String,
    pub barcode: Option<String>,
    pub base_units_per_unit_scaled: u64,
    pub qty_rule: FfiQtyInputRule,
    pub unit_price_minor: i64,
    pub unit_price_formatted: String,
    pub auto_unpack_from_parent: bool,
}

/// Cashier-safe item view (`Zero-HPP Isolation`: strictly omits cost/margin/payout).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCatalogItemView {
    pub item_id_hex: String,
    pub base_uom_code: String,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: i64,
    pub selling_price_formatted: String,
    pub stock_qty_scaled: i64,
    pub stock_qty_formatted: String,
    pub available_stock_scaled: i64,
    pub available_stock_formatted: String,
    pub oversell_flag: bool,
    pub is_active: bool,
    pub uom_options: Vec<FfiUomOptionView>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCartLineView {
    pub item_id_hex: String,
    pub sku: Option<String>,
    pub uom_code: String,
    pub item_name: String,
    pub qty_scaled: u64,
    pub qty_formatted: String,
    pub unit_price_minor: i64,
    pub unit_price_formatted: String,
    pub subtotal_minor: i64,
    pub subtotal_formatted: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCartViewState {
    pub lines: Vec<FfiCartLineView>,
    pub total_minor: i64,
    pub total_formatted: String,
    pub total_lines: u64,
}

/// Summary of one locally parked cart (`open bill`) scoped to the active cashier (Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiParkedCartSummaryView {
    pub cart_id_hex: String,
    pub label: String,
    pub total_lines: u64,
    pub total_minor: i64,
    pub total_formatted: String,
    pub updated_at_micros: i64,
}

/// Neutral Indonesian operational status item with exactly one recovery action (Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiOperationalAlertView {
    pub kind: FfiOperationalAlertKind,
    pub title: String,
    pub message: String,
    pub action: FfiRecoveryActionKind,
    pub action_label: String,
    pub affected_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceiptLineView {
    pub item_name: String,
    pub qty_formatted: String,
    pub unit_price_formatted: String,
    pub subtotal_formatted: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceiptPaymentLegView {
    pub method_label: String,
    pub amount_minor: i64,
    pub amount_formatted: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceiptContainerSummaryView {
    pub container_item_id_hex: String,
    pub item_name: String,
    pub sold_full_qty_scaled: u64,
    pub sold_full_qty_formatted: String,
    pub empty_returned_qty_scaled: u64,
    pub empty_returned_qty_formatted: String,
    pub bought_or_deposit_qty_scaled: u64,
    pub bought_or_deposit_qty_formatted: String,
    pub loan_qty_scaled: u64,
    pub loan_qty_formatted: String,
}

/// Ready-to-print receipt snapshot from Rust (`HAL ESC/POS` never recalculates totals, Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceiptViewState {
    pub event_id_hex: String,
    pub kind: FfiReceiptKind,
    pub store_name: String,
    pub cashier_actor_id_hex: String,
    pub approver_actor_id_hex: Option<String>,
    pub reversal_of_hex: Option<String>,
    pub receipt_seq: Option<u64>,
    pub order_label: Option<String>,
    pub occurred_at_display: String,
    pub lines: Vec<FfiReceiptLineView>,
    pub discount_minor: i64,
    pub discount_formatted: String,
    pub service_charge_minor: i64,
    pub service_charge_formatted: String,
    pub tax_minor: i64,
    pub tax_formatted: String,
    pub rounding_minor: i64,
    pub rounding_formatted: String,
    pub total_minor: i64,
    pub total_formatted: String,
    pub payment_legs: Vec<FfiReceiptPaymentLegView>,
    pub container_summary: Vec<FfiReceiptContainerSummaryView>,
    pub ppob_details: Option<FfiReceiptPpobDetailsView>,
    pub note: Option<String>,
    pub cash_received_minor: Option<i64>,
    pub cash_received_formatted: Option<String>,
    pub change_minor: Option<i64>,
    pub change_formatted: Option<String>,
    pub is_reversal: bool,
    pub escpos_lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiOutboxSummaryView {
    pub pending_count: u64,
    pub sent_count: u64,
    pub acked_count: u64,
    pub rejected_count: u64,
    pub superseded_count: u64,
    pub needs_recovery_count: u64,
    pub chain_blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAppViewState {
    pub session_epoch: u64,
    pub capabilities: FfiEnabledCapabilities,
    pub vault_status: FfiVaultStatus,
    pub lock_reason: Option<FfiSessionLockReason>,
    pub protection_level: Option<FfiProtectionLevel>,
    pub protection_label: Option<String>,
    pub active_actor_id_hex: Option<String>,
    pub store_name: String,
    pub device_id_hex: String,
    pub catalog: Vec<FfiCatalogItemView>,
    pub cart: FfiCartViewState,
    pub parked_carts: Vec<FfiParkedCartSummaryView>,
    pub active_tender_saga: Option<FfiTenderSagaView>,
    pub claimable_tender_sagas: Vec<FfiClaimableTenderSagaView>,
    pub active_ppob_intent: Option<FfiPpobIntentView>,
    pub last_receipt: Option<FfiReceiptViewState>,
    pub outbox: FfiOutboxSummaryView,
    pub operational_alerts: Vec<FfiOperationalAlertView>,
    pub last_sync_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPaymentLegInput {
    pub method: FfiPaymentMethodKind,
    pub amount_minor: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiStepUpMetadata {
    pub reason: FfiStepUpReason,
    pub threshold_value: i64,
    pub observed_value: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCheckoutRequest {
    pub expected_session_epoch: u64,
    pub client_intent_id: Vec<u8>,
    pub cash_received_minor: Option<i64>,
    pub payment_legs: Vec<FfiPaymentLegInput>,
    pub rounding_minor: i64,
    pub manual_discount_minor: i64,
    pub customer_id_hex: Option<String>,
    pub step_up: Option<FfiStepUpMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiEngineEvent {
    StateUpdated {
        state: FfiAppViewState,
    },
    ReceiptIssued {
        session_epoch: u64,
        receipt: FfiReceiptViewState,
    },
    SessionLocked {
        reason: FfiSessionLockReason,
        state: FfiAppViewState,
    },
    CommandFailed {
        session_epoch: u64,
        command_name: String,
        message: String,
    },
}

/// Helper wrapping raw PIN bytes in `Zeroizing<Vec<u8>>` immediately on entry.
pub fn wrap_zeroizing_pin(raw_pin: Vec<u8>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(raw_pin)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiVaultPlatform {
    Android,
    Ios,
    Windows,
    Linux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiDevicePasscodeStatus {
    Enabled,
    Disabled,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiVaultTierPolicy {
    Standard,
    HighValue,
}

/// Hardware security posture reported by iOS (`Secure Enclave` + OS passcode).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiIosSecurityReport {
    pub protection_level: FfiProtectionLevel,
    pub passcode_status: FfiDevicePasscodeStatus,
    pub secure_enclave_supported: bool,
    pub biometry_enrolled: bool,
}

/// Fail-closed initialization parameters for iOS clients (`SAD §2.1, §6.1`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiIosEngineConfig {
    pub store_name: String,
    pub device_id_hex: String,
    pub tier_policy: FfiVaultTierPolicy,
    pub server_base_url: String,
    pub spki_pins_sha256: Vec<String>,
    pub security_report: FfiIosSecurityReport,
}
