use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiVaultStatus {
    NotProvisioned,
    Locked,
    Unlocked,
    WipedLocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSessionLockReason {
    IdleTimeout,
    ClockRollback,
    ShiftChange,
    PinWipe,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiStepUpReason {
    DiscountOverThreshold,
    RoundingOverThreshold,
    CreditLimitExceeded,
    OverdueAccountOverride,
    NegativeStockOverride,
    ContainerLoanOverThreshold,
    StockAdjustmentOverThreshold,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiEnabledCapabilities {
    pub uom_packaging: bool,
    pub fractional_scale_qty: bool,
    pub wholesale_price_tiers: bool,
    pub split_and_credit_payments: bool,
    pub returnable_containers: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceiptLineView {
    pub item_name: String,
    pub qty_formatted: String,
    pub unit_price_formatted: String,
    pub subtotal_formatted: String,
}

/// Ready-to-print receipt snapshot from Rust (`HAL ESC/POS` never recalculates totals).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceiptViewState {
    pub event_id_hex: String,
    pub store_name: String,
    pub cashier_actor_id_hex: String,
    pub occurred_at_display: String,
    pub lines: Vec<FfiReceiptLineView>,
    pub total_minor: i64,
    pub total_formatted: String,
    pub cash_received_minor: Option<i64>,
    pub cash_received_formatted: Option<String>,
    pub change_minor: Option<i64>,
    pub change_formatted: Option<String>,
    pub is_reversal: bool,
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
    pub last_receipt: Option<FfiReceiptViewState>,
    pub outbox: FfiOutboxSummaryView,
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
