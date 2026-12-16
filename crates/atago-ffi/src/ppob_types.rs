//! UniFFI cashier-safe PPOB Non-Custodial view types (`RFC 12B-4 §5`, Zero-HPP).

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPpobProductKind {
    Prepaid,
    Postpaid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPpobBillerStatus {
    Pending,
    Success,
    Failed,
    NeedsRefund,
}

/// Cashier-safe PPOB section embedded inside `FfiReceiptViewState` (Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceiptPpobDetailsView {
    pub product_code: String,
    pub product_name: String,
    pub product_kind: FfiPpobProductKind,
    pub customer_target_masked: String,
    pub bill_amount_minor: i64,
    pub bill_amount_formatted: String,
    pub customer_admin_minor: i64,
    pub customer_admin_formatted: String,
    pub biller_status: FfiPpobBillerStatus,
    pub serial_or_token: Option<String>,
    pub biller_ref: Option<String>,
}

/// Cashier-safe active PPOB intent snapshot rendered by thin mobile UIs (Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPpobIntentView {
    pub intent_id_hex: String,
    pub profile_id_hex: String,
    pub location_id_hex: String,
    pub biller_provider_code: String,
    pub external_ref: String,
    pub product_code: String,
    pub product_kind: FfiPpobProductKind,
    pub customer_target_masked: String,
    pub bill_amount_minor: i64,
    pub bill_amount_formatted: String,
    pub customer_admin_minor: i64,
    pub customer_admin_formatted: String,
    pub sell_price_minor: i64,
    pub sell_price_formatted: String,
    pub inquiry_ref: Option<String>,
    pub biller_status: FfiPpobBillerStatus,
    pub serial_or_token: Option<String>,
    pub expires_at_us: i64,
    pub settled_event_id_hex: Option<String>,
    pub needs_review: bool,
    pub hold_reason: Option<String>,
    pub server_now_micros: i64,
}
