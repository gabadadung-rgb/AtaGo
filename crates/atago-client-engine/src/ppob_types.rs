//! Cashier-safe PPOB Non-Custodial request, snapshot, and receipt view types (`RFC 12B-4 §5`).
//!
//! Strictly Zero-HPP: carries zero cost, margin, or owner-report fields.

use std::fmt;

use atago_core::constants::UUID_LEN;
use atago_core::ppob_common::{PpobPaymentMethod, PpobProductKind, PpobRefundMethod};
use atago_core::shift_cash_common::TreasuryAccount;

use crate::error::ClientEngineError;
use crate::types::StepUpApproverCredentials;

/// Closed PPOB biller fulfillment status exposed to thin POS UIs (`0052`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPpobBillerStatus {
    Pending,
    Success,
    Failed,
    NeedsRefund,
}

impl ClientPpobBillerStatus {
    /// Returns the canonical wire code.
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Success => "SUCCESS",
            Self::Failed => "FAILED",
            Self::NeedsRefund => "NEEDS_REFUND",
        }
    }

    /// Parses a wire status code fail-closed.
    pub fn parse_code(raw: &str) -> Result<Self, ClientEngineError> {
        match raw {
            "PENDING" => Ok(Self::Pending),
            "SUCCESS" => Ok(Self::Success),
            "FAILED" => Ok(Self::Failed),
            "NEEDS_REFUND" => Ok(Self::NeedsRefund),
            _ => Err(ClientEngineError::InvalidServerResponse),
        }
    }

    /// Returns a neutral Indonesian display label for 32-column ESC/POS receipts.
    pub const fn receipt_label(self) -> &'static str {
        match self {
            Self::Pending => "MENUNGGU",
            Self::Success => "BERHASIL",
            Self::Failed => "GAGAL",
            Self::NeedsRefund => "PERLU REFUND",
        }
    }
}

/// Decoded Zero-HPP snapshot returned by `/v1/ppob/{inquiry,execute,status}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientPpobIntentSnapshot {
    pub intent_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub biller_provider_code: String,
    pub external_ref: String,
    pub product_code: String,
    pub product_kind: PpobProductKind,
    pub customer_target_masked: String,
    pub bill_amount_minor: u64,
    pub customer_admin_minor: u64,
    pub sell_price_minor: u64,
    pub inquiry_ref: Option<String>,
    pub biller_status: ClientPpobBillerStatus,
    pub serial_or_token: Option<String>,
    pub expires_at_us: i64,
    pub settled_event_id: Option<[u8; UUID_LEN]>,
    pub needs_review: bool,
    pub hold_reason: Option<String>,
    pub server_now_micros: i64,
}

/// Cashier-safe PPOB section embedded inside `ReceiptViewState` for `ReceiptKind::PpobReceipt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptPpobDetailsView {
    pub product_code: String,
    pub product_name: String,
    pub product_kind: PpobProductKind,
    pub customer_target_masked: String,
    pub bill_amount_minor: i64,
    pub customer_admin_minor: i64,
    pub biller_status: ClientPpobBillerStatus,
    pub serial_or_token: Option<String>,
    pub biller_ref: Option<String>,
}

/// Online request input for `POST /v1/ppob/inquiry` (`POSTPAID`).
#[derive(Clone, PartialEq, Eq)]
pub struct PpobInquiryInput {
    pub intent_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub product_code: String,
    pub raw_customer_target: String,
    pub ttl_us: Option<i64>,
}

impl fmt::Debug for PpobInquiryInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PpobInquiryInput")
            .field("intent_id", &self.intent_id)
            .field("profile_id", &self.profile_id)
            .field("location_id", &self.location_id)
            .field("product_code", &self.product_code)
            .field("raw_customer_target", &"[REDACTED]")
            .field("ttl_us", &self.ttl_us)
            .finish()
    }
}

/// Online request input for `POST /v1/ppob/execute` (`PREPAID` or `POSTPAID`).
#[derive(Clone, PartialEq, Eq)]
pub struct PpobExecuteInput {
    pub intent_id: [u8; UUID_LEN],
    pub product_kind: PpobProductKind,
    pub profile_id: Option<[u8; UUID_LEN]>,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub product_code: Option<String>,
    pub raw_customer_target: Option<String>,
    pub ttl_us: Option<i64>,
    pub product_name: Option<String>,
}

impl fmt::Debug for PpobExecuteInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PpobExecuteInput")
            .field("intent_id", &self.intent_id)
            .field("product_kind", &self.product_kind)
            .field("product_code", &self.product_code)
            .field(
                "raw_customer_target",
                &self.raw_customer_target.as_ref().map(|_| "[REDACTED]"),
            )
            .field("ttl_us", &self.ttl_us)
            .finish()
    }
}

/// Local SQLCipher signing request for `ppob_sale` (paid in full, anti-PII hash, Zero-HPP).
#[derive(Clone, PartialEq, Eq)]
pub struct PpobSaleRequest {
    pub location_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub product_code: String,
    pub product_name: String,
    pub product_kind: PpobProductKind,
    pub raw_customer_target: String,
    pub payment_method: PpobPaymentMethod,
    pub payment_external_ref: String,
    pub sell_price_minor: u64,
    pub customer_admin_minor: u64,
    pub bill_amount_minor: Option<u64>,
    pub cash_received_minor: Option<i64>,
}

impl fmt::Debug for PpobSaleRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PpobSaleRequest")
            .field("location_id", &self.location_id)
            .field("intent_id", &self.intent_id)
            .field("product_code", &self.product_code)
            .field("product_kind", &self.product_kind)
            .field("raw_customer_target", &"[REDACTED]")
            .field("payment_method", &self.payment_method)
            .field("sell_price_minor", &self.sell_price_minor)
            .finish()
    }
}

/// Local SQLCipher step-up signing request for `ppob_refund` (`PPOB_REFUND_FAILED_BILLER`).
pub struct PpobRefundRequest {
    pub location_id: [u8; UUID_LEN],
    pub sale_event_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub product_code: String,
    pub product_name: String,
    pub customer_target_masked: String,
    pub refund_method: PpobRefundMethod,
    pub refund_minor: u64,
    pub note: String,
    pub approver: StepUpApproverCredentials,
}

impl fmt::Debug for PpobRefundRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PpobRefundRequest")
            .field("location_id", &self.location_id)
            .field("sale_event_id", &self.sale_event_id)
            .field("intent_id", &self.intent_id)
            .field("product_code", &self.product_code)
            .field("refund_method", &self.refund_method)
            .field("refund_minor", &self.refund_minor)
            .finish()
    }
}

/// Local SQLCipher step-up signing request for `ppob_deposit_topup` (`PPOB_DEPOSIT_TOPUP`).
pub struct PpobDepositTopupRequest {
    pub location_id: [u8; UUID_LEN],
    pub topup_id: [u8; UUID_LEN],
    pub source_account: TreasuryAccount,
    pub amount_minor: u64,
    pub external_ref: String,
    pub note: String,
    pub approver: StepUpApproverCredentials,
}

impl fmt::Debug for PpobDepositTopupRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PpobDepositTopupRequest")
            .field("location_id", &self.location_id)
            .field("topup_id", &self.topup_id)
            .field("source_account", &self.source_account)
            .field("amount_minor", &self.amount_minor)
            .finish()
    }
}

/// Deterministically masks a raw customer target (phone/meter ID) matching server `Q2` rules.
pub fn mask_client_customer_target(raw: &str) -> String {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count >= 9 {
        let prefix: String = trimmed.chars().take(4).collect();
        let suffix: String = trimmed.chars().skip(count.saturating_sub(4)).collect();
        format!("{prefix}****{suffix}")
    } else if count >= 5 {
        let suffix: String = trimmed.chars().skip(count.saturating_sub(4)).collect();
        format!("****{suffix}")
    } else if count >= 3 {
        let suffix: String = trimmed.chars().skip(count.saturating_sub(2)).collect();
        format!("****{suffix}")
    } else {
        "****".to_owned()
    }
}
