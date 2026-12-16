//! Standalone EDC slip validator and Mode 2 Integrated ECR port (`RFC 12B-4 §1.3, §2.3; ADR-0170 D3`).
//!
//! Enforces strict PCI-DSS Zero-Scope: card PANs (13..=19 digits), CVV/CVC, Track 1/2
//! magnetic-stripe data, expiry dates, and cardholder names are structurally rejected.

use std::fmt;

use atago_core::shift_cash_common::MAX_EXTERNAL_REF_BYTES;

use crate::types::PaymentMethodKind;

/// Maximum length of card network / acquirer code (`1..=16` ASCII `[A-Z0-9_-]`).
pub const MAX_EDC_NETWORK_BYTES: usize = 16;
/// Maximum length of ISO 8583 RRN (`1..=12` ASCII alphanumeric — never holds a 13..=19 digit PAN).
pub const MAX_EDC_RRN_BYTES: usize = 12;
/// Maximum length of ISO 8583 Approval Code (`1..=12` ASCII alphanumeric).
pub const MAX_EDC_APPROVAL_CODE_BYTES: usize = 12;
/// Maximum length of optional batch or trace number (`1..=12` ASCII alphanumeric).
pub const MAX_EDC_BATCH_TRACE_BYTES: usize = 12;
/// Maximum length of ECR idempotency key (`1..=64` ASCII `[A-Za-z0-9:_-]`).
pub const MAX_ECR_IDEMPOTENCY_KEY_BYTES: usize = 64;
/// Minimum contiguous digit run considered a potential card PAN (`PCI-DSS Zero-Scope`).
const MIN_PAN_DIGITS: usize = 13;

/// Card settlement kind mapped to `EDC_DEBIT` or `EDC_CREDIT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcrCardKind {
    Debit,
    Credit,
}

impl EcrCardKind {
    pub const fn payment_method(self) -> PaymentMethodKind {
        match self {
            Self::Debit => PaymentMethodKind::EdcDebit,
            Self::Credit => PaymentMethodKind::EdcCredit,
        }
    }

    pub const fn method_code(self) -> &'static str {
        match self {
            Self::Debit => "EDC_DEBIT",
            Self::Credit => "EDC_CREDIT",
        }
    }
}

/// Mode 1 (offline-capable Standalone EDC) slip metadata entered by the cashier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandaloneEdcSlipInput {
    pub card_kind: EcrCardKind,
    pub card_network: String,
    pub rrn: String,
    pub approval_code: String,
    pub batch_no: Option<String>,
    pub trace_no: Option<String>,
}

/// Mode 2 (Integrated ECR) sale command sent to an external EDC terminal (`RFC 12B-4 §2.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcrSaleRequest {
    pub amount_minor: u64,
    pub invoice_ref: String,
    pub ecr_idempotency_key: String,
    pub expected_card_kind: EcrCardKind,
}

/// Mode 2 mandatory inquiry command (`ECR_LAST_TX_INQUIRY`) required after an interrupted link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcrInquiryRequest {
    pub invoice_ref: String,
    pub ecr_idempotency_key: String,
}

/// Approved non-sensitive slip metadata returned by an Integrated ECR terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcrApprovedSlip {
    pub rrn: String,
    pub approval_code: String,
    pub batch_no: Option<String>,
    pub trace_no: Option<String>,
    pub card_network: String,
    pub card_kind: EcrCardKind,
}

/// Outcome returned by [`EdcTerminalPort::ecr_sale`] and [`EdcTerminalPort::ecr_last_tx_inquiry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcrTxOutcome {
    Approved(EcrApprovedSlip),
    Declined { reason_code: String },
    NotFound,
}

/// Structured errors returned by [`EdcTerminalPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdcPortError {
    ConnectionInterrupted,
    TerminalBusy,
    InvalidSlipMetadata,
    TerminalUnavailable,
}

impl fmt::Display for EdcPortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectionInterrupted => write!(
                f,
                "Sambungan ke mesin EDC terputus saat transaksi berlangsung. Jalankan pemeriksaan transaksi terakhir sebelum mencoba lagi."
            ),
            Self::TerminalBusy => write!(f, "Mesin EDC sedang memproses transaksi lain."),
            Self::InvalidSlipMetadata => write!(
                f,
                "Metadata slip EDC tidak valid atau memuat pola data kartu yang dilarang."
            ),
            Self::TerminalUnavailable => write!(f, "Mesin EDC terintegrasi belum terhubung."),
        }
    }
}

impl std::error::Error for EdcPortError {}

/// Hexagonal port for Mode 2 Integrated ECR terminals (`RFC 12B-4 §2.3`).
pub trait EdcTerminalPort: Send + Sync {
    fn ecr_sale(&self, req: &EcrSaleRequest) -> Result<EcrTxOutcome, EdcPortError>;
    fn ecr_last_tx_inquiry(&self, req: &EcrInquiryRequest) -> Result<EcrTxOutcome, EdcPortError>;
}

/// Returns true if `raw` contains Track 1/2 sentinels or a 13+ digit PAN-like run.
pub fn contains_forbidden_pci_pattern(raw: &str) -> bool {
    if raw.contains("%B") || raw.contains("%b") || (raw.contains(';') && raw.contains('=')) {
        return true;
    }
    let mut contiguous_digits: usize = 0;
    let mut compact_digits: usize = 0;
    for ch in raw.chars() {
        if ch.is_ascii_digit() {
            contiguous_digits = contiguous_digits.saturating_add(1);
            compact_digits = compact_digits.saturating_add(1);
            if contiguous_digits >= MIN_PAN_DIGITS || compact_digits >= MIN_PAN_DIGITS {
                return true;
            }
        } else if ch == ' ' || ch == '-' {
            contiguous_digits = 0;
        } else {
            contiguous_digits = 0;
            compact_digits = 0;
        }
    }
    false
}

fn validate_network_code(raw: &str) -> Result<String, EdcPortError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_EDC_NETWORK_BYTES
        || contains_forbidden_pci_pattern(trimmed)
        || trimmed.chars().any(char::is_control)
    {
        return Err(EdcPortError::InvalidSlipMetadata);
    }
    let upper = trimmed.to_ascii_uppercase();
    let valid_chars = upper
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    let all_digits = upper.bytes().all(|b| b.is_ascii_digit());
    if !valid_chars || all_digits {
        return Err(EdcPortError::InvalidSlipMetadata);
    }
    Ok(upper)
}

fn validate_alnum_token(raw: &str, max_len: usize) -> Result<String, EdcPortError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || contains_forbidden_pci_pattern(trimmed)
        || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(EdcPortError::InvalidSlipMetadata);
    }
    Ok(trimmed.to_ascii_uppercase())
}

fn validate_opt_alnum(raw: Option<&str>) -> Result<(), EdcPortError> {
    if let Some(val) = raw {
        if !val.trim().is_empty() {
            let _ = validate_alnum_token(val, MAX_EDC_BATCH_TRACE_BYTES)?;
        }
    }
    Ok(())
}

/// Validates Standalone EDC slip input under strict PCI-DSS Zero-Scope and formats the canonical
/// `external_ref` (`"<NETWORK>:<RRN>:<APPROVAL>"`, `<= 42` bytes `<= 64` bytes).
pub fn validate_and_format_standalone_edc_ref(
    slip: &StandaloneEdcSlipInput,
) -> Result<String, EdcPortError> {
    let network = validate_network_code(&slip.card_network)?;
    let rrn = validate_alnum_token(&slip.rrn, MAX_EDC_RRN_BYTES)?;
    let approval = validate_alnum_token(&slip.approval_code, MAX_EDC_APPROVAL_CODE_BYTES)?;
    validate_opt_alnum(slip.batch_no.as_deref())?;
    validate_opt_alnum(slip.trace_no.as_deref())?;
    format_edc_external_ref(&network, &rrn, &approval)
}

/// Validates an Integrated ECR approved slip and formats its canonical `external_ref`.
pub fn validate_and_format_ecr_slip_ref(
    slip: &EcrApprovedSlip,
    expected_kind: EcrCardKind,
) -> Result<String, EdcPortError> {
    if slip.card_kind != expected_kind {
        return Err(EdcPortError::InvalidSlipMetadata);
    }
    let network = validate_network_code(&slip.card_network)?;
    let rrn = validate_alnum_token(&slip.rrn, MAX_EDC_RRN_BYTES)?;
    let approval = validate_alnum_token(&slip.approval_code, MAX_EDC_APPROVAL_CODE_BYTES)?;
    validate_opt_alnum(slip.batch_no.as_deref())?;
    validate_opt_alnum(slip.trace_no.as_deref())?;
    format_edc_external_ref(&network, &rrn, &approval)
}

/// Formats canonical EDC `external_ref` after component validation (`<= 64` bytes).
pub fn format_edc_external_ref(
    network: &str,
    rrn: &str,
    approval_code: &str,
) -> Result<String, EdcPortError> {
    let out = format!("{network}:{rrn}:{approval_code}");
    if out.is_empty() || out.len() > MAX_EXTERNAL_REF_BYTES {
        return Err(EdcPortError::InvalidSlipMetadata);
    }
    Ok(out)
}
