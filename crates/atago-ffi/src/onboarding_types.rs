//! Zero-HPP UniFFI DTO mirrors for `ADR-0182` Android onboarding and live engine views.
//!
//! Redacts `recovery_code_56` and `code_12` from `Debug` output so secrets never leak to logs.

use std::fmt;

use crate::types::FfiProtectionLevel;

/// Strict Android runtime configuration passed when creating `FfiLiveEngineHandle`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAndroidVaultConfig {
    pub vault_dir: String,
    pub store_name: String,
    pub tenant_id_hex: String,
    pub device_id_hex: String,
    pub server_base_url: String,
    pub spki_pins_sha256: Vec<Vec<u8>>,
    pub ca_pem_bytes: Option<Vec<u8>>,
    pub protection_level: FfiProtectionLevel,
    pub is_high_value_tier: bool,
    pub idle_timeout_secs: u64,
}

impl fmt::Debug for FfiAndroidVaultConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiAndroidVaultConfig")
            .field("vault_dir", &self.vault_dir)
            .field("store_name", &self.store_name)
            .field("tenant_id_hex", &self.tenant_id_hex)
            .field("device_id_hex", &self.device_id_hex)
            .field("server_base_url", &self.server_base_url)
            .field("spki_pin_count", &self.spki_pins_sha256.len())
            .field("has_ca_pem_bytes", &self.ca_pem_bytes.is_some())
            .field("protection_level", &self.protection_level)
            .field("is_high_value_tier", &self.is_high_value_tier)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .finish()
    }
}

/// Kind of zero-hex onboarding QR code (`atago://claim` vs `atago://join`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiOnboardingQrKind {
    Claim,
    Join,
}

/// Parsed onboarding QR result with redacted `code_12` debug output.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiParsedOnboardingQr {
    pub kind: FfiOnboardingQrKind,
    pub code_12: String,
}

impl fmt::Debug for FfiParsedOnboardingQr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiParsedOnboardingQr")
            .field("kind", &self.kind)
            .field("code_12", &"<redacted>")
            .finish()
    }
}

/// Non-PII preview returned by `claim/prepare`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiClaimPreviewView {
    pub claim_id_hex: String,
    pub tenant_id_hex: String,
    pub store_name: String,
    pub industry_preset_id: String,
    pub expires_at_us: i64,
}

/// Result returned once after `claim/commit` (recovery code shown once and redacted in `Debug`).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiClaimCommitView {
    pub tenant_id_hex: String,
    pub device_id_hex: String,
    pub store_name: String,
    pub industry_preset_id: String,
    pub recovery_code_56: Option<String>,
}

impl fmt::Debug for FfiClaimCommitView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiClaimCommitView")
            .field("tenant_id_hex", &self.tenant_id_hex)
            .field("device_id_hex", &self.device_id_hex)
            .field("store_name", &self.store_name)
            .field("industry_preset_id", &self.industry_preset_id)
            .field("has_recovery_code", &self.recovery_code_56.is_some())
            .finish()
    }
}

/// Zero-PII preview returned by `enrollment/prepare`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiJoinPreviewView {
    pub tenant_id_hex: String,
    pub expires_at_us: i64,
}

/// Result returned after `enrollment/claim` succeeds and pending state is sealed locally.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiJoinSubmittedView {
    pub request_id_hex: String,
    pub tenant_id_hex: String,
    pub status: String,
    pub expires_at_us: i64,
}

/// Status returned by `enrollment/claim-status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiJoinPollStatus {
    PendingOwnerApproval,
    Approved,
    Rejected,
    Expired,
}

/// Poll response view for cashier enrollment approval.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiJoinPollView {
    pub request_id_hex: String,
    pub status: FfiJoinPollStatus,
    pub issued_cert_id_hex: Option<String>,
    pub reject_code: Option<String>,
}

/// Public summary of a local actor slot (Zero-HPP, zero PIN/seed exposure).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiActorSlotSummary {
    pub actor_id_hex: String,
    pub role_label: String,
    pub is_active: bool,
}

/// Outcome of executing vault recovery with a 56-character Crockford Base32 recovery code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRecoveryOutcomeView {
    ResetPinAndContinue,
    RecoveryDrainOnly,
}

/// Cashier-safe summary of an active shift recorded via `shift_open` (Zero-HPP, integer-only).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiActiveShiftView {
    pub shift_id_hex: String,
    pub location_id_hex: String,
    pub opening_cash_minor: u64,
    pub opening_cash_formatted: String,
    pub opened_at_micros: i64,
}
