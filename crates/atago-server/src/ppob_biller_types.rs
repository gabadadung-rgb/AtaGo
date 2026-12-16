//! Domain types and validators for `PpobBillerPort` and PPOB Non-Custodial adapters
//! (RFC 12B-4 §5; ADR-0170 §15; errata E-257, E-267).

use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::ppob_common::{validate_ppob_product_code, PpobProductKind};

use crate::payment_gateway_types::{
    ProfileLifecycleStatus, ProviderRoutingMode, MAX_DELIVERY_KEY_BYTES, MAX_GATEWAY_REF_BYTES,
    MAX_INTENT_TTL_US, MAX_PROVIDER_CODE_BYTES, MAX_SUB_ACCOUNT_ID_BYTES, MIN_INTENT_TTL_US,
};
use crate::ppob_biller_error::PpobBillerError;

/// Provider code reserved for the deterministic simulation PPOB biller adapter.
pub const MOCK_PPOB_PROVIDER_CODE: &str = "mock_ppob";
/// Maximum ASCII byte length of a vendor SKU code (`0052`).
pub const MAX_VENDOR_SKU_BYTES: usize = 64;
/// Maximum byte length of a `topup_va_display` value (`0052`).
pub const MAX_TOPUP_VA_BYTES: usize = 64;
/// Maximum byte length of a raw or masked customer target (`0052`).
pub const MAX_CUSTOMER_TARGET_BYTES: usize = 64;
/// Maximum byte length of an `inquiry_ref` (`0052`).
pub const MAX_INQUIRY_REF_BYTES: usize = 64;
/// Maximum byte length of a biller `serial_or_token` (`0052`).
pub const MAX_SERIAL_OR_TOKEN_BYTES: usize = 128;
/// Default PPOB intent TTL (15 minutes in microseconds).
pub const DEFAULT_PPOB_INTENT_TTL_US: i64 = 15 * 60 * 1_000_000;

/// Closed PPOB biller status enum matching `0052` `ppob_intents.biller_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PpobBillerStatus {
    Pending,
    Success,
    Failed,
    NeedsRefund,
}

impl PpobBillerStatus {
    /// Returns the canonical wire and SQL code.
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Success => "SUCCESS",
            Self::Failed => "FAILED",
            Self::NeedsRefund => "NEEDS_REFUND",
        }
    }

    /// Parses a canonical SQL/wire status code fail-closed.
    pub fn parse_code(raw: &str) -> Result<Self, PpobBillerError> {
        match raw {
            "PENDING" => Ok(Self::Pending),
            "SUCCESS" => Ok(Self::Success),
            "FAILED" => Ok(Self::Failed),
            "NEEDS_REFUND" => Ok(Self::NeedsRefund),
            _ => Err(PpobBillerError::InvalidField {
                field: "biller_status",
            }),
        }
    }

    /// Returns `true` when this status is terminal and cannot be re-executed.
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

/// Non-custodial tenant PPOB profile snapshot (`0052` `tenant_ppob_profiles`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobProfileSpec {
    pub tenant_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: Option<[u8; UUID_LEN]>,
    pub routing_mode: ProviderRoutingMode,
    pub biller_provider_code: String,
    pub provider_sub_agent_id: String,
    pub topup_va_display: String,
    pub lifecycle_status: ProfileLifecycleStatus,
}

/// Request sent to `PpobBillerPort::inquiry` for POSTPAID bill lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobInquiryRequest {
    pub profile: PpobProfileSpec,
    pub intent_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub external_ref: String,
    pub product_code: String,
    pub vendor_sku_code: String,
    pub raw_customer_target: String,
    pub ttl_us: i64,
    pub now_us: i64,
}

/// Response returned by `PpobBillerPort::inquiry` (internal to server; cost never sent to POS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobInquiryResponse {
    pub biller_provider_code: String,
    pub external_ref: String,
    pub inquiry_ref: String,
    pub customer_target_masked: String,
    pub bill_amount_minor: u64,
    pub quoted_biller_cost_minor: u64,
    pub expires_at_us: i64,
}

/// Request sent to `PpobBillerPort::execute` for PREPAID or POSTPAID fulfillment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobExecuteRequest {
    pub profile: PpobProfileSpec,
    pub intent_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub external_ref: String,
    pub product_code: String,
    pub product_kind: PpobProductKind,
    pub vendor_sku_code: String,
    pub raw_customer_target: Option<String>,
    pub inquiry_ref: Option<String>,
    pub sell_price_minor: u64,
    pub now_us: i64,
}

/// Immediate biller execution response (may be `PENDING`, `SUCCESS`, or `FAILED`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobExecuteResponse {
    pub biller_provider_code: String,
    pub external_ref: String,
    pub biller_status: PpobBillerStatus,
    pub biller_cost_minor: Option<u64>,
    pub serial_or_token: Option<String>,
    pub observed_at_us: i64,
}

/// Request sent to `PpobBillerPort::query_status` (`Active Pull`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobQueryStatusRequest {
    pub profile: PpobProfileSpec,
    pub external_ref: String,
    pub now_us: i64,
}

/// Status report returned by `PpobBillerPort::query_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobStatusReport {
    pub biller_provider_code: String,
    pub provider_sub_agent_id: String,
    pub external_ref: String,
    pub status: PpobBillerStatus,
    pub biller_cost_minor: Option<u64>,
    pub serial_or_token: Option<String>,
    pub observed_at_us: i64,
}

/// Verified incoming PPOB biller webhook event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobWebhookEvent {
    pub biller_provider_code: String,
    pub provider_sub_agent_id: String,
    pub external_ref: String,
    pub delivery_key: String,
    pub payload_sha256: [u8; HASH_LEN],
    pub status: PpobBillerStatus,
    pub biller_cost_minor: Option<u64>,
    pub serial_or_token: Option<String>,
    pub observed_at_us: i64,
}

/// Validates a non-empty, non-control UTF-8 string within `max_bytes`.
pub fn validate_ppob_text(
    raw: &str,
    max_bytes: usize,
    field: &'static str,
) -> Result<(), PpobBillerError> {
    if raw.is_empty()
        || raw.len() > max_bytes
        || raw.trim().is_empty()
        || raw.chars().any(char::is_control)
    {
        return Err(PpobBillerError::InvalidField { field });
    }
    Ok(())
}

/// Validates a lowercase `[a-z0-9_]{1,32}` biller provider code (`0052`).
pub fn validate_provider_code(raw: &str) -> Result<(), PpobBillerError> {
    if raw.is_empty()
        || raw.len() > MAX_PROVIDER_CODE_BYTES
        || !raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(PpobBillerError::InvalidField {
            field: "biller_provider_code",
        });
    }
    Ok(())
}

/// Validates a canonical PPOB product code (`[A-Z0-9_-]{1,32}`).
pub fn validate_product_code_field(raw: &str) -> Result<(), PpobBillerError> {
    validate_ppob_product_code(raw).map_err(|_| PpobBillerError::InvalidField {
        field: "product_code",
    })
}

/// Validates a non-nil 16-byte UUID.
pub fn validate_non_nil_ppob_uuid(
    id: &[u8; UUID_LEN],
    field: &'static str,
) -> Result<(), PpobBillerError> {
    if id.iter().all(|&b| b == 0) {
        return Err(PpobBillerError::InvalidField { field });
    }
    Ok(())
}

/// Validates a bounded PPOB intent TTL (`MIN_INTENT_TTL_US..=MAX_INTENT_TTL_US`).
pub fn validate_ppob_ttl(ttl_us: i64) -> Result<(), PpobBillerError> {
    if !(MIN_INTENT_TTL_US..=MAX_INTENT_TTL_US).contains(&ttl_us) {
        return Err(PpobBillerError::InvalidField { field: "ttl_us" });
    }
    Ok(())
}

/// Validates a mandatory non-empty `serial_or_token` when biller reports `SUCCESS`.
pub fn require_valid_serial_or_token(raw: Option<&str>) -> Result<&str, PpobBillerError> {
    let sn = raw.ok_or(PpobBillerError::MissingSerialOrToken)?;
    if sn.is_empty()
        || sn.len() > MAX_SERIAL_OR_TOKEN_BYTES
        || sn.trim().is_empty()
        || sn.chars().any(char::is_control)
    {
        return Err(PpobBillerError::MissingSerialOrToken);
    }
    Ok(sn)
}

/// Validates a tenant PPOB profile for new intent creation (`ACTIVE` + `PLATFORM_SUB_ACCOUNT`).
pub fn validate_profile_for_ppob_action(
    profile: &PpobProfileSpec,
    location_id: [u8; UUID_LEN],
) -> Result<(), PpobBillerError> {
    validate_non_nil_ppob_uuid(&profile.tenant_id, "tenant_id")?;
    validate_non_nil_ppob_uuid(&profile.profile_id, "profile_id")?;
    validate_provider_code(&profile.biller_provider_code)?;
    validate_ppob_text(
        &profile.provider_sub_agent_id,
        MAX_SUB_ACCOUNT_ID_BYTES,
        "provider_sub_agent_id",
    )?;
    if profile.routing_mode != ProviderRoutingMode::PlatformSubAccount {
        return Err(PpobBillerError::TenantOwnedCredentialsUnsupported);
    }
    if profile.lifecycle_status != ProfileLifecycleStatus::Active {
        return Err(PpobBillerError::ProfileNotActive {
            status: profile.lifecycle_status,
        });
    }
    if let Some(bound) = profile.location_id {
        if bound != location_id {
            return Err(PpobBillerError::ProfileLocationMismatch);
        }
    }
    Ok(())
}

/// Validates a tenant PPOB profile for status polling or webhook reconciliation (`ACTIVE` / `DRAINING_ONLY`).
pub fn validate_profile_for_ppob_reconciliation(
    profile: &PpobProfileSpec,
) -> Result<(), PpobBillerError> {
    validate_provider_code(&profile.biller_provider_code)?;
    validate_ppob_text(
        &profile.provider_sub_agent_id,
        MAX_SUB_ACCOUNT_ID_BYTES,
        "provider_sub_agent_id",
    )?;
    if profile.routing_mode != ProviderRoutingMode::PlatformSubAccount {
        return Err(PpobBillerError::TenantOwnedCredentialsUnsupported);
    }
    if !profile.lifecycle_status.allows_reconciliation() {
        return Err(PpobBillerError::ProfileNotAllowedForReconciliation {
            status: profile.lifecycle_status,
        });
    }
    Ok(())
}

/// Validates a webhook delivery key and external reference length.
pub fn validate_delivery_and_ref(
    delivery_key: &str,
    external_ref: &str,
) -> Result<(), PpobBillerError> {
    validate_ppob_text(delivery_key, MAX_DELIVERY_KEY_BYTES, "delivery_key")?;
    validate_ppob_text(external_ref, MAX_GATEWAY_REF_BYTES, "external_ref")
}

/// Deterministically masks a raw customer target (phone/meter ID) so raw PII is never stored (`Q2`).
pub fn mask_customer_target(raw: &str) -> String {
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
