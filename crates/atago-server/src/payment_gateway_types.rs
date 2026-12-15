//! Domain types, explicit limits, and pure validators for `PaymentGatewayPort`
//! (RFC 12B-4 §3.1–§3.2, §4.2; errata E-252, E-255, E-257; ADR-0170).

use std::fmt;

use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::digital_payment_common::{
    ClearingChannel, SettlementBankAccount, ACCOUNT_BANK_QRIS, ACCOUNT_BANK_TRANSFER,
    MAX_EXTERNAL_REF_BYTES,
};

use crate::payment_gateway_error::PaymentGatewayError;

/// Maximum incoming webhook payload size (64 KiB, RFC 12B-4 §3.2 item 1).
pub const MAX_WEBHOOK_PAYLOAD_BYTES: usize = 65_536;
/// Maximum allowed clock skew for signed webhook timestamps (+/- 300 seconds, RFC 12B-4 §3.2).
pub const MAX_WEBHOOK_CLOCK_SKEW_US: i64 = 300_000_000;
/// Maximum byte length of a gateway provider code.
pub const MAX_PROVIDER_CODE_BYTES: usize = 32;
/// Maximum byte length of a provider sub-account identifier.
pub const MAX_SUB_ACCOUNT_ID_BYTES: usize = 128;
/// Maximum byte length of a masked payout account label.
pub const MAX_MASKED_PAYOUT_BYTES: usize = 64;
/// Maximum byte length of a gateway payment instruction (QR string / VA number).
pub const MAX_PAYMENT_INSTRUCTION_BYTES: usize = 2_048;
/// Maximum byte length of a webhook/active-pull idempotency delivery key.
pub const MAX_DELIVERY_KEY_BYTES: usize = 128;
/// Maximum byte length of external/settlement references (aligned with `atago-core`).
pub const MAX_GATEWAY_REF_BYTES: usize = MAX_EXTERNAL_REF_BYTES;
/// Minimum allowed intent lifetime (60 seconds).
pub const MIN_INTENT_TTL_US: i64 = 60_000_000;
/// Maximum allowed intent lifetime (24 hours).
pub const MAX_INTENT_TTL_US: i64 = 86_400_000_000;

/// Canonical provider code for the deterministic simulation adapter.
pub const MOCK_SIM_PROVIDER_CODE: &str = "mock_sim";
/// Header carrying the lowercase hex HMAC-SHA256 digest for `mock_sim` webhooks.
pub const MOCK_SIM_SIGNATURE_HEADER: &str = "x-mock-signature";
/// Header carrying the UTC microsecond timestamp for `mock_sim` webhooks.
pub const MOCK_SIM_TIMESTAMP_HEADER: &str = "x-mock-timestamp-us";
/// Nil UUID sentinel rejected on tenant/profile/branch/intent identifiers.
pub const NIL_UUID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Runtime execution profile guarding simulation-only payment adapters (`E-257`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServerRuntimeProfile {
    #[default]
    Production,
    TestSimulation,
}

impl ServerRuntimeProfile {
    /// Returns `true` when running under the fail-closed production profile.
    pub const fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }
}

/// Non-custodial gateway routing mode (RFC 12B-4 §1.2, §3.1; `E-257`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderRoutingMode {
    PlatformSubAccount,
    TenantOwnedCredentials,
}

impl ProviderRoutingMode {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::PlatformSubAccount => "PLATFORM_SUB_ACCOUNT",
            Self::TenantOwnedCredentials => "TENANT_OWNED_CREDENTIALS",
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, PaymentGatewayError> {
        match raw {
            "PLATFORM_SUB_ACCOUNT" => Ok(Self::PlatformSubAccount),
            "TENANT_OWNED_CREDENTIALS" => Ok(Self::TenantOwnedCredentials),
            _ => Err(PaymentGatewayError::InvalidField {
                field: "routing_mode",
            }),
        }
    }
}

/// Lifecycle state of a tenant payment profile (RFC 12B-4 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileLifecycleStatus {
    PendingKyc,
    Active,
    DrainingOnly,
    Suspended,
}

impl ProfileLifecycleStatus {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::PendingKyc => "PENDING_KYC",
            Self::Active => "ACTIVE",
            Self::DrainingOnly => "DRAINING_ONLY",
            Self::Suspended => "SUSPENDED",
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, PaymentGatewayError> {
        match raw {
            "PENDING_KYC" => Ok(Self::PendingKyc),
            "ACTIVE" => Ok(Self::Active),
            "DRAINING_ONLY" => Ok(Self::DrainingOnly),
            "SUSPENDED" => Ok(Self::Suspended),
            _ => Err(PaymentGatewayError::InvalidField {
                field: "lifecycle_status",
            }),
        }
    }

    /// Only `ACTIVE` profiles may issue new payment intents.
    pub const fn allows_intent_creation(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Both `ACTIVE` and `DRAINING_ONLY` profiles may reconcile webhooks and status queries.
    pub const fn allows_reconciliation(self) -> bool {
        matches!(self, Self::Active | Self::DrainingOnly)
    }
}

/// Online payment intent channel supported by `PaymentGatewayPort` (RFC 12B-4 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentIntentChannel {
    DynamicQris,
    VirtualAccount,
}

impl PaymentIntentChannel {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::DynamicQris => "DYNAMIC_QRIS",
            Self::VirtualAccount => "VIRTUAL_ACCOUNT",
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, PaymentGatewayError> {
        match raw {
            "DYNAMIC_QRIS" => Ok(Self::DynamicQris),
            "VIRTUAL_ACCOUNT" => Ok(Self::VirtualAccount),
            _ => Err(PaymentGatewayError::InvalidField { field: "channel" }),
        }
    }

    pub const fn clearing_channel(self) -> ClearingChannel {
        match self {
            Self::DynamicQris => ClearingChannel::QrisDynamic,
            Self::VirtualAccount => ClearingChannel::VirtualAccount,
        }
    }

    pub const fn default_method_code(self) -> &'static str {
        match self {
            Self::DynamicQris => ACCOUNT_BANK_QRIS,
            Self::VirtualAccount => ACCOUNT_BANK_TRANSFER,
        }
    }
}

/// Lifecycle state of an online payment intent (RFC 12B-4 §3.1; `E-252`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentIntentStatus {
    Pending,
    Paid,
    Settled,
    Expired,
    Cancelled,
    OrphanOverpaid,
}

impl PaymentIntentStatus {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Paid => "PAID",
            Self::Settled => "SETTLED",
            Self::Expired => "EXPIRED",
            Self::Cancelled => "CANCELLED",
            Self::OrphanOverpaid => "ORPHAN_OVERPAID",
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, PaymentGatewayError> {
        match raw {
            "PENDING" => Ok(Self::Pending),
            "PAID" => Ok(Self::Paid),
            "SETTLED" => Ok(Self::Settled),
            "EXPIRED" => Ok(Self::Expired),
            "CANCELLED" => Ok(Self::Cancelled),
            "ORPHAN_OVERPAID" => Ok(Self::OrphanOverpaid),
            _ => Err(PaymentGatewayError::InvalidField { field: "status" }),
        }
    }

    /// Only `PENDING` intents may be cancelled (`E-252`).
    pub const fn is_cancellable(self) -> bool {
        matches!(self, Self::Pending)
    }
}

/// Source channel that delivered a payment status update (RFC 12B-4 §3.1–§3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookSourceKind {
    Webhook,
    ActivePull,
}

impl WebhookSourceKind {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Webhook => "WEBHOOK",
            Self::ActivePull => "ACTIVE_PULL",
        }
    }
}

/// Multi-vendor, branch-aware tenant payment profile specification (RFC 12B-4 §3.1).
#[derive(Clone, PartialEq, Eq)]
pub struct TenantPaymentProfileSpec {
    pub tenant_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: Option<[u8; UUID_LEN]>,
    pub routing_mode: ProviderRoutingMode,
    pub provider_code: String,
    pub provider_sub_account_id: String,
    pub masked_payout_account: String,
    pub lifecycle_status: ProfileLifecycleStatus,
    pub encrypted_credentials_blob: Option<Vec<u8>>,
}

impl fmt::Debug for TenantPaymentProfileSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let blob_marker = if self.encrypted_credentials_blob.is_some() {
            "Some([REDACTED])"
        } else {
            "None"
        };
        f.debug_struct("TenantPaymentProfileSpec")
            .field("tenant_id", &self.tenant_id)
            .field("profile_id", &self.profile_id)
            .field("location_id", &self.location_id)
            .field("routing_mode", &self.routing_mode)
            .field("provider_code", &self.provider_code)
            .field("provider_sub_account_id", &self.provider_sub_account_id)
            .field("masked_payout_account", &self.masked_payout_account)
            .field("lifecycle_status", &self.lifecycle_status)
            .field("encrypted_credentials_blob", &blob_marker)
            .finish()
    }
}

/// Request to create an online payment intent via a gateway adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayCreateIntentRequest {
    pub profile: TenantPaymentProfileSpec,
    pub intent_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub channel: PaymentIntentChannel,
    pub external_ref: String,
    pub gross_minor: u64,
    pub ttl_us: i64,
    pub now_us: i64,
}

/// Result returned by a gateway adapter upon creating a payment intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayCreateIntentResponse {
    pub provider_code: String,
    pub provider_sub_account_id: String,
    pub external_ref: String,
    pub channel: PaymentIntentChannel,
    pub status: PaymentIntentStatus,
    pub payment_instruction: String,
    pub expires_at_us: i64,
}

/// Request to actively poll gateway status (`query_status`, RFC 12B-4 §3.2 item 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayQueryStatusRequest {
    pub profile: TenantPaymentProfileSpec,
    pub external_ref: String,
    pub now_us: i64,
}

/// Request to cancel an unpaid payment intent (`E-252`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayCancelIntentRequest {
    pub profile: TenantPaymentProfileSpec,
    pub external_ref: String,
    pub now_us: i64,
}

/// Outcome returned when a pending intent is cancelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayCancelOutcome {
    pub external_ref: String,
    pub status: PaymentIntentStatus,
    pub cancelled_at_us: i64,
}

/// Name-value header pair supplied to webhook verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayWebhookHeader {
    pub name: String,
    pub value: String,
}

/// Raw incoming webhook payload and headers verified before any DB transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayWebhookRequest<'a> {
    pub provider_code: &'a str,
    pub headers: &'a [GatewayWebhookHeader],
    pub raw_body: &'a [u8],
    pub received_at_us: i64,
}

/// Verified vendor settlement amounts (`E-255`: MDR never guessed from percentages).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewaySettlementDetail {
    pub clearing_channel: ClearingChannel,
    pub settlement_bank_account: SettlementBankAccount,
    pub gross_minor: u64,
    pub mdr_fee_minor: u64,
    pub net_settled_minor: u64,
    pub settled_at_us: i64,
    pub settlement_ref: String,
}

/// Normalized status report produced by `query_status` (Active Pull).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayStatusReport {
    pub provider_code: String,
    pub provider_sub_account_id: String,
    pub external_ref: String,
    pub status: PaymentIntentStatus,
    pub source_kind: WebhookSourceKind,
    pub paid_at_us: Option<i64>,
    pub settlement: Option<GatewaySettlementDetail>,
}

/// Normalized event produced by `verify_and_parse_webhook`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayWebhookEvent {
    pub provider_code: String,
    pub provider_sub_account_id: String,
    pub external_ref: String,
    pub delivery_key: String,
    pub payload_sha256: [u8; 32],
    pub source_kind: WebhookSourceKind,
    pub status: PaymentIntentStatus,
    pub paid_at_us: Option<i64>,
    pub settlement: Option<GatewaySettlementDetail>,
}

/// Validates a non-empty, non-blank UTF-8 field without control characters.
pub fn validate_non_empty_text(
    value: &str,
    max_len: usize,
    field: &'static str,
) -> Result<(), PaymentGatewayError> {
    if value.is_empty()
        || value.len() > max_len
        || value.trim().is_empty()
        || value.chars().any(char::is_control)
    {
        return Err(PaymentGatewayError::InvalidField { field });
    }
    Ok(())
}

/// Validates a non-nil 16-byte UUID field.
pub fn validate_non_nil_uuid(
    id: &[u8; UUID_LEN],
    field: &'static str,
) -> Result<(), PaymentGatewayError> {
    if *id == NIL_UUID {
        return Err(PaymentGatewayError::InvalidField { field });
    }
    Ok(())
}

fn validate_profile_common(
    profile: &TenantPaymentProfileSpec,
    expected_provider_code: &str,
) -> Result<(), PaymentGatewayError> {
    validate_non_nil_uuid(&profile.tenant_id, "tenant_id")?;
    validate_non_nil_uuid(&profile.profile_id, "profile_id")?;
    if let Some(ref loc) = profile.location_id {
        validate_non_nil_uuid(loc, "profile.location_id")?;
    }
    if profile.routing_mode == ProviderRoutingMode::TenantOwnedCredentials {
        return Err(PaymentGatewayError::TenantOwnedCredentialsUnsupported);
    }
    if profile.encrypted_credentials_blob.is_some() {
        return Err(PaymentGatewayError::UnexpectedCredentialsBlob);
    }
    validate_non_empty_text(
        &profile.provider_code,
        MAX_PROVIDER_CODE_BYTES,
        "provider_code",
    )?;
    if profile.provider_code != expected_provider_code {
        return Err(PaymentGatewayError::ProviderMismatch);
    }
    validate_non_empty_text(
        &profile.provider_sub_account_id,
        MAX_SUB_ACCOUNT_ID_BYTES,
        "provider_sub_account_id",
    )?;
    validate_non_empty_text(
        &profile.masked_payout_account,
        MAX_MASKED_PAYOUT_BYTES,
        "masked_payout_account",
    )
}

/// Validates that a tenant profile may create a new intent for `location_id`.
pub fn validate_profile_for_intent_creation(
    profile: &TenantPaymentProfileSpec,
    expected_provider_code: &str,
    location_id: [u8; UUID_LEN],
) -> Result<(), PaymentGatewayError> {
    validate_profile_common(profile, expected_provider_code)?;
    validate_non_nil_uuid(&location_id, "location_id")?;
    if !profile.lifecycle_status.allows_intent_creation() {
        return Err(PaymentGatewayError::ProfileNotActiveForIntent {
            status: profile.lifecycle_status,
        });
    }
    if let Some(profile_loc) = profile.location_id {
        if profile_loc != location_id {
            return Err(PaymentGatewayError::ProfileLocationMismatch);
        }
    }
    Ok(())
}

/// Validates that a tenant profile may process status polling or webhook reconciliation.
pub fn validate_profile_for_status_or_webhook(
    profile: &TenantPaymentProfileSpec,
    expected_provider_code: &str,
) -> Result<(), PaymentGatewayError> {
    validate_profile_common(profile, expected_provider_code)?;
    if !profile.lifecycle_status.allows_reconciliation() {
        return Err(PaymentGatewayError::ProfileNotAllowedForReconciliation {
            status: profile.lifecycle_status,
        });
    }
    Ok(())
}

/// Validates vendor settlement amounts and online channel/bank pairing (`E-255`, RFC §4.2).
pub fn validate_settlement_detail(
    detail: &GatewaySettlementDetail,
) -> Result<(), PaymentGatewayError> {
    let valid_pair = matches!(
        (detail.clearing_channel, detail.settlement_bank_account),
        (
            ClearingChannel::QrisDynamic,
            SettlementBankAccount::BankQris | SettlementBankAccount::BankTransfer
        ) | (
            ClearingChannel::VirtualAccount,
            SettlementBankAccount::BankTransfer
        )
    );
    if !valid_pair {
        return Err(PaymentGatewayError::InvalidChannelBankCombination);
    }
    if detail.gross_minor == 0
        || detail.gross_minor > MAX_AMOUNT_MINOR
        || detail.net_settled_minor == 0
        || detail.net_settled_minor > MAX_AMOUNT_MINOR
        || detail.mdr_fee_minor > MAX_AMOUNT_MINOR
    {
        return Err(PaymentGatewayError::InvalidSettlementMath);
    }
    if detail.net_settled_minor.checked_add(detail.mdr_fee_minor) != Some(detail.gross_minor) {
        return Err(PaymentGatewayError::InvalidSettlementMath);
    }
    if detail.settled_at_us < 0 {
        return Err(PaymentGatewayError::InvalidField {
            field: "settled_at_us",
        });
    }
    validate_non_empty_text(
        &detail.settlement_ref,
        MAX_GATEWAY_REF_BYTES,
        "settlement_ref",
    )
}
