//! Domain types and error codes for Web Class B (`atago-wasm`, ADR-0141).

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, UUID_LEN};

/// Role permitted in the Web Class B browser interface (SAD 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebClassRole {
    BackofficeOwner,
    WebVirtualTerminalCashier,
}

/// Tenant vault tier and `WEB_VIRTUAL_TERMINAL` policy state (ADR-0128).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantVtPolicyState {
    Disabled,
    EnabledStandardOnly,
    LockedHighValue,
}

/// Deterministic error codes exposed to the Web Class B UI layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum WebErrorCode {
    OfflineFailClosed = 1,
    HighValueTenantForbidden = 2,
    WebVirtualTerminalDisabled = 3,
    InvalidCapabilityCert = 4,
    InvalidPayloadShape = 5,
    InvalidQuantityOrAmount = 6,
    AmountOverflow = 7,
    ApproverMustDifferFromActor = 8,
    Fido2UserVerificationRequired = 9,
    ForbiddenBrowserSecretStorage = 10,
    BufferLimitExceeded = 11,
    MalformedWireReply = 12,
    InvalidPublicKeyOrSignature = 13,
}

impl WebErrorCode {
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Read-only verification summary for a capability certificate (SAD 4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmVerifyReport {
    pub valid: bool,
    pub tenant_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub actions: Vec<String>,
    pub not_before_us: i64,
    pub not_after_us: i64,
}

/// One line item supplied by the Web Virtual Terminal UI (zero float, scaled by `QTY_SCALE = 10_000`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebCartLine {
    pub item_id: [u8; UUID_LEN],
    pub sku: String,
    pub item_name: String,
    pub unit_price_minor: i64,
    pub qty_scaled: i64,
}

/// Projected line item view rendered by the thin TypeScript UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebReceiptLineView {
    pub item_id: [u8; UUID_LEN],
    pub sku: String,
    pub item_name: String,
    pub unit_price_minor: i64,
    pub qty_scaled: i64,
    pub subtotal_minor: i64,
}

/// Complete integer-projected receipt preview computed inside `atago-wasm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebReceiptPreview {
    pub lines: Vec<WebReceiptLineView>,
    pub total_minor: i64,
    pub total_items_count: usize,
    pub step_up_required: bool,
}

/// Verified FIDO2 assertion bytes gathered from `navigator.credentials.get` (WebAuthn Level 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebFido2AssertionInput<'a> {
    pub actor_id: &'a [u8; UUID_LEN],
    pub challenge_id: &'a [u8; UUID_LEN],
    pub credential_id: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub client_data_json: &'a [u8],
    pub signature: &'a [u8],
    pub user_verified: bool,
}

/// Wire request input for `POST /v1/b/vt/events` (ADR-0129).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtEventWireInput<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub device_id: &'a [u8; UUID_LEN],
    pub event_id: &'a [u8; UUID_LEN],
    pub payload_cbor: &'a [u8],
    pub actor: WebFido2AssertionInput<'a>,
    pub approver: Option<WebFido2AssertionInput<'a>>,
}

/// Decoded wire reply from `POST /v1/b/vt/events` (ADR-0129).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtEventWireOutput {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub event_id: [u8; UUID_LEN],
    pub device_prev_hash: [u8; HASH_LEN],
    pub device_head_hash: [u8; HASH_LEN],
    pub occurred_at_us: i64,
    pub actor_witness_id: [u8; UUID_LEN],
    pub approver_witness_id: Option<[u8; UUID_LEN]>,
    pub server_now_micros: i64,
}

/// Decoded wire reply from `POST /v1/b/vt/challenge` (ADR-0128).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtChallengeWireOutput {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub challenge_id: [u8; UUID_LEN],
    pub challenge: [u8; HASH_LEN],
    pub expires_at_us: i64,
    pub server_now_micros: i64,
}

/// Decoded wire reply from `POST /v1/b/vt/policy` (ADR-0128).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantVtPolicyWireOutput {
    pub tenant_id: [u8; UUID_LEN],
    pub vault_tier_policy: String,
    pub web_virtual_terminal_enabled: bool,
    pub server_now_micros: i64,
}

/// Enrollment payload parameters for `POST /v1/b/vt/devices/enroll` (ADR-0128).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollVtDeviceWireInput<'a> {
    pub device_id: &'a [u8; UUID_LEN],
    pub ed25519_pub: &'a [u8; ED25519_PUBKEY_LEN],
    pub mldsa65_pub: &'a [u8],
    pub lease_expires_at_us: i64,
}

/// Capability certificate issuance parameters for `POST /v1/b/certs/issue` (ADR-0125).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueCapCertWireInput<'a> {
    pub cert_id: &'a [u8; UUID_LEN],
    pub subject_actor_id: &'a [u8; UUID_LEN],
    pub cert_cbor: &'a [u8],
    pub owner_sig_ed25519: &'a [u8; ED25519_SIG_LEN],
}
