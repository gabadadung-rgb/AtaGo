//! Unidirectional intent, view-state, session-lock, and time abstractions (`ADR-0122`, `ADR-0137`).
//!
//! Secret-bearing inputs implement custom `Debug` redacting PIN bytes, actor signers, and tokens.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use atago_core::ar_allocation::SpecificInvoiceAllocation;
use atago_core::ar_credit_common::CustomerPaymentMethod;
use atago_core::clock_drift_check::{CertValidityWindow, OfflinePolicy};
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN};
use atago_core::container_common::DepositRefundMethod;
use atago_core::container_deposit_refund::ContainerDepositRefundRow;
use atago_core::container_loan_return::ContainerLoanReturnRow;
use atago_core::debt_settlement::AllocationMode;
use atago_core::decision::RejectCode;
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::sale_container::ContainerRow;
use atago_core::sale_pricing::{RoundingDirection, TaxMode};
use atago_core::sale_v2::PriceBookCode;
use atago_core::sales_return::RefundMethod;
use atago_core::signer::SoftwareEd25519ActorSigner;
use atago_core::supplier_container_exchange::SupplierContainerExchangeRow;
use atago_core::tender_saga_takeover::TenderSagaTakeoverOutcome;
use atago_core::vault_policy::{ProtectionLevel, VaultPolicyOptions};
use atago_vault_platform::MemlockStatus;
use atago_vault_sql::projection::{
    LwwCatalogEpochCheckpoint, LwwCatalogSnapshotItem, LwwServerTailEvent,
};
use atago_vault_sql::recovery::{OutboxStatus, ReconcileReport};
use atago_vault_sql::tender_sagas::{TenderCompensationKind, TenderLegStatus, TenderSagaStatus};
use zeroize::Zeroizing;

use crate::constants::{DEFAULT_IDLE_TIMEOUT_SECS, DEFAULT_WORKER_TICK_MILLIS};
use crate::diagnostics::OperationalAlertView;
use crate::digital_payment_wire::ClientDpChannel;
use crate::edc_port::{EcrCardKind, StandaloneEdcSlipInput};
use crate::lan_transport::LanRuntimeConfig;
use crate::peer_roster::{RosterStatusView, StoreRosterSnapshot};
use crate::ppob_types::{
    ClientPpobIntentSnapshot, PpobDepositTopupRequest, PpobExecuteInput, PpobInquiryInput,
    PpobRefundRequest, PpobSaleRequest,
};
use crate::receipt::ReceiptViewState;
use crate::session::OwnerCostItemView;
use crate::spki_tls::SpkiPinSet;

/// Maximum allowed forward wall-clock jump relative to active monotonic server anchor (`5 minutes`).
pub const MAX_LOCAL_FORWARD_JUMP_US: i64 = 300_000_000;

/// Injectable monotonic & wall clock port (`no hidden clock` in core logic/tests).
pub trait TimeSource: Send + Sync + 'static {
    fn now_monotonic_micros(&self) -> u64;
    fn now_unix_micros(&self) -> i64;
}

/// Monotonic server anchor captured during session unlock or Jalur A/B sync (`lan-p2p-bounded-hlc-contract.md` §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionServerAnchor {
    pub last_server_now_us: i64,
    pub monotonic_at_sync_us: u64,
}

impl SessionServerAnchor {
    pub fn trusted_anchor_us(&self, now_monotonic_us: u64) -> Option<i64> {
        let elapsed_us = now_monotonic_us.checked_sub(self.monotonic_at_sync_us)?;
        let elapsed_i64 = i64::try_from(elapsed_us).ok()?;
        self.last_server_now_us.checked_add(elapsed_i64)
    }

    pub fn exceeds_forward_jump(&self, physical_now_us: i64, now_monotonic_us: u64) -> bool {
        let Some(anchor_us) = self.trusted_anchor_us(now_monotonic_us) else {
            return false;
        };
        let Some(limit_us) = anchor_us.checked_add(MAX_LOCAL_FORWARD_JUMP_US) else {
            return false;
        };
        physical_now_us > limit_us
    }
}

/// Real OS monotonic (`Instant`) + Unix wall clock (`SystemTime`).
#[derive(Debug, Clone)]
pub struct SystemTimeSource {
    epoch: Instant,
}

impl Default for SystemTimeSource {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemTimeSource {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }
}

impl TimeSource for SystemTimeSource {
    fn now_monotonic_micros(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn now_unix_micros(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(dur) => i64::try_from(dur.as_micros()).unwrap_or(i64::MAX),
            Err(_) => 0,
        }
    }
}

/// Jalur A HTTPS TLS 1.3 + SPKI-pinned sync configuration.
#[derive(Clone)]
pub struct JalurASyncConfig {
    pub endpoint_url: String,
    pub spki_pins: SpkiPinSet,
    pub bearer_session_id: Zeroizing<String>,
    pub ca_pem_path: Option<PathBuf>,
    pub ca_pem_bytes: Option<Vec<u8>>,
}

impl fmt::Debug for JalurASyncConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JalurASyncConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("spki_pins", &self.spki_pins)
            .field("bearer_session_id", &"<redacted>")
            .field("ca_pem_path", &self.ca_pem_path)
            .field("has_ca_pem_bytes", &self.ca_pem_bytes.is_some())
            .finish()
    }
}

/// Runtime engine configuration.
#[derive(Debug, Clone)]
pub struct EngineRuntimeConfig {
    pub store_name: String,
    pub device_id: DeviceId,
    pub tenant_id: [u8; 16],
    pub location_id: Option<[u8; 16]>,
    pub capabilities: EnabledCapabilities,
    pub lan: LanRuntimeConfig,
    pub pin_state_path: PathBuf,
    pub dek_blob_path: PathBuf,
    pub db_path: PathBuf,
    pub neuro_dir: Option<PathBuf>,
    pub idle_timeout_secs: u64,
    pub worker_tick_millis: u64,
    pub allow_oversell: bool,
    pub offline_policy: OfflinePolicy,
    pub policy_options: VaultPolicyOptions,
    pub jalur_a: Option<JalurASyncConfig>,
    pub trusted_server_roster_pub: Option<[u8; 32]>,
    pub trusted_owner_pub: Option<[u8; ED25519_PUBKEY_LEN]>,
}

impl EngineRuntimeConfig {
    pub fn new(
        store_name: impl Into<String>,
        device_id: DeviceId,
        tenant_id: [u8; 16],
        pin_state_path: PathBuf,
        dek_blob_path: PathBuf,
        db_path: PathBuf,
    ) -> Self {
        Self {
            store_name: store_name.into(),
            device_id,
            tenant_id,
            location_id: None,
            capabilities: EnabledCapabilities::default(),
            lan: LanRuntimeConfig::disabled(),
            pin_state_path,
            dek_blob_path,
            db_path,
            neuro_dir: None,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
            worker_tick_millis: DEFAULT_WORKER_TICK_MILLIS,
            allow_oversell: true,
            offline_policy: OfflinePolicy::default(),
            policy_options: VaultPolicyOptions::default(),
            jalur_a: None,
            trusted_server_roster_pub: None,
            trusted_owner_pub: None,
        }
    }

    pub fn with_jalur_a(mut self, cfg: JalurASyncConfig) -> Self {
        self.jalur_a = Some(cfg);
        self
    }

    pub fn with_trusted_server_roster_pub(mut self, pk: [u8; 32]) -> Self {
        self.trusted_server_roster_pub = Some(pk);
        self
    }

    pub fn with_trusted_owner_pub(mut self, pk: [u8; ED25519_PUBKEY_LEN]) -> Self {
        self.trusted_owner_pub = Some(pk);
        self
    }

    pub fn with_neuro_dir(mut self, neuro_dir: PathBuf) -> Self {
        self.neuro_dir = Some(neuro_dir);
        self
    }

    pub fn with_location_id(mut self, location_id: [u8; 16]) -> Self {
        self.location_id = Some(location_id);
        self
    }

    pub fn with_capabilities(mut self, capabilities: EnabledCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    pub fn with_offline_policy(mut self, offline_policy: OfflinePolicy) -> Self {
        self.offline_policy = offline_policy;
        self
    }
}

/// Active cashier Ed25519 actor key & local capability certificate window (`ADR-0111`).
pub struct ActorCredentials {
    pub signer: SoftwareEd25519ActorSigner,
    pub cert_validity: CertValidityWindow,
}

impl fmt::Debug for ActorCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActorCredentials")
            .field("actor_id", &"<redacted_actor>")
            .field("cert_validity", &self.cert_validity)
            .finish()
    }
}

/// Second-actor approver credentials for step-up actions (`sale_reversal`, `catalog_price_update`).
pub struct StepUpApproverCredentials {
    pub signer: SoftwareEd25519ActorSigner,
}

impl fmt::Debug for StepUpApproverCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpApproverCredentials")
            .field("approver_id", &"<redacted_approver>")
            .finish()
    }
}

/// Initial vault provisioning request carrying zeroized PIN buffer.
pub struct ProvisionVaultRequest {
    pub pin: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for ProvisionVaultRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvisionVaultRequest")
            .field("pin", &"<redacted>")
            .finish()
    }
}

/// Vault unlock request carrying zeroized PIN buffer and unlocked actor key.
pub struct UnlockVaultRequest {
    pub pin: Zeroizing<Vec<u8>>,
    pub actor: ActorCredentials,
}

impl fmt::Debug for UnlockVaultRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockVaultRequest")
            .field("pin", &"<redacted>")
            .field("actor", &self.actor)
            .finish()
    }
}

/// Cryptographic proof binding an owner-session unlock to a valid capability cert (`SAD §1 #7, §4.7`).
#[derive(Clone, PartialEq, Eq)]
pub enum OwnerSessionProof {
    DirectOwnerKey {
        cert_cbor: Vec<u8>,
        owner_sig_ed25519: [u8; ED25519_SIG_LEN],
        required_action: String,
    },
    OwnerSignedDelegation {
        cert_cbor: Vec<u8>,
        owner_sig_ed25519: [u8; ED25519_SIG_LEN],
        owner_pub: [u8; ED25519_PUBKEY_LEN],
        required_action: String,
    },
}

impl fmt::Debug for OwnerSessionProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DirectOwnerKey {
                cert_cbor,
                required_action,
                ..
            } => f
                .debug_struct("DirectOwnerKey")
                .field("cert_bytes_len", &cert_cbor.len())
                .field("required_action", required_action)
                .finish(),
            Self::OwnerSignedDelegation {
                cert_cbor,
                required_action,
                ..
            } => f
                .debug_struct("OwnerSignedDelegation")
                .field("cert_bytes_len", &cert_cbor.len())
                .field("required_action", required_action)
                .finish(),
        }
    }
}

/// Owner vault unlock request carrying zeroized PIN, actor signer, and owner capability proof.
pub struct UnlockOwnerVaultRequest {
    pub pin: Zeroizing<Vec<u8>>,
    pub actor: ActorCredentials,
    pub proof: OwnerSessionProof,
}

impl fmt::Debug for UnlockOwnerVaultRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockOwnerVaultRequest")
            .field("pin", &"<redacted>")
            .field("actor", &self.actor)
            .field("proof", &self.proof)
            .finish()
    }
}

/// Reason why the vault session transitioned to `SessionLocked` and zeroized RAM secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLockReason {
    IdleTimeout,
    ClockRollback,
    ShiftChange,
    PinWipe,
    RecoveryWipe,
}

/// High-level vault lock/provision status displayed by thin UIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultUiStatus {
    NotProvisioned,
    Locked,
    Unlocked,
    WipedLocked,
    RecoveryDrainOnly,
    ReEnrollRequired,
}

/// Multi-industry capability flags rendered by thin UIs (`multi-industry-kernel-and-sembako-contract.md` §2.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnabledCapabilities {
    pub uom_packaging: bool,
    pub fractional_scale_qty: bool,
    pub wholesale_price_tiers: bool,
    pub split_and_credit_payments: bool,
    pub returnable_containers: bool,
    /// Gate for the PPOB tab; off by default so non-PPOB presets show no dead button (`RFC 12B-5 P1`).
    pub ppob_enabled: bool,
    /// Prints a price-free picking slip next to the receipt (`RFC 12B-5 S1`).
    pub fulfillment_picking_slip: bool,
    /// Enables the guarded quick/provisional SKU button (`RFC 12B-5 P2`).
    pub quick_sku_enabled: bool,
}

/// Input quantity rule per UoM (`WholeUnitOnly` for DUS/RCG/BKS vs `FractionalScaled` for KG/LTR).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QtyInputRule {
    WholeUnitOnly,
    FractionalScaled { min_step_scaled: u64 },
}

/// Wholesale price tier metadata (`i64` minor units, zero floats).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceTierView {
    pub tier_code: String,
    pub min_qty_scaled: u64,
    pub unit_price_minor: i64,
}

/// Returnable container policy hook (LPG / gallon).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerPolicyView {
    pub container_item_id: ItemId,
    pub deposit_minor: i64,
    pub allow_loan: bool,
}

/// Sellable unit-of-measure option for a catalog item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UomOptionView {
    pub uom_code: String,
    pub barcode: Option<String>,
    pub base_units_per_unit_scaled: u64,
    pub qty_rule: QtyInputRule,
    pub unit_price_minor: i64,
    pub price_tiers: Vec<PriceTierView>,
    pub auto_unpack_from_parent: bool,
    pub container_policy: Option<ContainerPolicyView>,
}

/// Cashier-safe item view row (strictly omits `cost_price_minor`, `margin_minor`, and `payout_minor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogItemView {
    pub item_id: ItemId,
    pub base_uom_code: String,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: i64,
    pub stock_qty_scaled: i64,
    pub available_stock_scaled: i64,
    pub oversell_flag: bool,
    pub is_active: bool,
    pub uom_options: Vec<UomOptionView>,
}

/// Customer credit standing (`Active`, `OverdueWarning`, `Blocked`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomerCreditStatus {
    Active,
    OverdueWarning,
    Blocked,
}

/// Cashier-safe customer credit & container loan summary (`multi-industry-kernel-and-sembako-contract.md` §2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomerSummaryView {
    pub customer_id: [u8; 16],
    pub display_name: String,
    pub price_tier_code: String,
    pub credit_limit_minor: i64,
    pub active_ar_minor: i64,
    pub overdue_ar_minor: i64,
    pub available_credit_minor: i64,
    pub credit_status: CustomerCreditStatus,
    pub active_container_loans: u64,
}

/// One computed cart line item (`i64` minor units & `QTY_SCALE = 10_000`, zero floats).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CartLineView {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub uom_code: String,
    pub item_name: String,
    pub qty_scaled: u64,
    pub unit_price_minor: i64,
    pub subtotal_minor: i64,
}

/// Current cart state computed exclusively by Rust.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CartViewState {
    pub lines: Vec<CartLineView>,
    pub total_minor: i64,
    pub total_lines: usize,
}

/// Summary of one locally parked cart (`open bill`) belonging to the active cashier (Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkedCartSummaryView {
    pub cart_id: [u8; 16],
    pub label: String,
    pub total_lines: usize,
    pub total_minor: i64,
    pub updated_at_micros: i64,
}

/// One outbox row requiring user recovery action (`NeedsRecovery` or `Rejected(DeviceChainGap)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverableEventView {
    pub event_id: EventId,
    pub status: OutboxStatus,
    pub reject_code: Option<RejectCode>,
    pub requires_step_up: bool,
}

/// Summary of the local SQLCipher `sync_outbox`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboxSummaryView {
    pub pending_count: usize,
    pub sent_count: usize,
    pub acked_count: usize,
    pub rejected_count: usize,
    pub superseded_count: usize,
    pub needs_recovery_count: usize,
    pub chain_blocked: bool,
    pub recoverable_events: Vec<RecoverableEventView>,
}

/// Summary returned after one Jalur A sync cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncReport {
    pub uploaded_count: usize,
    pub newly_inserted_count: usize,
    pub reuploaded_missing_count: usize,
    pub reconcile: ReconcileReport,
}

/// Payment leg kind aligned with `RFC 12B-4 §2.3` (`E-231`, 8 methods).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentMethodKind {
    Cash,
    BankQris,
    BankTransfer,
    ArCredit,
    CustomerAdvance,
    DigitalClearing,
    EdcDebit,
    EdcCredit,
}

/// Single payment leg (`amount_minor > 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentLegInput {
    pub method: PaymentMethodKind,
    pub amount_minor: i64,
}

/// Step-up authorization reason code (`multi-industry-kernel-and-sembako-contract.md` §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpReason {
    DiscountOverThreshold,
    OpenPriceBelowMin,
    RoundingOverThreshold,
    CreditLimitExceeded,
    OverdueAccountOverride,
    NegativeStockOverride,
    ContainerLoanOverThreshold,
    StockAdjustmentOverThreshold,
}

/// Explicit step-up metadata bound into `body.ext.step_up`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepUpMetadata {
    pub reason: StepUpReason,
    pub threshold_value: i64,
    pub observed_value: i64,
}

/// Single-intent schema-2 checkout request (`sale` / `sale_authorized`, `ADR-0169` D2 & D5).
pub struct SaleV2CheckoutRequest {
    pub client_intent_id: [u8; 16],
    pub order_label: String,
    pub price_book_code: PriceBookCode,
    pub customer_id: Option<[u8; 16]>,
    pub tax_mode: TaxMode,
    pub service_charge_bps: u64,
    pub tax_bps: u64,
    pub manual_discount_minor: u64,
    pub rounding_direction: RoundingDirection,
    pub rounding_minor: u64,
    pub cash_received_minor: Option<i64>,
    pub payment_legs: Vec<PaymentLegInput>,
    pub containers: Vec<ContainerRow>,
    pub container_sales_minor: u64,
    pub container_deposit_minor: u64,
    pub step_up: Option<(StepUpApproverCredentials, StepUpMetadata)>,
}

impl fmt::Debug for SaleV2CheckoutRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaleV2CheckoutRequest")
            .field("client_intent_id", &self.client_intent_id)
            .field("payment_legs_len", &self.payment_legs.len())
            .field("containers_len", &self.containers.len())
            .field("has_step_up", &self.step_up.is_some())
            .finish()
    }
}

/// One returned item line inside [`SalesReturnRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalesReturnLineInput {
    pub item_id: ItemId,
    pub uom_code: String,
    pub qty_scaled: u64,
    pub base_qty_scaled: u64,
    pub refund_minor: u64,
    pub restock: bool,
    pub serial_numbers: Vec<String>,
}

/// Single-intent partial sales return request (`sales_return`, step-up required).
pub struct SalesReturnRequest {
    pub original_sale_event_id: EventId,
    pub refund_method: RefundMethod,
    pub customer_id: Option<[u8; 16]>,
    pub tax_refund_minor: u64,
    pub lines: Vec<SalesReturnLineInput>,
    pub approver: StepUpApproverCredentials,
}

impl fmt::Debug for SalesReturnRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalesReturnRequest")
            .field("original_sale_event_id", &self.original_sale_event_id)
            .field("lines_len", &self.lines.len())
            .finish()
    }
}

/// Single-intent customer deposit request (`customer_deposit_in`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomerDepositRequest {
    pub customer_id: [u8; 16],
    pub amount_minor: u64,
    pub method: CustomerPaymentMethod,
    pub note: String,
}

/// Single-intent customer AR debt settlement request (`debt_settlement`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebtSettlementRequest {
    pub customer_id: [u8; 16],
    pub allocation_mode: AllocationMode,
    pub allow_advance_credit: bool,
    pub paid_minor: u64,
    pub ar_minor: u64,
    pub advance_minor: u64,
    pub method: CustomerPaymentMethod,
    pub specific_invoices: Vec<SpecificInvoiceAllocation>,
}

/// Single-intent container loan return request (`container_loan_return`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerLoanReturnRequest {
    pub customer_id: [u8; 16],
    pub note: String,
    pub rows: Vec<ContainerLoanReturnRow>,
}

/// Single-intent container deposit refund request (`container_deposit_refund`, step-up required).
pub struct ContainerDepositRefundRequest {
    pub customer_id: Option<[u8; 16]>,
    pub method: DepositRefundMethod,
    pub note: String,
    pub rows: Vec<ContainerDepositRefundRow>,
    pub approver: StepUpApproverCredentials,
}

impl fmt::Debug for ContainerDepositRefundRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContainerDepositRefundRequest")
            .field("has_customer", &self.customer_id.is_some())
            .field("rows_len", &self.rows.len())
            .finish()
    }
}

/// Single-intent supplier container exchange request (`supplier_container_exchange`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplierContainerExchangeRequest {
    pub supplier_id: [u8; 16],
    pub supplier_ref: String,
    pub note: String,
    pub rows: Vec<SupplierContainerExchangeRow>,
    pub cash_drawer_minor: u64,
    pub cash_vault_minor: u64,
    pub ap_supplier_minor: u64,
}

/// Cashier-safe view of one tender leg inside an active [`TenderSagaView`] (Zero-HPP, Zero-PAN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenderLegView {
    pub leg_id: [u8; 16],
    pub method: PaymentMethodKind,
    pub amount_minor: i64,
    pub external_ref: String,
    pub status: TenderLegStatus,
    pub payment_instruction: Option<String>,
    pub expires_at_us: Option<i64>,
    pub va_invoice_authorized: bool,
    pub compensation_kind: Option<TenderCompensationKind>,
    pub compensation_reference: Option<String>,
}

/// Cashier-safe view of the active multi-payment `TenderSaga` (`RFC 12B-4 §2.4`, Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenderSagaView {
    pub saga_id: [u8; 16],
    pub owner_actor_id: ActorId,
    pub status: TenderSagaStatus,
    pub bill_snapshot_digest: [u8; 32],
    pub net_payable_minor: i64,
    pub captured_total_minor: i64,
    pub remaining_payable_minor: i64,
    pub captured_external_legs_count: usize,
    pub pending_external_legs_count: usize,
    pub price_frozen: bool,
    pub legs: Vec<TenderLegView>,
    pub sealed_sale_event_id: Option<EventId>,
    pub takeover_event_id: Option<EventId>,
}

/// Cashier-safe summary of a cross-shift `TenderSaga` awaiting supervisor takeover (`E-258`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimableTenderSagaView {
    pub saga_id: [u8; 16],
    pub from_actor_id: ActorId,
    pub status: TenderSagaStatus,
    pub net_payable_minor: i64,
    pub captured_total_minor: i64,
    pub captured_external_legs_count: usize,
    pub pending_external_legs_count: usize,
    pub updated_at_micros: i64,
}

/// Parameters to start a persistent `TenderSaga` over the current cart (`RFC 12B-4 §2.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginTenderSagaRequest {
    pub saga_id: [u8; 16],
    pub order_label: String,
    pub price_book_code: PriceBookCode,
    pub customer_id: Option<[u8; 16]>,
    pub tax_mode: TaxMode,
    pub service_charge_bps: u64,
    pub tax_bps: u64,
    pub manual_discount_minor: u64,
    pub rounding_direction: RoundingDirection,
    pub rounding_minor: u64,
    pub containers: Vec<ContainerRow>,
    pub container_sales_minor: u64,
    pub container_deposit_minor: u64,
}

/// Parameters to record compensation evidence for a captured external leg during saga abort.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordCompensationRequest {
    pub leg_id: [u8; 16],
    pub kind: TenderCompensationKind,
    pub reference: String,
}

/// Parameters for supervisor step-up takeover of another cashier's `TenderSaga` (`E-258`).
pub struct TakeoverTenderSagaRequest {
    pub saga_id: [u8; 16],
    pub outcome: TenderSagaTakeoverOutcome,
    pub note: String,
    pub approver: StepUpApproverCredentials,
}

impl fmt::Debug for TakeoverTenderSagaRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TakeoverTenderSagaRequest")
            .field("saga_id", &self.saga_id)
            .field("outcome", &self.outcome)
            .finish()
    }
}

/// Full deterministic view snapshot rendered by thin UIs (`Kotlin`, `Swift`, `Slint/Iced`, `TS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppViewState {
    pub session_epoch: u64,
    pub capabilities: EnabledCapabilities,
    pub vault_status: VaultUiStatus,
    pub lock_reason: Option<SessionLockReason>,
    pub protection_level: Option<ProtectionLevel>,
    pub protection_label: Option<String>,
    pub memlock_status: Option<MemlockStatus>,
    pub active_actor_id: Option<ActorId>,
    pub store_name: String,
    pub device_id: DeviceId,
    pub server_anchor: Option<SessionServerAnchor>,
    pub catalog: Vec<CatalogItemView>,
    pub cart: CartViewState,
    pub parked_carts: Vec<ParkedCartSummaryView>,
    pub active_tender_saga: Option<TenderSagaView>,
    pub claimable_tender_sagas: Vec<ClaimableTenderSagaView>,
    pub active_ppob_intent: Option<ClientPpobIntentSnapshot>,
    pub selected_customer: Option<CustomerSummaryView>,
    pub last_receipt: Option<ReceiptViewState>,
    pub outbox: OutboxSummaryView,
    pub operational_alerts: Vec<OperationalAlertView>,
    pub last_sync_error: Option<String>,
    pub roster_status: RosterStatusView,
}

/// All intents sent from thin UIs into `atago-client-engine`.
pub enum Intent {
    ProvisionVault(ProvisionVaultRequest),
    UnlockVault(UnlockVaultRequest),
    UnlockOwnerVault(UnlockOwnerVaultRequest),
    EnrollOwnerV2(crate::vault_v2_types::EnrollOwnerV2Request),
    EnrollCashierV2(crate::vault_v2_types::EnrollCashierV2Request),
    RevokeCashierSlotV2(crate::vault_v2_types::RevokeCashierSlotV2Request),
    ChangeOwnerPinV2(crate::vault_v2_types::ChangeOwnerPinV2Request),
    UnlockVaultV2(crate::vault_v2_types::UnlockVaultV2Request),
    UnlockOwnerVaultV2(crate::vault_v2_types::UnlockOwnerVaultV2Request),
    DowngradeToCashier,
    LoadOwnerCostItems {
        items: Vec<OwnerCostItemView>,
    },
    RecordActivity,
    CheckIdleTimer,
    LockShiftChange,
    LockIdle,
    LoadCatalogSnapshot {
        snapshot: Vec<LwwCatalogSnapshotItem>,
        quarantined_ids: BTreeSet<EventId>,
    },
    LoadCatalogEpochLww {
        checkpoint: Option<Box<LwwCatalogEpochCheckpoint>>,
        server_tail: Vec<LwwServerTailEvent>,
        quarantined_ids: BTreeSet<EventId>,
    },
    UpsertCatalogItem {
        item_id: ItemId,
        sku: Option<String>,
        item_name: Option<String>,
        selling_price_minor: Option<i64>,
        is_active: Option<bool>,
    },
    UpdateCatalogPrice {
        item_id: ItemId,
        selling_price_minor: Option<i64>,
        is_active: Option<bool>,
        approver: StepUpApproverCredentials,
    },
    AddCartItem {
        item_id: ItemId,
        qty_scaled: u64,
    },
    SetCartItemQty {
        item_id: ItemId,
        qty_scaled: u64,
    },
    RemoveCartItem {
        item_id: ItemId,
    },
    ClearCart,
    ParkActiveCart {
        label: Option<String>,
    },
    ResumeParkedCart {
        cart_id: [u8; 16],
    },
    DiscardParkedCart {
        cart_id: [u8; 16],
    },
    CheckoutSale {
        cash_received_minor: Option<i64>,
    },
    CheckoutSaleWithHooks {
        client_intent_id: [u8; 16],
        cash_received_minor: Option<i64>,
        payment_legs: Vec<PaymentLegInput>,
        rounding_minor: i64,
        manual_discount_minor: i64,
        customer_id: Option<[u8; 16]>,
        step_up: Option<(StepUpApproverCredentials, StepUpMetadata)>,
    },
    CheckoutSaleV2(Box<SaleV2CheckoutRequest>),
    VoidSale {
        parent_event_id: EventId,
        approver: StepUpApproverCredentials,
    },
    RecordSalesReturn(Box<SalesReturnRequest>),
    RecordCustomerDeposit(CustomerDepositRequest),
    RecordDebtSettlement(DebtSettlementRequest),
    RecordContainerLoanReturn(ContainerLoanReturnRequest),
    RecordContainerDepositRefund(Box<ContainerDepositRefundRequest>),
    RecordSupplierContainerExchange(SupplierContainerExchangeRequest),
    SyncNow,
    ResignRecoveryEvent {
        original_event_id: EventId,
        approver: Option<StepUpApproverCredentials>,
    },
    AbandonRecoveryEvent {
        original_event_id: EventId,
    },
    LoadStoreRoster {
        snapshot: StoreRosterSnapshot,
        trusted_server_roster_pub: Option<[u8; 32]>,
    },
    IngestPeerEnvelope {
        envelope_cbor: Vec<u8>,
    },
    BeginTenderSaga(Box<BeginTenderSagaRequest>),
    CaptureStandaloneEdcLeg {
        amount_minor: i64,
        slip: StandaloneEdcSlipInput,
    },
    CaptureEcrEdcLeg {
        amount_minor: i64,
        card_kind: EcrCardKind,
        ecr_idempotency_key: String,
    },
    InquireLastEcrTx {
        leg_id: [u8; 16],
    },
    CreateDigitalPaymentLeg {
        intent_id: [u8; 16],
        profile_id: [u8; 16],
        channel: ClientDpChannel,
        amount_minor: i64,
        ttl_us: Option<i64>,
    },
    PollDigitalPaymentLeg {
        intent_id: [u8; 16],
    },
    CancelDigitalPaymentLeg {
        intent_id: [u8; 16],
    },
    AuthorizeVirtualAccountInvoice {
        intent_id: [u8; 16],
    },
    AddResidualTenderLeg {
        method: PaymentMethodKind,
        amount_minor: i64,
        external_ref: String,
    },
    RemoveUnsealedLocalLeg {
        leg_id: [u8; 16],
    },
    SealTenderSaga {
        cash_received_minor: Option<i64>,
        step_up: Option<(StepUpApproverCredentials, StepUpMetadata)>,
    },
    AbortTenderSaga,
    RecordTenderLegCompensation(RecordCompensationRequest),
    TakeoverTenderSaga(Box<TakeoverTenderSagaRequest>),
    PpobInquiry(Box<PpobInquiryInput>),
    ExecutePpobOrder(Box<PpobExecuteInput>),
    PollPpobOrderStatus {
        intent_id: [u8; 16],
    },
    RecordPpobSale(Box<PpobSaleRequest>),
    RecordPpobRefund(Box<PpobRefundRequest>),
    RecordPpobDepositTopup(Box<PpobDepositTopupRequest>),
    OpenShift {
        opening_cash_minor: u64,
        location_id: Option<[u8; 16]>,
    },
}

impl fmt::Debug for Intent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProvisionVault(r) => f.debug_tuple("ProvisionVault").field(r).finish(),
            Self::UnlockVault(r) => f.debug_tuple("UnlockVault").field(r).finish(),
            Self::UnlockOwnerVault(r) => f.debug_tuple("UnlockOwnerVault").field(r).finish(),
            Self::EnrollOwnerV2(r) => f.debug_tuple("EnrollOwnerV2").field(r).finish(),
            Self::EnrollCashierV2(r) => f.debug_tuple("EnrollCashierV2").field(r).finish(),
            Self::RevokeCashierSlotV2(r) => f.debug_tuple("RevokeCashierSlotV2").field(r).finish(),
            Self::ChangeOwnerPinV2(r) => f.debug_tuple("ChangeOwnerPinV2").field(r).finish(),
            Self::UnlockVaultV2(r) => f.debug_tuple("UnlockVaultV2").field(r).finish(),
            Self::UnlockOwnerVaultV2(r) => f.debug_tuple("UnlockOwnerVaultV2").field(r).finish(),
            Self::DowngradeToCashier => write!(f, "DowngradeToCashier"),
            Self::LoadOwnerCostItems { items } => f
                .debug_struct("LoadOwnerCostItems")
                .field("items_len", &items.len())
                .finish(),
            Self::RecordActivity => write!(f, "RecordActivity"),
            Self::CheckIdleTimer => write!(f, "CheckIdleTimer"),
            Self::LockShiftChange => write!(f, "LockShiftChange"),
            Self::LockIdle => write!(f, "LockIdle"),
            Self::LoadCatalogSnapshot { .. } => write!(f, "LoadCatalogSnapshot(..)"),
            Self::LoadCatalogEpochLww { .. } => write!(f, "LoadCatalogEpochLww(..)"),
            Self::UpsertCatalogItem { item_id, .. } => f
                .debug_struct("UpsertCatalogItem")
                .field("item_id", item_id)
                .finish(),
            Self::UpdateCatalogPrice { item_id, .. } => f
                .debug_struct("UpdateCatalogPrice")
                .field("item_id", item_id)
                .finish(),
            Self::AddCartItem {
                item_id,
                qty_scaled,
            } => f
                .debug_struct("AddCartItem")
                .field("item_id", item_id)
                .field("qty_scaled", qty_scaled)
                .finish(),
            Self::SetCartItemQty {
                item_id,
                qty_scaled,
            } => f
                .debug_struct("SetCartItemQty")
                .field("item_id", item_id)
                .field("qty_scaled", qty_scaled)
                .finish(),
            Self::RemoveCartItem { item_id } => f
                .debug_struct("RemoveCartItem")
                .field("item_id", item_id)
                .finish(),
            Self::ClearCart => write!(f, "ClearCart"),
            Self::ParkActiveCart { label } => f
                .debug_struct("ParkActiveCart")
                .field("has_label", &label.is_some())
                .finish(),
            Self::ResumeParkedCart { cart_id } => f
                .debug_struct("ResumeParkedCart")
                .field("cart_id", cart_id)
                .finish(),
            Self::DiscardParkedCart { cart_id } => f
                .debug_struct("DiscardParkedCart")
                .field("cart_id", cart_id)
                .finish(),
            Self::CheckoutSale { .. } => write!(f, "CheckoutSale(..)"),
            Self::CheckoutSaleWithHooks {
                client_intent_id, ..
            } => f
                .debug_struct("CheckoutSaleWithHooks")
                .field("client_intent_id", client_intent_id)
                .finish(),
            Self::CheckoutSaleV2(req) => f.debug_tuple("CheckoutSaleV2").field(req).finish(),
            Self::VoidSale {
                parent_event_id, ..
            } => f
                .debug_struct("VoidSale")
                .field("parent_event_id", parent_event_id)
                .finish(),
            Self::RecordSalesReturn(req) => f.debug_tuple("RecordSalesReturn").field(req).finish(),
            Self::RecordCustomerDeposit(req) => {
                f.debug_tuple("RecordCustomerDeposit").field(req).finish()
            }
            Self::RecordDebtSettlement(req) => {
                f.debug_tuple("RecordDebtSettlement").field(req).finish()
            }
            Self::RecordContainerLoanReturn(req) => f
                .debug_tuple("RecordContainerLoanReturn")
                .field(req)
                .finish(),
            Self::RecordContainerDepositRefund(req) => f
                .debug_tuple("RecordContainerDepositRefund")
                .field(req)
                .finish(),
            Self::RecordSupplierContainerExchange(req) => f
                .debug_tuple("RecordSupplierContainerExchange")
                .field(req)
                .finish(),
            Self::SyncNow => write!(f, "SyncNow"),
            Self::ResignRecoveryEvent {
                original_event_id, ..
            } => f
                .debug_struct("ResignRecoveryEvent")
                .field("original_event_id", original_event_id)
                .finish(),
            Self::AbandonRecoveryEvent { original_event_id } => f
                .debug_struct("AbandonRecoveryEvent")
                .field("original_event_id", original_event_id)
                .finish(),
            Self::LoadStoreRoster { snapshot, .. } => f
                .debug_struct("LoadStoreRoster")
                .field("roster_seq", &snapshot.roster_seq)
                .finish(),
            Self::IngestPeerEnvelope { envelope_cbor } => f
                .debug_struct("IngestPeerEnvelope")
                .field("bytes_len", &envelope_cbor.len())
                .finish(),
            Self::BeginTenderSaga(req) => f.debug_tuple("BeginTenderSaga").field(req).finish(),
            Self::CaptureStandaloneEdcLeg { amount_minor, .. } => f
                .debug_struct("CaptureStandaloneEdcLeg")
                .field("amount_minor", amount_minor)
                .finish(),
            Self::CaptureEcrEdcLeg {
                amount_minor,
                card_kind,
                ..
            } => f
                .debug_struct("CaptureEcrEdcLeg")
                .field("amount_minor", amount_minor)
                .field("card_kind", card_kind)
                .finish(),
            Self::InquireLastEcrTx { leg_id } => f
                .debug_struct("InquireLastEcrTx")
                .field("leg_id", leg_id)
                .finish(),
            Self::CreateDigitalPaymentLeg {
                intent_id,
                channel,
                amount_minor,
                ..
            } => f
                .debug_struct("CreateDigitalPaymentLeg")
                .field("intent_id", intent_id)
                .field("channel", channel)
                .field("amount_minor", amount_minor)
                .finish(),
            Self::PollDigitalPaymentLeg { intent_id } => f
                .debug_struct("PollDigitalPaymentLeg")
                .field("intent_id", intent_id)
                .finish(),
            Self::CancelDigitalPaymentLeg { intent_id } => f
                .debug_struct("CancelDigitalPaymentLeg")
                .field("intent_id", intent_id)
                .finish(),
            Self::AuthorizeVirtualAccountInvoice { intent_id } => f
                .debug_struct("AuthorizeVirtualAccountInvoice")
                .field("intent_id", intent_id)
                .finish(),
            Self::AddResidualTenderLeg {
                method,
                amount_minor,
                ..
            } => f
                .debug_struct("AddResidualTenderLeg")
                .field("method", method)
                .field("amount_minor", amount_minor)
                .finish(),
            Self::RemoveUnsealedLocalLeg { leg_id } => f
                .debug_struct("RemoveUnsealedLocalLeg")
                .field("leg_id", leg_id)
                .finish(),
            Self::SealTenderSaga { .. } => write!(f, "SealTenderSaga(..)"),
            Self::AbortTenderSaga => write!(f, "AbortTenderSaga"),
            Self::RecordTenderLegCompensation(req) => f
                .debug_tuple("RecordTenderLegCompensation")
                .field(req)
                .finish(),
            Self::TakeoverTenderSaga(req) => {
                f.debug_tuple("TakeoverTenderSaga").field(req).finish()
            }
            Self::PpobInquiry(req) => f.debug_tuple("PpobInquiry").field(req).finish(),
            Self::ExecutePpobOrder(req) => f.debug_tuple("ExecutePpobOrder").field(req).finish(),
            Self::PollPpobOrderStatus { intent_id } => f
                .debug_struct("PollPpobOrderStatus")
                .field("intent_id", intent_id)
                .finish(),
            Self::RecordPpobSale(req) => f.debug_tuple("RecordPpobSale").field(req).finish(),
            Self::RecordPpobRefund(req) => f.debug_tuple("RecordPpobRefund").field(req).finish(),
            Self::RecordPpobDepositTopup(req) => {
                f.debug_tuple("RecordPpobDepositTopup").field(req).finish()
            }
            Self::OpenShift {
                opening_cash_minor,
                location_id,
            } => f
                .debug_struct("OpenShift")
                .field("opening_cash_minor", opening_cash_minor)
                .field("has_location_id", &location_id.is_some())
                .finish(),
        }
    }
}

/// Events emitted asynchronously from the worker engine toward the thin UI observer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    StateUpdated(AppViewState),
    ReceiptIssued {
        session_epoch: u64,
        receipt: ReceiptViewState,
    },
    SessionLocked {
        reason: SessionLockReason,
        state: AppViewState,
    },
    SyncCompleted {
        report: SyncReport,
        state: AppViewState,
    },
    CommandFailed {
        session_epoch: u64,
        command_name: &'static str,
        message: String,
    },
}
