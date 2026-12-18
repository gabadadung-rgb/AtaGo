//! Owner-only review inbox & staged onboarding types (`RFC 12B-5 P2`, `SPEC-12B1B-006`).
//!
//! These structs belong exclusively to `Session<Owner>` flows inside `atago-client-engine`
//! and MUST NOT be exposed on Cashier-facing `atago-ffi`, `atago-agent`, or `atago-wasm` DTOs.

use atago_core::constants::UUID_LEN;
use atago_core::ids::{ActorId, ItemId};
use atago_vault_sql::onboarding_steps::{OnboardingStepKind, OnboardingStepStatus};
use atago_vault_sql::review_resolutions::ReviewResolutionKind;

use crate::error::ClientEngineError;
use crate::session::{Owner, Session};

/// Default basis-point weight persisted to neuro alias stores when merging a Quick SKU.
pub const DEFAULT_MERGE_ALIAS_WEIGHT_BPS: u16 = 9_500;
const MAX_SERIAL_NUMBER_BYTES: usize = 128;
const SERIAL_REVIEW_KEY_DOMAIN: &[u8] = b"ATAGO_SERIAL_REVIEW_KEY_V1:";
const OVERSELL_REVIEW_KEY_DOMAIN: &[u8] = b"ATAGO_OVERSELL_REVIEW_KEY_V1:";
const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Derives a fixed 32-byte domain-separated BLAKE3 storage key binding an oversell review
/// resolution to `(item_id, stock_qty_scaled)` so recurring oversells resurface.
pub fn oversell_review_storage_key(item_id: &ItemId, stock_qty_scaled: i64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(OVERSELL_REVIEW_KEY_DOMAIN);
    hasher.update(item_id.as_bytes());
    hasher.update(&stock_qty_scaled.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Classification of a serial anomaly surfaced in `OwnerReviewInbox` (`SPEC-12B1B-006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialAnomalyKind {
    DuplicateInbound,
    OutboundWithoutPriorInbound,
    CatalogPendingAtIngest,
}

/// Stable composite key identifying one serial anomaly item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialReviewKey {
    pub item_id: ItemId,
    pub serial_number: String,
}

impl SerialReviewKey {
    /// Derives a fixed 32-byte domain-separated BLAKE3 storage key for `owner_review_resolutions`.
    pub fn to_storage_key(&self) -> Result<Vec<u8>, ClientEngineError> {
        let trimmed = self.serial_number.trim();
        let invalid = *self.item_id.as_bytes() == NIL_ID
            || trimmed.is_empty()
            || trimmed.len() > MAX_SERIAL_NUMBER_BYTES
            || self.serial_number.chars().any(char::is_control);
        if invalid {
            return Err(ClientEngineError::InvalidReviewKey);
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(SERIAL_REVIEW_KEY_DOMAIN);
        hasher.update(self.item_id.as_bytes());
        hasher.update(trimmed.as_bytes());
        Ok(hasher.finalize().as_bytes().to_vec())
    }
}

/// One pending serial anomaly item awaiting Owner review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialReviewItem {
    pub key: SerialReviewKey,
    pub kind: SerialAnomalyKind,
    pub detected_at_micros: i64,
}

/// Pluggable port supplying server-derived serial anomalies into `OwnerReviewInbox` (`SPEC-12B1B-006`).
pub trait SerialReviewSource {
    fn pending_serial_reviews(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<SerialReviewItem>, ClientEngineError>;

    fn resolve_serial_review(
        &mut self,
        tenant_id: &[u8; UUID_LEN],
        key: &SerialReviewKey,
        resolution: ReviewResolutionKind,
    ) -> Result<(), ClientEngineError>;
}

/// Default no-op serial anomaly source when no server anomaly feed is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptySerialReviewSource;

impl SerialReviewSource for EmptySerialReviewSource {
    fn pending_serial_reviews(
        &self,
        _tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<SerialReviewItem>, ClientEngineError> {
        Ok(Vec::new())
    }

    fn resolve_serial_review(
        &mut self,
        _tenant_id: &[u8; UUID_LEN],
        _key: &SerialReviewKey,
        _resolution: ReviewResolutionKind,
    ) -> Result<(), ClientEngineError> {
        Ok(())
    }
}

/// One pending provisional (Quick) SKU awaiting Owner merge or dismissal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickSkuReviewItem {
    pub item_id: ItemId,
    pub created_by: ActorId,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub stock_qty_scaled: i64,
    pub created_at_micros: i64,
}

/// One locally oversold catalog item (`oversell_flag == true`) awaiting Owner review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OversellReviewItem {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub stock_qty_scaled: i64,
}

/// Aggregated Owner-only review inbox covering all three operational anomaly queues.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnerReviewInbox {
    pub quick_skus: Vec<QuickSkuReviewItem>,
    pub oversells: Vec<OversellReviewItem>,
    pub serial_anomalies: Vec<SerialReviewItem>,
}

impl OwnerReviewInbox {
    /// Total unresolved items across Quick SKU, Oversell, and Serial Anomaly queues.
    pub fn total_pending(&self) -> usize {
        self.quick_skus
            .len()
            .saturating_add(self.oversells.len())
            .saturating_add(self.serial_anomalies.len())
    }
}

/// Target item selected for resolution inside `OwnerReviewInbox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveReviewTarget {
    QuickSkuDismiss { item_id: ItemId },
    Oversell { item_id: ItemId },
    SerialAnomaly { key: SerialReviewKey },
}

/// Owner decision request over one `OwnerReviewInbox` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveReviewRequest {
    pub target: ResolveReviewTarget,
    pub resolution: ReviewResolutionKind,
}

/// Request to merge a provisional Quick SKU into an active canonical catalog item (*append-only*).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeQuickSkuRequest {
    pub provisional_item_id: ItemId,
    pub canonical_item_id: ItemId,
    pub alias_text: Option<String>,
    pub alias_weight_bps: Option<u16>,
}

/// Result of `ClientEngineCore::owner_merge_quick_sku`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeQuickSkuOutcome {
    pub provisional_item_id: ItemId,
    pub canonical_item_id: ItemId,
    pub alias_persisted: bool,
    pub already_merged: bool,
    pub stock_review_needed: bool,
    pub provisional_stock_qty_scaled: i64,
}

/// Progress snapshot of one staged opening-balance onboarding step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnboardingStepProgress {
    pub step: OnboardingStepKind,
    pub status: OnboardingStepStatus,
    pub draft_id: Option<[u8; UUID_LEN]>,
    pub updated_at_micros: Option<i64>,
}

/// Full 4-stage onboarding progress (`Sell First, Reconcile Later`, `RFC 12B-5 P2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnboardingProgress {
    pub steps: Vec<OnboardingStepProgress>,
    pub completed_count: usize,
    pub total_steps: usize,
}

/// Typestate proof helper: reading an `OwnerReviewInbox` badge requires `Session<Owner>`.
///
/// A `Session<Cashier>` is rejected at compile time:
///
/// ```compile_fail
/// use atago_client_engine::{owner_inbox_pending_count, Cashier, OwnerReviewInbox, Session};
/// fn must_not_compile(session: &Session<Cashier>, inbox: &OwnerReviewInbox) -> usize {
///     owner_inbox_pending_count(session, inbox)
/// }
/// ```
pub fn owner_inbox_pending_count(_owner: &Session<Owner>, inbox: &OwnerReviewInbox) -> usize {
    inbox.total_pending()
}
