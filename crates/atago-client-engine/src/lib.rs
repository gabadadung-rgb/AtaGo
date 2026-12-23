//! AtaGO Shared Rust Core Client Engine (`SAD §2.1, §5, §6, §6.2, §12, §13; ADR-0122, ADR-0137`).
//!
//! All cashier arithmetic (`i64` minor units & `QTY_SCALE = 10_000`), event assembly & signing
//! (`"sale"`, `"sale_reversal"`, LWW `"catalog_*"`), `ReceiptViewState` rendering, `IdleLock`
//! secret zeroization, and Jalur A TLS 1.3 + SPKI-pinned synchronization execute off the UI thread.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

pub mod blackbox;
pub mod blackbox_policy;
pub mod blackbox_runtime;
pub mod blackbox_seal;
pub mod blackbox_slots;
pub mod blackbox_writer;
pub mod constants;
pub mod diagnostics;
pub mod digital_payment_wire;
pub mod edc_port;
pub mod engine_core;
pub mod error;
pub mod fulfillment_guard;
pub mod fulfillment_lan;
pub mod grosir;
pub mod industry_preset;
pub mod lan_body_codec;
pub mod lan_bucket;
pub mod lan_bucket_build;
pub mod lan_bucket_sync;
pub mod lan_certificate;
pub mod lan_frames;
pub mod lan_hello;
pub mod lan_registry;
pub mod lan_runtime;
pub mod lan_transport;
pub mod neuro_types;
pub mod neuro_wire;
pub mod onboarding;
pub mod owner_payment_inbox;
mod owner_snapshot;
pub mod peer_envelope;
pub mod peer_hlc;
pub mod peer_ingest;
pub mod peer_roster;
pub mod peer_verify;
pub mod picking_slip;
pub mod pii_lan;
pub mod pii_ram_index;
pub mod pii_sync;
pub mod ppob_receipt;
pub mod ppob_types;
pub mod ppob_wire;
pub mod provisional_sku_types;
pub mod receipt;
pub mod recovery_flow;
pub mod review_inbox;
pub mod sandbox;
pub mod session;
pub mod spki_tls;
mod storage_maintenance;
pub mod types;
pub mod vault_v2_types;
pub mod wire_client;
pub mod worker;
mod worker_gamma5;
mod worker_ppob;

pub use crate::constants::{
    DEFAULT_ZSTD_LEVEL, MAX_HTTP_RESPONSE_BYTES, MAX_SPKI_PIN_COUNT, MAX_SYNC_BATCH_EVENTS,
    MAX_SYNC_BATCH_UNCOMPRESSED_BYTES, MAX_ZSTD_COMPRESSED_BYTES, MIN_SPKI_PIN_COUNT,
    OWNER_HPP_CAPABILITY_ACTION, OWNER_IDLE_LOCK_TIMEOUT_SECS, RECEIPT_WIDTH_CHARS,
    STRICT_TLS13_CIPHERSUITES, TARGET_SYNC_BATCH_COMPRESSED_BYTES,
};
pub use crate::diagnostics::{
    append_claimable_saga_alert, append_sync_overdue_alert, build_operational_alerts,
    build_pin_backoff_alert, build_sync_overdue_alert, evaluate_sync_overdue_status,
    OperationalAlertCounts, OperationalAlertKind, OperationalAlertView, RecoveryActionKind,
    SyncOverdueSeverity, SyncOverdueStatus,
};
pub use crate::digital_payment_wire::{
    ClientCreateDpIntentInput, ClientDpChannel, ClientDpIntentSnapshot, ClientDpIntentStatus,
    MAX_CLIENT_PAYMENT_INSTRUCTION_BYTES, MAX_DP_PLAIN_CBOR_BYTES,
};
pub use crate::edc_port::{
    contains_forbidden_pci_pattern, format_edc_external_ref, validate_and_format_ecr_slip_ref,
    validate_and_format_standalone_edc_ref, EcrApprovedSlip, EcrCardKind, EcrInquiryRequest,
    EcrSaleRequest, EcrTxOutcome, EdcPortError, EdcTerminalPort, StandaloneEdcSlipInput,
};
pub use crate::engine_core::fulfillment_flows::PrintPickingSlipRequest;
pub use crate::engine_core::grosir_audit_flows::{
    OwnerRollingAuditInput, RecordRollingAuditCountRequest, RollingAuditCountOutcome,
    SupplierReceiptEvalOutcome, SupplierReceiptEvalRequest,
};
pub use crate::engine_core::grosir_flows::OwnerRepriceQuery;
pub use crate::engine_core::phone_rescue::{
    PhoneRescueReport, PhoneRescueRequest, PHONE_RESCUE_LOCAL_ONLY_NOTICE,
};
pub use crate::engine_core::pii_ops::{
    ClientPiiError, ClientPiiLookup, ClientPiiTombstoneTrust, ClientPiiUpsertInput,
    ClientPiiUpsertOutcome, OwnedPiiCert, MAX_PII_SEARCH_LIMIT,
};
pub use crate::engine_core::vault_v2_step_up::{
    PpobDepositTopupV2Input, PpobRefundV2Input, StepUpV2Action, StepUpWithPinV2Request,
};
pub use crate::engine_core::ClientEngineCore;
pub use crate::error::ClientEngineError;
pub use crate::fulfillment_guard::{
    authorize_fulfillment_release, build_fulfillment_release_preimage,
    compute_receipt_qr_commitment, evaluate_handover_progress, over_collected_review_key,
    verify_fulfillment_release, FulfillmentReleaseExpectation, FulfillmentReleaseProof,
    FulfillmentStatus, HandoverProgress, PrintCopyCounter, ReceiptQrCommitment,
    ReceiptQrCommitmentInput, VerifiedFulfillmentRelease, FULFILLMENT_RELEASE_DOMAIN,
    FULFILLMENT_RELEASE_PREIMAGE_LEN, RECEIPT_QR_DOMAIN, RECEIPT_QR_HASH_LEN,
};
pub use crate::fulfillment_lan::{
    apply_lan_fulfillment_release, decode_lan_fulfillment_release, decode_lan_owner_alert,
    encode_lan_fulfillment_release, encode_lan_owner_alert, owner_alert_from_sync_overdue,
    verify_owner_release_against_roster, LanFulfillmentError, LanFulfillmentReleaseMessage,
    LanOwnerAlertKind, LanOwnerAlertNotice, LAN_FULFILLMENT_SCHEMA_V1, LAN_OWNER_ALERT_SCHEMA_V1,
    MAX_LAN_FULFILLMENT_RELEASE_BYTES, MAX_LAN_OWNER_ALERT_BYTES,
};
pub use crate::industry_preset::{
    is_valid_cash_rounding_step, preset_spec, IndustryPresetId, IndustryPresetSpec, UomTemplate,
    DEFAULT_CASH_ROUNDING_STEP_MINOR, PRESET_ID_SEMBAKO_GROSIR, QUICK_SKU_DAILY_QUOTA_PER_ACTOR,
    WIDE_CASH_ROUNDING_STEP_MINOR,
};
pub use crate::lan_bucket::{
    bucket_hash, bucket_id_for, event_sig_digest, BucketEntry, LanBucketError, LAN_BUCKET_PREFIX,
    LAN_BUCKET_SPAN_MICROS,
};
pub use crate::lan_bucket_build::{
    build_lan_buckets, window_bounds, BucketAccumulator, LanBucketBuildError, LanBucketDigest,
    LAN_BUCKET_MAX_EVENTS, LAN_BUCKET_MAX_WINDOW_BUCKETS,
};
pub use crate::lan_certificate::{
    issue_lan_device_certificate, parse_lan_certificate, verify_lan_certificate,
    verify_stored_lan_certificate, DynamicRosterVerifier, LanCertificateError,
    LanCertificateIdentity, LanCertificateIssueInput, LanRosterVerifier,
    LanVerifiedSessionIdentity, StaticRosterVerifier,
};
pub use crate::lan_runtime::{
    LanRuntime, LanRuntimeError, LanRuntimeFailure, LanRuntimeRoundReport, LanRuntimeStage,
};
pub use crate::lan_transport::{
    decode_lan_frame, encode_lan_frame, lan_session_is_idle, lan_should_dial,
    lan_should_dial_device_ids, validate_lan_listener_address, validate_lan_peer_address,
    LanAddressMode, LanDeviceTlsKeyPort, LanFrame, LanFrameKind, LanListener, LanPeerAddress,
    LanPeerEndpoint, LanRuntimeConfig, LanRuntimeConfigError, LanSession, LanTlsMaterials,
    LanTransportConfig, LanTransportError, LanTransportPort, OpenSslLanTransport,
    SoftwareEd25519LanTlsKey,
};
pub use crate::neuro_types::{
    CropAssistCorrectionRequest, CropAssistCrystallizeInput, CropAssistOutcome,
    DeferredVlmSummaryView, DraftApplyOutcome, EnqueueDeferredVlmRequest, NeuroDraftKind,
    NeuroDraftLineView, NeuroDraftView, NeuroRedactionPreviewView, NeuroRuntimeStatusView,
    NeuroTypedHoleView,
};
pub use crate::neuro_wire::{
    decode_client_ai_extract_reply, decode_client_ai_usage_status_reply,
    encode_client_ai_extract_request, encode_client_ai_policy_upsert_request,
    encode_client_ai_usage_status_request, ClientAiExtractReply, ClientAiExtractedLine,
    ClientAiPolicyUpsertInput, ClientAiUsageStatusReply, MAX_CLIENT_AI_CBOR_BYTES,
};
pub use crate::owner_payment_inbox::{
    OwnerPaymentVerificationInbox, OwnerPaymentVerificationItem, MAX_OWNER_PAYMENT_INBOX_ITEMS,
};
pub use crate::peer_envelope::{parse_peer_envelope, PeerEnvelopeError, PeerEnvelopeFields};
pub use crate::peer_hlc::{
    evaluate_peer_occurred_at, PeerHlcDecision, PeerHlcError, LAN_PEER_DRIFT_BOUND_MICROS,
    PEER_CLOCK_AHEAD_WARNING_MESSAGE,
};
pub use crate::peer_ingest::{
    ingest_peer_event, plan_peer_ingest, PeerClockInputs, PeerIngestError, PeerIngestOutcome,
    PeerIngestPlan,
};
pub use crate::peer_roster::{
    evaluate_roster_freshness, RosterFreshnessLevel, RosterStatusView, StoreRiskTier,
    StoreRosterSnapshot,
};
pub use crate::peer_verify::{
    pos_type_registry, verify_and_ingest_peer_event, PeerVerifyError, VerifiedPeerIngestOutcome,
};
pub use crate::picking_slip::{
    build_zone_split_picking_slips, format_qr_payload, PickingSlipInput, PickingSlipItemInput,
    PickingSlipZoneLine, WarehouseZone, ZonePickingSlipView,
};
pub use crate::pii_lan::{
    apply_lan_pii_batch, decode_lan_pii_batch, encode_lan_pii_batch, LanPiiApplyContext,
    LanPiiApplyReport, LanPiiError, LanPiiSyncBatch, MAX_LAN_PII_BATCH_BYTES,
    MAX_LAN_PII_BATCH_ITEMS, MAX_LAN_PII_TOMBSTONE_BYTES,
};
pub use crate::pii_ram_index::{PiiRamIndex, PiiSearchHit};
pub use crate::pii_sync::{
    decode_pii_sync_response, drain_pii_outbox_non_blocking, drain_pii_outbox_page_non_blocking,
    encode_pii_sync_request, sync_pii_jalur_a, sync_pii_recovery_drain,
    sync_pii_recovery_drain_page, PiiDrainOutcome, PiiPullItem, PiiSyncContext, PiiSyncError,
    PiiSyncReport, PiiSyncRequest, PiiSyncResponse, PiiSyncTransport, PiiUploadResult,
    MAX_PII_PULL_LIMIT, MAX_PII_SYNC_BODY_BYTES, MAX_PII_UPLOAD_FRAMES, MIN_PII_PULL_LIMIT,
};
pub use crate::ppob_types::{
    mask_client_customer_target, ClientPpobBillerStatus, ClientPpobIntentSnapshot,
    PpobDepositTopupRequest, PpobExecuteInput, PpobInquiryInput, PpobRefundRequest,
    PpobSaleRequest, ReceiptPpobDetailsView,
};
pub use crate::ppob_wire::{
    decode_client_ppob_intent_reply, encode_client_ppob_execute_request,
    encode_client_ppob_inquiry_request, encode_client_ppob_status_request,
};
pub use crate::provisional_sku_types::{
    DuplicateSuggestion, QuickSkuOutcome, QuickSkuRequest, StagedOrderOutcome,
};
pub use crate::receipt::{
    ReceiptContainerSummaryView, ReceiptKind, ReceiptLineView, ReceiptPaymentLegView,
    ReceiptViewState,
};
pub use crate::recovery_flow::{
    classify_wipe_state_status, inspect_recovery_mode_for_dir, open_recovery_drain_session,
    recovery_mode_ui_status, reset_owner_pin_with_cross_check, OpenDrainSessionRequest,
    RecoveryDrainSession, RecoveryDrainState, RecoveryModeContext, RecoveryResetRequest,
};
pub use crate::review_inbox::{
    oversell_review_storage_key, owner_inbox_pending_count, EmptySerialReviewSource,
    MergeQuickSkuOutcome, MergeQuickSkuRequest, OnboardingProgress, OnboardingStepProgress,
    OversellReviewItem, OwnerReviewInbox, QuickSkuReviewItem, ResolveReviewRequest,
    ResolveReviewTarget, SerialAnomalyKind, SerialReviewItem, SerialReviewKey, SerialReviewSource,
    DEFAULT_MERGE_ALIAS_WEIGHT_BPS,
};
pub use crate::session::{
    Cashier, Owner, OwnerCostItemView, OwnerMarginSummary, OwnerVault, Session, SessionRole,
    SessionRoleKind,
};
pub use crate::spki_tls::{compute_leaf_spki_sha256_from_cert_pem, SpkiPinSet};
pub use crate::types::{
    ActorCredentials, AppViewState, BeginTenderSagaRequest, CartLineView, CartViewState,
    CatalogItemView, ClaimableTenderSagaView, ContainerDepositRefundRequest,
    ContainerLoanReturnRequest, ContainerPolicyView, CustomerCreditStatus, CustomerDepositRequest,
    CustomerSummaryView, DebtSettlementRequest, EnabledCapabilities, EngineEvent,
    EngineRuntimeConfig, Intent, JalurASyncConfig, OutboxSummaryView, OwnerSessionProof,
    ParkedCartSummaryView, PaymentLegInput, PaymentMethodKind, PriceTierView,
    ProvisionVaultRequest, QtyInputRule, RecordCompensationRequest, RecoverableEventView,
    SaleV2CheckoutRequest, SalesReturnLineInput, SalesReturnRequest, SessionLockReason,
    SessionServerAnchor, StepUpApproverCredentials, StepUpMetadata, StepUpReason,
    SupplierContainerExchangeRequest, SyncReport, SystemTimeSource, TakeoverTenderSagaRequest,
    TenderLegView, TenderSagaView, TimeSource, UnlockOwnerVaultRequest, UnlockVaultRequest,
    UomOptionView, VaultUiStatus, MAX_LOCAL_FORWARD_JUMP_US,
};
pub use crate::vault_v2_types::{
    ChangeOwnerPinV2Request, EnrollCashierV2Request, EnrollOwnerV2Request,
    RevokeCashierSlotV2Request, UnlockOwnerVaultV2Request, UnlockVaultV2Request,
};
pub use crate::wire_client::RosterFetchOutcome;
pub use crate::worker::{ClientEngineHandle, VaultV2SpawnOptions};
pub use crate::worker_gamma5::{
    OwnedPhoneRescueRequest, OwnedPrintPickingSlipRequest, OwnedSandboxPickingSlipRequest,
};
pub use atago_vault_platform::{
    DynSecretMemoryLocker, HostMonotonicClock, MemlockDegradedReason, MemlockStatus,
    OsMonotonicClock, OsSecretMemoryLocker, SecretMemoryLocker,
};
pub use atago_vault_sql::fulfillment_types::StoredFulfillmentTicket;
pub use atago_vault_sql::onboarding_steps::{OnboardingStepKind, OnboardingStepStatus};
pub use atago_vault_sql::preset_state::{StoredCapabilityFlags, TenantPresetState};
pub use atago_vault_sql::review_resolutions::{ReviewQueueKind, ReviewResolutionKind};
pub use atago_vault_sql::tender_sagas::{
    TenderCompensationKind, TenderLegStatus, TenderSagaStatus,
};
pub use atago_vault_sql::vault_recovery_sql::{
    OutboxDrainStatus, PurgedExternalTenderWarning, RecoveryVaultDb,
};
pub use atago_vault_store::vault_recovery_store::{FileRecoveryStore, FileWipeStateStore};
pub use atago_vault_store::vault_v2_store::{FileKeyringV2Store, FilePinStateStoreV2};
