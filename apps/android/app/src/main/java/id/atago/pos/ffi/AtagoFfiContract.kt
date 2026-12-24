package id.atago.pos.ffi

import kotlinx.coroutines.flow.Flow

enum class FfiVaultStatus {
  NOT_PROVISIONED,
  LOCKED,
  UNLOCKED,
  WIPED_LOCKED,
  RECOVERY_DRAIN_ONLY,
  RE_ENROLL_REQUIRED,
}

enum class FfiSessionLockReason {
  IDLE_TIMEOUT,
  CLOCK_ROLLBACK,
  SHIFT_CHANGE,
  PIN_WIPE,
  RECOVERY_WIPE,
}

enum class FfiProtectionLevel {
  HARDWARE,
  SOFTWARE,
  UNAVAILABLE,
}

enum class FfiQtyInputRuleKind {
  WHOLE_UNIT_ONLY,
  FRACTIONAL_SCALED,
}

data class FfiQtyInputRule(
  val kind: FfiQtyInputRuleKind,
  val minStepScaled: Long = QTY_SCALE,
) {
  companion object {
    const val QTY_SCALE: Long = 10_000L
  }
}

/** Matches `crates/atago-ffi/src/types.rs::FfiPaymentMethodKind` 1:1. */
enum class FfiPaymentMethodKind {
  CASH,
  BANK_QRIS,
  BANK_TRANSFER,
  AR_CREDIT,
  CUSTOMER_ADVANCE,
  DIGITAL_CLEARING,
  EDC_DEBIT,
  EDC_CREDIT,
}

enum class FfiStepUpReason(val label: String) {
  DISCOUNT_OVER_THRESHOLD("Diskon di atas ambang"),
  OPEN_PRICE_BELOW_MIN("Harga terbuka di bawah batas"),
  ROUNDING_OVER_THRESHOLD("Pembulatan di atas ambang"),
  CREDIT_LIMIT_EXCEEDED("Melewati plafon piutang"),
  OVERDUE_ACCOUNT_OVERRIDE("Override tagihan jatuh tempo"),
  NEGATIVE_STOCK_OVERRIDE("Override stok minus"),
  CONTAINER_LOAN_OVER_THRESHOLD("Pinjaman wadah melebihi batas"),
  STOCK_ADJUSTMENT_OVER_THRESHOLD("Pembatalan / penyesuaian stok"),
}

enum class FfiReceiptKind {
  SALE,
  SALE_REVERSAL,
  SALES_RETURN,
  CUSTOMER_DEPOSIT,
  DEBT_SETTLEMENT,
  CONTAINER_LOAN_RETURN,
  CONTAINER_DEPOSIT_REFUND,
  SUPPLIER_CONTAINER_EXCHANGE,
  PPOB_RECEIPT,
}

enum class FfiOperationalAlertKind {
  QUEUE_RECOVERY_NEEDED,
  OWNER_REVIEW_QUARANTINE,
  PENDING_CAUSAL_REVERSAL,
  STOCK_OVERSELL_DETECTED,
  TENDER_SAGA_TAKEOVER_NEEDED,
  PIN_BACKOFF_ACTIVE,
  SYNC_OVERDUE,
}

enum class FfiSyncOverdueSeverity {
  WARNING,
  URGENT,
  OVERDUE,
}

/** Evaluated non-blocking overdue sync status (integer-only, Zero-HPP). */
data class FfiSyncOverdueStatus(
  val severity: FfiSyncOverdueSeverity,
  val notifyOwnerRecommended: Boolean,
  val oldestStrictLwwAgeUs: Long? = null,
  val oldestOfflinePosAgeUs: Long? = null,
)

/** Summary of local outbox drain progress reported during recovery drain (Zero-HPP). */
data class FfiOutboxDrainStatus(
  val pendingCount: Long = 0L,
  val sentCount: Long = 0L,
  val unrecoverableNeedsRecoveryCount: Long = 0L,
  val isOutboxDrained: Boolean = false,
)

enum class FfiRecoveryActionKind {
  RESIGN_OR_ABANDON_RECOVERY,
  NOTIFY_OWNER_FOR_REVIEW,
  SYNC_NOW,
  SCHEDULE_STOCK_CHECK,
  TAKEOVER_TENDER_SAGA,
  WAIT_FOR_PIN_BACKOFF,
}

enum class FfiTenderSagaStatus {
  DRAFT_CART,
  COLLECTING_TENDERS,
  READY_TO_SEAL,
  SEALED,
  COMPENSATING_REQUIRED,
  ABORTED_COMPENSATED,
}

enum class FfiTenderLegStatus {
  PENDING_GATEWAY_CREATE,
  PENDING_GATEWAY_PAYMENT,
  ECR_INQUIRY_REQUIRED,
  CAPTURED,
  CANCELLED,
  COMPENSATED,
}

enum class FfiTenderCompensationKind {
  EDC_VOID,
  CUSTOMER_DEPOSIT_CONVERSION,
  MANUAL_REFUND,
}

/** Warning record for a purged non-terminal multi-payment saga with external legs (Zero-HPP). */
data class FfiPurgedExternalTenderWarning(
  val sagaIdHex: String,
  val actorIdHex: String,
  val status: FfiTenderSagaStatus,
  val netPayableMinor: Long,
  val netPayableFormatted: String,
  val capturedExternalLegCount: Long,
  val pendingExternalLegCount: Long,
)

/** Cashier-safe view of a single tender leg inside an active `TenderSaga` (Zero-HPP). */
data class FfiTenderLegView(
  val legIdHex: String,
  val method: FfiPaymentMethodKind,
  val amountMinor: Long,
  val amountFormatted: String,
  val externalRef: String,
  val status: FfiTenderLegStatus,
  val paymentInstruction: String? = null,
  val expiresAtUs: Long? = null,
  val vaInvoiceAuthorized: Boolean = false,
  val compensationKind: FfiTenderCompensationKind? = null,
  val compensationReference: String? = null,
)

/** Cashier-safe view of the active multi-payment `TenderSaga` (Zero-HPP). */
data class FfiTenderSagaView(
  val sagaIdHex: String,
  val ownerActorIdHex: String,
  val status: FfiTenderSagaStatus,
  val billSnapshotDigestHex: String,
  val netPayableMinor: Long,
  val netPayableFormatted: String,
  val capturedTotalMinor: Long,
  val capturedTotalFormatted: String,
  val remainingPayableMinor: Long,
  val remainingPayableFormatted: String,
  val capturedExternalLegsCount: Long,
  val pendingExternalLegsCount: Long,
  val priceFrozen: Boolean,
  val legs: List<FfiTenderLegView> = emptyList(),
  val sealedSaleEventIdHex: String? = null,
  val takeoverEventIdHex: String? = null,
)

/** Summary of an unfinished `TenderSaga` from a prior shift requiring supervisor takeover. */
data class FfiClaimableTenderSagaView(
  val sagaIdHex: String,
  val fromActorIdHex: String,
  val status: FfiTenderSagaStatus,
  val netPayableMinor: Long,
  val netPayableFormatted: String,
  val capturedTotalMinor: Long,
  val capturedTotalFormatted: String,
  val capturedExternalLegsCount: Long,
  val pendingExternalLegsCount: Long,
  val updatedAtMicros: Long,
)

data class FfiEnabledCapabilities(
  val uomPackaging: Boolean = false,
  val fractionalScaleQty: Boolean = false,
  val wholesalePriceTiers: Boolean = false,
  val splitAndCreditPayments: Boolean = false,
  val returnableContainers: Boolean = false,
  val ppobEnabled: Boolean = false,
  val fulfillmentPickingSlip: Boolean = false,
  val quickSkuEnabled: Boolean = false,
)

data class FfiUomOptionView(
  val uomCode: String,
  val barcode: String?,
  val baseUnitsPerUnitScaled: Long,
  val qtyRule: FfiQtyInputRule,
  val unitPriceMinor: Long,
  val unitPriceFormatted: String,
  val autoUnpackFromParent: Boolean,
)

/**
 * Cashier-safe catalog view (`Zero-HPP Isolation`): strictly omits cost/margin/payout.
 */
data class FfiCatalogItemView(
  val itemIdHex: String,
  val baseUomCode: String,
  val sku: String?,
  val itemName: String?,
  val sellingPriceMinor: Long,
  val sellingPriceFormatted: String,
  val stockQtyScaled: Long,
  val stockQtyFormatted: String,
  val availableStockScaled: Long,
  val availableStockFormatted: String,
  val oversellFlag: Boolean,
  val isActive: Boolean,
  val uomOptions: List<FfiUomOptionView> = emptyList(),
)

data class FfiCartLineView(
  val itemIdHex: String,
  val sku: String?,
  val uomCode: String,
  val itemName: String,
  val qtyScaled: Long,
  val qtyFormatted: String,
  val unitPriceMinor: Long,
  val unitPriceFormatted: String,
  val subtotalMinor: Long,
  val subtotalFormatted: String,
)

data class FfiCartViewState(
  val lines: List<FfiCartLineView> = emptyList(),
  val totalMinor: Long = 0L,
  val totalFormatted: String = "Rp 0",
  val totalLines: Long = 0L,
)

/** Summary of one locally parked cart (`open bill`) scoped to the active cashier (Zero-HPP). */
data class FfiParkedCartSummaryView(
  val cartIdHex: String,
  val label: String,
  val totalLines: Long,
  val totalMinor: Long,
  val totalFormatted: String,
  val updatedAtMicros: Long,
)

/** Neutral Indonesian operational status item with exactly one recovery action (Zero-HPP). */
data class FfiOperationalAlertView(
  val kind: FfiOperationalAlertKind,
  val title: String,
  val message: String,
  val action: FfiRecoveryActionKind,
  val actionLabel: String,
  val affectedCount: Long,
)

data class FfiReceiptLineView(
  val itemName: String,
  val qtyFormatted: String,
  val unitPriceFormatted: String,
  val subtotalFormatted: String,
)

data class FfiReceiptPaymentLegView(
  val methodLabel: String,
  val amountMinor: Long,
  val amountFormatted: String,
)

data class FfiReceiptContainerSummaryView(
  val containerItemIdHex: String,
  val itemName: String,
  val soldFullQtyScaled: Long,
  val soldFullQtyFormatted: String,
  val emptyReturnedQtyScaled: Long,
  val emptyReturnedQtyFormatted: String,
  val boughtOrDepositQtyScaled: Long,
  val boughtOrDepositQtyFormatted: String,
  val loanQtyScaled: Long,
  val loanQtyFormatted: String,
)

enum class FfiPpobProductKind {
  PREPAID,
  POSTPAID,
}

enum class FfiPpobBillerStatus {
  PENDING,
  SUCCESS,
  FAILED,
  NEEDS_REFUND,
}

/** Cashier-safe PPOB section embedded inside `FfiReceiptViewState` (Zero-HPP). */
data class FfiReceiptPpobDetailsView(
  val productCode: String,
  val productName: String,
  val productKind: FfiPpobProductKind,
  val customerTargetMasked: String,
  val billAmountMinor: Long,
  val billAmountFormatted: String,
  val customerAdminMinor: Long,
  val customerAdminFormatted: String,
  val billerStatus: FfiPpobBillerStatus,
  val serialOrToken: String? = null,
  val billerRef: String? = null,
)

/** Cashier-safe active PPOB intent snapshot rendered by thin mobile UIs (Zero-HPP). */
data class FfiPpobIntentView(
  val intentIdHex: String,
  val profileIdHex: String,
  val locationIdHex: String,
  val billerProviderCode: String,
  val externalRef: String,
  val productCode: String,
  val productKind: FfiPpobProductKind,
  val customerTargetMasked: String,
  val billAmountMinor: Long,
  val billAmountFormatted: String,
  val customerAdminMinor: Long,
  val customerAdminFormatted: String,
  val sellPriceMinor: Long,
  val sellPriceFormatted: String,
  val inquiryRef: String? = null,
  val billerStatus: FfiPpobBillerStatus,
  val serialOrToken: String? = null,
  val expiresAtUs: Long,
  val settledEventIdHex: String? = null,
  val needsReview: Boolean = false,
  val holdReason: String? = null,
  val serverNowMicros: Long = 0L,
)

/**
 * Ready-to-print receipt snapshot emitted by Rust (`atago-client-engine` -> `atago-ffi`).
 * HAL ESC/POS renders these fields verbatim without recalculating totals or change.
 */
data class FfiReceiptViewState(
  val eventIdHex: String,
  val storeName: String,
  val cashierActorIdHex: String,
  val occurredAtDisplay: String,
  val lines: List<FfiReceiptLineView>,
  val totalMinor: Long,
  val totalFormatted: String,
  val cashReceivedMinor: Long?,
  val cashReceivedFormatted: String?,
  val changeMinor: Long?,
  val changeFormatted: String?,
  val isReversal: Boolean,
  val kind: FfiReceiptKind = if (isReversal) FfiReceiptKind.SALE_REVERSAL else FfiReceiptKind.SALE,
  val approverActorIdHex: String? = null,
  val reversalOfHex: String? = null,
  val receiptSeq: Long? = null,
  val orderLabel: String? = null,
  val discountMinor: Long = 0L,
  val discountFormatted: String = "Rp 0",
  val serviceChargeMinor: Long = 0L,
  val serviceChargeFormatted: String = "Rp 0",
  val taxMinor: Long = 0L,
  val taxFormatted: String = "Rp 0",
  val roundingMinor: Long = 0L,
  val roundingFormatted: String = "Rp 0",
  val paymentLegs: List<FfiReceiptPaymentLegView> = emptyList(),
  val containerSummary: List<FfiReceiptContainerSummaryView> = emptyList(),
  val ppobDetails: FfiReceiptPpobDetailsView? = null,
  val note: String? = null,
  val escposLines: List<String> = emptyList(),
)

data class FfiRecoverableEventView(
  val eventIdHex: String,
  val statusLabel: String,
  val rejectCode: String?,
  val requiresStepUp: Boolean,
)

data class FfiOutboxSummaryView(
  val pendingCount: Long = 0L,
  val sentCount: Long = 0L,
  val ackedCount: Long = 0L,
  val rejectedCount: Long = 0L,
  val supersededCount: Long = 0L,
  val needsRecoveryCount: Long = 0L,
  val chainBlocked: Boolean = false,
  val recoverableEvents: List<FfiRecoverableEventView> = emptyList(),
)

data class FfiAppViewState(
  val sessionEpoch: Long,
  val capabilities: FfiEnabledCapabilities,
  val vaultStatus: FfiVaultStatus,
  val lockReason: FfiSessionLockReason?,
  val protectionLevel: FfiProtectionLevel?,
  val protectionLabel: String?,
  val activeActorIdHex: String?,
  val storeName: String,
  val deviceIdHex: String,
  val catalog: List<FfiCatalogItemView>,
  val cart: FfiCartViewState,
  val lastReceipt: FfiReceiptViewState?,
  val outbox: FfiOutboxSummaryView,
  val lastSyncError: String?,
  val parkedCarts: List<FfiParkedCartSummaryView> = emptyList(),
  val activeTenderSaga: FfiTenderSagaView? = null,
  val claimableTenderSagas: List<FfiClaimableTenderSagaView> = emptyList(),
  val activePpobIntent: FfiPpobIntentView? = null,
  val operationalAlerts: List<FfiOperationalAlertView> = emptyList(),
)

data class FfiPaymentLegInput(
  val method: FfiPaymentMethodKind,
  val amountMinor: Long,
)

data class FfiStepUpMetadata(
  val reason: FfiStepUpReason,
  val thresholdValue: Long,
  val observedValue: Long,
)

/** Matches `crates/atago-ffi/src/types.rs::FfiCheckoutRequest`. */
data class FfiCheckoutRequest(
  val expectedSessionEpoch: Long,
  val clientIntentId: ByteArray,
  val cashReceivedMinor: Long?,
  val paymentLegs: List<FfiPaymentLegInput> = emptyList(),
  val roundingMinor: Long = 0L,
  val manualDiscountMinor: Long = 0L,
  val customerIdHex: String? = null,
  val stepUp: FfiStepUpMetadata? = null,
)

// --- Fulfillment & Sandbox DTOs (`crates/atago-ffi/src/fulfillment_sandbox_types.rs`) ---

enum class FfiFulfillmentStatus {
  AWAITING_PAYMENT_CHECK,
  PENDING_PICKUP,
  PARTIALLY_COLLECTED,
  HANDED_OVER,
}

enum class FfiWarehouseZone {
  HEAVY_WAREHOUSE,
  HIGH_VALUE_COUNTER,
}

data class FfiFulfillmentTicketSummaryView(
  val ticketIdHex: String,
  val saleIdHex: String? = null,
  val parkedCartIdHex: String? = null,
  val status: FfiFulfillmentStatus,
  val qtyOrderedScaled: Long,
  val overCollected: Boolean,
  val totalPrintCopies: Long,
  val createdAtUs: Long,
  val updatedAtUs: Long,
)

data class FfiHandoverProgressView(
  val qtyOrderedScaled: Long,
  val qtyCollectedScaled: Long,
  val qtyRemainingScaled: Long,
  val overCollected: Boolean,
  val status: FfiFulfillmentStatus,
)

data class FfiPickingSlipZoneLineView(
  val itemIdHex: String,
  val itemName: String,
  val unitLabel: String,
  val qtyOrderedScaled: Long,
  val qtyCollectedScaled: Long,
  val qtyRemainingScaled: Long,
  val overCollected: Boolean,
  val koliCount: Long,
)

data class FfiZonePickingSlipView(
  val zone: FfiWarehouseZone,
  val zoneHeaderLabel: String,
  val ticketIdHex: String,
  val saleIdHex: String,
  val status: FfiFulfillmentStatus,
  val copyStamp: String? = null,
  val hasTitipSisa: Boolean,
  val totalKoli: Long,
  val qrPayloadText: String,
  val lines: List<FfiPickingSlipZoneLineView> = emptyList(),
  val escposLines: List<String> = emptyList(),
  val escposText: String,
)

enum class FfiSandboxBlockedSideEffect {
  PAYMENT_GATEWAY,
  EDC_TERMINAL,
  PPOB_BILLER,
  CASH_DRAWER_RJ11,
  SERVER_SYNC,
  LAN_PEER_SYNC,
  PRODUCTION_LEDGER_WRITE,
}

data class FfiSandboxStatusView(
  val active: Boolean,
  val watermark: String? = null,
  val catalogItemsLoaded: Long = 0L,
  val trainingTxCount: Long = 0L,
)

data class FfiPhoneRescueReportView(
  val restoredCatalogItems: Long,
  val activeRosterSeq: Long,
  val offlineSalesReady0ms: Boolean,
  val vaultRecoveryBinSeparate: Boolean,
  val parkedCartsRecovered: Boolean,
  val hasUnsyncedLocalParkedCartsHint: Boolean,
  val honestNotice: String,
)

data class FfiGamma5SnapshotView(
  val activeFulfillmentTicket: FfiFulfillmentTicketSummaryView? = null,
  val lastPickingSlips: List<FfiZonePickingSlipView> = emptyList(),
  val sandboxStatus: FfiSandboxStatusView? = null,
  val lastPhoneRescue: FfiPhoneRescueReportView? = null,
)

// --- Onboarding DTOs (`crates/atago-ffi/src/onboarding_types.rs`) ---

data class FfiAndroidVaultConfig(
  val vaultDir: String,
  val storeName: String,
  val tenantIdHex: String,
  val deviceIdHex: String,
  val serverBaseUrl: String,
  val spkiPinsSha256: List<ByteArray>,
  val caPemBytes: ByteArray? = null,
  val protectionLevel: FfiProtectionLevel,
  val isHighValueTier: Boolean,
  val idleTimeoutSecs: Long = 300L,
) {
  override fun toString(): String =
    "FfiAndroidVaultConfig(vaultDir=$vaultDir, storeName=$storeName, tenantIdHex=$tenantIdHex, " +
      "deviceIdHex=$deviceIdHex, serverBaseUrl=$serverBaseUrl, spkiPinCount=${spkiPinsSha256.size}, " +
      "hasCaPemBytes=${caPemBytes != null}, protectionLevel=$protectionLevel, " +
      "isHighValueTier=$isHighValueTier, idleTimeoutSecs=$idleTimeoutSecs)"
}

enum class FfiOnboardingQrKind {
  CLAIM,
  JOIN,
}

data class FfiParsedOnboardingQr(
  val kind: FfiOnboardingQrKind,
  val code12: String,
) {
  override fun toString(): String = "FfiParsedOnboardingQr(kind=$kind, code12=<redacted>)"
}

data class FfiClaimPreviewView(
  val claimIdHex: String,
  val tenantIdHex: String,
  val storeName: String,
  val industryPresetId: String,
  val expiresAtUs: Long,
)

data class FfiClaimCommitView(
  val tenantIdHex: String,
  val deviceIdHex: String,
  val storeName: String,
  val industryPresetId: String,
  val recoveryCode56: String? = null,
) {
  override fun toString(): String =
    "FfiClaimCommitView(tenantIdHex=$tenantIdHex, deviceIdHex=$deviceIdHex, " +
      "storeName=$storeName, industryPresetId=$industryPresetId, hasRecoveryCode=${recoveryCode56 != null})"
}

data class FfiJoinPreviewView(
  val tenantIdHex: String,
  val expiresAtUs: Long,
)

data class FfiJoinSubmittedView(
  val requestIdHex: String,
  val tenantIdHex: String,
  val status: String,
  val expiresAtUs: Long,
)

enum class FfiJoinPollStatus {
  PENDING_OWNER_APPROVAL,
  APPROVED,
  REJECTED,
  EXPIRED,
}

data class FfiJoinPollView(
  val requestIdHex: String,
  val status: FfiJoinPollStatus,
  val issuedCertIdHex: String? = null,
  val rejectCode: String? = null,
)

data class FfiActorSlotSummary(
  val actorIdHex: String,
  val roleLabel: String,
  val isActive: Boolean,
)

enum class FfiRecoveryOutcomeView {
  RESET_PIN_AND_CONTINUE,
  RECOVERY_DRAIN_ONLY,
}

/** Matches `crates/atago-ffi/src/lib.rs::FfiClientError`. */
sealed class FfiClientError(override val message: String) : Exception(message) {
  class InvalidInput(message: String) : FfiClientError(message)
  class SessionLocked(message: String) : FfiClientError(message)
  class HardwareSecurityRequired(message: String) : FfiClientError(message)
  class PinBackoff(val remainingMs: Long, message: String) : FfiClientError(message)
  class KeystoreReset(message: String) : FfiClientError(message)
  class NetworkError(message: String) : FfiClientError(message)
  class OnboardingRejected(val code: String, message: String) : FfiClientError(message)
  class EngineFailure(message: String) : FfiClientError(message)
}

sealed interface FfiEngineEvent {
  val sessionEpoch: Long

  data class StateUpdated(val state: FfiAppViewState) : FfiEngineEvent {
    override val sessionEpoch: Long = state.sessionEpoch
  }

  data class ReceiptIssued(
    override val sessionEpoch: Long,
    val receipt: FfiReceiptViewState,
  ) : FfiEngineEvent

  data class SessionLocked(
    val reason: FfiSessionLockReason,
    val state: FfiAppViewState,
  ) : FfiEngineEvent {
    override val sessionEpoch: Long = state.sessionEpoch
  }

  data class CommandFailed(
    override val sessionEpoch: Long,
    val commandName: String,
    val message: String,
  ) : FfiEngineEvent
}

/**
 * Narrow boundary contract matching `crates/atago-ffi`.
 * PIN arguments MUST be passed as mutable [ByteArray] and immediately zeroized by both sides.
 */
interface AtagoEnginePort {
  val events: Flow<FfiEngineEvent>
  val isNativeLibraryLoaded: Boolean

  suspend fun currentState(): FfiAppViewState

  suspend fun provisionVault(pinBytes: ByteArray, hardwareProtected: Boolean)

  suspend fun unlockVault(
    pinBytes: ByteArray,
    actorIdHex: String,
    hardwareKeyUnlocked: Boolean,
  )

  suspend fun lockShiftChange()

  suspend fun triggerIdleLock()

  suspend fun simulateClockRollbackLock()

  suspend fun recordActivity()

  suspend fun addCartItem(itemIdHex: String, qtyScaled: Long = FfiQtyInputRule.QTY_SCALE)

  suspend fun setCartItemQty(itemIdHex: String, qtyScaled: Long)

  suspend fun removeCartItem(itemIdHex: String)

  suspend fun clearCart()

  suspend fun scanBarcode(barcode: String)

  suspend fun checkoutSale(
    expectedSessionEpoch: Long,
    clientIntentId: ByteArray,
    cashReceivedMinor: Long?,
  )

  suspend fun checkoutWithHooks(request: FfiCheckoutRequest) {
    checkoutSale(
      expectedSessionEpoch = request.expectedSessionEpoch,
      clientIntentId = request.clientIntentId,
      cashReceivedMinor = request.cashReceivedMinor,
    )
  }

  suspend fun voidSale(
    expectedSessionEpoch: Long,
    parentEventIdHex: String,
    approverActorIdHex: String,
    approverPinBytes: ByteArray,
    reason: FfiStepUpReason,
  )

  suspend fun syncNow()

  suspend fun resignRecoveryEvent(
    originalEventIdHex: String,
    approverActorIdHex: String?,
    approverPinBytes: ByteArray?,
  )

  suspend fun abandonRecoveryEvent(originalEventIdHex: String)

  suspend fun searchCatalog(query: String = ""): List<FfiCatalogItemView> =
    currentState().catalog

  suspend fun upsertCatalogItem(
    itemName: String,
    sellingPriceMinor: Long,
    sku: String? = null,
  ): Result<FfiCatalogItemView> =
    Result.failure(
      FfiClientError.EngineFailure("Penambahan produk belum tersedia pada mode ini.")
    )

  suspend fun updateCatalogItem(
    itemIdHex: String,
    itemName: String,
    sellingPriceMinor: Long,
    sku: String? = null,
  ): Result<FfiCatalogItemView> =
    Result.failure(
      FfiClientError.EngineFailure("Perubahan produk belum tersedia pada mode ini.")
    )

  suspend fun setCatalogItemActive(
    itemIdHex: String,
    isActive: Boolean,
  ): Result<Unit> =
    Result.failure(
      FfiClientError.EngineFailure("Perubahan status produk belum tersedia pada mode ini.")
    )
}
