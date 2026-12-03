package com.example.ffi

import kotlinx.coroutines.flow.Flow

enum class FfiVaultStatus {
  NOT_PROVISIONED,
  LOCKED,
  UNLOCKED,
  WIPED_LOCKED,
}

enum class FfiSessionLockReason {
  IDLE_TIMEOUT,
  CLOCK_ROLLBACK,
  SHIFT_CHANGE,
  PIN_WIPE,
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

enum class FfiPaymentMethodKind {
  CASH,
  BANK_QRIS,
  BANK_TRANSFER,
  AR_CREDIT,
}

enum class FfiStepUpReason(val label: String) {
  DISCOUNT_OVER_THRESHOLD("Diskon di atas ambang"),
  ROUNDING_OVER_THRESHOLD("Pembulatan di atas ambang"),
  CREDIT_LIMIT_EXCEEDED("Melewati plafon piutang"),
  OVERDUE_ACCOUNT_OVERRIDE("Override tagihan jatuh tempo"),
  NEGATIVE_STOCK_OVERRIDE("Override stok minus"),
  CONTAINER_LOAN_OVER_THRESHOLD("Pinjaman wadah melebihi batas"),
  STOCK_ADJUSTMENT_OVER_THRESHOLD("Pembatalan / penyesuaian stok"),
}

data class FfiEnabledCapabilities(
  val uomPackaging: Boolean = false,
  val fractionalScaleQty: Boolean = false,
  val wholesalePriceTiers: Boolean = false,
  val splitAndCreditPayments: Boolean = false,
  val returnableContainers: Boolean = false,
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
 * Cashier-safe catalog view (`Zero-HPP Isolation`): strictly omits cost_price, margin, and payout.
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

data class FfiReceiptLineView(
  val itemName: String,
  val qtyFormatted: String,
  val unitPriceFormatted: String,
  val subtotalFormatted: String,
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

/**
 * Matches `crates/atago-ffi/src/types.rs::FfiCheckoutRequest`.
 */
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
}
