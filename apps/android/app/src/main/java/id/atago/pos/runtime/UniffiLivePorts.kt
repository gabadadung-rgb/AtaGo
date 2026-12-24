package id.atago.pos.runtime

import android.util.Base64
import id.atago.pos.ffi.FfiAppViewState
import id.atago.pos.ffi.FfiCartLineView
import id.atago.pos.ffi.FfiCartViewState
import id.atago.pos.ffi.FfiCatalogItemView
import id.atago.pos.ffi.FfiCheckoutRequest
import id.atago.pos.ffi.NativeLiveEngineBridge
import id.atago.pos.ffi.FfiClaimableTenderSagaView
import id.atago.pos.ffi.FfiClientError
import id.atago.pos.ffi.FfiEnabledCapabilities
import id.atago.pos.ffi.FfiOperationalAlertKind
import id.atago.pos.ffi.FfiOperationalAlertView
import id.atago.pos.ffi.FfiOutboxDrainStatus
import id.atago.pos.ffi.FfiOutboxSummaryView
import id.atago.pos.ffi.FfiParkedCartSummaryView
import id.atago.pos.ffi.FfiPaymentMethodKind
import id.atago.pos.ffi.FfiPpobBillerStatus
import id.atago.pos.ffi.FfiPpobIntentView
import id.atago.pos.ffi.FfiPpobProductKind
import id.atago.pos.ffi.FfiProtectionLevel
import id.atago.pos.ffi.FfiQtyInputRule
import id.atago.pos.ffi.FfiQtyInputRuleKind
import id.atago.pos.ffi.FfiReceiptContainerSummaryView
import id.atago.pos.ffi.FfiReceiptKind
import id.atago.pos.ffi.FfiReceiptLineView
import id.atago.pos.ffi.FfiReceiptPaymentLegView
import id.atago.pos.ffi.FfiReceiptPpobDetailsView
import id.atago.pos.ffi.FfiReceiptViewState
import id.atago.pos.ffi.FfiRecoveryActionKind
import id.atago.pos.ffi.FfiSessionLockReason
import id.atago.pos.ffi.FfiTenderCompensationKind
import id.atago.pos.ffi.FfiTenderLegStatus
import id.atago.pos.ffi.FfiTenderLegView
import id.atago.pos.ffi.FfiTenderSagaStatus
import id.atago.pos.ffi.FfiTenderSagaView
import id.atago.pos.ffi.FfiUomOptionView
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.security.DeviceSecretStoragePort
import id.atago.pos.security.MonotonicClockPort
import id.atago.pos.security.UniffiDeviceSecretBridge
import id.atago.pos.security.UniffiMonotonicClockBridge
import java.io.File
import uniffi.atago_ffi.FfiAndroidVaultConfig
import uniffi.atago_ffi.FfiClientException
import uniffi.atago_ffi.FfiEngineEvent
import uniffi.atago_ffi.FfiEngineObserver
import uniffi.atago_ffi.FfiLiveEngineHandle
import uniffi.atago_ffi.FfiOnboardingHandle
import uniffi.atago_ffi.FfiOnboardingQrKind
import uniffi.atago_ffi.FfiRecoveryOutcomeView
import uniffi.atago_owner_ffi.FfiOwnerAccessHandle
import uniffi.atago_owner_ffi.FfiOwnerOnboardingHandle

/**
 * Live [LiveOnboardingPort] backed directly by `uniffi.atago_ffi.FfiOnboardingHandle`.
 * Reads `serverBaseUrl` + SPKI pins from [VaultMetadataStore] without hardcoded secrets.
 */
class UniffiOnboardingPort(
  private val vaultDir: File,
  private val metadataStore: VaultMetadataStore,
  secretBridge: DeviceSecretStoragePort,
) : LiveOnboardingPort, AutoCloseable {

  private val uniffiSecretBridge = UniffiDeviceSecretBridge(secretBridge)
  private val lock = Any()
  private var cachedConfig: ServerConnectionConfig? = null
  private var handle: FfiOnboardingHandle? = null
  private var ownerHandle: FfiOwnerOnboardingHandle? = null

  private fun loadValidatedConfig(): ServerConnectionConfig {
    val cfg = metadataStore.loadServerConfig()
    if (cfg.serverBaseUrl.isBlank() || cfg.spkiPinsBase64.size < 2) {
      throw FfiClientError.InvalidInput(
        "Pengaturan server dan minimal 2 SPKI pin SHA-256 wajib diisi terlebih dahulu."
      )
    }
    return cfg
  }

  private fun invalidateIfConfigChanged(cfg: ServerConnectionConfig) {
    if (cachedConfig != cfg) {
      ownerHandle?.destroy()
      ownerHandle = null
      handle?.destroy()
      handle = null
      cachedConfig = cfg
    }
  }

  private fun requireHandle(): FfiOnboardingHandle =
    synchronized(lock) {
      val cfg = loadValidatedConfig()
      invalidateIfConfigChanged(cfg)
      handle?.let { return it }
      val pins = UniffiLiveMappers.decodeSpkiPins(cfg.spkiPinsBase64)
      val caPemBytes = CaTrustBundleProvider.resolveCaPemBytes(cfg.caPemBase64)
      val created =
        UniffiLiveMappers.runMapped {
          FfiOnboardingHandle(
            vaultDir = vaultDir.absolutePath,
            serverBaseUrl = cfg.serverBaseUrl,
            spkiPinsSha256 = pins,
            caPemBytes = caPemBytes,
            secretBridge = uniffiSecretBridge,
          )
        }
      handle = created
      created
    }

  private fun requireOwnerHandle(): FfiOwnerOnboardingHandle =
    synchronized(lock) {
      val cfg = loadValidatedConfig()
      invalidateIfConfigChanged(cfg)
      ownerHandle?.let { return it }
      val pins = UniffiLiveMappers.decodeSpkiPins(cfg.spkiPinsBase64)
      val caPemBytes = CaTrustBundleProvider.resolveCaPemBytes(cfg.caPemBase64)
      val created =
        UniffiLiveMappers.runMapped {
          FfiOwnerOnboardingHandle(
            vaultDir = vaultDir.absolutePath,
            serverBaseUrl = cfg.serverBaseUrl,
            spkiPinsSha256 = pins,
            caPemBytes = caPemBytes,
            secretBridge = uniffiSecretBridge,
          )
        }
      ownerHandle = created
      created
    }

  override fun enrollmentState(): EnrollmentDiskState =
    synchronized(lock) {
      val existing = handle
      if (existing != null) {
        val label = runCatching { existing.enrollmentStateLabel() }.getOrNull()
        if (label != null) {
          return EnrollmentDiskState.fromWireLabel(label)
        }
      }
      NativeRuntimeBootstrap.detectDiskEnrollmentState(vaultDir)
    }

  override fun parseOnboardingQr(rawUri: String): ParsedOnboardingQr {
    val active = requireHandle()
    val parsed = UniffiLiveMappers.runMapped { active.parseOnboardingQr(rawUri) }
    return ParsedOnboardingQr(
      kind =
        when (parsed.kind) {
          FfiOnboardingQrKind.CLAIM -> OnboardingQrKind.CLAIM
          FfiOnboardingQrKind.JOIN -> OnboardingQrKind.JOIN
        },
      code12 = parsed.code12,
    )
  }

  override fun normalizeManualCode(rawCode: String): String {
    val active = requireHandle()
    return UniffiLiveMappers.runMapped { active.normalizeManualCode(rawCode) }
  }

  override fun registerStoreDirect(
    storeName: String,
    industryPresetId: String,
    whatsappE164: String,
    email: String?,
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
  ): ClaimCommitResult =
    try {
      val active = requireOwnerHandle()
      val result =
        UniffiLiveMappers.runMapped {
          active.registerStoreDirect(
            storeName = storeName,
            industryPresetId = industryPresetId,
            whatsappE164 = whatsappE164,
            email = email,
            ownerPinBytes = ownerPinBytes,
            isHighValueTier = isHighValueTier,
          )
        }
      ClaimCommitResult(
        tenantIdHex = result.tenantIdHex,
        deviceIdHex = result.deviceIdHex,
        storeName = result.storeName,
        industryPresetId = result.industryPresetId,
        recoveryCode56 = result.recoveryCode56,
      )
    } finally {
      ownerPinBytes.fill(0)
    }

  override fun prepareClaimGenesis(claimCode: String): ClaimPreview {
    val active = requireOwnerHandle()
    val preview = UniffiLiveMappers.runMapped { active.prepareClaimGenesis(claimCode) }
    return ClaimPreview(
      claimIdHex = preview.claimIdHex,
      tenantIdHex = preview.tenantIdHex,
      storeName = preview.storeName,
      industryPresetId = preview.industryPresetId,
      expiresAtUs = preview.expiresAtUs,
    )
  }

  override fun commitClaimGenesis(
    claimCode: String,
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
  ): ClaimCommitResult =
    try {
      val active = requireOwnerHandle()
      val result =
        UniffiLiveMappers.runMapped {
          active.commitClaimGenesis(
            claimCode = claimCode,
            ownerPinBytes = ownerPinBytes,
            isHighValueTier = isHighValueTier,
          )
        }
      ClaimCommitResult(
        tenantIdHex = result.tenantIdHex,
        deviceIdHex = result.deviceIdHex,
        storeName = result.storeName,
        industryPresetId = result.industryPresetId,
        recoveryCode56 = result.recoveryCode56,
      )
    } finally {
      ownerPinBytes.fill(0)
    }

  override fun prepareJoinEnrollment(joinCode: String): JoinPreview {
    val active = requireHandle()
    val preview = UniffiLiveMappers.runMapped { active.prepareJoinEnrollment(joinCode) }
    return JoinPreview(
      tenantIdHex = preview.tenantIdHex,
      expiresAtUs = preview.expiresAtUs,
    )
  }

  override fun submitJoinEnrollment(joinCode: String, displayName: String): JoinSubmitted {
    val active = requireHandle()
    val submitted =
      UniffiLiveMappers.runMapped { active.submitJoinEnrollment(joinCode, displayName) }
    return JoinSubmitted(
      requestIdHex = submitted.requestIdHex,
      tenantIdHex = submitted.tenantIdHex,
      status = submitted.status,
      expiresAtUs = submitted.expiresAtUs,
    )
  }

  override fun pollJoinEnrollmentStatus(cashierPinBytes: ByteArray): JoinPollResult =
    try {
      val active = requireHandle()
      val result =
        UniffiLiveMappers.runMapped { active.pollJoinEnrollmentStatus(cashierPinBytes) }
      JoinPollResult(
        requestIdHex = result.requestIdHex,
        status =
          when (result.status) {
            uniffi.atago_ffi.FfiJoinPollStatus.PENDING_OWNER_APPROVAL ->
              JoinPollStatus.PENDING_OWNER_APPROVAL
            uniffi.atago_ffi.FfiJoinPollStatus.APPROVED -> JoinPollStatus.APPROVED
            uniffi.atago_ffi.FfiJoinPollStatus.REJECTED -> JoinPollStatus.REJECTED
            uniffi.atago_ffi.FfiJoinPollStatus.EXPIRED -> JoinPollStatus.EXPIRED
          },
        issuedCertIdHex = result.issuedCertIdHex,
        rejectCode = result.rejectCode,
      )
    } finally {
      cashierPinBytes.fill(0)
    }

  override fun close() {
    synchronized(lock) {
      ownerHandle?.destroy()
      ownerHandle = null
      handle?.destroy()
      handle = null
      cachedConfig = null
    }
  }
}

/**
 * Live [LiveGateEnginePort] backed directly by `uniffi.atago_ffi.FfiLiveEngineHandle`
 * (with real SQLCipher `vault.db`, `VaultKeyringV2`, StrongBox/TEE secret bridge, and monotonic clock).
 */
class UniffiGateEnginePort(
  private val vaultDir: File,
  private val metadataStore: VaultMetadataStore,
  secretBridge: DeviceSecretStoragePort,
  clockBridge: MonotonicClockPort,
  private val onStateUpdated: ((FfiAppViewState) -> Unit)? = null,
) : LiveGateEnginePort, NativeLiveEngineBridge, AutoCloseable {

  private val uniffiSecretBridge = UniffiDeviceSecretBridge(secretBridge)
  private val uniffiClockBridge = UniffiMonotonicClockBridge(clockBridge)
  private val observer =
    object : FfiEngineObserver {
      override fun onEvent(event: FfiEngineEvent) {
        when (event) {
          is FfiEngineEvent.StateUpdated ->
            onStateUpdated?.invoke(UniffiLiveMappers.toAppViewState(event.state))
          is FfiEngineEvent.SessionLocked ->
            onStateUpdated?.invoke(UniffiLiveMappers.toAppViewState(event.state))
          else -> Unit
        }
      }
    }

  private val lock = Any()
  private var cachedMetadata: VaultBootstrapMetadata? = null
  private var handle: FfiLiveEngineHandle? = null
  private var ownerAccessHandle: FfiOwnerAccessHandle? = null

  private fun requireHandle(): FfiLiveEngineHandle =
    synchronized(lock) {
      val meta =
        metadataStore.load()
          ?: throw FfiClientError.InvalidInput(
            "Data aktivasi toko belum ada di perangkat ini. Selesaikan pendaftaran toko terlebih dahulu."
          )
      val existing = handle
      if (existing != null && cachedMetadata == meta) {
        return existing
      }
      ownerAccessHandle?.destroy()
      ownerAccessHandle = null
      existing?.destroy()
      val pins = UniffiLiveMappers.decodeSpkiPins(meta.spkiPinsBase64)
      val caPemBytes =
        CaTrustBundleProvider.resolveCaPemBytes(VaultMetadataStore.defaultServerConfig().caPemBase64)
      val config =
        FfiAndroidVaultConfig(
          vaultDir = vaultDir.absolutePath,
          storeName = meta.storeName,
          tenantIdHex = meta.tenantIdHex,
          deviceIdHex = meta.deviceIdHex,
          serverBaseUrl = meta.serverBaseUrl,
          spkiPinsSha256 = pins,
          caPemBytes = caPemBytes,
          protectionLevel = uniffi.atago_ffi.FfiProtectionLevel.HARDWARE,
          isHighValueTier = meta.isHighValueTier,
          idleTimeoutSecs = DEFAULT_IDLE_TIMEOUT_SECS,
        )
      val created =
        UniffiLiveMappers.runMapped {
          FfiLiveEngineHandle.newAndroidLive(
            config = config,
            secretBridge = uniffiSecretBridge,
            monoClock = uniffiClockBridge,
            observer = observer,
          )
        }
      cachedMetadata = meta
      handle = created
      created
    }

  private fun requireOwnerAccessHandle(): FfiOwnerAccessHandle =
    synchronized(lock) {
      val active = requireHandle()
      ownerAccessHandle?.let { return it }
      val created = UniffiLiveMappers.runMapped { FfiOwnerAccessHandle(engine = active) }
      ownerAccessHandle = created
      created
    }

  override fun enrollmentState(): EnrollmentDiskState =
    synchronized(lock) {
      val existing = handle
      if (existing != null) {
        val label = runCatching { existing.enrollmentStateLabel() }.getOrNull()
        if (label != null) {
          return EnrollmentDiskState.fromWireLabel(label)
        }
      }
      NativeRuntimeBootstrap.detectDiskEnrollmentState(vaultDir)
    }

  override fun listActorSlots(): List<ActorSlotSummary> {
    val active = requireHandle()
    return UniffiLiveMappers.runMapped { active.listActorSlots() }.map { slot ->
      ActorSlotSummary(
        actorIdHex = slot.actorIdHex,
        roleLabel = slot.roleLabel,
        isActive = slot.isActive,
      )
    }
  }

  override fun currentState(): FfiAppViewState {
    val active = requireHandle()
    return UniffiLiveMappers.toAppViewState(UniffiLiveMappers.runMapped { active.currentState() })
  }

  override fun unlockWithPin(pinBytes: ByteArray, actorIdHex: String): FfiAppViewState =
    try {
      val active = requireHandle()
      val isOwnerSlot =
        UniffiLiveMappers.runMapped { active.listActorSlots() }.any { slot ->
          slot.isActive &&
            slot.actorIdHex.equals(actorIdHex, ignoreCase = true) &&
            slot.roleLabel.equals("PEMILIK", ignoreCase = true)
        }
      val state =
        if (isOwnerSlot) {
          val ownerAccess = requireOwnerAccessHandle()
          UniffiLiveMappers.runMapped { ownerAccess.unlockOwnerWithPin(pinBytes, actorIdHex) }
        } else {
          UniffiLiveMappers.runMapped { active.unlockWithPin(pinBytes, actorIdHex) }
        }
      UniffiLiveMappers.toAppViewState(state)
    } finally {
      pinBytes.fill(0)
    }

  override fun lockSession(reason: FfiSessionLockReason): FfiAppViewState {
    val active = requireHandle()
    val state =
      UniffiLiveMappers.runMapped {
        active.lockSession(UniffiLiveMappers.toUniffiLockReason(reason))
      }
    return UniffiLiveMappers.toAppViewState(state)
  }

  override fun checkIdleTimeout(): Boolean {
    val active = requireHandle()
    return UniffiLiveMappers.runMapped { active.checkIdleTimeout() }
  }

  override fun openShift(openingCashMinor: Long, locationIdHex: String?): ActiveShiftSummary {
    val active = requireHandle()
    val shift =
      UniffiLiveMappers.runMapped {
        active.openShift(openingCashMinor.coerceAtLeast(0L).toULong(), locationIdHex)
      }
    return UniffiLiveMappers.toActiveShiftSummary(shift)
  }

  override fun activeShiftStatus(): ActiveShiftSummary? {
    val active = requireHandle()
    return UniffiLiveMappers.runMapped { active.activeShiftStatus() }?.let {
      UniffiLiveMappers.toActiveShiftSummary(it)
    }
  }

  override fun recoverVaultWithCode(recoveryCode: String, newPinBytes: ByteArray): RecoveryOutcome =
    try {
      val ownerAccess = requireOwnerAccessHandle()
      val outcome =
        UniffiLiveMappers.runMapped {
          ownerAccess.recoverVaultWithCode(recoveryCode, newPinBytes)
        }
      when (outcome) {
        FfiRecoveryOutcomeView.RESET_PIN_AND_CONTINUE -> RecoveryOutcome.RESET_PIN_AND_CONTINUE
        FfiRecoveryOutcomeView.RECOVERY_DRAIN_ONLY -> RecoveryOutcome.RECOVERY_DRAIN_ONLY
      }
    } finally {
      newPinBytes.fill(0)
    }

  override fun outboxDrainStatus(): FfiOutboxDrainStatus {
    val active = requireHandle()
    val status = UniffiLiveMappers.runMapped { active.outboxDrainStatus() }
    return FfiOutboxDrainStatus(
      pendingCount = status.pendingCount.toLong(),
      sentCount = status.sentCount.toLong(),
      unrecoverableNeedsRecoveryCount = status.unrecoverableNeedsRecoveryCount.toLong(),
      isOutboxDrained = status.isOutboxDrained,
    )
  }

  override fun triggerSyncOnce(): FfiAppViewState {
    val active = requireHandle()
    return UniffiLiveMappers.toAppViewState(
      UniffiLiveMappers.runMapped { active.triggerSyncOnce() }
    )
  }

  override fun addToCartItem(itemIdHex: String, qtyScaled: Long): FfiAppViewState {
    val active = requireHandle()
    return UniffiLiveMappers.toAppViewState(
      UniffiLiveMappers.runMapped {
        active.addToCartItem(itemIdHex, qtyScaled.coerceAtLeast(0L).toULong())
      }
    )
  }

  override fun setCartItemQty(itemIdHex: String, qtyScaled: Long): FfiAppViewState {
    val active = requireHandle()
    return UniffiLiveMappers.toAppViewState(
      UniffiLiveMappers.runMapped {
        active.setCartItemQty(itemIdHex, qtyScaled.coerceAtLeast(0L).toULong())
      }
    )
  }

  override fun searchCatalog(query: String): List<FfiCatalogItemView> {
    val active = requireHandle()
    return UniffiLiveMappers.runMapped { active.searchCatalog(query) }
      .map(UniffiLiveMappers::toCatalogItem)
  }

  override fun upsertCatalogItem(
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): FfiCatalogItemView {
    val active = requireHandle()
    val created =
      UniffiLiveMappers.runMapped {
        active.upsertCatalogItem(itemName, sellingPriceMinor, sku)
      }
    return UniffiLiveMappers.toCatalogItem(created)
  }

  override fun updateCatalogItem(
    itemIdHex: String,
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): FfiCatalogItemView {
    val active = requireHandle()
    val updated =
      UniffiLiveMappers.runMapped {
        active.updateCatalogItem(itemIdHex, itemName, sellingPriceMinor, sku)
      }
    return UniffiLiveMappers.toCatalogItem(updated)
  }

  override fun setCatalogItemActive(
    itemIdHex: String,
    isActive: Boolean,
  ) {
    val active = requireHandle()
    UniffiLiveMappers.runMapped {
      active.setCatalogItemActive(itemIdHex, isActive)
    }
  }

  override fun checkoutCashFast(cashReceivedMinor: Long): FfiAppViewState {
    val active = requireHandle()
    return UniffiLiveMappers.toAppViewState(
      UniffiLiveMappers.runMapped { active.checkoutCashFast(cashReceivedMinor) }
    )
  }

  override fun checkoutWithRequest(request: FfiCheckoutRequest): FfiAppViewState {
    val active = requireHandle()
    return UniffiLiveMappers.toAppViewState(
      UniffiLiveMappers.runMapped {
        active.checkoutWithRequest(UniffiLiveMappers.toUniffiCheckoutRequest(request))
      }
    )
  }

  override fun voidSaleWithStepUp(
    originalEventIdHex: String,
    approverActorIdHex: String,
    approverPinBytes: ByteArray,
  ): FfiAppViewState =
    try {
      val active = requireHandle()
      UniffiLiveMappers.toAppViewState(
        UniffiLiveMappers.runMapped {
          active.voidSaleWithStepUp(originalEventIdHex, approverActorIdHex, approverPinBytes)
        }
      )
    } finally {
      approverPinBytes.fill(0)
    }

  override fun close() {
    synchronized(lock) {
      ownerAccessHandle?.destroy()
      ownerAccessHandle = null
      handle?.destroy()
      handle = null
      cachedMetadata = null
    }
  }

  companion object {
    private const val DEFAULT_IDLE_TIMEOUT_SECS: ULong = 300UL
  }
}

private object UniffiLiveMappers {
  inline fun <T> runMapped(block: () -> T): T =
    try {
      block()
    } catch (ex: FfiClientException) {
      throw mapException(ex)
    }

  fun mapException(ex: FfiClientException): FfiClientError =
    when (ex) {
      is FfiClientException.InvalidInput -> FfiClientError.InvalidInput(ex.detail)
      is FfiClientException.SessionLocked -> FfiClientError.SessionLocked(ex.detail)
      is FfiClientException.HardwareSecurityRequired ->
        FfiClientError.HardwareSecurityRequired(ex.detail)
      is FfiClientException.PinBackoff ->
        FfiClientError.PinBackoff(ex.remainingMs.toLong(), ex.detail)
      is FfiClientException.KeystoreReset -> FfiClientError.KeystoreReset(ex.detail)
      is FfiClientException.NetworkException -> FfiClientError.NetworkError(ex.detail)
      is FfiClientException.OnboardingRejected ->
        FfiClientError.OnboardingRejected(ex.code, ex.detail)
      is FfiClientException.EngineFailure -> FfiClientError.EngineFailure(ex.detail)
    }

  fun decodeSpkiPins(pinsBase64: List<String>): List<ByteArray> =
    pinsBase64.map { raw ->
      val decoded =
        try {
          Base64.decode(raw.trim(), Base64.DEFAULT)
        } catch (_: IllegalArgumentException) {
          throw FfiClientError.InvalidInput("Format Base64 SPKI pin tidak valid.")
        }
      if (decoded.size != 32) {
        throw FfiClientError.InvalidInput("Setiap SPKI pin SHA-256 wajib berukuran 32 byte.")
      }
      decoded
    }

  fun toActiveShiftSummary(shift: uniffi.atago_ffi.FfiActiveShiftView): ActiveShiftSummary =
    ActiveShiftSummary(
      shiftIdHex = shift.shiftIdHex,
      locationIdHex = shift.locationIdHex,
      openingCashMinor = shift.openingCashMinor.toLong(),
      openingCashFormatted = shift.openingCashFormatted,
      openedAtMicros = shift.openedAtMicros,
    )

  fun toUniffiLockReason(reason: FfiSessionLockReason): uniffi.atago_ffi.FfiSessionLockReason =
    when (reason) {
      FfiSessionLockReason.IDLE_TIMEOUT -> uniffi.atago_ffi.FfiSessionLockReason.IDLE_TIMEOUT
      FfiSessionLockReason.CLOCK_ROLLBACK -> uniffi.atago_ffi.FfiSessionLockReason.CLOCK_ROLLBACK
      FfiSessionLockReason.SHIFT_CHANGE -> uniffi.atago_ffi.FfiSessionLockReason.SHIFT_CHANGE
      FfiSessionLockReason.PIN_WIPE -> uniffi.atago_ffi.FfiSessionLockReason.PIN_WIPE
      FfiSessionLockReason.RECOVERY_WIPE -> uniffi.atago_ffi.FfiSessionLockReason.RECOVERY_WIPE
    }

  fun toUniffiCheckoutRequest(request: FfiCheckoutRequest): uniffi.atago_ffi.FfiCheckoutRequest =
    uniffi.atago_ffi.FfiCheckoutRequest(
      expectedSessionEpoch = request.expectedSessionEpoch.coerceAtLeast(0L).toULong(),
      clientIntentId = request.clientIntentId,
      cashReceivedMinor = request.cashReceivedMinor,
      paymentLegs =
        request.paymentLegs.map {
          uniffi.atago_ffi.FfiPaymentLegInput(
            method = uniffi.atago_ffi.FfiPaymentMethodKind.valueOf(it.method.name),
            amountMinor = it.amountMinor,
          )
        },
      roundingMinor = request.roundingMinor,
      manualDiscountMinor = request.manualDiscountMinor,
      customerIdHex = request.customerIdHex,
      stepUp =
        request.stepUp?.let {
          uniffi.atago_ffi.FfiStepUpMetadata(
            reason = uniffi.atago_ffi.FfiStepUpReason.valueOf(it.reason.name),
            thresholdValue = it.thresholdValue,
            observedValue = it.observedValue,
          )
        },
    )

  fun toAppViewState(src: uniffi.atago_ffi.FfiAppViewState): FfiAppViewState =
    FfiAppViewState(
      sessionEpoch = src.sessionEpoch.toLong(),
      capabilities =
        FfiEnabledCapabilities(
          uomPackaging = src.capabilities.uomPackaging,
          fractionalScaleQty = src.capabilities.fractionalScaleQty,
          wholesalePriceTiers = src.capabilities.wholesalePriceTiers,
          splitAndCreditPayments = src.capabilities.splitAndCreditPayments,
          returnableContainers = src.capabilities.returnableContainers,
          ppobEnabled = src.capabilities.ppobEnabled,
          fulfillmentPickingSlip = src.capabilities.fulfillmentPickingSlip,
          quickSkuEnabled = src.capabilities.quickSkuEnabled,
        ),
      vaultStatus = FfiVaultStatus.valueOf(src.vaultStatus.name),
      lockReason = src.lockReason?.let { FfiSessionLockReason.valueOf(it.name) },
      protectionLevel = src.protectionLevel?.let { FfiProtectionLevel.valueOf(it.name) },
      protectionLabel = src.protectionLabel,
      activeActorIdHex = src.activeActorIdHex,
      storeName = src.storeName,
      deviceIdHex = src.deviceIdHex,
      catalog = src.catalog.map(::toCatalogItem),
      cart =
        FfiCartViewState(
          lines =
            src.cart.lines.map { line ->
              FfiCartLineView(
                itemIdHex = line.itemIdHex,
                sku = line.sku,
                uomCode = line.uomCode,
                itemName = line.itemName,
                qtyScaled = line.qtyScaled.toLong(),
                qtyFormatted = line.qtyFormatted,
                unitPriceMinor = line.unitPriceMinor,
                unitPriceFormatted = line.unitPriceFormatted,
                subtotalMinor = line.subtotalMinor,
                subtotalFormatted = line.subtotalFormatted,
              )
            },
          totalMinor = src.cart.totalMinor,
          totalFormatted = src.cart.totalFormatted,
          totalLines = src.cart.totalLines.toLong(),
        ),
      lastReceipt = src.lastReceipt?.let(::toReceipt),
      outbox =
        FfiOutboxSummaryView(
          pendingCount = src.outbox.pendingCount.toLong(),
          sentCount = src.outbox.sentCount.toLong(),
          ackedCount = src.outbox.ackedCount.toLong(),
          rejectedCount = src.outbox.rejectedCount.toLong(),
          supersededCount = src.outbox.supersededCount.toLong(),
          needsRecoveryCount = src.outbox.needsRecoveryCount.toLong(),
          chainBlocked = src.outbox.chainBlocked,
          recoverableEvents = emptyList(),
        ),
      lastSyncError = src.lastSyncError,
      parkedCarts =
        src.parkedCarts.map { parked ->
          FfiParkedCartSummaryView(
            cartIdHex = parked.cartIdHex,
            label = parked.label,
            totalLines = parked.totalLines.toLong(),
            totalMinor = parked.totalMinor,
            totalFormatted = parked.totalFormatted,
            updatedAtMicros = parked.updatedAtMicros,
          )
        },
      activeTenderSaga = src.activeTenderSaga?.let(::toTenderSaga),
      claimableTenderSagas =
        src.claimableTenderSagas.map { saga ->
          FfiClaimableTenderSagaView(
            sagaIdHex = saga.sagaIdHex,
            fromActorIdHex = saga.fromActorIdHex,
            status = FfiTenderSagaStatus.valueOf(saga.status.name),
            netPayableMinor = saga.netPayableMinor,
            netPayableFormatted = saga.netPayableFormatted,
            capturedTotalMinor = saga.capturedTotalMinor,
            capturedTotalFormatted = saga.capturedTotalFormatted,
            capturedExternalLegsCount = saga.capturedExternalLegsCount.toLong(),
            pendingExternalLegsCount = saga.pendingExternalLegsCount.toLong(),
            updatedAtMicros = saga.updatedAtMicros,
          )
        },
      activePpobIntent = src.activePpobIntent?.let(::toPpobIntent),
      operationalAlerts =
        src.operationalAlerts.map { alert ->
          FfiOperationalAlertView(
            kind = FfiOperationalAlertKind.valueOf(alert.kind.name),
            title = alert.title,
            message = alert.message,
            action = FfiRecoveryActionKind.valueOf(alert.action.name),
            actionLabel = alert.actionLabel,
            affectedCount = alert.affectedCount.toLong(),
          )
        },
    )

  fun toCatalogItem(src: uniffi.atago_ffi.FfiCatalogItemView): FfiCatalogItemView =
    FfiCatalogItemView(
      itemIdHex = src.itemIdHex,
      baseUomCode = src.baseUomCode,
      sku = src.sku,
      itemName = src.itemName,
      sellingPriceMinor = src.sellingPriceMinor,
      sellingPriceFormatted = src.sellingPriceFormatted,
      stockQtyScaled = src.stockQtyScaled,
      stockQtyFormatted = src.stockQtyFormatted,
      availableStockScaled = src.availableStockScaled,
      availableStockFormatted = src.availableStockFormatted,
      oversellFlag = src.oversellFlag,
      isActive = src.isActive,
      uomOptions =
        src.uomOptions.map { opt ->
          val qtyRule =
            when (val r = opt.qtyRule) {
              uniffi.atago_ffi.FfiQtyInputRule.WholeUnitOnly ->
                FfiQtyInputRule(FfiQtyInputRuleKind.WHOLE_UNIT_ONLY)
              is uniffi.atago_ffi.FfiQtyInputRule.FractionalScaled ->
                FfiQtyInputRule(FfiQtyInputRuleKind.FRACTIONAL_SCALED, r.minStepScaled.toLong())
            }
          FfiUomOptionView(
            uomCode = opt.uomCode,
            barcode = opt.barcode,
            baseUnitsPerUnitScaled = opt.baseUnitsPerUnitScaled.toLong(),
            qtyRule = qtyRule,
            unitPriceMinor = opt.unitPriceMinor,
            unitPriceFormatted = opt.unitPriceFormatted,
            autoUnpackFromParent = opt.autoUnpackFromParent,
          )
        },
    )

  private fun toReceipt(src: uniffi.atago_ffi.FfiReceiptViewState): FfiReceiptViewState =
    FfiReceiptViewState(
      eventIdHex = src.eventIdHex,
      storeName = src.storeName,
      cashierActorIdHex = src.cashierActorIdHex,
      occurredAtDisplay = src.occurredAtDisplay,
      lines =
        src.lines.map { line ->
          FfiReceiptLineView(
            itemName = line.itemName,
            qtyFormatted = line.qtyFormatted,
            unitPriceFormatted = line.unitPriceFormatted,
            subtotalFormatted = line.subtotalFormatted,
          )
        },
      totalMinor = src.totalMinor,
      totalFormatted = src.totalFormatted,
      cashReceivedMinor = src.cashReceivedMinor,
      cashReceivedFormatted = src.cashReceivedFormatted,
      changeMinor = src.changeMinor,
      changeFormatted = src.changeFormatted,
      isReversal = src.isReversal,
      kind = FfiReceiptKind.valueOf(src.kind.name),
      approverActorIdHex = src.approverActorIdHex,
      reversalOfHex = src.reversalOfHex,
      receiptSeq = src.receiptSeq?.toLong(),
      orderLabel = src.orderLabel,
      discountMinor = src.discountMinor,
      discountFormatted = src.discountFormatted,
      serviceChargeMinor = src.serviceChargeMinor,
      serviceChargeFormatted = src.serviceChargeFormatted,
      taxMinor = src.taxMinor,
      taxFormatted = src.taxFormatted,
      roundingMinor = src.roundingMinor,
      roundingFormatted = src.roundingFormatted,
      paymentLegs =
        src.paymentLegs.map { leg ->
          FfiReceiptPaymentLegView(
            methodLabel = leg.methodLabel,
            amountMinor = leg.amountMinor,
            amountFormatted = leg.amountFormatted,
          )
        },
      containerSummary =
        src.containerSummary.map { c ->
          FfiReceiptContainerSummaryView(
            containerItemIdHex = c.containerItemIdHex,
            itemName = c.itemName,
            soldFullQtyScaled = c.soldFullQtyScaled.toLong(),
            soldFullQtyFormatted = c.soldFullQtyFormatted,
            emptyReturnedQtyScaled = c.emptyReturnedQtyScaled.toLong(),
            emptyReturnedQtyFormatted = c.emptyReturnedQtyFormatted,
            boughtOrDepositQtyScaled = c.boughtOrDepositQtyScaled.toLong(),
            boughtOrDepositQtyFormatted = c.boughtOrDepositQtyFormatted,
            loanQtyScaled = c.loanQtyScaled.toLong(),
            loanQtyFormatted = c.loanQtyFormatted,
          )
        },
      ppobDetails =
        src.ppobDetails?.let { p ->
          FfiReceiptPpobDetailsView(
            productCode = p.productCode,
            productName = p.productName,
            productKind = FfiPpobProductKind.valueOf(p.productKind.name),
            customerTargetMasked = p.customerTargetMasked,
            billAmountMinor = p.billAmountMinor,
            billAmountFormatted = p.billAmountFormatted,
            customerAdminMinor = p.customerAdminMinor,
            customerAdminFormatted = p.customerAdminFormatted,
            billerStatus = FfiPpobBillerStatus.valueOf(p.billerStatus.name),
            serialOrToken = p.serialOrToken,
            billerRef = p.billerRef,
          )
        },
      note = src.note,
      escposLines = src.escposLines,
    )

  private fun toTenderSaga(src: uniffi.atago_ffi.FfiTenderSagaView): FfiTenderSagaView =
    FfiTenderSagaView(
      sagaIdHex = src.sagaIdHex,
      ownerActorIdHex = src.ownerActorIdHex,
      status = FfiTenderSagaStatus.valueOf(src.status.name),
      billSnapshotDigestHex = src.billSnapshotDigestHex,
      netPayableMinor = src.netPayableMinor,
      netPayableFormatted = src.netPayableFormatted,
      capturedTotalMinor = src.capturedTotalMinor,
      capturedTotalFormatted = src.capturedTotalFormatted,
      remainingPayableMinor = src.remainingPayableMinor,
      remainingPayableFormatted = src.remainingPayableFormatted,
      capturedExternalLegsCount = src.capturedExternalLegsCount.toLong(),
      pendingExternalLegsCount = src.pendingExternalLegsCount.toLong(),
      priceFrozen = src.priceFrozen,
      legs =
        src.legs.map { leg ->
          FfiTenderLegView(
            legIdHex = leg.legIdHex,
            method = FfiPaymentMethodKind.valueOf(leg.method.name),
            amountMinor = leg.amountMinor,
            amountFormatted = leg.amountFormatted,
            externalRef = leg.externalRef,
            status = FfiTenderLegStatus.valueOf(leg.status.name),
            paymentInstruction = leg.paymentInstruction,
            expiresAtUs = leg.expiresAtUs,
            vaInvoiceAuthorized = leg.vaInvoiceAuthorized,
            compensationKind = leg.compensationKind?.let { FfiTenderCompensationKind.valueOf(it.name) },
            compensationReference = leg.compensationReference,
          )
        },
      sealedSaleEventIdHex = src.sealedSaleEventIdHex,
      takeoverEventIdHex = src.takeoverEventIdHex,
    )

  private fun toPpobIntent(src: uniffi.atago_ffi.FfiPpobIntentView): FfiPpobIntentView =
    FfiPpobIntentView(
      intentIdHex = src.intentIdHex,
      profileIdHex = src.profileIdHex,
      locationIdHex = src.locationIdHex,
      billerProviderCode = src.billerProviderCode,
      externalRef = src.externalRef,
      productCode = src.productCode,
      productKind = FfiPpobProductKind.valueOf(src.productKind.name),
      customerTargetMasked = src.customerTargetMasked,
      billAmountMinor = src.billAmountMinor,
      billAmountFormatted = src.billAmountFormatted,
      customerAdminMinor = src.customerAdminMinor,
      customerAdminFormatted = src.customerAdminFormatted,
      sellPriceMinor = src.sellPriceMinor,
      sellPriceFormatted = src.sellPriceFormatted,
      inquiryRef = src.inquiryRef,
      billerStatus = FfiPpobBillerStatus.valueOf(src.billerStatus.name),
      serialOrToken = src.serialOrToken,
      expiresAtUs = src.expiresAtUs,
      settledEventIdHex = src.settledEventIdHex,
      needsReview = src.needsReview,
      holdReason = src.holdReason,
      serverNowMicros = src.serverNowMicros,
    )
}
