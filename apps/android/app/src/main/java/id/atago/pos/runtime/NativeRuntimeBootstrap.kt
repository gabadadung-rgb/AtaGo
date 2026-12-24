package id.atago.pos.runtime

import id.atago.pos.ffi.FfiAppViewState
import id.atago.pos.ffi.FfiClientError
import id.atago.pos.ffi.FfiOutboxDrainStatus
import id.atago.pos.ffi.FfiSessionLockReason
import id.atago.pos.ffi.NativeLibraryLoader
import id.atago.pos.security.DeviceSecretStoragePort
import id.atago.pos.security.MonotonicClockPort
import java.io.File

/**
 * Honest fail-closed bridge wrapper when `libatago_ffi.so` / `uniffi.atago_ffi.*`
 * has not yet been compiled & packaged via `./scripts/build_android_ffi.sh`.
 *
 * Strictly ZERO MOCK: never fabricates enrollment, catalog, PIN verification, or recovery data.
 */
object NativeRuntimeBootstrap {
  const val NATIVE_NOT_PACKAGED_MESSAGE: String =
    "Modul native AtaGO (libatago_ffi.so) belum terpasang pada APK ini. " +
      "Jalankan scripts/build_android_ffi.sh lalu bangun ulang aplikasi."

  fun isNativeReady(): Boolean = NativeLibraryLoader.isLoaded()

  fun detectDiskEnrollmentState(vaultDir: File): EnrollmentDiskState {
    val keyring = File(vaultDir, "vault_keyring_v2.bin")
    val vaultDb = File(vaultDir, "vault.db")
    val pendingJoin = File(vaultDir, "pending_join.bin")
    return when {
      keyring.isFile && vaultDb.isFile -> EnrollmentDiskState.ENROLLED
      pendingJoin.isFile -> EnrollmentDiskState.PENDING_JOIN
      keyring.isFile || vaultDb.isFile -> EnrollmentDiskState.CORRUPT
      else -> EnrollmentDiskState.UNENROLLED
    }
  }

  fun createLiveOnboardingPort(
    vaultDir: File,
    metadataStore: VaultMetadataStore,
    secretBridge: DeviceSecretStoragePort,
  ): LiveOnboardingPort =
    if (isNativeReady()) {
      UniffiOnboardingPort(
        vaultDir = vaultDir,
        metadataStore = metadataStore,
        secretBridge = secretBridge,
      )
    } else {
      FailClosedOnboardingPort(vaultDir)
    }

  fun createLiveGateEnginePort(
    vaultDir: File,
    metadataStore: VaultMetadataStore,
    secretBridge: DeviceSecretStoragePort,
    clockBridge: MonotonicClockPort,
    onStateUpdated: ((FfiAppViewState) -> Unit)? = null,
  ): LiveGateEnginePort =
    if (isNativeReady()) {
      UniffiGateEnginePort(
        vaultDir = vaultDir,
        metadataStore = metadataStore,
        secretBridge = secretBridge,
        clockBridge = clockBridge,
        onStateUpdated = onStateUpdated,
      )
    } else {
      createUnavailableGateEnginePort(vaultDir, secretBridge, clockBridge)
    }

  fun createUnavailableOnboardingPort(vaultDir: File): LiveOnboardingPort =
    FailClosedOnboardingPort(vaultDir)

  fun createUnavailableGateEnginePort(
    vaultDir: File,
    secretBridge: DeviceSecretStoragePort,
    clockBridge: MonotonicClockPort,
  ): LiveGateEnginePort {
    // Keep hardware bridge references active & validated without mocking engine results.
    require(vaultDir.path.isNotBlank())
    runCatching { clockBridge.nowMonoMs() }
    return FailClosedGateEnginePort(vaultDir)
  }
}

private class FailClosedOnboardingPort(
  private val vaultDir: File,
) : LiveOnboardingPort {
  override fun enrollmentState(): EnrollmentDiskState =
    NativeRuntimeBootstrap.detectDiskEnrollmentState(vaultDir)

  override fun parseOnboardingQr(rawUri: String): ParsedOnboardingQr {
    val trimmed = rawUri.trim()
    if (trimmed.startsWith("atago://claim?")) {
      val code = extractCodeParam(trimmed)
      return ParsedOnboardingQr(OnboardingQrKind.CLAIM, code)
    }
    if (trimmed.startsWith("atago://join?")) {
      val code = extractCodeParam(trimmed)
      return ParsedOnboardingQr(OnboardingQrKind.JOIN, code)
    }
    throw FfiClientError.InvalidInput("Format QR tidak dikenali. Pastikan QR berasal dari AtaGO.")
  }

  override fun normalizeManualCode(rawCode: String): String {
    val cleaned = rawCode.uppercase().filter { it.isLetterOrDigit() }
    if (cleaned.length != 12) {
      throw FfiClientError.InvalidInput("Kode harus terdiri dari 12 karakter (XXXX-XXXX-XXXX).")
    }
    return "${cleaned.substring(0, 4)}-${cleaned.substring(4, 8)}-${cleaned.substring(8, 12)}"
  }

  override fun registerStoreDirect(
    storeName: String,
    industryPresetId: String,
    whatsappE164: String,
    email: String?,
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
  ): ClaimCommitResult {
    ownerPinBytes.fill(0)
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)
  }

  override fun prepareClaimGenesis(claimCode: String): ClaimPreview =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)

  override fun commitClaimGenesis(
    claimCode: String,
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
  ): ClaimCommitResult {
    ownerPinBytes.fill(0)
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)
  }

  override fun prepareJoinEnrollment(joinCode: String): JoinPreview =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)

  override fun submitJoinEnrollment(joinCode: String, displayName: String): JoinSubmitted =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)

  override fun pollJoinEnrollmentStatus(cashierPinBytes: ByteArray): JoinPollResult {
    cashierPinBytes.fill(0)
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)
  }

  private fun extractCodeParam(uri: String): String {
    val query = uri.substringAfter('?', "")
    val raw =
      query.split('&').firstOrNull { it.startsWith("c=") }?.substringAfter("c=")
        ?: throw FfiClientError.InvalidInput("Kode pada QR tidak ditemukan.")
    return normalizeManualCode(raw)
  }
}

private class FailClosedGateEnginePort(
  private val vaultDir: File,
) : LiveGateEnginePort {
  override fun enrollmentState(): EnrollmentDiskState =
    NativeRuntimeBootstrap.detectDiskEnrollmentState(vaultDir)

  override fun listActorSlots(): List<ActorSlotSummary> = emptyList()

  override fun currentState(): FfiAppViewState =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)

  override fun unlockWithPin(pinBytes: ByteArray, actorIdHex: String): FfiAppViewState {
    pinBytes.fill(0)
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)
  }

  override fun lockSession(reason: FfiSessionLockReason): FfiAppViewState =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)

  override fun checkIdleTimeout(): Boolean = false

  override fun openShift(openingCashMinor: Long, locationIdHex: String?): ActiveShiftSummary =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)

  override fun activeShiftStatus(): ActiveShiftSummary? = null

  override fun recoverVaultWithCode(recoveryCode: String, newPinBytes: ByteArray): RecoveryOutcome {
    newPinBytes.fill(0)
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)
  }

  override fun outboxDrainStatus(): FfiOutboxDrainStatus =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)

  override fun triggerSyncOnce(): FfiAppViewState =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)

  override fun upsertCatalogItem(
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): id.atago.pos.ffi.FfiCatalogItemView =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)

  override fun updateCatalogItem(
    itemIdHex: String,
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): id.atago.pos.ffi.FfiCatalogItemView =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)

  override fun setCatalogItemActive(
    itemIdHex: String,
    isActive: Boolean,
  ): Unit =
    throw FfiClientError.EngineFailure(NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE)
}
