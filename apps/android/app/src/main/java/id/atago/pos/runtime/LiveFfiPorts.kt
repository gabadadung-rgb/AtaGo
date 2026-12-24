package id.atago.pos.runtime

import id.atago.pos.ffi.FfiAppViewState
import id.atago.pos.ffi.FfiCatalogItemView
import id.atago.pos.ffi.FfiOutboxDrainStatus
import id.atago.pos.ffi.FfiSessionLockReason

/**
 * Strongly typed Kotlin contract mirroring `crates/atago-ffi/src/onboarding_types.rs`.
 * Zero-HPP, zero secrets in `toString()`.
 */
enum class EnrollmentDiskState(val wireLabel: String) {
  UNENROLLED("UNENROLLED"),
  PENDING_JOIN("PENDING_JOIN"),
  ENROLLED("ENROLLED"),
  CORRUPT("CORRUPT");

  companion object {
    fun fromWireLabel(label: String): EnrollmentDiskState =
      entries.firstOrNull { it.wireLabel == label } ?: CORRUPT
  }
}

enum class OnboardingQrKind {
  CLAIM,
  JOIN,
}

data class ParsedOnboardingQr(
  val kind: OnboardingQrKind,
  val code12: String,
) {
  override fun toString(): String = "ParsedOnboardingQr(kind=$kind, code12=<redacted>)"
}

data class ClaimPreview(
  val claimIdHex: String,
  val tenantIdHex: String,
  val storeName: String,
  val industryPresetId: String,
  val expiresAtUs: Long,
)

data class ClaimCommitResult(
  val tenantIdHex: String,
  val deviceIdHex: String,
  val storeName: String,
  val industryPresetId: String,
  val recoveryCode56: String?,
) {
  override fun toString(): String =
    "ClaimCommitResult(tenantIdHex=$tenantIdHex, deviceIdHex=$deviceIdHex, storeName=$storeName, hasRecoveryCode=${recoveryCode56 != null})"
}

data class JoinPreview(
  val tenantIdHex: String,
  val expiresAtUs: Long,
)

data class JoinSubmitted(
  val requestIdHex: String,
  val tenantIdHex: String,
  val status: String,
  val expiresAtUs: Long,
)

enum class JoinPollStatus {
  PENDING_OWNER_APPROVAL,
  APPROVED,
  REJECTED,
  EXPIRED,
}

data class JoinPollResult(
  val requestIdHex: String,
  val status: JoinPollStatus,
  val issuedCertIdHex: String?,
  val rejectCode: String?,
)

data class ActorSlotSummary(
  val actorIdHex: String,
  val roleLabel: String,
  val isActive: Boolean,
)

enum class RecoveryOutcome {
  RESET_PIN_AND_CONTINUE,
  RECOVERY_DRAIN_ONLY,
}

data class ActiveShiftSummary(
  val shiftIdHex: String,
  val locationIdHex: String,
  val openingCashMinor: Long,
  val openingCashFormatted: String,
  val openedAtMicros: Long,
)

data class DirectStoreDraft(
  val storeName: String,
  val industryPresetId: String,
  val whatsappE164: String,
  val email: String?,
  val storeAddress: String = "",
  val logoDraftPath: String? = null,
)

/**
 * Exact Kotlin port over `crates/atago-ffi/src/live_onboarding.rs::FfiOnboardingHandle`.
 */
interface LiveOnboardingPort {
  fun enrollmentState(): EnrollmentDiskState
  fun parseOnboardingQr(rawUri: String): ParsedOnboardingQr
  fun normalizeManualCode(rawCode: String): String
  fun registerStoreDirect(
    storeName: String,
    industryPresetId: String,
    whatsappE164: String,
    email: String?,
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
  ): ClaimCommitResult
  fun prepareClaimGenesis(claimCode: String): ClaimPreview
  fun commitClaimGenesis(
    claimCode: String,
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
  ): ClaimCommitResult
  fun prepareJoinEnrollment(joinCode: String): JoinPreview
  fun submitJoinEnrollment(joinCode: String, displayName: String): JoinSubmitted
  fun pollJoinEnrollmentStatus(cashierPinBytes: ByteArray): JoinPollResult
}

/**
 * Exact Kotlin port over `crates/atago-ffi/src/live_engine.rs::FfiLiveEngineHandle` (AN-3a slice).
 */
interface LiveGateEnginePort {
  fun enrollmentState(): EnrollmentDiskState
  fun listActorSlots(): List<ActorSlotSummary>
  fun currentState(): FfiAppViewState
  fun unlockWithPin(pinBytes: ByteArray, actorIdHex: String): FfiAppViewState
  fun lockSession(reason: FfiSessionLockReason): FfiAppViewState
  fun checkIdleTimeout(): Boolean
  fun openShift(openingCashMinor: Long, locationIdHex: String?): ActiveShiftSummary
  fun activeShiftStatus(): ActiveShiftSummary?
  fun recoverVaultWithCode(recoveryCode: String, newPinBytes: ByteArray): RecoveryOutcome
  fun outboxDrainStatus(): FfiOutboxDrainStatus
  fun triggerSyncOnce(): FfiAppViewState
  fun upsertCatalogItem(
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): FfiCatalogItemView

  fun updateCatalogItem(
    itemIdHex: String,
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): FfiCatalogItemView =
    throw id.atago.pos.ffi.FfiClientError.EngineFailure(
      "Perubahan produk belum tersedia pada mode ini.",
    )

  fun setCatalogItemActive(
    itemIdHex: String,
    isActive: Boolean,
  ): Unit =
    throw id.atago.pos.ffi.FfiClientError.EngineFailure(
      "Perubahan status produk belum tersedia pada mode ini.",
    )
}
