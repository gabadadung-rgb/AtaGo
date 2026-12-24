package id.atago.pos

import id.atago.pos.ffi.FfiAppViewState
import id.atago.pos.ffi.FfiClientError
import id.atago.pos.ffi.FfiOutboxDrainStatus
import id.atago.pos.ffi.FfiSessionLockReason
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.navigation.AtaGoRoute
import id.atago.pos.navigation.SessionGateRouter
import id.atago.pos.runtime.ActiveShiftSummary
import id.atago.pos.runtime.ActorSlotSummary
import id.atago.pos.runtime.AtagoLiveSessionController
import id.atago.pos.runtime.ClaimCommitResult
import id.atago.pos.runtime.ClaimPreview
import id.atago.pos.runtime.EnrollmentDiskState
import id.atago.pos.runtime.JoinPollResult
import id.atago.pos.runtime.JoinPollStatus
import id.atago.pos.runtime.JoinPreview
import id.atago.pos.runtime.JoinSubmitted
import id.atago.pos.runtime.LiveGateEnginePort
import id.atago.pos.runtime.LiveOnboardingPort
import id.atago.pos.runtime.NativeRuntimeBootstrap
import id.atago.pos.runtime.ParsedOnboardingQr
import id.atago.pos.runtime.RecoveryOutcome
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.runtime.VaultBootstrapMetadata
import id.atago.pos.runtime.VaultMetadataStore
import id.atago.pos.security.DeviceSecretStoragePort
import id.atago.pos.security.MonotonicClockPort
import java.nio.file.Files
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class An3aSessionRouterAndSecurityTest {

  @Test
  fun routerMapsEnrollmentAndVaultStatesDeterministically() {
    assertEquals(
      AtaGoRoute.OnboardingWelcome,
      SessionGateRouter.resolveDestination(
        SessionGateState(enrollmentState = EnrollmentDiskState.UNENROLLED)
      ),
    )
    assertEquals(
      AtaGoRoute.WaitingApproval,
      SessionGateRouter.resolveDestination(
        SessionGateState(enrollmentState = EnrollmentDiskState.PENDING_JOIN)
      ),
    )
    assertEquals(
      AtaGoRoute.UnlockPin,
      SessionGateRouter.resolveDestination(
        SessionGateState(
          enrollmentState = EnrollmentDiskState.ENROLLED,
          vaultStatus = FfiVaultStatus.LOCKED,
        )
      ),
    )
    assertEquals(
      AtaGoRoute.OfflineRescue,
      SessionGateRouter.resolveDestination(
        SessionGateState(
          enrollmentState = EnrollmentDiskState.ENROLLED,
          vaultStatus = FfiVaultStatus.RECOVERY_DRAIN_ONLY,
        )
      ),
    )
    assertEquals(
      AtaGoRoute.OpenShift,
      SessionGateRouter.resolveDestination(
        SessionGateState(
          enrollmentState = EnrollmentDiskState.ENROLLED,
          vaultStatus = FfiVaultStatus.UNLOCKED,
          activeShift = null,
        )
      ),
    )
    assertEquals(
      AtaGoRoute.PosHome,
      SessionGateRouter.resolveDestination(
        SessionGateState(
          enrollmentState = EnrollmentDiskState.ENROLLED,
          vaultStatus = FfiVaultStatus.UNLOCKED,
          activeShift =
            ActiveShiftSummary(
              shiftIdHex = "00".repeat(16),
              locationIdHex = "11".repeat(16),
              openingCashMinor = 100_000L,
              openingCashFormatted = "Rp 100.000",
              openedAtMicros = 1234L,
            ),
        )
      ),
    )
  }

  @Test
  fun failClosedOnboardingZeroizesPinAndRejectsWithoutMock() {
    val tmpDir = Files.createTempDirectory("atago-an3a-test").toFile()
    try {
      val port = NativeRuntimeBootstrap.createUnavailableOnboardingPort(tmpDir)
      val pin = byteArrayOf(1, 2, 3, 4, 5, 6)
      try {
        port.commitClaimGenesis("ABCD-EFGH-JKMN", pin, isHighValueTier = false)
        fail("Expected fail-closed EngineFailure")
      } catch (_: FfiClientError.EngineFailure) {
        assertTrue(pin.all { it == 0.toByte() })
      }
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun vaultMetadataStorePersistsOnlyNonSecretBootstrapData() {
    val tmpDir = Files.createTempDirectory("atago-an3a-meta").toFile()
    try {
      val store = VaultMetadataStore(tmpDir)
      assertNull(store.load())
      val saved =
        VaultBootstrapMetadata(
          tenantIdHex = "aa".repeat(16),
          deviceIdHex = "bb".repeat(16),
          storeName = "Warung Maju Jaya",
          serverBaseUrl = "https://sync.atago.id",
          spkiPinsBase64 = listOf("pin1", "pin2"),
          isHighValueTier = false,
        )
      store.save(saved)
      val loaded = store.load()
      assertNotNull(loaded)
      assertEquals(saved, loaded)
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun failClosedDirectRegisterZeroizesPin() {
    val tmpDir = Files.createTempDirectory("atago-an3a-direct").toFile()
    try {
      val port = NativeRuntimeBootstrap.createUnavailableOnboardingPort(tmpDir)
      val pin = byteArrayOf(9, 8, 7, 6, 5, 4)
      try {
        port.registerStoreDirect(
          storeName = "Warung Berkah",
          industryPresetId = "SEMBAKO_GROSIR",
          whatsappE164 = "+6281234567890",
          email = null,
          ownerPinBytes = pin,
          isHighValueTier = false,
        )
        fail("Expected fail-closed EngineFailure")
      } catch (_: FfiClientError.EngineFailure) {
        assertTrue(pin.all { it == 0.toByte() })
      }
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun whatsappE164AndPinsCsvNormalizationWork() {
    assertEquals(
      "+6281234567890",
      AtagoLiveSessionController.normalizeWhatsappE164("0812-3456-7890"),
    )
    assertEquals(
      "+6281234567890",
      AtagoLiveSessionController.normalizeWhatsappE164("6281234567890"),
    )
    assertEquals(
      "+6281234567890",
      AtagoLiveSessionController.normalizeWhatsappE164(" +62 812 3456 7890 "),
    )
    assertNull(AtagoLiveSessionController.normalizeWhatsappE164("12345"))
    assertNull(AtagoLiveSessionController.normalizeWhatsappE164("+62abc"))

    assertEquals(
      listOf("pinA==", "pinB=="),
      VaultMetadataStore.parsePinsCsv(" pinA== , , pinB== "),
    )
    assertEquals(emptyList<String>(), VaultMetadataStore.parsePinsCsv("   "))
  }

  @OptIn(ExperimentalCoroutinesApi::class)
  @Test
  fun registerStoreDirectPopulatesActorSlotsWithoutRestartAndZeroizesPin() = runTest {
    val dispatcher = UnconfinedTestDispatcher(testScheduler)
    Dispatchers.setMain(dispatcher)
    val tmpDir = Files.createTempDirectory("atago-an3a-slots-direct").toFile()
    try {
      val ownerSlot = ActorSlotSummary("aa".repeat(16), "PEMILIK", true)
      val onboarding = FakeOnboardingPort(EnrollmentDiskState.UNENROLLED)
      val gate = FakeGateEnginePort(slotsProvider = { listOf(ownerSlot) })
      val controller =
        AtagoLiveSessionController(
          vaultDir = tmpDir,
          metadataStore = VaultMetadataStore(tmpDir),
          secretBridge = FakeSecretPort(),
          clockBridge = FakeClockPort(),
          onboardingPort = onboarding,
          gateEnginePort = gate,
          ioDispatcher = dispatcher,
        )
      assertTrue(
        controller.setDirectStoreDraft(
          storeName = "Warung Uji Slots",
          industryPresetId = "SEMBAKO_GROSIR",
          whatsappE164 = "081234567890",
          email = null,
        )
      )
      val pin = byteArrayOf(1, 2, 3, 4, 5, 6)
      var callbackFired = false
      controller.registerStoreDirect(pin, isHighValueTier = false) { hasRecovery ->
        callbackFired = true
        assertTrue(hasRecovery)
      }
      assertTrue(callbackFired)
      assertTrue(pin.all { it == 0.toByte() })
      assertEquals(EnrollmentDiskState.ENROLLED, controller.state.value.enrollmentState)
      assertEquals(listOf(ownerSlot), controller.state.value.actorSlots)
      assertNull(controller.state.value.errorMessage)
      controller.dispose()
    } finally {
      Dispatchers.resetMain()
      tmpDir.deleteRecursively()
    }
  }

  @OptIn(ExperimentalCoroutinesApi::class)
  @Test
  fun commitClaimGenesisAndPollJoinApprovalPopulateActorSlotsWithoutRestart() = runTest {
    val dispatcher = UnconfinedTestDispatcher(testScheduler)
    Dispatchers.setMain(dispatcher)
    val tmpDir = Files.createTempDirectory("atago-an3a-slots-claim").toFile()
    try {
      val ownerSlot = ActorSlotSummary("11".repeat(16), "PEMILIK", true)
      val cashierSlot = ActorSlotSummary("22".repeat(16), "KASIR", true)
      val onboarding = FakeOnboardingPort(EnrollmentDiskState.UNENROLLED)
      var currentSlots = listOf(ownerSlot)
      val gate = FakeGateEnginePort(slotsProvider = { currentSlots })
      val controller =
        AtagoLiveSessionController(
          vaultDir = tmpDir,
          metadataStore = VaultMetadataStore(tmpDir),
          secretBridge = FakeSecretPort(),
          clockBridge = FakeClockPort(),
          onboardingPort = onboarding,
          gateEnginePort = gate,
          ioDispatcher = dispatcher,
        )

      var prepared = false
      controller.prepareClaimGenesis("ABCD-EFGH-JKMN") { prepared = true }
      assertTrue(prepared)

      val ownerPin = byteArrayOf(6, 5, 4, 3, 2, 1)
      var claimed = false
      controller.commitClaimGenesis(ownerPin, isHighValueTier = false) { hasRecovery ->
        claimed = true
        assertTrue(hasRecovery)
      }
      assertTrue(claimed)
      assertTrue(ownerPin.all { it == 0.toByte() })
      assertEquals(listOf(ownerSlot), controller.state.value.actorSlots)
      assertNull(controller.state.value.errorMessage)

      currentSlots = listOf(cashierSlot)
      val cashierPin = byteArrayOf(2, 4, 6, 8, 1, 0)
      var approved = false
      controller.pollJoinApproval(cashierPin) { approved = true }
      assertTrue(approved)
      assertTrue(cashierPin.all { it == 0.toByte() })
      assertEquals(listOf(cashierSlot), controller.state.value.actorSlots)
      assertNull(controller.state.value.errorMessage)
      controller.dispose()
    } finally {
      Dispatchers.resetMain()
      tmpDir.deleteRecursively()
    }
  }

  @OptIn(ExperimentalCoroutinesApi::class)
  @Test
  fun listActorSlotsFailurePropagatesMessageToErrorState() = runTest {
    val dispatcher = UnconfinedTestDispatcher(testScheduler)
    Dispatchers.setMain(dispatcher)
    val tmpDir = Files.createTempDirectory("atago-an3a-slots-err").toFile()
    try {
      val expectedError = "Berkas daftar akun perangkat tidak ditemukan."
      val onboarding = FakeOnboardingPort(EnrollmentDiskState.ENROLLED)
      val gate = FakeGateEnginePort(slotsProvider = { throw FfiClientError.EngineFailure(expectedError) })
      val controller =
        AtagoLiveSessionController(
          vaultDir = tmpDir,
          metadataStore = VaultMetadataStore(tmpDir),
          secretBridge = FakeSecretPort(),
          clockBridge = FakeClockPort(),
          onboardingPort = onboarding,
          gateEnginePort = gate,
          ioDispatcher = dispatcher,
        )
      assertTrue(controller.state.value.actorSlots.isEmpty())
      assertEquals(expectedError, controller.state.value.errorMessage)
      assertFalse(controller.state.value.isBusy)
      controller.dispose()
    } finally {
      Dispatchers.resetMain()
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun router_routesUnlockedWithActiveShiftDirectlyToPosHome() {
    val active =
      ActiveShiftSummary(
        shiftIdHex = "01".repeat(16),
        locationIdHex = "02".repeat(16),
        openingCashMinor = 100_000L,
        openingCashFormatted = "Rp 100.000",
        openedAtMicros = 1_760_000_000_000_000L,
      )
    val locked =
      SessionGateState(
        enrollmentState = EnrollmentDiskState.ENROLLED,
        vaultStatus = FfiVaultStatus.LOCKED,
        activeShift = null,
      )
    assertEquals(AtaGoRoute.UnlockPin, SessionGateRouter.resolveDestination(locked))

    val reUnlockedWithShift =
      locked.copy(vaultStatus = FfiVaultStatus.UNLOCKED, activeShift = active)
    assertEquals(AtaGoRoute.PosHome, SessionGateRouter.resolveDestination(reUnlockedWithShift))
  }
}

private class FakeSecretPort : DeviceSecretStoragePort {
  override fun loadOrCreateSecret(): ByteArray = ByteArray(32) { 0x11 }
  override fun loadExistingSecret(): ByteArray = ByteArray(32) { 0x11 }
  override fun destroySecret() = Unit
}

private class FakeClockPort : MonotonicClockPort {
  override fun nowMonoMs(): ULong = 1_000UL
}

private class FakeOnboardingPort(
  var currentEnrollment: EnrollmentDiskState,
) : LiveOnboardingPort {
  override fun enrollmentState(): EnrollmentDiskState = currentEnrollment
  override fun parseOnboardingQr(rawUri: String): ParsedOnboardingQr =
    throw FfiClientError.InvalidInput("unused")
  override fun normalizeManualCode(rawCode: String): String = rawCode.trim().uppercase()
  override fun registerStoreDirect(
    storeName: String,
    industryPresetId: String,
    whatsappE164: String,
    email: String?,
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
  ): ClaimCommitResult {
    currentEnrollment = EnrollmentDiskState.ENROLLED
    return ClaimCommitResult(
      tenantIdHex = "aa".repeat(16),
      deviceIdHex = "bb".repeat(16),
      storeName = storeName,
      industryPresetId = industryPresetId,
      recoveryCode56 = "A".repeat(56),
    )
  }
  override fun prepareClaimGenesis(claimCode: String): ClaimPreview =
    ClaimPreview(
      claimIdHex = "cc".repeat(16),
      tenantIdHex = "aa".repeat(16),
      storeName = "Warung Claim",
      industryPresetId = "SEMBAKO_GROSIR",
      expiresAtUs = 9_999_999L,
    )
  override fun commitClaimGenesis(
    claimCode: String,
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
  ): ClaimCommitResult {
    currentEnrollment = EnrollmentDiskState.ENROLLED
    return ClaimCommitResult(
      tenantIdHex = "aa".repeat(16),
      deviceIdHex = "bb".repeat(16),
      storeName = "Warung Claim",
      industryPresetId = "SEMBAKO_GROSIR",
      recoveryCode56 = "B".repeat(56),
    )
  }
  override fun prepareJoinEnrollment(joinCode: String): JoinPreview =
    JoinPreview("aa".repeat(16), 9_999_999L)
  override fun submitJoinEnrollment(joinCode: String, displayName: String): JoinSubmitted =
    JoinSubmitted("dd".repeat(16), "aa".repeat(16), "PENDING", 9_999_999L)
  override fun pollJoinEnrollmentStatus(cashierPinBytes: ByteArray): JoinPollResult {
    currentEnrollment = EnrollmentDiskState.ENROLLED
    return JoinPollResult("dd".repeat(16), JoinPollStatus.APPROVED, "ee".repeat(16), null)
  }
}

private class FakeGateEnginePort(
  private val slotsProvider: () -> List<ActorSlotSummary>,
) : LiveGateEnginePort {
  override fun enrollmentState(): EnrollmentDiskState = EnrollmentDiskState.ENROLLED
  override fun listActorSlots(): List<ActorSlotSummary> = slotsProvider()
  override fun currentState(): FfiAppViewState = throw FfiClientError.EngineFailure("unused")
  override fun unlockWithPin(pinBytes: ByteArray, actorIdHex: String): FfiAppViewState =
    throw FfiClientError.EngineFailure("unused")
  override fun lockSession(reason: FfiSessionLockReason): FfiAppViewState =
    throw FfiClientError.EngineFailure("unused")
  override fun checkIdleTimeout(): Boolean = false
  override fun openShift(openingCashMinor: Long, locationIdHex: String?): ActiveShiftSummary =
    throw FfiClientError.EngineFailure("unused")
  override fun activeShiftStatus(): ActiveShiftSummary? = null
  override fun recoverVaultWithCode(recoveryCode: String, newPinBytes: ByteArray): RecoveryOutcome =
    throw FfiClientError.EngineFailure("unused")
  override fun outboxDrainStatus(): FfiOutboxDrainStatus = FfiOutboxDrainStatus()
  override fun triggerSyncOnce(): FfiAppViewState = throw FfiClientError.EngineFailure("unused")
  override fun upsertCatalogItem(
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): id.atago.pos.ffi.FfiCatalogItemView = throw FfiClientError.EngineFailure("unused")
}
