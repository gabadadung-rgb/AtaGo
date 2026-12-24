package id.atago.pos

import android.security.keystore.KeyPermanentlyInvalidatedException
import id.atago.pos.ffi.FfiAppViewState
import id.atago.pos.ffi.FfiCartViewState
import id.atago.pos.ffi.FfiCheckoutRequest
import id.atago.pos.ffi.FfiClaimCommitView
import id.atago.pos.ffi.FfiClientError
import id.atago.pos.ffi.FfiEnabledCapabilities
import id.atago.pos.ffi.FfiEngineEvent
import id.atago.pos.ffi.FfiOnboardingQrKind
import id.atago.pos.ffi.FfiOutboxDrainStatus
import id.atago.pos.ffi.FfiOutboxSummaryView
import id.atago.pos.ffi.FfiParsedOnboardingQr
import id.atago.pos.ffi.FfiProtectionLevel
import id.atago.pos.ffi.FfiSessionLockReason
import id.atago.pos.ffi.FfiStepUpReason
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.ffi.NativeAtagoEngineAdapter
import id.atago.pos.ffi.NativeFfiErrorMapper
import id.atago.pos.ffi.NativeLiveEngineBridge
import id.atago.pos.security.AndroidDeviceSecretBridge
import id.atago.pos.security.AndroidMonotonicClockBridge
import id.atago.pos.security.DeviceSecretResetException
import id.atago.pos.security.DeviceSecretStoragePort
import id.atago.pos.security.DeviceSecretWrappingKeyPort
import id.atago.pos.security.MonotonicClockUnavailableException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@OptIn(ExperimentalCoroutinesApi::class)
class AndroidSecurityBridgeTest {

  @get:Rule
  val tempFolder = TemporaryFolder()

  private class InMemoryWrappingKey(
    var keyPresent: Boolean = true,
    var decryptException: Exception? = null,
  ) : DeviceSecretWrappingKeyPort {
    private var secretKey: SecretKey? =
      if (keyPresent) generateKey() else null
    var deleteCalled: Boolean = false

    override fun hasKey(): Boolean = keyPresent && secretKey != null

    override fun ensureHardwareKey() {
      if (secretKey == null) {
        secretKey = generateKey()
        keyPresent = true
      }
    }

    override fun encryptAesGcm(plaintext: ByteArray): Pair<ByteArray, ByteArray> {
      val key = secretKey ?: throw DeviceSecretResetException()
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, key)
      return Pair(cipher.iv, cipher.doFinal(plaintext))
    }

    override fun decryptAesGcm(iv: ByteArray, ciphertextWithTag: ByteArray): ByteArray {
      decryptException?.let { throw it }
      val key = secretKey ?: throw DeviceSecretResetException()
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
      return cipher.doFinal(ciphertextWithTag)
    }

    override fun deleteKey() {
      deleteCalled = true
      keyPresent = false
      secretKey = null
    }

    private fun generateKey(): SecretKey =
      KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
  }

  private fun sampleViewState(
    epoch: Long = 1L,
    status: FfiVaultStatus = FfiVaultStatus.LOCKED,
  ): FfiAppViewState =
    FfiAppViewState(
      sessionEpoch = epoch,
      capabilities = FfiEnabledCapabilities(),
      vaultStatus = status,
      lockReason = null,
      protectionLevel = FfiProtectionLevel.HARDWARE,
      protectionLabel = "StrongBox",
      activeActorIdHex = null,
      storeName = "Warung AtaGO",
      deviceIdHex = "0102030405060708090a0b0c0d0e0f10",
      catalog = emptyList(),
      cart = FfiCartViewState(),
      lastReceipt = null,
      outbox = FfiOutboxSummaryView(),
      lastSyncError = null,
    )

  private class FakeNativeLiveBridge(
    var state: FfiAppViewState,
    var shouldThrowOnUnlock: Boolean = false,
    var shouldThrowOnVoid: Boolean = false,
  ) : NativeLiveEngineBridge {
    override fun currentState(): FfiAppViewState = state

    override fun unlockWithPin(pinBytes: ByteArray, actorIdHex: String): FfiAppViewState {
      if (shouldThrowOnUnlock) throw DeviceSecretResetException()
      state = state.copy(sessionEpoch = state.sessionEpoch + 1L, vaultStatus = FfiVaultStatus.UNLOCKED)
      return state
    }

    override fun lockSession(reason: FfiSessionLockReason): FfiAppViewState {
      state =
        state.copy(
          sessionEpoch = state.sessionEpoch + 1L,
          vaultStatus = FfiVaultStatus.LOCKED,
          lockReason = reason,
        )
      return state
    }

    override fun checkIdleTimeout(): Boolean = false

    override fun addToCartItem(itemIdHex: String, qtyScaled: Long): FfiAppViewState = state

    override fun setCartItemQty(itemIdHex: String, qtyScaled: Long): FfiAppViewState = state

    override fun checkoutCashFast(cashReceivedMinor: Long): FfiAppViewState = state

    override fun checkoutWithRequest(request: FfiCheckoutRequest): FfiAppViewState = state

    override fun voidSaleWithStepUp(
      originalEventIdHex: String,
      approverActorIdHex: String,
      approverPinBytes: ByteArray,
    ): FfiAppViewState {
      if (shouldThrowOnVoid) throw IllegalStateException("Simulated step-up failure")
      return state
    }

    override fun triggerSyncOnce(): FfiAppViewState = state

    override fun outboxDrainStatus(): FfiOutboxDrainStatus = FfiOutboxDrainStatus()

    override fun upsertCatalogItem(
      itemName: String,
      sellingPriceMinor: Long,
      sku: String?,
    ): id.atago.pos.ffi.FfiCatalogItemView = error("unused")
  }

  @Test
  fun deviceSecretBridge_createLoadRoundTrip_andDestroy() {
    val vaultDir = File(tempFolder.root, "atago_vault")
    val wrappingKey = InMemoryWrappingKey()
    val bridge = AndroidDeviceSecretBridge(vaultDir, wrappingKey)

    val created = bridge.loadOrCreateSecret()
    assertEquals(AndroidDeviceSecretBridge.DEVICE_SECRET_LEN, created.size)
    val sealedFile = File(vaultDir, AndroidDeviceSecretBridge.SEALED_SECRET_FILE)
    assertTrue(sealedFile.exists())

    val loaded = bridge.loadExistingSecret()
    assertArrayEquals(created, loaded)

    val loadedAgain = bridge.loadOrCreateSecret()
    assertArrayEquals(created, loadedAgain)

    bridge.destroySecret()
    assertTrue(wrappingKey.deleteCalled)
    assertFalse(sealedFile.exists())

    created.fill(0)
    loaded.fill(0)
    loadedAgain.fill(0)
  }

  @Test
  fun deviceSecretBridge_missingAliasOrInvalidatedOrCorruptTag_throwsKeystoreReset() {
    val vaultDir = File(tempFolder.root, "atago_vault_reset")
    val wrappingKey = InMemoryWrappingKey()
    val bridge = AndroidDeviceSecretBridge(vaultDir, wrappingKey)
    val original = bridge.loadOrCreateSecret()
    val sealedFile = File(vaultDir, AndroidDeviceSecretBridge.SEALED_SECRET_FILE)
    val originalCiphertext = sealedFile.readBytes()

    // Case 1: Key permanently invalidated by OS
    wrappingKey.decryptException = KeyPermanentlyInvalidatedException("invalidated")
    try {
      bridge.loadExistingSecret()
      fail("Expected DeviceSecretResetException on KeyPermanentlyInvalidatedException")
    } catch (_: DeviceSecretResetException) {
      assertArrayEquals(originalCiphertext, sealedFile.readBytes())
    }

    // Case 2: AEAD bad tag (tampered / mismatched key)
    wrappingKey.decryptException = AEADBadTagException("bad tag")
    try {
      bridge.loadExistingSecret()
      fail("Expected DeviceSecretResetException on AEADBadTagException")
    } catch (_: DeviceSecretResetException) {
      assertArrayEquals(originalCiphertext, sealedFile.readBytes())
    }

    // Case 3: Alias missing while sealed ciphertext exists
    wrappingKey.decryptException = null
    wrappingKey.keyPresent = false
    try {
      bridge.loadExistingSecret()
      fail("Expected DeviceSecretResetException when key alias missing")
    } catch (_: DeviceSecretResetException) {
      assertArrayEquals(originalCiphertext, sealedFile.readBytes())
    }

    original.fill(0)
    originalCiphertext.fill(0)
  }

  @Test
  fun monotonicClockBridge_detectsIdleAdvanceRollbackAndRejectsNegative() {
    var fakeElapsedMs = 1_000L
    val clock = AndroidMonotonicClockBridge(elapsedRealtimeMsProvider = { fakeElapsedMs })

    val start = clock.nowMonoMs()
    assertEquals(1_000UL, start)
    assertFalse(clock.isIdleExpiredOrRolledBack(start, 300_000UL))

    // Advance 4m59s: not expired yet
    fakeElapsedMs = 300_999L
    assertFalse(clock.isIdleExpiredOrRolledBack(start, 300_000UL))

    // Advance to 5m00s: idle expired
    fakeElapsedMs = 301_000L
    assertTrue(clock.isIdleExpiredOrRolledBack(start, 300_000UL))

    // Simulated reboot rollback
    fakeElapsedMs = 500L
    assertTrue(clock.didRollbackSince(start))
    assertTrue(clock.isIdleExpiredOrRolledBack(start, 300_000UL))

    // Negative reading fails closed
    fakeElapsedMs = -1L
    try {
      clock.nowMonoMs()
      fail("Expected MonotonicClockUnavailableException on negative reading")
    } catch (_: MonotonicClockUnavailableException) {
      // expected
    }
  }

  @Test
  fun nativeAdapter_zeroizesPinBytesOnSuccessAndFailure_andMapsKeystoreReset() = runTest {
    val secretResetPort =
      object : DeviceSecretStoragePort {
        override fun loadOrCreateSecret(): ByteArray = ByteArray(32) { 0x5A }
        override fun loadExistingSecret(): ByteArray = throw DeviceSecretResetException()
        override fun destroySecret() = Unit
      }
    val clock = AndroidMonotonicClockBridge(elapsedRealtimeMsProvider = { 10_000L })
    val bridge = FakeNativeLiveBridge(sampleViewState(), shouldThrowOnUnlock = false)
    val adapter =
      NativeAtagoEngineAdapter(
        liveBridge = bridge,
        secretBridge = secretResetPort,
        monoClockBridge = clock,
        isNativeLibraryLoaded = false,
      )

    // KeystoreReset mapping
    assertTrue(NativeFfiErrorMapper.map(DeviceSecretResetException()) is FfiClientError.KeystoreReset)
    try {
      adapter.readExistingSecretOrThrowKeystoreReset()
      fail("Expected FfiClientError.KeystoreReset")
    } catch (_: FfiClientError.KeystoreReset) {
      // expected
    }

    // Success path wipes PIN
    val okPin = "123456".toByteArray()
    adapter.unlockVault(okPin, "0102030405060708090a0b0c0d0e0f10", hardwareKeyUnlocked = true)
    assertTrue(okPin.all { it == 0.toByte() })

    // Failure path wipes PIN
    bridge.shouldThrowOnUnlock = true
    val failPin = "654321".toByteArray()
    adapter.unlockVault(failPin, "0102030405060708090a0b0c0d0e0f10", hardwareKeyUnlocked = true)
    assertTrue(failPin.all { it == 0.toByte() })

    // Provision path wipes PIN
    val provPin = "112233".toByteArray()
    adapter.provisionVault(provPin, hardwareProtected = true)
    assertTrue(provPin.all { it == 0.toByte() })

    // Step-up void failure path wipes PIN
    bridge.shouldThrowOnVoid = true
    val approverPin = "998877".toByteArray()
    adapter.voidSale(
      expectedSessionEpoch = 2L,
      parentEventIdHex = "evt-1",
      approverActorIdHex = "spv-1",
      approverPinBytes = approverPin,
      reason = FfiStepUpReason.STOCK_ADJUSTMENT_OVER_THRESHOLD,
    )
    assertTrue(approverPin.all { it == 0.toByte() })
  }

  @Test
  fun ffiDtoContracts_areZeroHpp_zeroFloat_andRedactSecretsInToString() {
    val qr = FfiParsedOnboardingQr(FfiOnboardingQrKind.CLAIM, "ABCD-EFGH-JKLM")
    assertFalse(qr.toString().contains("ABCD-EFGH-JKLM"))
    assertTrue(qr.toString().contains("redacted"))

    val commit =
      FfiClaimCommitView(
        tenantIdHex = "01",
        deviceIdHex = "02",
        storeName = "Warung Test",
        industryPresetId = "sembako",
        recoveryCode56 = "SUPER-SECRET-RECOVERY-CODE-56",
      )
    assertFalse(commit.toString().contains("SUPER-SECRET-RECOVERY-CODE-56"))

    val dtoClasses =
      listOf(
        id.atago.pos.ffi.FfiAppViewState::class.java,
        id.atago.pos.ffi.FfiCatalogItemView::class.java,
        id.atago.pos.ffi.FfiCartLineView::class.java,
        id.atago.pos.ffi.FfiCartViewState::class.java,
        id.atago.pos.ffi.FfiReceiptViewState::class.java,
        id.atago.pos.ffi.FfiReceiptLineView::class.java,
        id.atago.pos.ffi.FfiOutboxSummaryView::class.java,
        id.atago.pos.ffi.FfiOutboxDrainStatus::class.java,
        id.atago.pos.ffi.FfiSyncOverdueStatus::class.java,
        id.atago.pos.ffi.FfiOperationalAlertView::class.java,
        id.atago.pos.ffi.FfiParkedCartSummaryView::class.java,
        id.atago.pos.ffi.FfiTenderLegView::class.java,
        id.atago.pos.ffi.FfiTenderSagaView::class.java,
        id.atago.pos.ffi.FfiClaimableTenderSagaView::class.java,
        id.atago.pos.ffi.FfiGamma5SnapshotView::class.java,
        id.atago.pos.ffi.FfiSandboxStatusView::class.java,
        id.atago.pos.ffi.FfiPpobIntentView::class.java,
        id.atago.pos.ffi.FfiReceiptPpobDetailsView::class.java,
        id.atago.pos.ffi.FfiClaimPreviewView::class.java,
        id.atago.pos.ffi.FfiClaimCommitView::class.java,
        id.atago.pos.ffi.FfiJoinPreviewView::class.java,
        id.atago.pos.ffi.FfiJoinSubmittedView::class.java,
        id.atago.pos.ffi.FfiJoinPollView::class.java,
        id.atago.pos.ffi.FfiActorSlotSummary::class.java,
      )
    val forbiddenNameTokens = listOf("cost", "hpp", "margin")
    for (cls in dtoClasses) {
      for (field in cls.declaredFields) {
        val lowerName = field.name.lowercase()
        for (token in forbiddenNameTokens) {
          assertFalse(
            "Forbidden HPP/cost/margin field '${field.name}' in ${cls.simpleName}",
            lowerName.contains(token),
          )
        }
        val type = field.type
        assertFalse(
          "Forbidden Float/Double field '${field.name}' in ${cls.simpleName}",
          type == Float::class.java ||
            type == Float::class.javaObjectType ||
            type == Double::class.java ||
            type == Double::class.javaObjectType,
        )
      }
    }
  }
}
