package id.atago.pos

import id.atago.pos.ffi.FfiAppViewState
import id.atago.pos.ffi.FfiCartViewState
import id.atago.pos.ffi.FfiEnabledCapabilities
import id.atago.pos.ffi.FfiEngineEvent
import id.atago.pos.ffi.FfiOutboxSummaryView
import id.atago.pos.ffi.FfiProtectionLevel
import id.atago.pos.ffi.FfiReceiptLineView
import id.atago.pos.ffi.FfiReceiptViewState
import id.atago.pos.ffi.FfiSessionLockReason
import id.atago.pos.ffi.FfiStepUpReason
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.ffi.IntegerDisplayFormatter
import id.atago.pos.ffi.LocalContractEngine
import id.atago.pos.hal.AndroidThermalPrinterHal
import id.atago.pos.hal.DefaultBarcodeScannerHal
import id.atago.pos.hal.PrintOutcome
import id.atago.pos.hal.PrinterHealth
import id.atago.pos.security.AndroidBiometricVaultGate
import id.atago.pos.security.BiometricUseCase
import id.atago.pos.security.HardwareKeystorePort
import id.atago.pos.security.HardwareKeystoreStatus
import id.atago.pos.ui.PosViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import javax.crypto.Cipher

@OptIn(ExperimentalCoroutinesApi::class)
class AtagoPosSecurityAndBoundaryTest {

  private val testDispatcher = UnconfinedTestDispatcher()

  private class StubKeystorePort(
    private val hardwareBacked: Boolean = true,
  ) : HardwareKeystorePort {
    override fun inspectOrProvisionDeviceKey(requireBiometricAuth: Boolean): HardwareKeystoreStatus {
      return HardwareKeystoreStatus(
        protectionLevel = if (hardwareBacked) FfiProtectionLevel.HARDWARE else FfiProtectionLevel.UNAVAILABLE,
        hardwareBacked = hardwareBacked,
        isStrongBoxBacked = hardwareBacked,
        label = if (hardwareBacked) "StrongBox Hardware" else "Tanpa Hardware Keystore",
        diagnostic = "Unit test stub",
      )
    }

    override fun createUnwrapCipher(): Cipher? = null
  }

  @Before
  fun setUp() {
    Dispatchers.setMain(testDispatcher)
  }

  @After
  fun tearDown() {
    Dispatchers.resetMain()
  }

  @Test
  fun zeroFloatIntegerFormatting_matchesIdrAndQtyScale() {
    assertEquals("Rp 0", IntegerDisplayFormatter.formatIdrMinor(0L))
    assertEquals("Rp 72.500", IntegerDisplayFormatter.formatIdrMinor(72_500L))
    assertEquals("-Rp 15.000", IntegerDisplayFormatter.formatIdrMinor(-15_000L))
    assertEquals("1", IntegerDisplayFormatter.formatQtyScaled(10_000L))
    assertEquals("1.5", IntegerDisplayFormatter.formatQtyScaled(15_000L))
    assertEquals("0.25", IntegerDisplayFormatter.formatQtyScaled(2_500L))
  }

  @Test
  fun biometricPolicyBoundary_forbidsShiftChangeAndStepUpApproval() {
    assertNull(AndroidBiometricVaultGate.validateBiometricUseCase(BiometricUseCase.HARDWARE_KEY_ACCELERATION))
    assertNotNull(AndroidBiometricVaultGate.validateBiometricUseCase(BiometricUseCase.SHIFT_CHANGE))
    assertNotNull(AndroidBiometricVaultGate.validateBiometricUseCase(BiometricUseCase.STEP_UP_APPROVAL))
  }

  @Test
  fun pinByteArray_isZeroizedImmediatelyOnProvisionUnlockAndStepUp() = runTest {
    val engine = LocalContractEngine()
    val vm =
      PosViewModel(
        engine = engine,
        keystorePort = StubKeystorePort(hardwareBacked = true),
        printerHal = AndroidThermalPrinterHal(),
        scannerHal = DefaultBarcodeScannerHal(),
        ioDispatcher = testDispatcher,
      )

    val provisionPin = "123456".toByteArray()
    vm.submitVaultPin(provisionPin, "actor-kasir-01")
    assertTrue(provisionPin.all { it == 0.toByte() })

    val unlockPin = "123456".toByteArray()
    vm.submitVaultPin(unlockPin, "actor-kasir-01")
    assertTrue(unlockPin.all { it == 0.toByte() })
    assertEquals(FfiVaultStatus.UNLOCKED, vm.uiState.value.engineState.vaultStatus)

    vm.addToCart("item-gula-1kg")
    vm.openCheckoutSheet()
    vm.confirmCashCheckout()
    val receipt = vm.uiState.value.activeReceipt!!

    vm.openStepUpVoidModal(receipt.eventIdHex)
    val approverPin = "654321".toByteArray()
    vm.submitStepUpVoid(
      approverActorIdHex = "actor-spv-01",
      approverPinBytes = approverPin,
      reason = FfiStepUpReason.STOCK_ADJUSTMENT_OVER_THRESHOLD,
    )
    assertTrue(approverPin.all { it == 0.toByte() })
    assertTrue(vm.uiState.value.activeReceipt!!.isReversal)
  }

  @Test
  fun pinWipe_afterFiveFailedAttemptsTransitionsToWipedLocked() = runTest {
    val engine = LocalContractEngine()
    val vm =
      PosViewModel(
        engine = engine,
        keystorePort = StubKeystorePort(hardwareBacked = true),
        printerHal = AndroidThermalPrinterHal(),
        ioDispatcher = testDispatcher,
      )

    vm.submitVaultPin("123456".toByteArray(), "actor-kasir-01")
    repeat(4) {
      vm.submitVaultPin("999999".toByteArray(), "actor-kasir-01")
      assertEquals(FfiVaultStatus.LOCKED, vm.uiState.value.engineState.vaultStatus)
    }
    vm.submitVaultPin("999999".toByteArray(), "actor-kasir-01")
    assertEquals(FfiVaultStatus.WIPED_LOCKED, vm.uiState.value.engineState.vaultStatus)
    assertEquals(FfiSessionLockReason.PIN_WIPE, vm.uiState.value.engineState.lockReason)
  }

  @Test
  fun antiRaceSessionEpoch_rejectsStaleEventsAndClearsOpenStateOnSessionLocked() = runTest {
    val engine = LocalContractEngine()
    val vm =
      PosViewModel(
        engine = engine,
        keystorePort = StubKeystorePort(hardwareBacked = true),
        printerHal = AndroidThermalPrinterHal(),
        ioDispatcher = testDispatcher,
      )

    vm.submitVaultPin("123456".toByteArray(), "actor-kasir-01")
    vm.submitVaultPin("123456".toByteArray(), "actor-kasir-01")
    vm.addToCart("item-beras-5kg")
    vm.openCheckoutSheet()
    assertTrue(vm.uiState.value.checkoutDialogOpen)

    val currentEpoch = vm.uiState.value.engineState.sessionEpoch
    vm.lockShiftChange()

    assertFalse(vm.uiState.value.checkoutDialogOpen)
    assertEquals(FfiVaultStatus.LOCKED, vm.uiState.value.engineState.vaultStatus)
    assertTrue(vm.uiState.value.engineState.cart.lines.isEmpty())

    val staleState =
      FfiAppViewState(
        sessionEpoch = currentEpoch,
        capabilities = FfiEnabledCapabilities(),
        vaultStatus = FfiVaultStatus.UNLOCKED,
        lockReason = null,
        protectionLevel = FfiProtectionLevel.HARDWARE,
        protectionLabel = "StrongBox",
        activeActorIdHex = "stale-actor",
        storeName = "Warung AtaGO",
        deviceIdHex = "dev-1",
        catalog = emptyList(),
        cart = FfiCartViewState(),
        lastReceipt = null,
        outbox = FfiOutboxSummaryView(),
        lastSyncError = null,
      )
    vm.handleEngineEvent(FfiEngineEvent.StateUpdated(staleState))
    assertEquals(FfiVaultStatus.LOCKED, vm.uiState.value.engineState.vaultStatus)
  }

  @Test
  fun escPosThermalHal_reprintsIdenticalSnapshotAfterPaperOutWithoutCheckoutRetry() {
    val transmitted = mutableListOf<ByteArray>()
    val hal = AndroidThermalPrinterHal(transport = { transmitted.add(it) })
    val receipt =
      FfiReceiptViewState(
        eventIdHex = "evt-001",
        storeName = "Warung AtaGO",
        cashierActorIdHex = "actor-kasir-01",
        occurredAtDisplay = "03/12/2026 10:00:00",
        lines =
          listOf(
            FfiReceiptLineView(
              itemName = "Beras Ramos 5kg",
              qtyFormatted = "1",
              unitPriceFormatted = "Rp 72.500",
              subtotalFormatted = "Rp 72.500",
            )
          ),
        totalMinor = 72_500L,
        totalFormatted = "Rp 72.500",
        cashReceivedMinor = 100_000L,
        cashReceivedFormatted = "Rp 100.000",
        changeMinor = 27_500L,
        changeFormatted = "Rp 27.500",
        isReversal = false,
      )

    hal.simulatePaperOut(true)
    val failOutcome = hal.printReceipt(receipt)
    assertTrue(failOutcome is PrintOutcome.Failed)
    assertEquals(PrinterHealth.PAPER_OUT, (failOutcome as PrintOutcome.Failed).health)
    assertEquals(0, transmitted.size)

    hal.simulatePaperOut(false)
    val reprintOutcome = hal.reprintLastReceipt()
    assertTrue(reprintOutcome is PrintOutcome.Printed)
    assertEquals(1, transmitted.size)
  }
}
