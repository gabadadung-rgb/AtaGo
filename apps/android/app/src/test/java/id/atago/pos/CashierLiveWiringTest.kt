package id.atago.pos

import id.atago.pos.ffi.FfiAppViewState
import id.atago.pos.ffi.FfiCartViewState
import id.atago.pos.ffi.FfiCheckoutRequest
import id.atago.pos.ffi.FfiEnabledCapabilities
import id.atago.pos.ffi.FfiEngineEvent
import id.atago.pos.ffi.FfiOutboxDrainStatus
import id.atago.pos.ffi.FfiOutboxSummaryView
import id.atago.pos.ffi.FfiProtectionLevel
import id.atago.pos.ffi.FfiSessionLockReason
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.ffi.NativeAtagoEngineAdapter
import id.atago.pos.ffi.NativeLiveEngineBridge
import id.atago.pos.hal.AndroidThermalPrinterHal
import id.atago.pos.hal.DefaultBarcodeScannerHal
import id.atago.pos.runtime.StoreReceiptProfile
import id.atago.pos.runtime.VaultMetadataStore
import id.atago.pos.security.DeviceSecretStoragePort
import id.atago.pos.security.HardwareKeystorePort
import id.atago.pos.security.HardwareKeystoreStatus
import id.atago.pos.security.MonotonicClockPort
import id.atago.pos.ui.PosViewModel
import java.io.File
import javax.crypto.Cipher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

@OptIn(ExperimentalCoroutinesApi::class)
class CashierLiveWiringTest {

  @get:Rule val tempFolder = TemporaryFolder()

  private val testDispatcher = UnconfinedTestDispatcher()

  private class StubKeystorePort : HardwareKeystorePort {
    override fun inspectOrProvisionDeviceKey(requireBiometricAuth: Boolean): HardwareKeystoreStatus =
      HardwareKeystoreStatus(
        protectionLevel = FfiProtectionLevel.HARDWARE,
        hardwareBacked = true,
        isStrongBoxBacked = true,
        label = "StrongBox Hardware",
        diagnostic = "Unit test stub",
      )

    override fun createUnwrapCipher(): Cipher? = null
  }

  private class FakeDeviceSecretStorage : DeviceSecretStoragePort {
    private val secret = ByteArray(32) { 0x42 }
    override fun loadOrCreateSecret(): ByteArray = secret.copyOf()
    override fun loadExistingSecret(): ByteArray = secret.copyOf()
    override fun destroySecret() = Unit
  }

  private class FakeMonotonicClock : MonotonicClockPort {
    override fun nowMonoMs(): ULong = 1_000UL
  }

  private class FakeLiveCashierBridge(
    var state: FfiAppViewState,
  ) : NativeLiveEngineBridge {
    var lastLockReason: FfiSessionLockReason? = null
    var lastSearchedQuery: String? = null

    override fun currentState(): FfiAppViewState = state

    override fun unlockWithPin(pinBytes: ByteArray, actorIdHex: String): FfiAppViewState {
      state =
        state.copy(
          sessionEpoch = state.sessionEpoch + 1L,
          vaultStatus = FfiVaultStatus.UNLOCKED,
          activeActorIdHex = actorIdHex,
        )
      return state
    }

    override fun lockSession(reason: FfiSessionLockReason): FfiAppViewState {
      lastLockReason = reason
      state =
        state.copy(
          sessionEpoch = state.sessionEpoch + 1L,
          vaultStatus = FfiVaultStatus.LOCKED,
          lockReason = reason,
          activeActorIdHex = null,
        )
      return state
    }

    override fun checkIdleTimeout(): Boolean = false

    override fun searchCatalog(query: String): List<id.atago.pos.ffi.FfiCatalogItemView> {
      lastSearchedQuery = query
      val q = query.trim()
      if (q.isEmpty()) return state.catalog
      return state.catalog.filter {
        it.itemName?.contains(q, ignoreCase = true) == true ||
          it.sku?.contains(q, ignoreCase = true) == true
      }
    }

    override fun upsertCatalogItem(
      itemName: String,
      sellingPriceMinor: Long,
      sku: String?,
    ): id.atago.pos.ffi.FfiCatalogItemView {
      val created =
        id.atago.pos.ffi.FfiCatalogItemView(
          itemIdHex = "aa".repeat(16),
          baseUomCode = "PCS",
          sku = sku,
          itemName = itemName,
          sellingPriceMinor = sellingPriceMinor,
          sellingPriceFormatted = "Rp $sellingPriceMinor",
          stockQtyScaled = 0L,
          stockQtyFormatted = "0",
          availableStockScaled = 0L,
          availableStockFormatted = "0",
          oversellFlag = false,
          isActive = true,
        )
      state = state.copy(catalog = state.catalog + created)
      return created
    }

    override fun addToCartItem(itemIdHex: String, qtyScaled: Long): FfiAppViewState = state

    override fun setCartItemQty(itemIdHex: String, qtyScaled: Long): FfiAppViewState = state

    override fun checkoutCashFast(cashReceivedMinor: Long): FfiAppViewState = state

    override fun checkoutWithRequest(request: FfiCheckoutRequest): FfiAppViewState = state

    override fun voidSaleWithStepUp(
      originalEventIdHex: String,
      approverActorIdHex: String,
      approverPinBytes: ByteArray,
    ): FfiAppViewState = state

    override fun triggerSyncOnce(): FfiAppViewState = state

    override fun outboxDrainStatus(): FfiOutboxDrainStatus = FfiOutboxDrainStatus()
  }

  private fun unlockedEmptyStoreState(): FfiAppViewState =
    FfiAppViewState(
      sessionEpoch = 2L,
      capabilities = FfiEnabledCapabilities(),
      vaultStatus = FfiVaultStatus.UNLOCKED,
      lockReason = null,
      protectionLevel = FfiProtectionLevel.HARDWARE,
      protectionLabel = "StrongBox",
      activeActorIdHex = "01".repeat(16),
      storeName = "Warung Berkah",
      deviceIdHex = "02".repeat(16),
      catalog = emptyList(),
      cart = FfiCartViewState(),
      lastReceipt = null,
      outbox = FfiOutboxSummaryView(),
      lastSyncError = null,
    )

  @Before
  fun setUp() {
    Dispatchers.setMain(testDispatcher)
  }

  @After
  fun tearDown() {
    Dispatchers.resetMain()
  }

  @Test
  fun emptyLiveCatalog_doesNotInventMockProducts() = runTest {
    val bridge = FakeLiveCashierBridge(unlockedEmptyStoreState())
    val adapter =
      NativeAtagoEngineAdapter(
        liveBridge = bridge,
        secretBridge = FakeDeviceSecretStorage(),
        monoClockBridge = FakeMonotonicClock(),
        isNativeLibraryLoaded = true,
      )
    val vm =
      PosViewModel(
        engine = adapter,
        keystorePort = StubKeystorePort(),
        printerHal = AndroidThermalPrinterHal(),
        scannerHal = DefaultBarcodeScannerHal(),
        ioDispatcher = testDispatcher,
      )

    assertEquals("Warung Berkah", vm.uiState.value.engineState.storeName)
    assertTrue(vm.uiState.value.engineState.catalog.isEmpty())
    assertTrue(vm.uiState.value.engineState.cart.lines.isEmpty())
  }

  @Test
  fun lockShiftChange_invokesLiveLockSessionAndUpdatesState() = runTest {
    val bridge = FakeLiveCashierBridge(unlockedEmptyStoreState())
    val adapter =
      NativeAtagoEngineAdapter(
        liveBridge = bridge,
        secretBridge = FakeDeviceSecretStorage(),
        monoClockBridge = FakeMonotonicClock(),
        isNativeLibraryLoaded = true,
      )
    val vm =
      PosViewModel(
        engine = adapter,
        keystorePort = StubKeystorePort(),
        printerHal = AndroidThermalPrinterHal(),
        scannerHal = DefaultBarcodeScannerHal(),
        ioDispatcher = testDispatcher,
      )

    vm.lockShiftChange()

    assertEquals(FfiSessionLockReason.SHIFT_CHANGE, bridge.lastLockReason)
    assertEquals(FfiVaultStatus.LOCKED, vm.uiState.value.engineState.vaultStatus)
  }

  @Test
  fun storeReceiptProfile_isLoadedIntoCashierUiState() = runTest {
    val vaultDir = tempFolder.newFolder("atago_vault")
    val logoFile = File(vaultDir, "store_logo.png").apply { writeBytes(byteArrayOf(1, 2, 3)) }
    val store = VaultMetadataStore(vaultDir)
    val expectedAddress = "Jl. Melati No. 12\nKel. Sukamaju, Bandung"
    store.saveReceiptProfile(
      StoreReceiptProfile(
        storeAddress = expectedAddress,
        logoPath = logoFile.absolutePath,
      )
    )

    val bridge = FakeLiveCashierBridge(unlockedEmptyStoreState())
    val adapter =
      NativeAtagoEngineAdapter(
        liveBridge = bridge,
        secretBridge = FakeDeviceSecretStorage(),
        monoClockBridge = FakeMonotonicClock(),
        isNativeLibraryLoaded = true,
      )
    val vm =
      PosViewModel(
        engine = adapter,
        keystorePort = StubKeystorePort(),
        printerHal = AndroidThermalPrinterHal(),
        scannerHal = DefaultBarcodeScannerHal(),
        ioDispatcher = testDispatcher,
        metadataStore = store,
      )

    assertEquals(expectedAddress, vm.uiState.value.storeReceiptProfile.storeAddress)
    assertEquals(logoFile.absolutePath, vm.uiState.value.storeReceiptProfile.logoPath)
    assertTrue(vm.uiState.value.storeReceiptProfile.hasLogo)
  }

  @Test
  fun scanUnknownBarcode_emitsHonestCommandFailed() = runTest(testDispatcher) {
    val bridge = FakeLiveCashierBridge(unlockedEmptyStoreState())
    val adapter =
      NativeAtagoEngineAdapter(
        liveBridge = bridge,
        secretBridge = FakeDeviceSecretStorage(),
        monoClockBridge = FakeMonotonicClock(),
        isNativeLibraryLoaded = true,
      )

    var captured: FfiEngineEvent.CommandFailed? = null
    val job = launch {
      captured = adapter.events.first { it is FfiEngineEvent.CommandFailed } as FfiEngineEvent.CommandFailed
    }
    adapter.scanBarcode("8991001000011")
    job.join()

    assertEquals("8991001000011", bridge.lastSearchedQuery)
    val event = captured
    assertNotNull(event)
    assertTrue(event!!.message.contains("8991001000011"))
    assertTrue(event.message.contains("tidak ditemukan"))
  }

  @Test
  fun addProduct_validatesIntegerPriceAndRefreshesCatalogWithoutHpp() = runTest(testDispatcher) {
    val bridge = FakeLiveCashierBridge(unlockedEmptyStoreState())
    val adapter =
      NativeAtagoEngineAdapter(
        liveBridge = bridge,
        secretBridge = FakeDeviceSecretStorage(),
        monoClockBridge = FakeMonotonicClock(),
        isNativeLibraryLoaded = true,
      )
    val vm =
      PosViewModel(
        engine = adapter,
        keystorePort = StubKeystorePort(),
        printerHal = AndroidThermalPrinterHal(),
        scannerHal = DefaultBarcodeScannerHal(),
        ioDispatcher = testDispatcher,
      )

    vm.openAddProductDialog()
    assertTrue(vm.uiState.value.addProductDialogOpen)

    // Reject empty name.
    vm.submitAddProduct("   ", "18000", "")
    assertNotNull(vm.uiState.value.addProductError)
    assertTrue(vm.uiState.value.engineState.catalog.isEmpty())

    // Reject zero / negative / decimal prices.
    vm.submitAddProduct("Minyak Goreng 1L", "0", "")
    assertNotNull(vm.uiState.value.addProductError)
    vm.submitAddProduct("Minyak Goreng 1L", "-1000", "")
    assertNotNull(vm.uiState.value.addProductError)
    vm.submitAddProduct("Minyak Goreng 1L", "18000.50", "")
    assertNotNull(vm.uiState.value.addProductError)
    assertTrue(vm.uiState.value.engineState.catalog.isEmpty())

    // Valid integer price succeeds, closes dialog, refreshes catalog immediately.
    vm.submitAddProduct("Minyak Goreng 1L", "18000", "8991001000011")
    assertEquals(false, vm.uiState.value.addProductDialogOpen)
    assertEquals("Produk ditambahkan", vm.uiState.value.statusBanner)
    assertEquals(1, vm.uiState.value.engineState.catalog.size)
    assertEquals("Minyak Goreng 1L", vm.uiState.value.engineState.catalog.first().itemName)
    assertEquals(18_000L, vm.uiState.value.engineState.catalog.first().sellingPriceMinor)

    // Zero-HPP: FfiCatalogItemView exposes no cost/hpp/modal/margin fields.
    val fieldNames = id.atago.pos.ffi.FfiCatalogItemView::class.java.declaredFields.map { it.name.lowercase() }
    assertTrue(fieldNames.none { it.contains("cost") || it.contains("hpp") || it.contains("modal") || it.contains("margin") })
  }
}
