package id.atago.pos.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import id.atago.pos.ffi.AtagoEnginePort
import id.atago.pos.ffi.FfiAppViewState
import id.atago.pos.ffi.FfiEngineEvent
import id.atago.pos.ffi.FfiProtectionLevel
import id.atago.pos.ffi.FfiQtyInputRule
import id.atago.pos.ffi.FfiReceiptViewState
import id.atago.pos.ffi.FfiSessionLockReason
import id.atago.pos.ffi.FfiStepUpReason
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.hal.BarcodeScannerHalPort
import id.atago.pos.hal.DefaultBarcodeScannerHal
import id.atago.pos.hal.PrintOutcome
import id.atago.pos.hal.PrinterHealth
import id.atago.pos.hal.ThermalPrinterHalPort
import id.atago.pos.security.BiometricGatePort
import id.atago.pos.security.BiometricGateResult
import id.atago.pos.security.BiometricUseCase
import id.atago.pos.security.HardwareKeystorePort
import id.atago.pos.security.HardwareKeystoreStatus
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.SecureRandom
import id.atago.pos.ffi.FfiCatalogItemView
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay

enum class PosTab {
  CASHIER,
  OUTBOX,
  HARDWARE,
}

data class PosUiState(
  val engineState: FfiAppViewState,
  val keystoreStatus: HardwareKeystoreStatus,
  val hardwareKeyUnlockedForSession: Boolean = false,
  val activeTab: PosTab = PosTab.CASHIER,
  val searchQuery: String = "",
  val checkoutDialogOpen: Boolean = false,
  val cashInputDigits: String = "",
  val receiptDialogOpen: Boolean = false,
  val activeReceipt: FfiReceiptViewState? = null,
  val lastPrintableReceipt: FfiReceiptViewState? = null,
  val printerHealth: PrinterHealth = PrinterHealth.READY,
  val printerMessage: String? = null,
  val stepUpDialogOpen: Boolean = false,
  val stepUpTargetEventIdHex: String? = null,
  val stepUpReason: FfiStepUpReason = FfiStepUpReason.STOCK_ADJUSTMENT_OVER_THRESHOLD,
  val addProductDialogOpen: Boolean = false,
  val addProductError: String? = null,
  val editingProduct: FfiCatalogItemView? = null,
  val editProductError: String? = null,
  val storeReceiptProfile: id.atago.pos.runtime.StoreReceiptProfile =
    id.atago.pos.runtime.StoreReceiptProfile(),
  val searchResults: List<FfiCatalogItemView>? = null,
  val isSearchingCatalog: Boolean = false,
  val statusBanner: String? = null,
  val isBusy: Boolean = false,
)

class PosViewModel(
  private val engine: AtagoEnginePort,
  private val keystorePort: HardwareKeystorePort,
  private val printerHal: ThermalPrinterHalPort,
  private val scannerHal: BarcodeScannerHalPort = DefaultBarcodeScannerHal(),
  private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
  private val metadataStore: id.atago.pos.runtime.VaultMetadataStore? = null,
) : ViewModel() {

  private val secureRandom = SecureRandom()
  private var latestAcceptedEpoch: Long = 0L
  private var lockedEpochFloor: Long = 0L
  private var catalogSearchJob: Job? = null

  private val _uiState =
    MutableStateFlow(
      PosUiState(
        engineState = createInitialPlaceholderState(),
        keystoreStatus = keystorePort.inspectOrProvisionDeviceKey(),
        printerHealth = printerHal.health,
        storeReceiptProfile = metadataStore?.loadReceiptProfile()
          ?: id.atago.pos.runtime.StoreReceiptProfile(),
      )
    )
  val uiState: StateFlow<PosUiState> = _uiState.asStateFlow()

  init {
    viewModelScope.launch {
      engine.events.collect { event -> handleEngineEvent(event) }
    }
    viewModelScope.launch {
      val snapshot = withContext(ioDispatcher) { engine.currentState() }
      applyAuthoritativeState(snapshot)
    }
  }

  fun refreshHardwareKeystore() {
    val status = keystorePort.inspectOrProvisionDeviceKey()
    _uiState.update { it.copy(keystoreStatus = status) }
  }

  fun unlockHardwareWithBiometrics(
    biometricGate: BiometricGatePort,
    title: String,
    subtitle: String,
    cancelText: String,
  ) {
    if (!_uiState.value.keystoreStatus.hardwareBacked) {
      _uiState.update {
        it.copy(
          statusBanner =
            "Perangkat ini tidak memiliki chip pengaman (StrongBox/TEE) sehingga ditolak demi keamanan."
        )
      }
      return
    }
    biometricGate.requestHardwareUnlock(
      useCase = BiometricUseCase.HARDWARE_KEY_ACCELERATION,
      title = title,
      subtitle = subtitle,
      cancelText = cancelText,
    ) { result ->
      when (result) {
        BiometricGateResult.HardwareKeyUnlocked ->
          _uiState.update {
            it.copy(
              hardwareKeyUnlockedForSession = true,
              statusBanner = "Kunci perangkat terbuka. Masukkan PIN untuk masuk.",
            )
          }
        is BiometricGateResult.Denied ->
          _uiState.update { it.copy(statusBanner = result.reason) }
      }
    }
  }

  fun submitVaultPin(pinBytes: ByteArray, actorIdHex: String) {
    val currentStatus = _uiState.value.engineState.vaultStatus
    val keystore = _uiState.value.keystoreStatus
    if (!keystore.hardwareBacked) {
      pinBytes.fill(0)
      _uiState.update {
        it.copy(statusBanner = "Ditolak: perangkat wajib memiliki chip pengaman (StrongBox/TEE).")
      }
      return
    }
    val hardwareReady =
      _uiState.value.hardwareKeyUnlockedForSession || keystore.hardwareBacked
    _uiState.update { it.copy(isBusy = true, statusBanner = null) }
    viewModelScope.launch {
      try {
        withContext(ioDispatcher) {
          if (currentStatus == FfiVaultStatus.NOT_PROVISIONED) {
            engine.provisionVault(pinBytes, keystore.hardwareBacked)
          } else {
            engine.unlockVault(pinBytes, actorIdHex, hardwareReady)
          }
        }
      } finally {
        pinBytes.fill(0)
        _uiState.update { it.copy(isBusy = false) }
      }
    }
  }

  fun lockShiftChange() {
    _uiState.update { it.copy(hardwareKeyUnlockedForSession = false) }
    viewModelScope.launch {
      withContext(ioDispatcher) { engine.lockShiftChange() }
    }
  }

  fun triggerIdleLock() {
    _uiState.update { it.copy(hardwareKeyUnlockedForSession = false) }
    viewModelScope.launch {
      withContext(ioDispatcher) { engine.triggerIdleLock() }
    }
  }

  fun selectTab(tab: PosTab) {
    _uiState.update { it.copy(activeTab = tab) }
  }

  fun updateSearchQuery(query: String) {
    val trimmed = query.trim()
    catalogSearchJob?.cancel()
    if (trimmed.isEmpty()) {
      _uiState.update {
        it.copy(searchQuery = query, searchResults = null, isSearchingCatalog = false)
      }
      return
    }
    _uiState.update { it.copy(searchQuery = query) }
    if (_uiState.value.engineState.vaultStatus == FfiVaultStatus.UNLOCKED) {
      runCatalogSearch(trimmed, debounceMs = 120L)
    }
  }

  fun submitCatalogSearch(rawQuery: String) {
    if (!canSendUnlockedIntent()) return
    val trimmed = rawQuery.trim()
    catalogSearchJob?.cancel()
    if (trimmed.isEmpty()) {
      _uiState.update {
        it.copy(searchQuery = "", searchResults = null, isSearchingCatalog = false)
      }
      return
    }
    _uiState.update { it.copy(searchQuery = rawQuery) }
    runCatalogSearch(trimmed, debounceMs = 0L)
  }

  private fun runCatalogSearch(trimmedQuery: String, debounceMs: Long) {
    catalogSearchJob =
      viewModelScope.launch {
        if (debounceMs > 0L) {
          delay(debounceMs)
        }
        _uiState.update { it.copy(isSearchingCatalog = true) }
        val results =
          withContext(ioDispatcher) {
            if (debounceMs == 0L) {
              engine.recordActivity()
            }
            runCatching { engine.searchCatalog(trimmedQuery) }.getOrNull()
          }
        _uiState.update { current ->
          if (current.searchQuery.trim() != trimmedQuery) {
            current
          } else {
            current.copy(searchResults = results, isSearchingCatalog = false)
          }
        }
      }
  }

  fun addToCart(itemIdHex: String, qtyScaled: Long = FfiQtyInputRule.QTY_SCALE) {
    if (!canSendUnlockedIntent()) return
    viewModelScope.launch {
      withContext(ioDispatcher) {
        engine.recordActivity()
        engine.addCartItem(itemIdHex, qtyScaled)
      }
    }
  }

  fun setCartQty(itemIdHex: String, qtyScaled: Long) {
    if (!canSendUnlockedIntent()) return
    viewModelScope.launch {
      withContext(ioDispatcher) {
        engine.recordActivity()
        engine.setCartItemQty(itemIdHex, qtyScaled)
      }
    }
  }

  fun clearCart() {
    if (!canSendUnlockedIntent()) return
    viewModelScope.launch {
      withContext(ioDispatcher) {
        engine.recordActivity()
        engine.clearCart()
      }
    }
  }

  fun onBarcodeScanned(rawBarcode: String) {
    if (!canSendUnlockedIntent()) return
    val code = scannerHal.normalizeScannedCode(rawBarcode) ?: return
    viewModelScope.launch {
      withContext(ioDispatcher) {
        engine.recordActivity()
        engine.scanBarcode(code)
      }
    }
  }

  fun openCheckoutSheet() {
    if (!canSendUnlockedIntent()) return
    val total = _uiState.value.engineState.cart.totalMinor
    _uiState.update {
      it.copy(
        checkoutDialogOpen = true,
        cashInputDigits = if (total > 0L) total.toString() else "",
      )
    }
  }

  fun dismissCheckoutSheet() {
    _uiState.update { it.copy(checkoutDialogOpen = false, cashInputDigits = "") }
  }

  fun updateCashInputDigits(digits: String) {
    val sanitized = digits.filter { it.isDigit() }
    _uiState.update { it.copy(cashInputDigits = sanitized) }
  }

  fun confirmCashCheckout() {
    val state = _uiState.value
    if (!canSendUnlockedIntent()) return
    val expectedEpoch = state.engineState.sessionEpoch
    val receivedMinor = state.cashInputDigits.toLongOrNull()
    val clientIntentId = ByteArray(16).also { secureRandom.nextBytes(it) }
    _uiState.update { it.copy(isBusy = true, checkoutDialogOpen = false) }
    viewModelScope.launch {
      try {
        withContext(ioDispatcher) {
          engine.checkoutSale(expectedEpoch, clientIntentId, receivedMinor)
        }
      } finally {
        _uiState.update { it.copy(isBusy = false, cashInputDigits = "") }
      }
    }
  }

  fun printCurrentReceipt() {
    val receipt = _uiState.value.activeReceipt ?: _uiState.value.lastPrintableReceipt ?: return
    val outcome = printerHal.printReceipt(receipt)
    applyPrintOutcome(outcome, receipt)
  }

  /**
   * Idempotent reprint: reprints the last receipt snapshot stored in HAL/UI state
   * WITHOUT ever re-invoking `CheckoutIntent`.
   */
  fun reprintLastReceipt() {
    val outcome = printerHal.reprintLastReceipt()
    val snapshot = printerHal.lastPrintableSnapshot ?: _uiState.value.lastPrintableReceipt
    applyPrintOutcome(outcome, snapshot)
  }

  private fun applyPrintOutcome(outcome: PrintOutcome, snapshot: FfiReceiptViewState?) {
    when (outcome) {
      is PrintOutcome.Printed ->
        _uiState.update {
          it.copy(
            printerHealth = printerHal.health,
            lastPrintableReceipt = snapshot ?: it.lastPrintableReceipt,
            printerMessage = "Struk berhasil dicetak.",
          )
        }
      is PrintOutcome.Failed ->
        _uiState.update {
          it.copy(
            printerHealth = outcome.health,
            lastPrintableReceipt = snapshot ?: it.lastPrintableReceipt,
            printerMessage = outcome.userMessage,
          )
        }
    }
  }

  fun simulatePrinterPaperOut(paperOut: Boolean) {
    printerHal.simulatePaperOut(paperOut)
    _uiState.update {
      it.copy(
        printerHealth = printerHal.health,
        printerMessage =
          if (paperOut) "Simulasi kertas printer habis aktif."
          else "Kertas printer terpasang kembali.",
      )
    }
  }

  fun connectBluetoothPrinter(address: String?) {
    val health = printerHal.connectBluetooth(address)
    _uiState.update {
      it.copy(
        printerHealth = health,
        printerMessage =
          if (health == PrinterHealth.READY) "Printer Bluetooth terhubung."
          else "Gagal menghubungkan printer Bluetooth.",
      )
    }
  }

  fun dismissReceiptDialog() {
    _uiState.update { it.copy(receiptDialogOpen = false) }
  }

  fun openReceiptPreview(receipt: FfiReceiptViewState) {
    _uiState.update { it.copy(activeReceipt = receipt, receiptDialogOpen = true) }
  }

  fun openStepUpVoidModal(parentEventIdHex: String) {
    if (!canSendUnlockedIntent()) return
    _uiState.update {
      it.copy(
        stepUpDialogOpen = true,
        stepUpTargetEventIdHex = parentEventIdHex,
        stepUpReason = FfiStepUpReason.STOCK_ADJUSTMENT_OVER_THRESHOLD,
      )
    }
  }

  fun dismissStepUpModal() {
    _uiState.update {
      it.copy(stepUpDialogOpen = false, stepUpTargetEventIdHex = null)
    }
  }

  fun submitStepUpVoid(
    approverActorIdHex: String,
    approverPinBytes: ByteArray,
    reason: FfiStepUpReason,
  ) {
    val state = _uiState.value
    val parentId = state.stepUpTargetEventIdHex
    if (!canSendUnlockedIntent() || parentId == null) {
      approverPinBytes.fill(0)
      return
    }
    val expectedEpoch = state.engineState.sessionEpoch
    _uiState.update { it.copy(isBusy = true, stepUpDialogOpen = false) }
    viewModelScope.launch {
      try {
        withContext(ioDispatcher) {
          engine.voidSale(
            expectedSessionEpoch = expectedEpoch,
            parentEventIdHex = parentId,
            approverActorIdHex = approverActorIdHex,
            approverPinBytes = approverPinBytes,
            reason = reason,
          )
        }
      } finally {
        approverPinBytes.fill(0)
        _uiState.update { it.copy(isBusy = false, stepUpTargetEventIdHex = null) }
      }
    }
  }

  fun syncNow() {
    if (!canSendUnlockedIntent()) return
    viewModelScope.launch {
      withContext(ioDispatcher) { engine.syncNow() }
    }
  }

  fun dismissBanner() {
    _uiState.update { it.copy(statusBanner = null, printerMessage = null) }
  }

  fun openAddProductDialog() {
    if (!canSendUnlockedIntent()) return
    _uiState.update { it.copy(addProductDialogOpen = true, addProductError = null) }
  }

  fun dismissAddProductDialog() {
    _uiState.update { it.copy(addProductDialogOpen = false, addProductError = null) }
  }

  /**
   * Validates product name and integer Rupiah selling price (`Long > 0`, no float, Zero-HPP),
   * persists via the live engine, refreshes the catalog immediately, and shows a confirmation banner.
   */
  fun openEditProductDialog(item: FfiCatalogItemView) {
    if (!canSendUnlockedIntent()) return
    _uiState.update { it.copy(editingProduct = item, editProductError = null) }
  }

  fun dismissEditProductDialog() {
    _uiState.update { it.copy(editingProduct = null, editProductError = null) }
  }

  fun submitEditProduct(
    itemIdHex: String,
    rawName: String,
    rawPriceDigits: String,
    rawSku: String,
  ) {
    if (!canSendUnlockedIntent()) return
    val name = rawName.trim()
    if (name.isEmpty()) {
      _uiState.update { it.copy(editProductError = "Nama produk wajib diisi.") }
      return
    }
    val trimmedPrice = rawPriceDigits.trim()
    if (trimmedPrice.isEmpty() || !trimmedPrice.all { it.isDigit() }) {
      _uiState.update {
        it.copy(editProductError = "Harga jual wajib berupa angka bulat Rupiah tanpa desimal atau tanda minus.")
      }
      return
    }
    val priceMinor = trimmedPrice.toLongOrNull()
    if (priceMinor == null || priceMinor <= 0L) {
      _uiState.update { it.copy(editProductError = "Harga jual harus lebih dari Rp 0.") }
      return
    }
    val normalizedSku = rawSku.trim().takeIf { it.isNotEmpty() }

    _uiState.update { it.copy(isBusy = true, editProductError = null) }
    viewModelScope.launch {
      val result =
        withContext(ioDispatcher) {
          engine.recordActivity()
          engine.updateCatalogItem(
            itemIdHex = itemIdHex,
            itemName = name,
            sellingPriceMinor = priceMinor,
            sku = normalizedSku,
          )
        }
      result.fold(
        onSuccess = {
          val refreshed =
            withContext(ioDispatcher) {
              runCatching { engine.searchCatalog("") }.getOrNull()
            }
          _uiState.update { current ->
            val nextEngine =
              if (refreshed != null) {
                current.engineState.copy(catalog = refreshed)
              } else {
                current.engineState
              }
            current.copy(
              engineState = nextEngine,
              editingProduct = null,
              editProductError = null,
              isBusy = false,
              statusBanner = "Produk diperbarui",
            )
          }
        },
        onFailure = { err ->
          _uiState.update {
            it.copy(
              isBusy = false,
              editProductError = err.message ?: "Perubahan produk belum dapat disimpan.",
            )
          }
        },
      )
    }
  }

  fun deactivateProduct(item: FfiCatalogItemView) {
    if (!canSendUnlockedIntent()) return
    _uiState.update { it.copy(isBusy = true, editProductError = null) }
    viewModelScope.launch {
      val result =
        withContext(ioDispatcher) {
          engine.recordActivity()
          engine.setCatalogItemActive(itemIdHex = item.itemIdHex, isActive = false)
        }
      result.fold(
        onSuccess = {
          val refreshed =
            withContext(ioDispatcher) {
              runCatching { engine.searchCatalog("") }.getOrNull()
            }
          _uiState.update { current ->
            val nextEngine =
              if (refreshed != null) {
                current.engineState.copy(catalog = refreshed)
              } else {
                current.engineState
              }
            current.copy(
              engineState = nextEngine,
              editingProduct = null,
              editProductError = null,
              isBusy = false,
              statusBanner = "Produk dinonaktifkan",
            )
          }
        },
        onFailure = { err ->
          _uiState.update {
            it.copy(
              isBusy = false,
              editProductError = err.message ?: "Produk belum dapat dinonaktifkan.",
            )
          }
        },
      )
    }
  }

  fun submitAddProduct(
    rawName: String,
    rawPriceDigits: String,
    rawSku: String,
  ) {
    if (!canSendUnlockedIntent()) return
    val name = rawName.trim()
    if (name.isEmpty()) {
      _uiState.update { it.copy(addProductError = "Nama produk wajib diisi.") }
      return
    }
    val trimmedPrice = rawPriceDigits.trim()
    if (trimmedPrice.isEmpty() || !trimmedPrice.all { it.isDigit() }) {
      _uiState.update {
        it.copy(addProductError = "Harga jual wajib berupa angka bulat Rupiah tanpa desimal atau tanda minus.")
      }
      return
    }
    val priceMinor = trimmedPrice.toLongOrNull()
    if (priceMinor == null || priceMinor <= 0L) {
      _uiState.update { it.copy(addProductError = "Harga jual harus lebih dari Rp 0.") }
      return
    }
    val normalizedSku = rawSku.trim().takeIf { it.isNotEmpty() }

    _uiState.update { it.copy(isBusy = true, addProductError = null) }
    viewModelScope.launch {
      val result =
        withContext(ioDispatcher) {
          engine.recordActivity()
          engine.upsertCatalogItem(
            itemName = name,
            sellingPriceMinor = priceMinor,
            sku = normalizedSku,
          )
        }
      result.fold(
        onSuccess = {
          val refreshed =
            withContext(ioDispatcher) {
              runCatching { engine.searchCatalog(_uiState.value.searchQuery) }.getOrNull()
            }
          _uiState.update { current ->
            val nextEngine =
              if (refreshed != null && current.searchQuery.isBlank()) {
                current.engineState.copy(catalog = refreshed)
              } else {
                current.engineState
              }
            current.copy(
              engineState = nextEngine,
              addProductDialogOpen = false,
              addProductError = null,
              isBusy = false,
              statusBanner = "Produk ditambahkan",
            )
          }
        },
        onFailure = { err ->
          _uiState.update {
            it.copy(
              isBusy = false,
              addProductError = err.message ?: "Produk belum dapat disimpan.",
            )
          }
        },
      )
    }
  }

  /**
   * Anti-Race Lifecycle & SessionLocked enforcement (`ADR-0138`).
   * Internal for deterministic unit/Robolectric testing of out-of-order engine events.
   */
  internal fun handleEngineEvent(event: FfiEngineEvent) {
    if (event.sessionEpoch < latestAcceptedEpoch) {
      return
    }
    when (event) {
      is FfiEngineEvent.SessionLocked -> {
        latestAcceptedEpoch = event.state.sessionEpoch
        lockedEpochFloor = maxOf(lockedEpochFloor, event.state.sessionEpoch)
        _uiState.update { current ->
          current.copy(
            engineState = event.state,
            hardwareKeyUnlockedForSession = false,
            searchQuery = "",
            checkoutDialogOpen = false,
            cashInputDigits = "",
            receiptDialogOpen = false,
            activeReceipt = null,
            stepUpDialogOpen = false,
            stepUpTargetEventIdHex = null,
            addProductDialogOpen = false,
            addProductError = null,
            isBusy = false,
            statusBanner = lockReasonMessage(event.reason),
          )
        }
      }
      is FfiEngineEvent.StateUpdated -> {
        if (event.sessionEpoch < lockedEpochFloor) return
        applyAuthoritativeState(event.state)
      }
      is FfiEngineEvent.ReceiptIssued -> {
        if (event.sessionEpoch <= lockedEpochFloor && _uiState.value.engineState.vaultStatus != FfiVaultStatus.UNLOCKED) {
          return
        }
        if (event.sessionEpoch < latestAcceptedEpoch) return
        _uiState.update {
          it.copy(
            activeReceipt = event.receipt,
            lastPrintableReceipt = event.receipt,
            receiptDialogOpen = true,
          )
        }
      }
      is FfiEngineEvent.CommandFailed -> {
        _uiState.update { it.copy(statusBanner = event.message, isBusy = false) }
      }
    }
  }

  private fun applyAuthoritativeState(state: FfiAppViewState) {
    if (state.sessionEpoch < latestAcceptedEpoch) return
    latestAcceptedEpoch = state.sessionEpoch
    if (state.vaultStatus != FfiVaultStatus.UNLOCKED) {
      lockedEpochFloor = maxOf(lockedEpochFloor, state.sessionEpoch)
    }
    _uiState.update { current ->
      current.copy(
        engineState = state,
        lastPrintableReceipt = state.lastReceipt ?: current.lastPrintableReceipt,
      )
    }
  }

  private fun canSendUnlockedIntent(): Boolean {
    val state = _uiState.value.engineState
    return state.vaultStatus == FfiVaultStatus.UNLOCKED && state.sessionEpoch > lockedEpochFloor
  }

  private fun lockReasonMessage(reason: FfiSessionLockReason): String =
    when (reason) {
      FfiSessionLockReason.IDLE_TIMEOUT -> "Sesi dikunci otomatis karena tidak aktif selama 5 menit."
      FfiSessionLockReason.SHIFT_CHANGE -> "Sesi dikunci untuk pergantian shift kasir."
      FfiSessionLockReason.CLOCK_ROLLBACK -> "Sesi dikunci karena jam perangkat mundur."
      FfiSessionLockReason.PIN_WIPE -> "Brankas dikunci permanen setelah 5 kali salah PIN."
      FfiSessionLockReason.RECOVERY_WIPE ->
        "Brankas dalam mode pemulihan; transaksi baru dinonaktifkan sampai antrean terkirim."
    }

  private fun createInitialPlaceholderState(): FfiAppViewState =
    FfiAppViewState(
      sessionEpoch = 0L,
      capabilities = id.atago.pos.ffi.FfiEnabledCapabilities(),
      vaultStatus = FfiVaultStatus.NOT_PROVISIONED,
      lockReason = null,
      protectionLevel = FfiProtectionLevel.HARDWARE,
      protectionLabel = "Memeriksa keamanan perangkat…",
      activeActorIdHex = null,
      storeName = "AtaGO Kasir",
      deviceIdHex = "",
      catalog = emptyList(),
      cart = id.atago.pos.ffi.FfiCartViewState(),
      lastReceipt = null,
      outbox = id.atago.pos.ffi.FfiOutboxSummaryView(),
      lastSyncError = null,
    )
}
