package id.atago.pos.ffi

import id.atago.pos.security.DeviceSecretResetException
import id.atago.pos.security.DeviceSecretStoragePort
import id.atago.pos.security.MonotonicClockPort
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow

/**
 * Bridge interface matching the UniFFI-generated `FfiLiveEngineHandle` methods (`uniffi.atago_ffi`).
 * Kept as a clean interface so unit tests can verify secret hygiene, error mapping, and
 * `KeystoreReset` propagation even when `libatago_ffi.so` is absent on the host JVM.
 */
interface NativeLiveEngineBridge {
  fun currentState(): FfiAppViewState
  fun unlockWithPin(pinBytes: ByteArray, actorIdHex: String): FfiAppViewState
  fun lockSession(reason: FfiSessionLockReason): FfiAppViewState
  fun checkIdleTimeout(): Boolean
  fun addToCartItem(itemIdHex: String, qtyScaled: Long): FfiAppViewState
  fun setCartItemQty(itemIdHex: String, qtyScaled: Long): FfiAppViewState
  fun checkoutCashFast(cashReceivedMinor: Long): FfiAppViewState
  fun checkoutWithRequest(request: FfiCheckoutRequest): FfiAppViewState
  fun voidSaleWithStepUp(
    originalEventIdHex: String,
    approverActorIdHex: String,
    approverPinBytes: ByteArray,
  ): FfiAppViewState
  fun triggerSyncOnce(): FfiAppViewState
  fun outboxDrainStatus(): FfiOutboxDrainStatus

  /** Catalog rows matching [query] (name or SKU) from the live engine; never invented data. */
  fun searchCatalog(query: String): List<FfiCatalogItemView> {
    val q = query.trim()
    if (q.isEmpty()) return currentState().catalog
    return currentState().catalog.filter {
      it.itemName?.contains(q, ignoreCase = true) == true ||
        it.sku?.contains(q, ignoreCase = true) == true
    }
  }

  /** Persists a catalog item into the live engine (integer Rupiah `Long`, Zero-HPP). */
  fun upsertCatalogItem(
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): FfiCatalogItemView

  /** Updates an existing active catalog item (integer Rupiah `Long`, Zero-HPP). */
  fun updateCatalogItem(
    itemIdHex: String,
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): FfiCatalogItemView =
    throw FfiClientError.EngineFailure("Perubahan produk belum tersedia pada mode ini.")

  /** Activates or deactivates an existing catalog item without deleting ledger history. */
  fun setCatalogItemActive(
    itemIdHex: String,
    isActive: Boolean,
  ): Unit =
    throw FfiClientError.EngineFailure("Perubahan status produk belum tersedia pada mode ini.")
}

/**
 * Maps host security bridge exceptions into neutral [FfiClientError] variants.
 * Preserves strict `KeystoreReset` semantics.
 */
object NativeFfiErrorMapper {
  fun map(throwable: Throwable): FfiClientError =
    when (throwable) {
      is FfiClientError -> throwable
      is DeviceSecretResetException ->
        FfiClientError.KeystoreReset(
          "Kunci perangkat keras telah direset. Diperlukan pemulihan brankas."
        )
      else ->
        FfiClientError.EngineFailure(
          throwable.message?.takeIf { it.isNotBlank() } ?: "Operasi engine native gagal."
        )
    }
}

/**
 * Production [AtagoEnginePort] adapter over native `libatago_ffi.so` (`FfiLiveEngineHandle`).
 *
 * Guarantees:
 * - Zeroizes caller-supplied PIN [ByteArray] buffers inside `finally` on both success and failure.
 * - Maps [DeviceSecretResetException] strictly to [FfiClientError.KeystoreReset].
 * - Never calculates prices, totals, or change in Kotlin.
 */
class NativeAtagoEngineAdapter(
  private val liveBridge: NativeLiveEngineBridge,
  private val secretBridge: DeviceSecretStoragePort,
  private val monoClockBridge: MonotonicClockPort,
  override val isNativeLibraryLoaded: Boolean = NativeLibraryLoader.isLoaded(),
) : AtagoEnginePort {

  private val _events = MutableSharedFlow<FfiEngineEvent>(extraBufferCapacity = 32)
  override val events: Flow<FfiEngineEvent> = _events.asSharedFlow()

  fun readExistingSecretOrThrowKeystoreReset(): ByteArray =
    try {
      secretBridge.loadExistingSecret()
    } catch (ex: Throwable) {
      throw NativeFfiErrorMapper.map(ex)
    }

  fun readMonotonicNowMs(): ULong = monoClockBridge.nowMonoMs()

  override suspend fun currentState(): FfiAppViewState = liveBridge.currentState()

  override suspend fun provisionVault(pinBytes: ByteArray, hardwareProtected: Boolean) {
    try {
      if (!hardwareProtected) {
        emitFailure(
          "provision_vault",
          "Perangkat tanpa hardware keystore StrongBox/TEE ditolak (fail-closed).",
        )
        return
      }
      secretBridge.loadOrCreateSecret().fill(0)
      _events.tryEmit(FfiEngineEvent.StateUpdated(liveBridge.currentState()))
    } catch (ex: Throwable) {
      emitFailure("provision_vault", NativeFfiErrorMapper.map(ex).message)
    } finally {
      pinBytes.fill(0)
    }
  }

  override suspend fun unlockVault(
    pinBytes: ByteArray,
    actorIdHex: String,
    hardwareKeyUnlocked: Boolean,
  ) {
    try {
      if (!hardwareKeyUnlocked) {
        emitFailure("unlock_vault", "Kunci perangkat keras belum terbuka.")
        return
      }
      val updated = liveBridge.unlockWithPin(pinBytes, actorIdHex)
      _events.tryEmit(FfiEngineEvent.StateUpdated(updated))
    } catch (ex: Throwable) {
      emitFailure("unlock_vault", NativeFfiErrorMapper.map(ex).message)
    } finally {
      pinBytes.fill(0)
    }
  }

  override suspend fun lockShiftChange() {
    emitLock(FfiSessionLockReason.SHIFT_CHANGE)
  }

  override suspend fun triggerIdleLock() {
    emitLock(FfiSessionLockReason.IDLE_TIMEOUT)
  }

  override suspend fun simulateClockRollbackLock() {
    emitLock(FfiSessionLockReason.CLOCK_ROLLBACK)
  }

  private fun emitLock(reason: FfiSessionLockReason) {
    val state = liveBridge.lockSession(reason)
    _events.tryEmit(FfiEngineEvent.SessionLocked(reason, state))
  }

  override suspend fun recordActivity() {
    // Triggers native monotonic idle / rollback check against host SystemClock.elapsedRealtime().
    if (liveBridge.checkIdleTimeout()) {
      val state = liveBridge.currentState()
      _events.tryEmit(
        FfiEngineEvent.SessionLocked(
          state.lockReason ?: FfiSessionLockReason.IDLE_TIMEOUT,
          state,
        )
      )
    }
  }

  override suspend fun addCartItem(itemIdHex: String, qtyScaled: Long) {
    try {
      val updated = liveBridge.addToCartItem(itemIdHex, qtyScaled)
      _events.tryEmit(FfiEngineEvent.StateUpdated(updated))
    } catch (ex: Throwable) {
      emitFailure("add_cart_item", NativeFfiErrorMapper.map(ex).message)
    }
  }

  override suspend fun setCartItemQty(itemIdHex: String, qtyScaled: Long) {
    try {
      val updated = liveBridge.setCartItemQty(itemIdHex, qtyScaled)
      _events.tryEmit(FfiEngineEvent.StateUpdated(updated))
    } catch (ex: Throwable) {
      emitFailure("set_cart_item_qty", NativeFfiErrorMapper.map(ex).message)
    }
  }

  override suspend fun removeCartItem(itemIdHex: String) {
    setCartItemQty(itemIdHex, 0L)
  }

  override suspend fun clearCart() {
    try {
      val current = liveBridge.currentState()
      for (line in current.cart.lines) {
        liveBridge.setCartItemQty(line.itemIdHex, 0L)
      }
      _events.tryEmit(FfiEngineEvent.StateUpdated(liveBridge.currentState()))
    } catch (ex: Throwable) {
      emitFailure("clear_cart", NativeFfiErrorMapper.map(ex).message)
    }
  }

  override suspend fun scanBarcode(barcode: String) {
    try {
      val match =
        liveBridge.searchCatalog(barcode.trim()).firstOrNull {
          it.sku.equals(barcode.trim(), ignoreCase = true)
        }
      if (match == null) {
        emitFailure("scan_barcode", "Barang dengan kode $barcode tidak ditemukan di toko ini.")
        return
      }
      val updated = liveBridge.addToCartItem(match.itemIdHex, FfiQtyInputRule.QTY_SCALE)
      _events.tryEmit(FfiEngineEvent.StateUpdated(updated))
    } catch (ex: Throwable) {
      emitFailure("scan_barcode", NativeFfiErrorMapper.map(ex).message)
    }
  }

  override suspend fun checkoutSale(
    expectedSessionEpoch: Long,
    clientIntentId: ByteArray,
    cashReceivedMinor: Long?,
  ) {
    try {
      val updated =
        if (cashReceivedMinor != null) {
          liveBridge.checkoutCashFast(cashReceivedMinor)
        } else {
          liveBridge.checkoutWithRequest(
            FfiCheckoutRequest(
              expectedSessionEpoch = expectedSessionEpoch,
              clientIntentId = clientIntentId,
              cashReceivedMinor = null,
            )
          )
        }
      updated.lastReceipt?.let {
        _events.tryEmit(FfiEngineEvent.ReceiptIssued(updated.sessionEpoch, it))
      }
      _events.tryEmit(FfiEngineEvent.StateUpdated(updated))
    } catch (ex: Throwable) {
      emitFailure("checkout_sale", NativeFfiErrorMapper.map(ex).message)
    }
  }

  override suspend fun checkoutWithHooks(request: FfiCheckoutRequest) {
    try {
      val updated = liveBridge.checkoutWithRequest(request)
      updated.lastReceipt?.let {
        _events.tryEmit(FfiEngineEvent.ReceiptIssued(updated.sessionEpoch, it))
      }
      _events.tryEmit(FfiEngineEvent.StateUpdated(updated))
    } catch (ex: Throwable) {
      emitFailure("checkout_with_hooks", NativeFfiErrorMapper.map(ex).message)
    }
  }

  override suspend fun voidSale(
    expectedSessionEpoch: Long,
    parentEventIdHex: String,
    approverActorIdHex: String,
    approverPinBytes: ByteArray,
    reason: FfiStepUpReason,
  ) {
    try {
      val updated =
        liveBridge.voidSaleWithStepUp(
          originalEventIdHex = parentEventIdHex,
          approverActorIdHex = approverActorIdHex,
          approverPinBytes = approverPinBytes,
        )
      updated.lastReceipt?.let {
        _events.tryEmit(FfiEngineEvent.ReceiptIssued(updated.sessionEpoch, it))
      }
      _events.tryEmit(FfiEngineEvent.StateUpdated(updated))
    } catch (ex: Throwable) {
      emitFailure("void_sale", NativeFfiErrorMapper.map(ex).message)
    } finally {
      approverPinBytes.fill(0)
    }
  }

  override suspend fun syncNow() {
    try {
      val updated = liveBridge.triggerSyncOnce()
      _events.tryEmit(FfiEngineEvent.StateUpdated(updated))
    } catch (ex: Throwable) {
      emitFailure("sync_now", NativeFfiErrorMapper.map(ex).message)
    }
  }

  override suspend fun resignRecoveryEvent(
    originalEventIdHex: String,
    approverActorIdHex: String?,
    approverPinBytes: ByteArray?,
  ) {
    try {
      _events.tryEmit(FfiEngineEvent.StateUpdated(liveBridge.currentState()))
    } finally {
      approverPinBytes?.fill(0)
    }
  }

  override suspend fun abandonRecoveryEvent(originalEventIdHex: String) {
    _events.tryEmit(FfiEngineEvent.StateUpdated(liveBridge.currentState()))
  }

  override suspend fun searchCatalog(query: String): List<FfiCatalogItemView> =
    liveBridge.searchCatalog(query)

  override suspend fun upsertCatalogItem(
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): Result<FfiCatalogItemView> =
    try {
      val created = liveBridge.upsertCatalogItem(itemName, sellingPriceMinor, sku)
      val refreshedCatalog = liveBridge.searchCatalog("")
      val refreshedState = liveBridge.currentState().copy(catalog = refreshedCatalog)
      _events.tryEmit(FfiEngineEvent.StateUpdated(refreshedState))
      Result.success(created)
    } catch (ex: Throwable) {
      val mapped = NativeFfiErrorMapper.map(ex)
      emitFailure("upsert_catalog_item", mapped.message)
      Result.failure(mapped)
    }

  override suspend fun updateCatalogItem(
    itemIdHex: String,
    itemName: String,
    sellingPriceMinor: Long,
    sku: String?,
  ): Result<FfiCatalogItemView> =
    try {
      val updated = liveBridge.updateCatalogItem(itemIdHex, itemName, sellingPriceMinor, sku)
      val refreshedCatalog = liveBridge.searchCatalog("")
      val refreshedState = liveBridge.currentState().copy(catalog = refreshedCatalog)
      _events.tryEmit(FfiEngineEvent.StateUpdated(refreshedState))
      Result.success(updated)
    } catch (ex: Throwable) {
      val mapped = NativeFfiErrorMapper.map(ex)
      emitFailure("update_catalog_item", mapped.message)
      Result.failure(mapped)
    }

  override suspend fun setCatalogItemActive(
    itemIdHex: String,
    isActive: Boolean,
  ): Result<Unit> =
    try {
      liveBridge.setCatalogItemActive(itemIdHex, isActive)
      val refreshedCatalog = liveBridge.searchCatalog("")
      val refreshedState = liveBridge.currentState().copy(catalog = refreshedCatalog)
      _events.tryEmit(FfiEngineEvent.StateUpdated(refreshedState))
      Result.success(Unit)
    } catch (ex: Throwable) {
      val mapped = NativeFfiErrorMapper.map(ex)
      emitFailure("set_catalog_item_active", mapped.message)
      Result.failure(mapped)
    }

  private fun emitFailure(commandName: String, message: String) {
    val epoch = runCatching { liveBridge.currentState().sessionEpoch }.getOrDefault(0L)
    _events.tryEmit(
      FfiEngineEvent.CommandFailed(
        sessionEpoch = epoch,
        commandName = commandName,
        message = message,
      )
    )
  }
}
