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
}

/**
 * Maps host security bridge exceptions into neutral [FfiClientError] variants.
 * Preserves strict `KeystoreReset` semantics (`ADR-0065`, `ADR-0180`).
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
    emitFailure("scan_barcode", "Pemindaian barcode native menunggu katalog aktif.")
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
