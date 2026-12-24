package id.atago.pos.ffi

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

/**
 * Pure integer formatting helpers matching `crates/atago-ffi/src/formatting.rs` (zero Float/Double).
 */
object IntegerDisplayFormatter {
  private const val QTY_SCALE = FfiQtyInputRule.QTY_SCALE

  fun formatIdrMinor(amountMinor: Long): String {
    val negative = amountMinor < 0L
    val absString =
      if (amountMinor == Long.MIN_VALUE) {
        "9223372036854775808"
      } else {
        kotlin.math.abs(amountMinor).toString()
      }
    val sb = StringBuilder(absString.length + absString.length / 3 + 5)
    sb.append(if (negative) "-Rp " else "Rp ")
    val len = absString.length
    for (i in 0 until len) {
      if (i > 0 && (len - i) % 3 == 0) {
        sb.append('.')
      }
      sb.append(absString[i])
    }
    return sb.toString()
  }

  fun formatQtyScaled(qtyScaled: Long): String {
    val negative = qtyScaled < 0L
    val absVal = if (qtyScaled < 0L) -qtyScaled else qtyScaled
    val whole = absVal / QTY_SCALE
    val frac = absVal % QTY_SCALE
    val prefix = if (negative) "-" else ""
    if (frac == 0L) {
      return "$prefix$whole"
    }
    val padded = frac.toString().padStart(4, '0').trimEnd('0')
    return "$prefix$whole.$padded"
  }
}

/**
 * Contract-aligned engine implementation used when `libatago_ffi.so` is not yet compiled on host.
 * Enforces the identical `M-1` (`sale` / `sale_reversal` / `StrictLww`), `ByteArray` zeroize,
 * `session_epoch` monotonicity, `PIN` wipe after 5 failures, and zero-float integer math rules.
 */
class LocalContractEngine(
  storeName: String = "Warung AtaGO",
  deviceIdHex: String = "dev-018f0000000070008000000000000001",
  private val initialHardwareLevel: FfiProtectionLevel = FfiProtectionLevel.HARDWARE,
  private val initialProtectionLabel: String = "StrongBox/TEE",
) : AtagoEnginePort {

  override val isNativeLibraryLoaded: Boolean = runCatching {
    System.loadLibrary("atago_mobile_ffi")
    true
  }.getOrDefault(false)

  private val mutex = Mutex()
  private val _events = MutableSharedFlow<FfiEngineEvent>(extraBufferCapacity = 32)
  override val events: Flow<FfiEngineEvent> = _events.asSharedFlow()

  private var storedPinDigest: ByteArray? = null
  private var failedPinAttempts: Int = 0
  private var sessionEpoch: Long = 1L
  private var vaultStatus: FfiVaultStatus = FfiVaultStatus.NOT_PROVISIONED
  private var lockReason: FfiSessionLockReason? = null
  private var activeActorIdHex: String? = null
  private var storeTitle: String = storeName
  private var devIdHex: String = deviceIdHex
  private var syncError: String? = null

  private val catalogItems = mutableListOf(
    CatalogSeed("item-beras-5kg", "8991001000011", "Beras Ramos 5kg", 72_500L, 140_000L),
    CatalogSeed("item-minyak-1l", "8991001000028", "Minyak Goreng 1L", 17_500L, 280_000L),
    CatalogSeed("item-gula-1kg", "8991001000035", "Gula Pasir 1kg", 16_000L, 190_000L),
    CatalogSeed("item-telur-1kg", "8991001000042", "Telur Ayam 1kg", 28_000L, 80_000L),
    CatalogSeed("item-kopi-sachet", "8991001000059", "Kopi Tubruk Renceng", 12_000L, 240_000L),
    CatalogSeed("item-gas-3kg", "8991001000066", "Isi Ulang Gas 3kg", 21_000L, 120_000L),
  )

  private val cartQtyByItem = linkedMapOf<String, Long>()
  private val recordedReceipts = linkedMapOf<String, FfiReceiptViewState>()
  private val reversedParentIds = mutableSetOf<String>()
  private val seenClientIntents = linkedMapOf<String, String>()
  private var lastReceipt: FfiReceiptViewState? = null
  private var pendingOutboxCount: Long = 0L
  private var ackedOutboxCount: Long = 0L

  override suspend fun currentState(): FfiAppViewState = mutex.withLock { buildStateLocked() }

  override suspend fun provisionVault(pinBytes: ByteArray, hardwareProtected: Boolean) {
    try {
      mutex.withLock {
        if (!hardwareProtected || initialHardwareLevel != FfiProtectionLevel.HARDWARE) {
          _events.tryEmit(
            FfiEngineEvent.CommandFailed(
              sessionEpoch = sessionEpoch,
              commandName = "provision_vault",
              message = "Perangkat tanpa hardware keystore StrongBox/TEE ditolak (fail-closed).",
            )
          )
          return
        }
        if (pinBytes.size < 6) {
          _events.tryEmit(
            FfiEngineEvent.CommandFailed(
              sessionEpoch = sessionEpoch,
              commandName = "provision_vault",
              message = "PIN brankas minimal 6 digit.",
            )
          )
          return
        }
        storedPinDigest = hashPinForLocalContract(pinBytes)
        failedPinAttempts = 0
        vaultStatus = FfiVaultStatus.LOCKED
        lockReason = null
        sessionEpoch += 1L
        _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
      }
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
      mutex.withLock {
        if (!hardwareKeyUnlocked || initialHardwareLevel != FfiProtectionLevel.HARDWARE) {
          _events.tryEmit(
            FfiEngineEvent.CommandFailed(
              sessionEpoch = sessionEpoch,
              commandName = "unlock_vault",
              message = "Kunci perangkat keras belum terbuka.",
            )
          )
          return
        }
        if (vaultStatus == FfiVaultStatus.WIPED_LOCKED) {
          _events.tryEmit(
            FfiEngineEvent.CommandFailed(
              sessionEpoch = sessionEpoch,
              commandName = "unlock_vault",
              message = "Brankas telah di-wipe setelah 5 kali gagal PIN.",
            )
          )
          return
        }
        val expected = storedPinDigest
        if (expected == null) {
          _events.tryEmit(
            FfiEngineEvent.CommandFailed(
              sessionEpoch = sessionEpoch,
              commandName = "unlock_vault",
              message = "Brankas belum diinisialisasi.",
            )
          )
          return
        }
        val candidate = hashPinForLocalContract(pinBytes)
        val matched = candidate.contentEquals(expected)
        candidate.fill(0)
        if (!matched) {
          failedPinAttempts += 1
          if (failedPinAttempts >= MAX_PIN_FAILURES) {
            storedPinDigest?.fill(0)
            storedPinDigest = null
            vaultStatus = FfiVaultStatus.WIPED_LOCKED
            lockReason = FfiSessionLockReason.PIN_WIPE
            activeActorIdHex = null
            cartQtyByItem.clear()
            sessionEpoch += 1L
            val state = buildStateLocked()
            _events.tryEmit(FfiEngineEvent.SessionLocked(FfiSessionLockReason.PIN_WIPE, state))
          } else {
            val remaining = MAX_PIN_FAILURES - failedPinAttempts
            _events.tryEmit(
              FfiEngineEvent.CommandFailed(
                sessionEpoch = sessionEpoch,
                commandName = "unlock_vault",
                message = "PIN salah. Sisa percobaan: $remaining.",
              )
            )
          }
          return
        }

        failedPinAttempts = 0
        vaultStatus = FfiVaultStatus.UNLOCKED
        lockReason = null
        activeActorIdHex = actorIdHex.ifBlank { "actor-kasir-01" }
        sessionEpoch += 1L
        _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
      }
    } finally {
      pinBytes.fill(0)
    }
  }

  override suspend fun lockShiftChange() {
    emitSessionLock(FfiSessionLockReason.SHIFT_CHANGE)
  }

  override suspend fun triggerIdleLock() {
    emitSessionLock(FfiSessionLockReason.IDLE_TIMEOUT)
  }

  override suspend fun simulateClockRollbackLock() {
    emitSessionLock(FfiSessionLockReason.CLOCK_ROLLBACK)
  }

  private suspend fun emitSessionLock(reason: FfiSessionLockReason) {
    mutex.withLock {
      vaultStatus = FfiVaultStatus.LOCKED
      lockReason = reason
      activeActorIdHex = null
      cartQtyByItem.clear()
      sessionEpoch += 1L
      _events.tryEmit(FfiEngineEvent.SessionLocked(reason, buildStateLocked()))
    }
  }

  override suspend fun recordActivity() {
    // Monotonic idle timer ping handled by Rust client engine in native build.
  }

  override suspend fun addCartItem(itemIdHex: String, qtyScaled: Long) {
    mutex.withLock {
      if (!ensureUnlockedLocked("add_cart_item")) return
      if (qtyScaled <= 0L) return
      val item = catalogItems.firstOrNull { it.itemIdHex == itemIdHex } ?: return
      val current = cartQtyByItem[item.itemIdHex] ?: 0L
      cartQtyByItem[item.itemIdHex] = current + qtyScaled
      _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
    }
  }

  override suspend fun setCartItemQty(itemIdHex: String, qtyScaled: Long) {
    mutex.withLock {
      if (!ensureUnlockedLocked("set_cart_item_qty")) return
      if (qtyScaled <= 0L) {
        cartQtyByItem.remove(itemIdHex)
      } else {
        cartQtyByItem[itemIdHex] = qtyScaled
      }
      _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
    }
  }

  override suspend fun removeCartItem(itemIdHex: String) {
    mutex.withLock {
      if (!ensureUnlockedLocked("remove_cart_item")) return
      cartQtyByItem.remove(itemIdHex)
      _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
    }
  }

  override suspend fun clearCart() {
    mutex.withLock {
      if (!ensureUnlockedLocked("clear_cart")) return
      cartQtyByItem.clear()
      _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
    }
  }

  override suspend fun scanBarcode(barcode: String) {
    mutex.withLock {
      if (!ensureUnlockedLocked("scan_barcode")) return
      val trimmed = barcode.trim()
      val matched = catalogItems.firstOrNull { it.sku == trimmed }
      if (matched == null) {
        _events.tryEmit(
          FfiEngineEvent.CommandFailed(
            sessionEpoch = sessionEpoch,
            commandName = "scan_barcode",
            message = "SKU/Barcode $trimmed tidak ditemukan di katalog aktif.",
          )
        )
        return
      }
      val current = cartQtyByItem[matched.itemIdHex] ?: 0L
      cartQtyByItem[matched.itemIdHex] = current + FfiQtyInputRule.QTY_SCALE
      _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
    }
  }

  override suspend fun checkoutSale(
    expectedSessionEpoch: Long,
    clientIntentId: ByteArray,
    cashReceivedMinor: Long?,
  ) {
    mutex.withLock {
      if (expectedSessionEpoch != sessionEpoch || vaultStatus != FfiVaultStatus.UNLOCKED) {
        _events.tryEmit(
          FfiEngineEvent.CommandFailed(
            sessionEpoch = sessionEpoch,
            commandName = "checkout_sale",
            message = "Sesi berubah atau terkunci sebelum pembayaran diproses.",
          )
        )
        return
      }
      val intentHex = clientIntentId.joinToString("") { "%02x".format(it) }
      val existingEventId = seenClientIntents[intentHex]
      if (existingEventId != null) {
        val replayReceipt = recordedReceipts[existingEventId]
        if (replayReceipt != null) {
          _events.tryEmit(FfiEngineEvent.ReceiptIssued(sessionEpoch, replayReceipt))
        }
        return
      }
      val cart = buildCartLocked()
      if (cart.lines.isEmpty()) {
        _events.tryEmit(
          FfiEngineEvent.CommandFailed(
            sessionEpoch = sessionEpoch,
            commandName = "checkout_sale",
            message = "Keranjang belanja masih kosong.",
          )
        )
        return
      }
      val received = cashReceivedMinor ?: cart.totalMinor
      if (received < cart.totalMinor) {
        _events.tryEmit(
          FfiEngineEvent.CommandFailed(
            sessionEpoch = sessionEpoch,
            commandName = "checkout_sale",
            message = "Uang tunai kurang dari total tagihan.",
          )
        )
        return
      }
      val change = received - cart.totalMinor
      val eventIdHex = "evt-${UUID.randomUUID().toString().replace("-", "")}"
      for (line in cart.lines) {
        val seed = catalogItems.firstOrNull { it.itemIdHex == line.itemIdHex } ?: continue
        seed.stockQtyScaled -= line.qtyScaled
      }
      val receipt =
        FfiReceiptViewState(
          eventIdHex = eventIdHex,
          storeName = storeTitle,
          cashierActorIdHex = activeActorIdHex ?: "actor-kasir-01",
          occurredAtDisplay =
            SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.US).format(Date()),
          lines =
            cart.lines.map { line ->
              FfiReceiptLineView(
                itemName = line.itemName,
                qtyFormatted = line.qtyFormatted,
                unitPriceFormatted = line.unitPriceFormatted,
                subtotalFormatted = line.subtotalFormatted,
              )
            },
          totalMinor = cart.totalMinor,
          totalFormatted = cart.totalFormatted,
          cashReceivedMinor = received,
          cashReceivedFormatted = IntegerDisplayFormatter.formatIdrMinor(received),
          changeMinor = change,
          changeFormatted = IntegerDisplayFormatter.formatIdrMinor(change),
          isReversal = false,
        )
      seenClientIntents[intentHex] = eventIdHex
      recordedReceipts[eventIdHex] = receipt
      lastReceipt = receipt
      pendingOutboxCount += 1L
      cartQtyByItem.clear()
      _events.tryEmit(FfiEngineEvent.ReceiptIssued(sessionEpoch, receipt))
      _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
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
      mutex.withLock {
        if (expectedSessionEpoch != sessionEpoch || vaultStatus != FfiVaultStatus.UNLOCKED) {
          _events.tryEmit(
            FfiEngineEvent.CommandFailed(
              sessionEpoch = sessionEpoch,
              commandName = "void_sale",
              message = "Sesi berubah atau terkunci; pembatalan ditolak.",
            )
          )
          return
        }
        val activeActor = activeActorIdHex ?: ""
        if (approverActorIdHex.isBlank() || approverActorIdHex == activeActor) {
          _events.tryEmit(
            FfiEngineEvent.CommandFailed(
              sessionEpoch = sessionEpoch,
              commandName = "void_sale",
              message = "Approver step-up wajib berbeda dari kasir aktif.",
            )
          )
          return
        }
        if (approverPinBytes.size < 6) {
          _events.tryEmit(
            FfiEngineEvent.CommandFailed(
              sessionEpoch = sessionEpoch,
              commandName = "void_sale",
              message = "PIN approver minimal 6 digit.",
            )
          )
          return
        }
        if (reversedParentIds.contains(parentEventIdHex)) {
          _events.tryEmit(
            FfiEngineEvent.CommandFailed(
              sessionEpoch = sessionEpoch,
              commandName = "void_sale",
              message = "Transaksi induk sudah dibatalkan sebelumnya.",
            )
          )
          return
        }
        val parent = recordedReceipts[parentEventIdHex]
        if (parent == null || parent.isReversal) {
          _events.tryEmit(
            FfiEngineEvent.CommandFailed(
              sessionEpoch = sessionEpoch,
              commandName = "void_sale",
              message = "Transaksi induk tidak ditemukan untuk dibatalkan.",
            )
          )
          return
        }
        reversedParentIds.add(parentEventIdHex)
        val reversalReceipt =
          parent.copy(
            eventIdHex = "rev-${UUID.randomUUID().toString().replace("-", "")}",
            isReversal = true,
            occurredAtDisplay =
              SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.US).format(Date()),
          )
        lastReceipt = reversalReceipt
        pendingOutboxCount += 1L
        _events.tryEmit(FfiEngineEvent.ReceiptIssued(sessionEpoch, reversalReceipt))
        _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
      }
    } finally {
      approverPinBytes.fill(0)
    }
  }

  override suspend fun syncNow() {
    mutex.withLock {
      if (vaultStatus != FfiVaultStatus.UNLOCKED) return
      if (pendingOutboxCount > 0L) {
        ackedOutboxCount += pendingOutboxCount
        pendingOutboxCount = 0L
      }
      syncError = null
      _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
    }
  }

  override suspend fun resignRecoveryEvent(
    originalEventIdHex: String,
    approverActorIdHex: String?,
    approverPinBytes: ByteArray?,
  ) {
    try {
      mutex.withLock {
        _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
      }
    } finally {
      approverPinBytes?.fill(0)
    }
  }

  override suspend fun abandonRecoveryEvent(originalEventIdHex: String) {
    mutex.withLock {
      _events.tryEmit(FfiEngineEvent.StateUpdated(buildStateLocked()))
    }
  }

  private fun ensureUnlockedLocked(command: String): Boolean {
    if (vaultStatus != FfiVaultStatus.UNLOCKED) {
      _events.tryEmit(
        FfiEngineEvent.CommandFailed(
          sessionEpoch = sessionEpoch,
          commandName = command,
          message = "Brankas dalam keadaan terkunci.",
        )
      )
      return false
    }
    return true
  }

  private fun buildCartLocked(): FfiCartViewState {
    val lines = mutableListOf<FfiCartLineView>()
    var totalMinor = 0L
    for ((itemId, qtyScaled) in cartQtyByItem) {
      val item = catalogItems.firstOrNull { it.itemIdHex == itemId } ?: continue
      val subtotal = (item.sellingPriceMinor * qtyScaled) / FfiQtyInputRule.QTY_SCALE
      totalMinor += subtotal
      lines.add(
        FfiCartLineView(
          itemIdHex = item.itemIdHex,
          sku = item.sku,
          uomCode = "PCS",
          itemName = item.name,
          qtyScaled = qtyScaled,
          qtyFormatted = IntegerDisplayFormatter.formatQtyScaled(qtyScaled),
          unitPriceMinor = item.sellingPriceMinor,
          unitPriceFormatted = IntegerDisplayFormatter.formatIdrMinor(item.sellingPriceMinor),
          subtotalMinor = subtotal,
          subtotalFormatted = IntegerDisplayFormatter.formatIdrMinor(subtotal),
        )
      )
    }
    return FfiCartViewState(
      lines = lines,
      totalMinor = totalMinor,
      totalFormatted = IntegerDisplayFormatter.formatIdrMinor(totalMinor),
      totalLines = lines.size.toLong(),
    )
  }

  private fun buildStateLocked(): FfiAppViewState {
    val cart = buildCartLocked()
    val catalogViews =
      catalogItems.map { item ->
        val reserved = cartQtyByItem[item.itemIdHex] ?: 0L
        val available = item.stockQtyScaled - reserved
        FfiCatalogItemView(
          itemIdHex = item.itemIdHex,
          baseUomCode = "PCS",
          sku = item.sku,
          itemName = item.name,
          sellingPriceMinor = item.sellingPriceMinor,
          sellingPriceFormatted = IntegerDisplayFormatter.formatIdrMinor(item.sellingPriceMinor),
          stockQtyScaled = item.stockQtyScaled,
          stockQtyFormatted = IntegerDisplayFormatter.formatQtyScaled(item.stockQtyScaled),
          availableStockScaled = available,
          availableStockFormatted = IntegerDisplayFormatter.formatQtyScaled(available),
          oversellFlag = available < 0L,
          isActive = true,
        )
      }
    return FfiAppViewState(
      sessionEpoch = sessionEpoch,
      capabilities = FfiEnabledCapabilities(),
      vaultStatus = vaultStatus,
      lockReason = lockReason,
      protectionLevel = initialHardwareLevel,
      protectionLabel = initialProtectionLabel,
      activeActorIdHex = activeActorIdHex,
      storeName = storeTitle,
      deviceIdHex = devIdHex,
      catalog = catalogViews,
      cart = cart,
      lastReceipt = lastReceipt,
      outbox =
        FfiOutboxSummaryView(
          pendingCount = pendingOutboxCount,
          ackedCount = ackedOutboxCount,
        ),
      lastSyncError = syncError,
    )
  }

  private fun hashPinForLocalContract(pinBytes: ByteArray): ByteArray {
    val digest = java.security.MessageDigest.getInstance("SHA-256")
    return digest.digest(pinBytes)
  }

  private data class CatalogSeed(
    val itemIdHex: String,
    val sku: String,
    val name: String,
    val sellingPriceMinor: Long,
    var stockQtyScaled: Long,
  )

  private companion object {
    const val MAX_PIN_FAILURES = 5
  }
}
