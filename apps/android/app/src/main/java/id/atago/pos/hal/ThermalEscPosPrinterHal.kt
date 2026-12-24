package id.atago.pos.hal

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import id.atago.pos.ffi.FfiReceiptViewState
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.UUID

enum class PrinterHealth {
  READY,
  DISCONNECTED,
  PAPER_OUT,
}

sealed interface PrintOutcome {
  data class Printed(val bytesSent: Int, val previewText: String) : PrintOutcome
  data class Failed(val health: PrinterHealth, val userMessage: String) : PrintOutcome
}

/**
 * Pure ESC/POS encoder rendering `FfiReceiptViewState` verbatim.
 * NEVER computes totals, taxes, discounts, or change in Kotlin.
 */
object EscPosReceiptEncoder {
  const val PAPER_WIDTH_COLS: Int = 32
  private val ESC_INIT = byteArrayOf(0x1B, 0x40)
  private val ESC_ALIGN_CENTER = byteArrayOf(0x1B, 0x61, 0x01)
  private val ESC_ALIGN_LEFT = byteArrayOf(0x1B, 0x61, 0x00)
  private val ESC_BOLD_ON = byteArrayOf(0x1B, 0x45, 0x01)
  private val ESC_BOLD_OFF = byteArrayOf(0x1B, 0x45, 0x00)
  private val GS_CUT_PAPER = byteArrayOf(0x1D, 0x56, 0x42, 0x00)

  /**
   * Wraps multi-line store address text cleanly to [widthCols] (default 32 columns for 58mm thermal).
   */
  fun wrapAddressLines(address: String, widthCols: Int = PAPER_WIDTH_COLS): List<String> {
    if (address.isBlank() || widthCols <= 0) return emptyList()
    val result = mutableListOf<String>()
    for (rawLine in address.lines()) {
      val trimmed = rawLine.trim()
      if (trimmed.isEmpty()) continue
      val words = trimmed.split(Regex("\\s+"))
      var current = StringBuilder()
      for (word in words) {
        if (word.length > widthCols) {
          if (current.isNotEmpty()) {
            result.add(current.toString())
            current = StringBuilder()
          }
          var idx = 0
          while (idx < word.length) {
            val end = minOf(idx + widthCols, word.length)
            result.add(word.substring(idx, end))
            idx = end
          }
          continue
        }
        if (current.isEmpty()) {
          current.append(word)
        } else if (current.length + 1 + word.length <= widthCols) {
          current.append(' ').append(word)
        } else {
          result.add(current.toString())
          current = StringBuilder(word)
        }
      }
      if (current.isNotEmpty()) {
        result.add(current.toString())
      }
    }
    return result
  }

  /**
   * Builds optional centered header bytes: optional `GS v 0` logo raster + bold store name +
   * wrapped 32-column store address lines.
   */
  fun buildHeaderEscPosBytes(
    storeName: String,
    storeAddress: String = "",
    logoRasterGsV0: ByteArray? = null,
    widthCols: Int = PAPER_WIDTH_COLS,
  ): ByteArray {
    val out = ByteArrayOutputStream()
    out.write(ESC_ALIGN_CENTER)
    if (logoRasterGsV0 != null && logoRasterGsV0.size >= 8 &&
      logoRasterGsV0[0] == 0x1D.toByte() &&
      logoRasterGsV0[1] == 0x76.toByte() &&
      logoRasterGsV0[2] == 0x30.toByte()
    ) {
      out.write(logoRasterGsV0)
      out.write("\n".toByteArray(StandardCharsets.UTF_8))
    }
    out.write(ESC_BOLD_ON)
    out.write("${storeName.trim()}\n".toByteArray(StandardCharsets.UTF_8))
    out.write(ESC_BOLD_OFF)
    for (line in wrapAddressLines(storeAddress, widthCols)) {
      out.write("$line\n".toByteArray(StandardCharsets.UTF_8))
    }
    return out.toByteArray()
  }

  fun renderPlainText(
    receipt: FfiReceiptViewState,
    storeAddress: String = "",
  ): String {
    val sb = StringBuilder()
    sb.appendLine(receipt.storeName)
    for (line in wrapAddressLines(storeAddress, PAPER_WIDTH_COLS)) {
      sb.appendLine(line)
    }
    if (receipt.isReversal) {
      sb.appendLine("*** PEMBATALAN / VOID ***")
    }
    sb.appendLine("Kasir: ${receipt.cashierActorIdHex}")
    sb.appendLine("Waktu: ${receipt.occurredAtDisplay}")
    sb.appendLine("ID   : ${receipt.eventIdHex}")
    sb.appendLine("--------------------------------")
    for (line in receipt.lines) {
      sb.appendLine(line.itemName)
      sb.appendLine("  ${line.qtyFormatted} x ${line.unitPriceFormatted} = ${line.subtotalFormatted}")
    }
    sb.appendLine("--------------------------------")
    sb.appendLine("TOTAL   : ${receipt.totalFormatted}")
    receipt.cashReceivedFormatted?.let { sb.appendLine("TUNAI   : $it") }
    receipt.changeFormatted?.let { sb.appendLine("KEMBALI : $it") }
    sb.appendLine("--------------------------------")
    sb.appendLine("Terima kasih")
    return sb.toString()
  }

  fun encodeEscPosBytes(
    receipt: FfiReceiptViewState,
    storeAddress: String = "",
    logoRasterGsV0: ByteArray? = null,
  ): ByteArray {
    val out = ByteArrayOutputStream()
    out.write(ESC_INIT)
    out.write(
      buildHeaderEscPosBytes(
        storeName = receipt.storeName,
        storeAddress = storeAddress,
        logoRasterGsV0 = logoRasterGsV0,
      )
    )
    if (receipt.isReversal) {
      out.write("*** PEMBATALAN / VOID ***\n".toByteArray(StandardCharsets.UTF_8))
    }
    out.write(ESC_ALIGN_LEFT)
    out.write(renderBodyPlainText(receipt).toByteArray(StandardCharsets.UTF_8))
    out.write("\n\n\n".toByteArray(StandardCharsets.UTF_8))
    out.write(GS_CUT_PAPER)
    return out.toByteArray()
  }

  private fun renderBodyPlainText(receipt: FfiReceiptViewState): String {
    val sb = StringBuilder()
    sb.appendLine("Kasir: ${receipt.cashierActorIdHex}")
    sb.appendLine("Waktu: ${receipt.occurredAtDisplay}")
    sb.appendLine("ID   : ${receipt.eventIdHex}")
    sb.appendLine("--------------------------------")
    for (line in receipt.lines) {
      sb.appendLine(line.itemName)
      sb.appendLine("  ${line.qtyFormatted} x ${line.unitPriceFormatted} = ${line.subtotalFormatted}")
    }
    sb.appendLine("--------------------------------")
    sb.appendLine("TOTAL   : ${receipt.totalFormatted}")
    receipt.cashReceivedFormatted?.let { sb.appendLine("TUNAI   : $it") }
    receipt.changeFormatted?.let { sb.appendLine("KEMBALI : $it") }
    sb.appendLine("--------------------------------")
    sb.appendLine("Terima kasih")
    return sb.toString()
  }
}

interface ThermalPrinterHalPort {
  val health: PrinterHealth
  val lastPrintableSnapshot: FfiReceiptViewState?

  fun connectBluetooth(deviceAddress: String?): PrinterHealth
  fun simulatePaperOut(paperOut: Boolean)
  fun printReceipt(receipt: FfiReceiptViewState): PrintOutcome
  fun reprintLastReceipt(): PrintOutcome
}

/**
 * Thin Bluetooth ESC/POS HAL storing `lastPrintableSnapshot` for idempotent reprints
 * without ever re-invoking `CheckoutIntent`.
 */
class AndroidThermalPrinterHal(
  private val context: Context? = null,
  private val transport: ((ByteArray) -> Unit)? = null,
  private val receiptProfileProvider: (() -> id.atago.pos.runtime.StoreReceiptProfile)? = null,
) : ThermalPrinterHalPort {

  override var health: PrinterHealth = PrinterHealth.READY
    private set

  override var lastPrintableSnapshot: FfiReceiptViewState? = null
    private set

  override fun connectBluetooth(deviceAddress: String?): PrinterHealth {
    if (context != null && !hasBluetoothConnectPermission(context)) {
      health = PrinterHealth.DISCONNECTED
      return health
    }
    if (deviceAddress.isNullOrBlank()) {
      health = PrinterHealth.READY
      return health
    }
    if (context == null) {
      health = PrinterHealth.READY
      return health
    }
    return try {
      val manager = context.getSystemService(BluetoothManager::class.java)
      val adapter: BluetoothAdapter? = manager?.adapter
      if (adapter == null || !adapter.isEnabled) {
        health = PrinterHealth.DISCONNECTED
      } else {
        val device = adapter.getRemoteDevice(deviceAddress)
        device.createRfcommSocketToServiceRecord(SPP_UUID).use { socket ->
          socket.connect()
          health = PrinterHealth.READY
        }
      }
      health
    } catch (_: Exception) {
      health = PrinterHealth.DISCONNECTED
      health
    }
  }

  override fun simulatePaperOut(paperOut: Boolean) {
    health = if (paperOut) PrinterHealth.PAPER_OUT else PrinterHealth.READY
  }

  override fun printReceipt(receipt: FfiReceiptViewState): PrintOutcome {
    lastPrintableSnapshot = receipt
    return dispatchSnapshot(receipt)
  }

  override fun reprintLastReceipt(): PrintOutcome {
    val snapshot =
      lastPrintableSnapshot
        ?: return PrintOutcome.Failed(
          health = health,
          userMessage = "Belum ada struk transaksi untuk dicetak ulang.",
        )
    return dispatchSnapshot(snapshot)
  }

  private fun dispatchSnapshot(receipt: FfiReceiptViewState): PrintOutcome {
    return when (health) {
      PrinterHealth.PAPER_OUT ->
        PrintOutcome.Failed(
          PrinterHealth.PAPER_OUT,
          "Kertas printer habis. Pasang kertas lalu tekan Cetak Ulang.",
        )
      PrinterHealth.DISCONNECTED ->
        PrintOutcome.Failed(
          PrinterHealth.DISCONNECTED,
          "Koneksi Bluetooth printer terputus. Hubungkan ulang lalu tekan Cetak Ulang.",
        )
      PrinterHealth.READY -> {
        val profile = receiptProfileProvider?.invoke()
        val storeAddress = profile?.storeAddress.orEmpty()
        val logoRaster =
          profile?.logoPath?.let { path ->
            id.atago.pos.runtime.StoreLogoProcessor.decodeLocalLogo(path)?.let { bmp ->
              try {
                id.atago.pos.runtime.StoreLogoProcessor.encodeBitmapGsV0(bmp)
              } finally {
                bmp.recycle()
              }
            }
          }
        val payload =
          EscPosReceiptEncoder.encodeEscPosBytes(
            receipt = receipt,
            storeAddress = storeAddress,
            logoRasterGsV0 = logoRaster,
          )
        try {
          transport?.invoke(payload)
          PrintOutcome.Printed(
            bytesSent = payload.size,
            previewText = EscPosReceiptEncoder.renderPlainText(receipt, storeAddress = storeAddress),
          )
        } catch (_: Exception) {
          health = PrinterHealth.DISCONNECTED
          PrintOutcome.Failed(
            PrinterHealth.DISCONNECTED,
            "Koneksi Bluetooth terputus saat mencetak. Gunakan Cetak Ulang.",
          )
        }
      }
    }
  }

  companion object {
    val SPP_UUID: UUID = UUID.fromString("00001101-0000-1000-8000-00805F9B34FB")

    fun hasBluetoothConnectPermission(context: Context): Boolean {
      return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) ==
          PackageManager.PERMISSION_GRANTED
      } else {
        true
      }
    }
  }
}
