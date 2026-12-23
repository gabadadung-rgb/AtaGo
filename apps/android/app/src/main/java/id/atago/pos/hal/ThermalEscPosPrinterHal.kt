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
  private val ESC_INIT = byteArrayOf(0x1B, 0x40)
  private val ESC_ALIGN_CENTER = byteArrayOf(0x1B, 0x61, 0x01)
  private val ESC_ALIGN_LEFT = byteArrayOf(0x1B, 0x61, 0x00)
  private val ESC_BOLD_ON = byteArrayOf(0x1B, 0x45, 0x01)
  private val ESC_BOLD_OFF = byteArrayOf(0x1B, 0x45, 0x00)
  private val GS_CUT_PAPER = byteArrayOf(0x1D, 0x56, 0x42, 0x00)

  fun renderPlainText(receipt: FfiReceiptViewState): String {
    val sb = StringBuilder()
    sb.appendLine(receipt.storeName)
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

  fun encodeEscPosBytes(receipt: FfiReceiptViewState): ByteArray {
    val out = ByteArrayOutputStream()
    out.write(ESC_INIT)
    out.write(ESC_ALIGN_CENTER)
    out.write(ESC_BOLD_ON)
    out.write("${receipt.storeName}\n".toByteArray(StandardCharsets.UTF_8))
    out.write(ESC_BOLD_OFF)
    if (receipt.isReversal) {
      out.write("*** PEMBATALAN / VOID ***\n".toByteArray(StandardCharsets.UTF_8))
    }
    out.write(ESC_ALIGN_LEFT)
    out.write(renderPlainText(receipt).toByteArray(StandardCharsets.UTF_8))
    out.write("\n\n\n".toByteArray(StandardCharsets.UTF_8))
    out.write(GS_CUT_PAPER)
    return out.toByteArray()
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
        val payload = EscPosReceiptEncoder.encodeEscPosBytes(receipt)
        try {
          transport?.invoke(payload)
          PrintOutcome.Printed(
            bytesSent = payload.size,
            previewText = EscPosReceiptEncoder.renderPlainText(receipt),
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
