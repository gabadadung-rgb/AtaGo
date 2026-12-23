package id.atago.pos.hal

/**
 * Thin Barcode Scanner HAL supporting HID keyboard wedge and manual/camera barcode triggers.
 * Forwards raw code exclusively to `atago-client-engine` without interpreting item pricing.
 */
interface BarcodeScannerHalPort {
  fun normalizeScannedCode(rawInput: String): String?
}

class DefaultBarcodeScannerHal : BarcodeScannerHalPort {
  override fun normalizeScannedCode(rawInput: String): String? {
    val cleaned = rawInput.trim().replace("\r", "").replace("\n", "")
    return cleaned.takeIf { it.isNotEmpty() }
  }
}
