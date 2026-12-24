package id.atago.pos

import id.atago.pos.ffi.FfiReceiptLineView
import id.atago.pos.ffi.FfiReceiptViewState
import id.atago.pos.hal.EscPosReceiptEncoder
import id.atago.pos.runtime.StoreLogoProcessor
import id.atago.pos.runtime.StoreReceiptProfile
import id.atago.pos.runtime.VaultBootstrapMetadata
import id.atago.pos.runtime.VaultMetadataStore
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StoreBrandingAndReceiptTest {

  @Test
  fun wrapAddressLinesRespectsMultiLineAnd32Columns() {
    val raw =
      "Jl. Melati Raya Nomor 123B RT 04 RW 09 Kecamatan Sukamaju\n\nKota Bandung 40123"
    val wrapped = EscPosReceiptEncoder.wrapAddressLines(raw, 32)
    assertTrue(wrapped.size >= 3)
    for (line in wrapped) {
      assertTrue("Line exceeds 32 chars: '$line' (${line.length})", line.length <= 32)
    }
    assertEquals("Kota Bandung 40123", wrapped.last())
  }

  @Test
  fun escPosHeaderIncludesOptionalRasterAndWrappedAddress() {
    val raster =
      StoreLogoProcessor.encodeRasterGsV0(
        argbPixels = intArrayOf(0xFF000000.toInt(), 0xFFFFFFFF.toInt()),
        width = 2,
        height = 1,
      )
    assertNotNull(raster)

    val header =
      EscPosReceiptEncoder.buildHeaderEscPosBytes(
        storeName = "Warung Maju",
        storeAddress = "Jl. Kenanga No. 8\nJakarta Selatan",
        logoRasterGsV0 = raster,
      )
    // ESC a 1 (center) + GS v 0
    assertEquals(0x1B.toByte(), header[0])
    assertEquals(0x61.toByte(), header[1])
    assertEquals(0x01.toByte(), header[2])
    assertEquals(0x1D.toByte(), header[3])
    assertEquals(0x76.toByte(), header[4])
    assertEquals(0x30.toByte(), header[5])
    assertEquals(0x00.toByte(), header[6])

    val headerText = String(header, StandardCharsets.UTF_8)
    assertTrue(headerText.contains("Warung Maju"))
    assertTrue(headerText.contains("Jl. Kenanga No. 8"))
    assertTrue(headerText.contains("Jakarta Selatan"))
  }

  @Test
  fun encodeEscPosReceiptContainsAddressWithoutDuplicatingStoreName() {
    val receipt =
      FfiReceiptViewState(
        eventIdHex = "evt-001",
        storeName = "Warung Berkah",
        cashierActorIdHex = "kasir-01",
        occurredAtDisplay = "23/12/2026 19:30",
        lines =
          listOf(
            FfiReceiptLineView(
              itemName = "Beras 5kg",
              qtyFormatted = "1",
              unitPriceFormatted = "Rp 75.000",
              subtotalFormatted = "Rp 75.000",
            )
          ),
        totalMinor = 75_000L,
        totalFormatted = "Rp 75.000",
        cashReceivedMinor = 100_000L,
        cashReceivedFormatted = "Rp 100.000",
        changeMinor = 25_000L,
        changeFormatted = "Rp 25.000",
        isReversal = false,
      )
    val text = EscPosReceiptEncoder.renderPlainText(receipt, storeAddress = "Jl. Anggrek No. 5")
    assertTrue(text.contains("Warung Berkah"))
    assertTrue(text.contains("Jl. Anggrek No. 5"))

    val bytes =
      EscPosReceiptEncoder.encodeEscPosBytes(receipt, storeAddress = "Jl. Anggrek No. 5")
    val decoded = String(bytes, StandardCharsets.UTF_8)
    val occurrences = decoded.split("Warung Berkah").size - 1
    assertEquals("Store name should appear once in ESC/POS stream", 1, occurrences)
  }

  @Test
  fun gsV0RasterEncoderHandlesWidthRoundingTransparencyAndInvalidInputs() {
    // Reject invalid dimensions / short buffer
    assertNull(StoreLogoProcessor.encodeRasterGsV0(intArrayOf(), 0, 1))
    assertNull(StoreLogoProcessor.encodeRasterGsV0(intArrayOf(0xFF000000.toInt()), 1, 0))
    assertNull(StoreLogoProcessor.encodeRasterGsV0(intArrayOf(0xFF000000.toInt()), -2, 1))
    assertNull(StoreLogoProcessor.encodeRasterGsV0(intArrayOf(0xFF000000.toInt()), 4, 4))

    // 10x2 image -> widthBytes = ceil(10 / 8) = 2 bytes per row, total = 8 + 4 = 12 bytes
    val pixels = IntArray(10 * 2) { 0x00000000 } // fully transparent -> white -> bit 0
    pixels[0] = 0xFF000000.toInt() // row 0, x=0 (black) -> bit 7 = 0x80
    pixels[9] = 0xFF000000.toInt() // row 0, x=9 (black) -> byte 1 bit 6 = 0x40
    pixels[10 + 1] = 0xFF000000.toInt() // row 1, x=1 (black) -> byte 0 bit 6 = 0x40

    val out = StoreLogoProcessor.encodeRasterGsV0(pixels, width = 10, height = 2)
    assertNotNull(out)
    out!!
    assertEquals(12, out.size)
    // Header: GS v 0 m xL xH yL yH
    assertEquals(0x1D.toByte(), out[0])
    assertEquals(0x76.toByte(), out[1])
    assertEquals(0x30.toByte(), out[2])
    assertEquals(0x00.toByte(), out[3])
    assertEquals(2.toByte(), out[4]) // xL = widthBytes
    assertEquals(0.toByte(), out[5]) // xH
    assertEquals(2.toByte(), out[6]) // yL = height
    assertEquals(0.toByte(), out[7]) // yH
    // Row 0
    assertEquals(0x80.toByte(), out[8])
    assertEquals(0x40.toByte(), out[9])
    // Row 1
    assertEquals(0x40.toByte(), out[10])
    assertEquals(0x00.toByte(), out[11])
  }

  @Test
  fun vaultMetadataStorePersistsReplacesAndClearsReceiptProfile() {
    val tempDir = Files.createTempDirectory("atago-receipt-profile-test").toFile()
    try {
      val store = VaultMetadataStore(tempDir)
      assertEquals(StoreReceiptProfile(), store.loadReceiptProfile())

      store.saveReceiptProfile(
        StoreReceiptProfile(
          storeAddress = "Jl. Mawar No. 1\nSurabaya",
          logoPath = "/data/user/0/id.atago.pos/files/store_branding/store_logo.png",
        )
      )
      val loaded = store.loadReceiptProfile()
      assertEquals("Jl. Mawar No. 1\nSurabaya", loaded.storeAddress)
      assertEquals("/data/user/0/id.atago.pos/files/store_branding/store_logo.png", loaded.logoPath)

      // Saving bootstrap metadata must preserve receipt profile
      store.save(
        VaultBootstrapMetadata(
          tenantIdHex = "aa",
          deviceIdHex = "bb",
          storeName = "Warung Uji",
          serverBaseUrl = "https://example.invalid",
          spkiPinsBase64 = listOf("pin1", "pin2"),
          isHighValueTier = false,
        )
      )
      assertEquals(loaded, store.loadReceiptProfile())

      // Replace logo
      val updated =
        store.updateReceiptProfile(
          logoPath = "/data/user/0/id.atago.pos/files/store_branding/new_logo.png",
          replaceLogo = true,
        )
      assertEquals("Jl. Mawar No. 1\nSurabaya", updated.storeAddress)
      assertEquals("/data/user/0/id.atago.pos/files/store_branding/new_logo.png", updated.logoPath)

      // Clear logo (keeps address)
      val cleared = store.clearReceiptLogo()
      assertEquals("Jl. Mawar No. 1\nSurabaya", cleared.storeAddress)
      assertNull(cleared.logoPath)
      assertNull(store.loadReceiptProfile().logoPath)
    } finally {
      tempDir.deleteRecursively()
    }
  }
}
