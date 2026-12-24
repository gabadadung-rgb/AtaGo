package id.atago.pos.runtime

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.net.Uri
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import kotlin.math.ceil
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Result of sanitizing a user-selected store logo for local storage and 58mm thermal printing.
 */
sealed interface LogoProcessResult {
  data class Success(val file: File, val widthPx: Int, val heightPx: Int) : LogoProcessResult
  data class Error(val userMessage: String) : LogoProcessResult
}

/**
 * Local-only store logo sanitizer and ESC/POS `GS v 0` 1-bit monochrome raster encoder.
 *
 * Security & memory guarantees:
 * - Never requests broad storage permissions; reads strictly via Android Photo Picker URI stream.
 * - Rejects non-image MIME types outside PNG/JPEG/WEBP and inputs larger than 5 MB.
 * - Checks image bounds via `inJustDecodeBounds = true` before allocating pixel buffers.
 * - Re-encodes cleanly to PNG in `filesDir/store_branding/` (strips EXIF metadata).
 * - Never logs raw image bytes.
 */
object StoreLogoProcessor {
  const val MAX_INPUT_BYTES: Long = 5L * 1024L * 1024L
  const val MAX_INPUT_DIMENSION: Int = 8192
  const val THERMAL_MAX_WIDTH_PX: Int = 384
  const val DEFAULT_LUMINANCE_THRESHOLD: Int = 180
  const val BRANDING_DIR_NAME: String = "store_branding"
  const val DRAFT_LOGO_FILENAME: String = "store_logo_draft.png"
  const val COMMITTED_LOGO_FILENAME: String = "store_logo.png"

  val ALLOWED_MIME_TYPES: Set<String> = setOf("image/png", "image/jpeg", "image/webp")

  fun brandingDir(context: Context): File =
    File(context.filesDir, BRANDING_DIR_NAME).apply {
      if (!exists()) mkdirs()
    }

  fun draftLogoFile(context: Context): File = File(brandingDir(context), DRAFT_LOGO_FILENAME)

  fun committedLogoFile(context: Context): File = File(brandingDir(context), COMMITTED_LOGO_FILENAME)

  /**
   * Validates, downscales (max width 384 px), strips EXIF metadata, and writes a clean PNG
   * draft inside `context.filesDir/store_branding/store_logo_draft.png`.
   */
  fun importDraftLogo(context: Context, sourceUri: Uri): LogoProcessResult {
    val resolver = context.contentResolver
    val mime = resolver.getType(sourceUri)?.lowercase()?.trim()
    if (mime == null || mime !in ALLOWED_MIME_TYPES) {
      return LogoProcessResult.Error("Format gambar harus PNG, JPG, atau WEBP.")
    }

    val rawBytes =
      try {
        resolver.openInputStream(sourceUri)?.use { input ->
          readBounded(input, MAX_INPUT_BYTES)
        } ?: return LogoProcessResult.Error("File gambar tidak dapat dibaca.")
      } catch (_: SizeLimitExceededException) {
        return LogoProcessResult.Error("Ukuran file logo maksimal 5 MB.")
      } catch (_: Exception) {
        return LogoProcessResult.Error("Gagal membuka gambar yang dipilih.")
      }

    val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, boundsOpts)
    val srcW = boundsOpts.outWidth
    val srcH = boundsOpts.outHeight
    if (srcW <= 0 || srcH <= 0) {
      return LogoProcessResult.Error("File gambar tidak valid atau rusak.")
    }
    if (srcW > MAX_INPUT_DIMENSION || srcH > MAX_INPUT_DIMENSION) {
      return LogoProcessResult.Error("Resolusi gambar terlalu besar. Gunakan gambar lebih kecil.")
    }

    val sampleSize = calculateInSampleSize(srcW, srcH, THERMAL_MAX_WIDTH_PX)
    val decodeOpts =
      BitmapFactory.Options().apply {
        inSampleSize = sampleSize
        inPreferredConfig = Bitmap.Config.ARGB_8888
      }
    val decoded =
      BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, decodeOpts)
        ?: return LogoProcessResult.Error("Gambar tidak dapat diproses.")

    val scaled =
      try {
        scaleDownToMaxWidth(decoded, THERMAL_MAX_WIDTH_PX)
      } finally {
        // recycle later if a new bitmap was allocated
      }
    if (scaled !== decoded) {
      decoded.recycle()
    }

    // Flatten onto transparent canvas as clean ARGB PNG without EXIF metadata
    val cleanFile = draftLogoFile(context)
    val tmpFile = File(cleanFile.parentFile, "${cleanFile.name}.tmp")
    return try {
      FileOutputStream(tmpFile).use { fos ->
        val ok = scaled.compress(Bitmap.CompressFormat.PNG, 100, fos)
        if (!ok) {
          return LogoProcessResult.Error("Gagal menyimpan logo toko.")
        }
        fos.fd.sync()
      }
      moveAtomicOrRename(tmpFile, cleanFile)
      LogoProcessResult.Success(
        file = cleanFile,
        widthPx = scaled.width,
        heightPx = scaled.height,
      )
    } catch (_: Exception) {
      tmpFile.delete()
      LogoProcessResult.Error("Gagal menyimpan logo toko di perangkat.")
    } finally {
      scaled.recycle()
    }
  }

  /**
   * Promotes a draft logo file to the committed internal path `store_logo.png`.
   * Returns the committed absolute path, or `null` if no valid draft exists.
   */
  fun commitDraftLogo(context: Context, draftPath: String?): String? {
    if (draftPath.isNullOrBlank()) return null
    val src = File(draftPath)
    if (!src.isFile) return null
    val dst = committedLogoFile(context)
    return runCatching {
      dst.parentFile?.let { if (!it.exists()) it.mkdirs() }
      moveAtomicOrRename(src, dst)
      dst.absolutePath
    }.getOrNull()
  }

  fun deleteDraftLogo(draftPath: String?) {
    if (draftPath.isNullOrBlank()) return
    runCatching {
      val f = File(draftPath)
      if (f.isFile && f.name == DRAFT_LOGO_FILENAME) {
        f.delete()
      }
    }
  }

  fun deleteLogoFile(path: String?) {
    if (path.isNullOrBlank()) return
    runCatching {
      val f = File(path)
      if (f.isFile) {
        f.delete()
      }
    }
  }

  /**
   * Safely decodes a local branding PNG file (returns `null` if missing or invalid).
   */
  fun decodeLocalLogo(path: String?): Bitmap? {
    if (path.isNullOrBlank()) return null
    val file = File(path)
    if (!file.isFile) return null
    return runCatching {
      val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
      BitmapFactory.decodeFile(file.absolutePath, bounds)
      if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
      if (bounds.outWidth > THERMAL_MAX_WIDTH_PX * 2 || bounds.outHeight > THERMAL_MAX_WIDTH_PX * 4) {
        return null
      }
      BitmapFactory.decodeFile(
        file.absolutePath,
        BitmapFactory.Options().apply { inPreferredConfig = Bitmap.Config.ARGB_8888 },
      )
    }.getOrNull()
  }

  /**
   * Encodes an Android [Bitmap] into an ESC/POS `GS v 0` 1-bit monochrome raster command.
   * Composites transparent pixels onto a solid white background before thresholding.
   */
  fun encodeBitmapGsV0(
    bitmap: Bitmap,
    threshold: Int = DEFAULT_LUMINANCE_THRESHOLD,
  ): ByteArray? {
    val w = bitmap.width
    val h = bitmap.height
    if (w <= 0 || h <= 0) return null
    val flattened =
      if (bitmap.hasAlpha()) {
        val bg = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bg)
        canvas.drawColor(Color.WHITE)
        canvas.drawBitmap(bitmap, 0f, 0f, null)
        bg
      } else {
        bitmap
      }
    return try {
      val pixels = IntArray(w * h)
      flattened.getPixels(pixels, 0, w, 0, 0, w, h)
      encodeRasterGsV0(pixels, w, h, threshold)
    } finally {
      if (flattened !== bitmap) {
        flattened.recycle()
      }
    }
  }

  /**
   * Pure JVM ESC/POS `GS v 0` raster bit image encoder (`0x1D 0x76 0x30 0x00 xL xH yL yH <data>`).
   * - Pads each row width to a multiple of 8 px (`widthBytes = ceil(width / 8)`).
   * - Transparent pixels are alpha-blended against white (`#FFFFFF`) before computing luminance.
   * - Returns `null` when dimensions are invalid (`<= 0`) or `argbPixels.size < width * height`.
   */
  fun encodeRasterGsV0(
    argbPixels: IntArray,
    width: Int,
    height: Int,
    threshold: Int = DEFAULT_LUMINANCE_THRESHOLD,
  ): ByteArray? {
    if (width <= 0 || height <= 0) return null
    val totalPixels = width.toLong() * height.toLong()
    if (totalPixels <= 0L || totalPixels > argbPixels.size.toLong()) return null

    val widthBytes = (width + 7) / 8
    val dataSize = widthBytes.toLong() * height.toLong()
    if (widthBytes > 0xFFFF || height > 0xFFFF || dataSize > 2L * 1024L * 1024L) {
      return null
    }

    val out = ByteArray(8 + dataSize.toInt())
    out[0] = 0x1D
    out[1] = 0x76
    out[2] = 0x30
    out[3] = 0x00 // normal mode (m = 0)
    out[4] = (widthBytes and 0xFF).toByte()
    out[5] = ((widthBytes ushr 8) and 0xFF).toByte()
    out[6] = (height and 0xFF).toByte()
    out[7] = ((height ushr 8) and 0xFF).toByte()

    val clampedThreshold = threshold.coerceIn(0, 255)
    var offset = 8
    for (y in 0 until height) {
      val rowStart = y * width
      for (byteIdx in 0 until widthBytes) {
        var packed = 0
        for (bit in 0 until 8) {
          val x = byteIdx * 8 + bit
          if (x < width) {
            val argb = argbPixels[rowStart + x]
            val a = (argb ushr 24) and 0xFF
            val r = (argb ushr 16) and 0xFF
            val g = (argb ushr 8) and 0xFF
            val b = argb and 0xFF
            // Blend over white (#FFFFFF) for transparent/semi-transparent pixels
            val alphaNorm = a / 255.0
            val br = r * alphaNorm + 255.0 * (1.0 - alphaNorm)
            val bg = g * alphaNorm + 255.0 * (1.0 - alphaNorm)
            val bb = b * alphaNorm + 255.0 * (1.0 - alphaNorm)
            val lum = 0.299 * br + 0.587 * bg + 0.114 * bb
            if (lum < clampedThreshold) {
              packed = packed or (0x80 ushr bit)
            }
          }
        }
        out[offset++] = packed.toByte()
      }
    }
    return out
  }

  private fun calculateInSampleSize(srcWidth: Int, srcHeight: Int, targetMaxWidth: Int): Int {
    var sample = 1
    while ((srcWidth / (sample * 2)) >= targetMaxWidth || (srcHeight / (sample * 2)) >= targetMaxWidth * 2) {
      sample *= 2
    }
    return max(1, sample)
  }

  private fun scaleDownToMaxWidth(bitmap: Bitmap, maxWidth: Int): Bitmap {
    if (bitmap.width <= maxWidth) return bitmap
    val ratio = maxWidth.toFloat() / bitmap.width.toFloat()
    val targetH = max(1, (bitmap.height * ratio).roundToInt())
    return Bitmap.createScaledBitmap(bitmap, maxWidth, targetH, true)
  }

  private fun readBounded(input: java.io.InputStream, maxBytes: Long): ByteArray {
    val buffer = ByteArrayOutputStream()
    val chunk = ByteArray(8192)
    var total = 0L
    while (true) {
      val read = input.read(chunk)
      if (read <= 0) break
      total += read
      if (total > maxBytes) {
        throw SizeLimitExceededException()
      }
      buffer.write(chunk, 0, read)
    }
    return buffer.toByteArray()
  }

  private fun moveAtomicOrRename(src: File, dst: File) {
    runCatching {
      Files.move(
        src.toPath(),
        dst.toPath(),
        StandardCopyOption.REPLACE_EXISTING,
        StandardCopyOption.ATOMIC_MOVE,
      )
    }.onFailure {
      if (dst.exists()) dst.delete()
      if (!src.renameTo(dst)) {
        src.copyTo(dst, overwrite = true)
        src.delete()
      }
    }
  }

  private class SizeLimitExceededException : RuntimeException()
}
