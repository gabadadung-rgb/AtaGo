package id.atago.pos.ui.components

import android.graphics.Bitmap
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ColorMatrix
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import id.atago.pos.runtime.StoreLogoProcessor

/**
 * 32-column thermal receipt paper preview displaying optional local store logo (grayscale),
 * optional multi-line store address, and pre-rendered Rust ESC/POS lines verbatim.
 */
@Composable
fun ThermalPaperPreview(
  lines: List<String>,
  modifier: Modifier = Modifier,
  storeLogoBitmap: Bitmap? = null,
  storeLogoPath: String? = null,
  storeAddress: String = "",
) {
  val resolvedLogo =
    remember(storeLogoBitmap, storeLogoPath) {
      storeLogoBitmap ?: StoreLogoProcessor.decodeLocalLogo(storeLogoPath)
    }
  val grayscaleFilter =
    remember {
      ColorFilter.colorMatrix(ColorMatrix().apply { setToSaturation(0f) })
    }

  Surface(
    modifier = modifier.fillMaxWidth(),
    shape = RoundedCornerShape(10.dp),
    color = MaterialTheme.colorScheme.surface,
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
  ) {
    Column(modifier = Modifier.fillMaxWidth().padding(16.dp)) {
      if (resolvedLogo != null) {
        Image(
          bitmap = resolvedLogo.asImageBitmap(),
          contentDescription = "Logo Toko",
          contentScale = ContentScale.Fit,
          colorFilter = grayscaleFilter,
          modifier =
            Modifier.align(Alignment.CenterHorizontally)
              .widthIn(max = 160.dp)
              .heightIn(max = 64.dp),
        )
        Spacer(modifier = Modifier.height(8.dp))
      }
      if (storeAddress.isNotBlank()) {
        Text(
          text = storeAddress.trim(),
          fontFamily = FontFamily.Monospace,
          fontSize = 11.sp,
          lineHeight = 15.sp,
          textAlign = TextAlign.Center,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
          modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
        )
      }
      lines.forEach { line ->
        Text(
          text = line,
          fontFamily = FontFamily.Monospace,
          fontSize = 12.sp,
          lineHeight = 16.sp,
          color = MaterialTheme.colorScheme.onSurface,
        )
      }
    }
  }
}
