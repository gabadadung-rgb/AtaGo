package id.atago.pos.ui.components

import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.TextUnit

/**
 * Formats an exact integer Rupiah minor amount without floating-point arithmetic.
 */
fun formatRupiahInteger(amountMinor: Long): String {
  val negative = amountMinor < 0L
  val absText =
    if (amountMinor == Long.MIN_VALUE) "9223372036854775808"
    else kotlin.math.abs(amountMinor).toString()
  val grouped = buildString {
    val len = absText.length
    for (i in 0 until len) {
      if (i > 0 && (len - i) % 3 == 0) append('.')
      append(absText[i])
    }
  }
  return if (negative) "-Rp $grouped" else "Rp $grouped"
}

/**
 * Renders preformatted or integer Rupiah amounts using tabular numerals (`tnum`).
 */
@Composable
fun RupiahTabularText(
  amountMinor: Long,
  modifier: Modifier = Modifier,
  preformatted: String? = null,
  color: Color = Color.Unspecified,
  fontSize: TextUnit = TextUnit.Unspecified,
  fontWeight: FontWeight? = null,
  textAlign: TextAlign? = null,
  style: TextStyle = LocalTextStyle.current,
) {
  Text(
    text = preformatted ?: formatRupiahInteger(amountMinor),
    modifier = modifier,
    color = color,
    fontSize = fontSize,
    fontWeight = fontWeight,
    textAlign = textAlign,
    style = style.copy(fontFeatureSettings = "tnum"),
  )
}
