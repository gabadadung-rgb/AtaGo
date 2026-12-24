package id.atago.pos

import androidx.compose.material3.ColorScheme
import androidx.compose.ui.graphics.Color
import id.atago.pos.ui.theme.AtaGoDarkColorScheme
import id.atago.pos.ui.theme.AtaGoLightColorScheme
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Verifies WCAG 2.1 AA contrast ratios (>= 4.5:1) for key foreground/background
 * pairs across both Light and Dark AtaGO color schemes.
 */
class ThemeContrastTest {

  private fun linearize(channel: Float): Double {
    val c = channel.toDouble()
    return if (c <= 0.04045) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
  }

  private fun relativeLuminance(color: Color): Double {
    return 0.2126 * linearize(color.red) +
      0.7152 * linearize(color.green) +
      0.0722 * linearize(color.blue)
  }

  private fun contrastRatio(foreground: Color, background: Color): Double {
    val l1 = relativeLuminance(foreground)
    val l2 = relativeLuminance(background)
    val lighter = max(l1, l2)
    val darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)
  }

  private fun assertSchemeWcagAA(name: String, scheme: ColorScheme) {
    val pairs =
      listOf(
        "onBackground/background" to (scheme.onBackground to scheme.background),
        "onSurface/surface" to (scheme.onSurface to scheme.surface),
        "onSurfaceVariant/surface" to (scheme.onSurfaceVariant to scheme.surface),
        "onPrimary/primary" to (scheme.onPrimary to scheme.primary),
        "onErrorContainer/errorContainer" to (scheme.onErrorContainer to scheme.errorContainer),
        "error/background" to (scheme.error to scheme.background),
      )
    for ((pairName, colors) in pairs) {
      val ratio = contrastRatio(colors.first, colors.second)
      assertTrue(
        "$name $pairName contrast ratio %.2f is below WCAG AA 4.5:1".format(ratio),
        ratio >= 4.5,
      )
    }
  }

  @Test
  fun lightColorSchemeMeetsWcagAA() {
    assertSchemeWcagAA("Light", AtaGoLightColorScheme)
  }

  @Test
  fun darkColorSchemeMeetsWcagAA() {
    assertSchemeWcagAA("Dark", AtaGoDarkColorScheme)
  }
}
