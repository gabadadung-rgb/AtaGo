package id.atago.pos.ui.components

import androidx.compose.foundation.Image
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import id.atago.pos.R

/**
 * Adaptive monochrome AtaGO brand logo mark tinted dynamically for Light & Dark themes
 * without any white box background.
 */
@Composable
fun AtaGoBrandLogo(
  modifier: Modifier = Modifier,
  tint: Color = MaterialTheme.colorScheme.onBackground,
  contentDescription: String? = "Logo AtaGO",
) {
  Image(
    painter = painterResource(id = R.drawable.ic_atago_logo_mark),
    contentDescription = contentDescription,
    contentScale = ContentScale.Fit,
    colorFilter = ColorFilter.tint(tint),
    modifier = modifier,
  )
}
