package id.atago.pos.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp

/**
 * Fixed-length dot indicator for custom numeric PIN entry (never holds PIN characters as String).
 */
@Composable
fun PinDotsIndicator(
  enteredLength: Int,
  totalLength: Int = 6,
  isError: Boolean = false,
  modifier: Modifier = Modifier,
) {
  val activeColor =
    if (isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
  val borderColor =
    if (isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.outline

  Row(
    modifier = modifier,
    horizontalArrangement = Arrangement.spacedBy(14.dp, Alignment.CenterHorizontally),
    verticalAlignment = Alignment.CenterVertically,
  ) {
    repeat(totalLength) { index ->
      val filled = index < enteredLength
      Box(
        modifier =
          Modifier.size(16.dp)
            .clip(CircleShape)
            .background(if (filled) activeColor else MaterialTheme.colorScheme.surface)
            .border(width = 1.5.dp, color = if (filled) activeColor else borderColor, shape = CircleShape)
      )
    }
  }
}
