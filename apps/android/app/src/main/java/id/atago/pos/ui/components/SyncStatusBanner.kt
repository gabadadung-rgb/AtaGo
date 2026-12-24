package id.atago.pos.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CloudOff
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

enum class BannerTone {
  INFO,
  WARNING,
  ERROR,
}

/**
 * Calm, neutral-Indonesian banner for sync, error, or recovery state feedback.
 */
@Composable
fun SyncStatusBanner(
  message: String,
  tone: BannerTone = BannerTone.INFO,
  actionLabel: String? = null,
  onAction: (() -> Unit)? = null,
  modifier: Modifier = Modifier,
) {
  val container =
    when (tone) {
      BannerTone.INFO -> MaterialTheme.colorScheme.primaryContainer
      BannerTone.WARNING -> MaterialTheme.colorScheme.secondaryContainer
      BannerTone.ERROR -> MaterialTheme.colorScheme.errorContainer
    }
  val content =
    when (tone) {
      BannerTone.INFO -> MaterialTheme.colorScheme.onPrimaryContainer
      BannerTone.WARNING -> MaterialTheme.colorScheme.onSecondaryContainer
      BannerTone.ERROR -> MaterialTheme.colorScheme.onErrorContainer
    }
  val icon =
    when (tone) {
      BannerTone.INFO -> Icons.Outlined.Info
      BannerTone.WARNING -> Icons.Outlined.CloudOff
      BannerTone.ERROR -> Icons.Outlined.WarningAmber
    }

  Surface(
    modifier = modifier.fillMaxWidth(),
    shape = RoundedCornerShape(12.dp),
    color = container,
    border = BorderStroke(1.dp, content.copy(alpha = 0.2f)),
  ) {
    Row(
      modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      Icon(imageVector = icon, contentDescription = null, tint = content)
      Column(modifier = Modifier.weight(1f)) {
        Text(text = message, style = MaterialTheme.typography.bodySmall, color = content)
      }
      if (actionLabel != null && onAction != null) {
        TextButton(onClick = onAction) {
          Text(text = actionLabel, color = content, style = MaterialTheme.typography.labelSmall)
        }
      }
    }
  }
}
