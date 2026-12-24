package id.atago.pos.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog

private const val TABLET_WIDTH_DP = 840

/**
 * Adaptive modal container: BottomSheet on phones (`< 840dp`), centered Dialog on tablets (`>= 840dp`).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AdaptiveModalContainer(
  onDismissRequest: () -> Unit,
  content: @Composable ColumnScope.() -> Unit,
) {
  val isTablet = LocalConfiguration.current.screenWidthDp >= TABLET_WIDTH_DP
  if (isTablet) {
    Dialog(onDismissRequest = onDismissRequest) {
      Surface(
        modifier = Modifier.widthIn(min = 380.dp, max = 520.dp),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface,
      ) {
        Column(
          modifier = Modifier.fillMaxWidth().padding(24.dp),
          content = content,
        )
      }
    }
  } else {
    ModalBottomSheet(
      onDismissRequest = onDismissRequest,
      containerColor = MaterialTheme.colorScheme.surface,
      shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
    ) {
      Column(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp),
        content = content,
      )
    }
  }
}
