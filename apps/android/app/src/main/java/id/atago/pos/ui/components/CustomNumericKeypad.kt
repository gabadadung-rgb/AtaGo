package id.atago.pos.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Backspace
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Custom tactile numeric keypad for PIN and cash amount input (avoids OS keyboard / TextField).
 */
@Composable
fun CustomNumericKeypad(
  onDigit: (Char) -> Unit,
  onBackspace: () -> Unit,
  onConfirm: (() -> Unit)? = null,
  confirmEnabled: Boolean = true,
  enabled: Boolean = true,
  modifier: Modifier = Modifier,
) {
  val haptics = LocalHapticFeedback.current
  val rows =
    listOf(
      listOf('1', '2', '3'),
      listOf('4', '5', '6'),
      listOf('7', '8', '9'),
    )

  Column(
    modifier = modifier.fillMaxWidth(),
    verticalArrangement = Arrangement.spacedBy(10.dp),
  ) {
    rows.forEach { row ->
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        row.forEach { digit ->
          KeypadButton(
            label = digit.toString(),
            enabled = enabled,
            modifier = Modifier.weight(1f),
            onClick = {
              haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
              onDigit(digit)
            },
          )
        }
      }
    }
    Row(
      modifier = Modifier.fillMaxWidth(),
      horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      KeypadActionButton(
        enabled = enabled,
        modifier = Modifier.weight(1f),
        onClick = {
          haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
          onBackspace()
        },
        content = {
          Icon(
            imageVector = Icons.AutoMirrored.Outlined.Backspace,
            contentDescription = "Hapus angka",
            tint = MaterialTheme.colorScheme.onSurface,
          )
        },
      )
      KeypadButton(
        label = "0",
        enabled = enabled,
        modifier = Modifier.weight(1f),
        onClick = {
          haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
          onDigit('0')
        },
      )
      if (onConfirm != null) {
        KeypadActionButton(
          enabled = enabled && confirmEnabled,
          containerColor = MaterialTheme.colorScheme.primary,
          contentColor = MaterialTheme.colorScheme.onPrimary,
          modifier = Modifier.weight(1f),
          onClick = {
            haptics.performHapticFeedback(HapticFeedbackType.LongPress)
            onConfirm()
          },
          content = {
            Icon(
              imageVector = Icons.Outlined.Check,
              contentDescription = "Konfirmasi",
              tint = MaterialTheme.colorScheme.onPrimary,
            )
          },
        )
      } else {
        Surface(modifier = Modifier.weight(1f).height(58.dp), color = MaterialTheme.colorScheme.background) {}
      }
    }
  }
}

@Composable
private fun KeypadButton(
  label: String,
  enabled: Boolean,
  modifier: Modifier = Modifier,
  onClick: () -> Unit,
) {
  Surface(
    onClick = onClick,
    enabled = enabled,
    modifier = modifier.height(58.dp),
    shape = RoundedCornerShape(12.dp),
    color = MaterialTheme.colorScheme.surface,
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
  ) {
    Row(
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.Center,
    ) {
      Text(
        text = label,
        fontSize = 22.sp,
        fontWeight = FontWeight.Bold,
        color =
          if (enabled) MaterialTheme.colorScheme.onSurface
          else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f),
      )
    }
  }
}

@Composable
private fun KeypadActionButton(
  enabled: Boolean,
  containerColor: androidx.compose.ui.graphics.Color = MaterialTheme.colorScheme.surfaceVariant,
  contentColor: androidx.compose.ui.graphics.Color = MaterialTheme.colorScheme.onSurface,
  modifier: Modifier = Modifier,
  onClick: () -> Unit,
  content: @Composable () -> Unit,
) {
  Surface(
    onClick = onClick,
    enabled = enabled,
    modifier = modifier.height(58.dp),
    shape = RoundedCornerShape(12.dp),
    color = if (enabled) containerColor else containerColor.copy(alpha = 0.4f),
    contentColor = contentColor,
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.5f)),
  ) {
    Row(
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.Center,
    ) {
      content()
    }
  }
}
