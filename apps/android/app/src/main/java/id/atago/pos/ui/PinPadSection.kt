package id.atago.pos.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Backspace
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import id.atago.pos.R

/**
 * Zero-Secret PIN keypad (`ADR-0138`):
 * Digits are stored ONLY in a mutable [ByteArray] buffer — never converted to Kotlin [String] —
 * and zeroized via `fill(0)` immediately after submission, clear, or disposal.
 */
@Composable
fun SecurePinKeypad(
  submitLabel: String,
  enabled: Boolean,
  isBusy: Boolean,
  submitButtonTag: String,
  keyTagPrefix: String,
  minDigits: Int = 6,
  maxDigits: Int = 12,
  onSubmitPin: (ByteArray) -> Unit,
  modifier: Modifier = Modifier,
) {
  val pinBuffer = remember { ByteArray(maxDigits) }
  var pinLength by remember { mutableIntStateOf(0) }

  DisposableEffect(Unit) {
    onDispose {
      pinBuffer.fill(0)
      pinLength = 0
    }
  }

  fun appendDigit(digitChar: Char) {
    if (!enabled || isBusy || pinLength >= maxDigits) return
    pinBuffer[pinLength] = digitChar.code.toByte()
    pinLength += 1
  }

  fun backspace() {
    if (!enabled || isBusy || pinLength <= 0) return
    pinLength -= 1
    pinBuffer[pinLength] = 0
  }

  fun clearAll() {
    pinBuffer.fill(0)
    pinLength = 0
  }

  fun submit() {
    if (!enabled || isBusy || pinLength < minDigits) return
    val copy = pinBuffer.copyOfRange(0, pinLength)
    clearAll()
    onSubmitPin(copy)
  }

  Column(
    modifier = modifier.fillMaxWidth(),
    horizontalAlignment = Alignment.CenterHorizontally,
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    Row(
      horizontalArrangement = Arrangement.spacedBy(10.dp),
      verticalAlignment = Alignment.CenterVertically,
      modifier = Modifier.testTag("${keyTagPrefix}_dots"),
    ) {
      val indicatorCount = maxOf(minDigits, pinLength)
      for (idx in 0 until indicatorCount) {
        val filled = idx < pinLength
        Box(
          modifier =
            Modifier.size(14.dp)
              .clip(CircleShape)
              .background(
                if (filled) MaterialTheme.colorScheme.primary
                else MaterialTheme.colorScheme.surfaceVariant
              )
              .border(
                width = 1.dp,
                color =
                  if (filled) MaterialTheme.colorScheme.primary
                  else MaterialTheme.colorScheme.outline,
                shape = CircleShape,
              )
        )
      }
    }

    Text(
      text = stringResource(R.string.pin_min_length_hint),
      style = MaterialTheme.typography.labelSmall,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    val rows =
      listOf(
        listOf('1', '2', '3'),
        listOf('4', '5', '6'),
        listOf('7', '8', '9'),
      )

    rows.forEach { rowDigits ->
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        rowDigits.forEach { digit ->
          FilledTonalButton(
            onClick = { appendDigit(digit) },
            enabled = enabled && !isBusy,
            modifier =
              Modifier.weight(1f)
                .height(54.dp)
                .minimumInteractiveComponentSize()
                .testTag("${keyTagPrefix}_digit_$digit"),
          ) {
            Text(text = digit.toString(), style = MaterialTheme.typography.titleMedium)
          }
        }
      }
    }

    Row(
      modifier = Modifier.fillMaxWidth(),
      horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      OutlinedButton(
        onClick = { clearAll() },
        enabled = enabled && !isBusy && pinLength > 0,
        modifier =
          Modifier.weight(1f)
            .height(54.dp)
            .minimumInteractiveComponentSize()
            .testTag("${keyTagPrefix}_clear"),
      ) {
        Text(text = stringResource(R.string.pin_clear_button))
      }

      FilledTonalButton(
        onClick = { appendDigit('0') },
        enabled = enabled && !isBusy,
        modifier =
          Modifier.weight(1f)
            .height(54.dp)
            .minimumInteractiveComponentSize()
            .testTag("${keyTagPrefix}_digit_0"),
      ) {
        Text(text = "0", style = MaterialTheme.typography.titleMedium)
      }

      OutlinedButton(
        onClick = { backspace() },
        enabled = enabled && !isBusy && pinLength > 0,
        modifier =
          Modifier.weight(1f)
            .height(54.dp)
            .minimumInteractiveComponentSize()
            .testTag("${keyTagPrefix}_backspace"),
      ) {
        Icon(
          imageVector = Icons.AutoMirrored.Filled.Backspace,
          contentDescription = stringResource(R.string.pin_backspace_desc),
        )
      }
    }

    Spacer(modifier = Modifier.height(2.dp))

    Button(
      onClick = { submit() },
      enabled = enabled && !isBusy && pinLength >= minDigits,
      colors =
        ButtonDefaults.buttonColors(
          containerColor = MaterialTheme.colorScheme.primary,
          contentColor = MaterialTheme.colorScheme.onPrimary,
        ),
      modifier =
        Modifier.fillMaxWidth()
          .height(52.dp)
          .minimumInteractiveComponentSize()
          .testTag(submitButtonTag),
    ) {
      Text(text = submitLabel, style = MaterialTheme.typography.labelLarge)
    }
  }
}
