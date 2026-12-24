package id.atago.pos.feature.gate

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.CustomNumericKeypad
import id.atago.pos.ui.components.RupiahTabularText
import id.atago.pos.ui.components.SyncStatusBanner

private const val MAX_CASH_DIGITS = 12

/**
 * Live-wired to `FfiLiveEngineHandle::open_shift(opening_cash_minor, location_id_hex)`.
 * Records a real signed `shift_open` event into SQLCipher (`CASH_DRAWER` / `CASH_VAULT`).
 */
@Composable
fun OpenShiftScreen(
  state: SessionGateState,
  onOpenShift: (openingCashMinor: Long) -> Unit,
  onLockBack: () -> Unit,
) {
  var cashDigits by remember { mutableStateOf("") }
  val amountMinor = cashDigits.toLongOrNull() ?: 0L

  Column(
    modifier =
      Modifier.fillMaxSize()
        .safeDrawingPadding()
        .padding(horizontal = 20.dp, vertical = 20.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    Text(
      text = "Buka Shift Kasir",
      style = MaterialTheme.typography.headlineMedium,
    )
    Text(
      text = "Catat jumlah uang modal awal di laci kasir sebelum mulai berjualan.",
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    state.errorMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.ERROR) }

    Surface(
      modifier = Modifier.fillMaxWidth(),
      shape = RoundedCornerShape(14.dp),
      color = MaterialTheme.colorScheme.surface,
      border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
    ) {
      Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
          text = "Modal Awal Laci",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        RupiahTabularText(
          amountMinor = amountMinor,
          style = MaterialTheme.typography.headlineLarge,
          color = MaterialTheme.colorScheme.primary,
          textAlign = TextAlign.Start,
          modifier = Modifier.fillMaxWidth(),
        )
      }
    }

    Spacer(modifier = Modifier.weight(1f))
    CustomNumericKeypad(
      enabled = !state.isBusy,
      confirmEnabled = amountMinor > 0L,
      onDigit = { digit ->
        if (cashDigits.length < MAX_CASH_DIGITS) {
          cashDigits = (cashDigits + digit).trimStart('0')
        }
      },
      onBackspace = {
        if (cashDigits.isNotEmpty()) {
          cashDigits = cashDigits.dropLast(1)
        }
      },
      onConfirm = { if (amountMinor > 0L) onOpenShift(amountMinor) },
    )
    Button(
      onClick = { onOpenShift(amountMinor) },
      enabled = !state.isBusy && amountMinor > 0L,
      modifier = Modifier.fillMaxWidth().height(50.dp),
      shape = RoundedCornerShape(12.dp),
    ) {
      Text("Mulai Shift & Buka Kasir", style = MaterialTheme.typography.labelLarge)
    }
    TextButton(onClick = onLockBack, modifier = Modifier.fillMaxWidth()) {
      Text("Kunci Kembali")
    }
  }
}
