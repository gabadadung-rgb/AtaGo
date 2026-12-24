package id.atago.pos.feature.onboarding

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.CustomNumericKeypad
import id.atago.pos.ui.components.FlagSecureEffect
import id.atago.pos.ui.components.PinDotsIndicator
import id.atago.pos.ui.components.SyncStatusBanner

private const val PIN_LENGTH = 6

@Composable
fun WaitingApprovalScreen(
  state: SessionGateState,
  onCheckApprovalWithPin: (cashierPinBytes: ByteArray) -> Unit,
) {
  FlagSecureEffect(enabled = true)
  val pinBuffer = remember { ByteArray(PIN_LENGTH) }
  var pinLen by remember { mutableIntStateOf(0) }

  DisposableEffect(Unit) {
    onDispose { pinBuffer.fill(0) }
  }

  Column(
    modifier =
      Modifier.fillMaxSize()
        .safeDrawingPadding()
        .padding(horizontal = 20.dp, vertical = 20.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    Text(
      text = "Menunggu Persetujuan Pemilik",
      style = MaterialTheme.typography.headlineMedium,
    )
    Text(
      text = "Minta pemilik toko membuka menu HP Kasir & Akses untuk menyetujui HP ini. Siapkan PIN 6 angka untuk kasir ini lalu tekan Cek Status.",
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    state.infoMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.INFO) }
    state.errorMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.ERROR) }

    Spacer(modifier = Modifier.height(6.dp))
    PinDotsIndicator(
      enteredLength = pinLen,
      totalLength = PIN_LENGTH,
      modifier = Modifier.fillMaxWidth(),
    )
    Button(
      onClick = {
        val copy = pinBuffer.copyOf()
        pinBuffer.fill(0)
        pinLen = 0
        onCheckApprovalWithPin(copy)
      },
      enabled = !state.isBusy && pinLen == PIN_LENGTH,
      modifier = Modifier.fillMaxWidth().height(50.dp),
    ) {
      Text("Cek Status Persetujuan", style = MaterialTheme.typography.labelLarge)
    }

    Spacer(modifier = Modifier.weight(1f))
    CustomNumericKeypad(
      enabled = !state.isBusy,
      onDigit = { digit ->
        if (pinLen < PIN_LENGTH) {
          pinBuffer[pinLen] = digit.code.toByte()
          pinLen += 1
        }
      },
      onBackspace = {
        if (pinLen > 0) {
          pinLen -= 1
          pinBuffer[pinLen] = 0
        }
      },
    )
  }
}

