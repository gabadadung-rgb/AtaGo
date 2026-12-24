package id.atago.pos.feature.onboarding

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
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
fun CreateOwnerPinScreen(
  state: SessionGateState,
  onBack: () -> Unit,
  onCommitOwnerPin: (pinBytes: ByteArray, isHighValueTier: Boolean) -> Unit,
) {
  FlagSecureEffect(enabled = true)

  val firstPin = remember { ByteArray(PIN_LENGTH) }
  val confirmPin = remember { ByteArray(PIN_LENGTH) }
  var firstLen by remember { mutableIntStateOf(0) }
  var confirmLen by remember { mutableIntStateOf(0) }
  var isConfirmStep by remember { mutableStateOf(false) }
  var mismatchError by remember { mutableStateOf<String?>(null) }
  var isHighValue by remember { mutableStateOf(false) }

  DisposableEffect(Unit) {
    onDispose {
      firstPin.fill(0)
      confirmPin.fill(0)
    }
  }

  Column(
    modifier =
      Modifier.fillMaxSize()
        .safeDrawingPadding()
        .padding(horizontal = 20.dp, vertical = 16.dp),
    verticalArrangement = Arrangement.spacedBy(16.dp),
  ) {
    IconButton(onClick = onBack) {
      Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Kembali")
    }
    Text(
      text = if (isConfirmStep) "Ulangi PIN Pemilik" else "Buat PIN Pemilik",
      style = MaterialTheme.typography.headlineMedium,
    )
    Text(
      text =
        if (isConfirmStep) "Masukkan kembali 6 angka PIN yang sama untuk memastikan tidak salah ketik."
        else "PIN 6 angka ini menjaga ruang pemilik dan laporan toko.",
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    mismatchError?.let { SyncStatusBanner(message = it, tone = BannerTone.ERROR) }
    state.errorMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.ERROR) }
    if (state.isBusy) {
      Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxWidth(),
      ) {
        CircularProgressIndicator(modifier = Modifier.height(22.dp))
        Text(
          text = state.infoMessage ?: "Memproses pendaftaran dan menyiapkan brankas...",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      }
    }

    Spacer(modifier = Modifier.height(12.dp))
    PinDotsIndicator(
      enteredLength = if (isConfirmStep) confirmLen else firstLen,
      totalLength = PIN_LENGTH,
      isError = mismatchError != null,
      modifier = Modifier.fillMaxWidth(),
    )

    if (!isConfirmStep) {
      Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth(),
      ) {
        Checkbox(checked = isHighValue, onCheckedChange = { isHighValue = it })
        Text(
          text = "Keamanan ekstra (kunci bersih setelah 5× salah PIN)",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      }
    }

    Spacer(modifier = Modifier.weight(1f))
    CustomNumericKeypad(
      enabled = !state.isBusy,
      onDigit = { digit ->
        mismatchError = null
        if (!isConfirmStep) {
          if (firstLen < PIN_LENGTH) {
            firstPin[firstLen] = digit.code.toByte()
            firstLen += 1
          }
          if (firstLen == PIN_LENGTH) {
            isConfirmStep = true
          }
        } else {
          if (confirmLen < PIN_LENGTH) {
            confirmPin[confirmLen] = digit.code.toByte()
            confirmLen += 1
          }
          if (confirmLen == PIN_LENGTH) {
            if (firstPin.contentEquals(confirmPin)) {
              val copy = confirmPin.copyOf()
              firstPin.fill(0)
              confirmPin.fill(0)
              firstLen = 0
              confirmLen = 0
              onCommitOwnerPin(copy, isHighValue)
            } else {
              confirmPin.fill(0)
              confirmLen = 0
              mismatchError = "PIN kedua tidak sama. Silakan ulangi."
            }
          }
        }
      },
      onBackspace = {
        mismatchError = null
        if (!isConfirmStep && firstLen > 0) {
          firstLen -= 1
          firstPin[firstLen] = 0
        } else if (isConfirmStep && confirmLen > 0) {
          confirmLen -= 1
          confirmPin[confirmLen] = 0
        } else if (isConfirmStep && confirmLen == 0) {
          isConfirmStep = false
        }
      },
    )
  }
}
