package id.atago.pos.feature.gate

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.Button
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.ui.components.AtaGoOutlinedTextField
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.CustomNumericKeypad
import id.atago.pos.ui.components.FlagSecureEffect
import id.atago.pos.ui.components.PinDotsIndicator
import id.atago.pos.ui.components.SyncStatusBanner
import id.atago.pos.ui.theme.AtaGoMonoStyle

private const val PIN_LENGTH = 6

/**
 * Same-device vault recovery (`ADR-0180`, `recover_vault_with_code`) using the local
 * `vault_recovery.bin` file and 56-character Crockford Base32 recovery code.
 */
@Composable
fun RecoverVaultAccessScreen(
  state: SessionGateState,
  onBack: () -> Unit,
  onRecover: (recoveryCode: String, newPinBytes: ByteArray) -> Unit,
) {
  FlagSecureEffect(enabled = true)
  var recoveryCode by remember { mutableStateOf("") }
  val newPin = remember { ByteArray(PIN_LENGTH) }
  var pinLen by remember { mutableIntStateOf(0) }

  DisposableEffect(Unit) {
    onDispose { newPin.fill(0) }
  }

  Column(
    modifier =
      Modifier.fillMaxSize()
        .safeDrawingPadding()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = 20.dp, vertical = 16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    IconButton(onClick = onBack) {
      Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Kembali")
    }
    Text(
      text = "Pulihkan Akses Brankas",
      style = MaterialTheme.typography.headlineMedium,
    )
    Text(
      text = "Masukkan kode pemulihan 56 karakter untuk HP ini dan tentukan PIN pemilik baru.",
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    state.errorMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.ERROR) }
    state.infoMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.INFO) }

    AtaGoOutlinedTextField(
      value = recoveryCode,
      onValueChange = { recoveryCode = it.uppercase() },
      label = { Text("Kode Pemulihan Brankas") },
      textStyle = AtaGoMonoStyle,
      maxLines = 3,
      modifier = Modifier.fillMaxWidth(),
      shape = RoundedCornerShape(12.dp),
    )

    Text(
      text = "PIN Pemilik Baru (6 angka)",
      style = MaterialTheme.typography.titleMedium,
    )
    PinDotsIndicator(
      enteredLength = pinLen,
      totalLength = PIN_LENGTH,
      modifier = Modifier.fillMaxWidth(),
    )

    Button(
      onClick = {
        val copy = newPin.copyOf()
        newPin.fill(0)
        pinLen = 0
        onRecover(recoveryCode, copy)
      },
      enabled = !state.isBusy && recoveryCode.isNotBlank() && pinLen == PIN_LENGTH,
      modifier = Modifier.fillMaxWidth().height(50.dp),
      shape = RoundedCornerShape(12.dp),
    ) {
      Text("Pulihkan & Simpan PIN Baru", style = MaterialTheme.typography.labelLarge)
    }

    Spacer(modifier = Modifier.height(6.dp))
    CustomNumericKeypad(
      enabled = !state.isBusy,
      onDigit = { digit ->
        if (pinLen < PIN_LENGTH) {
          newPin[pinLen] = digit.code.toByte()
          pinLen += 1
        }
      },
      onBackspace = {
        if (pinLen > 0) {
          pinLen -= 1
          newPin[pinLen] = 0
        }
      },
    )
  }
}
