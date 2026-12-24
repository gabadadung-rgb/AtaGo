package id.atago.pos.feature.gate

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import id.atago.pos.runtime.EnrollmentDiskState
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.ui.components.AtaGoBrandLogo
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.CustomNumericKeypad
import id.atago.pos.ui.components.FlagSecureEffect
import id.atago.pos.ui.components.PinDotsIndicator
import id.atago.pos.ui.components.SyncStatusBanner

private const val PIN_LENGTH = 6

@Composable
fun UnlockPinScreen(
  state: SessionGateState,
  onSubmitPin: (actorIdHex: String, pinBytes: ByteArray) -> Unit,
  onRecoverAccess: () -> Unit,
  onReloadActors: () -> Unit = {},
) {
  FlagSecureEffect(enabled = true)
  LaunchedEffect(Unit) {
    if (state.enrollmentState == EnrollmentDiskState.ENROLLED &&
      state.actorSlots.isEmpty() &&
      !state.isBusy &&
      state.errorMessage == null
    ) {
      onReloadActors()
    }
  }
  val activeSlots = state.actorSlots.filter { it.isActive }
  var selectedActorHex by remember(activeSlots) {
    mutableStateOf(activeSlots.firstOrNull()?.actorIdHex.orEmpty())
  }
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
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    AtaGoBrandLogo(
      modifier = Modifier.height(36.dp),
    )
    Text(
      text = state.storeName.ifBlank { "AtaGO Kasir" },
      style = MaterialTheme.typography.headlineMedium,
      color = MaterialTheme.colorScheme.primary,
    )
    Text(
      text = "Masukkan PIN 6 angka untuk membuka brankas kasir.",
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    state.infoMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.INFO) }
    state.errorMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.ERROR) }

    if (activeSlots.isNotEmpty()) {
      Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        activeSlots.forEach { slot ->
          FilterChip(
            selected = selectedActorHex == slot.actorIdHex,
            onClick = { selectedActorHex = slot.actorIdHex },
            label = { Text(slot.roleLabel) },
          )
        }
      }
    } else {
      Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
      ) {
        Column(
          modifier = Modifier.padding(12.dp),
          verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          Text(
            text = "Belum ada akun aktif terbaca dari perangkat ini.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
          TextButton(
            onClick = onReloadActors,
            enabled = !state.isBusy,
          ) {
            Text("Muat Ulang Akun")
          }
        }
      }
    }

    Spacer(modifier = Modifier.height(10.dp))
    PinDotsIndicator(
      enteredLength = pinLen,
      totalLength = PIN_LENGTH,
      isError = state.errorMessage != null,
      modifier = Modifier.fillMaxWidth(),
    )

    TextButton(onClick = onRecoverAccess, modifier = Modifier.fillMaxWidth()) {
      Text("Lupa PIN Pemilik? Pulihkan Akses Brankas")
    }

    Spacer(modifier = Modifier.weight(1f))
    CustomNumericKeypad(
      enabled = !state.isBusy && selectedActorHex.isNotBlank(),
      onDigit = { digit ->
        if (pinLen < PIN_LENGTH) {
          pinBuffer[pinLen] = digit.code.toByte()
          pinLen += 1
        }
        if (pinLen == PIN_LENGTH) {
          val copy = pinBuffer.copyOf()
          pinBuffer.fill(0)
          pinLen = 0
          onSubmitPin(selectedActorHex, copy)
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
