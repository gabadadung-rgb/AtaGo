package id.atago.pos.feature.onboarding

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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.FlagSecureEffect
import id.atago.pos.ui.components.SyncStatusBanner
import id.atago.pos.ui.theme.AtaGoMonoStyle

@Composable
fun RecoveryCodeScreen(
  state: SessionGateState,
  onConfirmedSaved: () -> Unit,
) {
  FlagSecureEffect(enabled = true)
  var confirmed by remember { mutableStateOf(false) }
  val code = state.pendingRecoveryCode56.orEmpty()

  Column(
    modifier =
      Modifier.fillMaxSize()
        .safeDrawingPadding()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = 20.dp, vertical = 24.dp),
    verticalArrangement = Arrangement.spacedBy(16.dp),
  ) {
    Text(
      text = "Simpan Kode Pemulihan",
      style = MaterialTheme.typography.headlineMedium,
      color = MaterialTheme.colorScheme.onBackground,
    )
    Text(
      text = "Catat kode ini di kertas dan simpan di tempat aman. Kode hanya ditampilkan satu kali untuk membuka brankas bila lupa PIN.",
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    SyncStatusBanner(
      message = "Tangkapan layar dikunci otomatis untuk menjaga kerahasiaan kode ini.",
      tone = BannerTone.WARNING,
    )

    Surface(
      modifier = Modifier.fillMaxWidth(),
      shape = RoundedCornerShape(14.dp),
      color = MaterialTheme.colorScheme.surface,
      border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
    ) {
      Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
          text = code.ifBlank { "Tidak ada kode pemulihan untuk profil keamanan ekstra." },
          style = AtaGoMonoStyle,
          color = MaterialTheme.colorScheme.onSurface,
        )
      }
    }

    Row(
      verticalAlignment = Alignment.CenterVertically,
      modifier = Modifier.fillMaxWidth(),
    ) {
      Checkbox(checked = confirmed, onCheckedChange = { confirmed = it })
      Text(
        text = "Saya sudah mencatat dan menyimpan kode ini dengan aman.",
        style = MaterialTheme.typography.bodySmall,
      )
    }

    Spacer(modifier = Modifier.height(8.dp))
    Button(
      onClick = onConfirmedSaved,
      enabled = confirmed,
      modifier = Modifier.fillMaxWidth().height(50.dp),
      shape = RoundedCornerShape(12.dp),
    ) {
      Text("Lanjut ke Layar Buka Kunci", style = MaterialTheme.typography.labelLarge)
    }
  }
}
