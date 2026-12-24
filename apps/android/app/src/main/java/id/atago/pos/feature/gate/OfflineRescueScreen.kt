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
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.SyncStatusBanner
import id.atago.pos.ui.theme.AtaGoTabularStyle

/**
 * `RecoveryDrainOnly` screen (`ADR-0180`): sends remaining offline outbox transactions
 * honestly without allowing new sales.
 */
@Composable
fun OfflineRescueScreen(
  state: SessionGateState,
  onTriggerDrainSync: () -> Unit,
) {
  val drain = state.outboxDrain
  Column(
    modifier =
      Modifier.fillMaxSize()
        .safeDrawingPadding()
        .padding(horizontal = 20.dp, vertical = 24.dp),
    verticalArrangement = Arrangement.spacedBy(16.dp),
  ) {
    Text(
      text = "Penyelamatan Data Transaksi",
      style = MaterialTheme.typography.headlineMedium,
      color = MaterialTheme.colorScheme.onBackground,
    )
    Text(
      text = "Perangkat ini sedang dalam mode kirim antrean saja. Penjualan baru dinonaktifkan sampai seluruh transaksi terkirim.",
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    state.infoMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.INFO) }
    state.errorMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.ERROR) }

    Surface(
      modifier = Modifier.fillMaxWidth(),
      shape = RoundedCornerShape(14.dp),
      color = MaterialTheme.colorScheme.surface,
      border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
    ) {
      Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        StatusRow("Belum terkirim", drain.pendingCount.toString())
        StatusRow("Sedang dikirim", drain.sentCount.toString())
        StatusRow("Perlu tinjauan manual", drain.unrecoverableNeedsRecoveryCount.toString())
      }
    }

    Spacer(modifier = Modifier.weight(1f))
    Button(
      onClick = onTriggerDrainSync,
      enabled = !state.isBusy,
      modifier = Modifier.fillMaxWidth().height(50.dp),
      shape = RoundedCornerShape(12.dp),
    ) {
      Text(
        if (drain.isOutboxDrained) "Periksa Ulang Status Antrean" else "Kirim Antrean Sekarang",
        style = MaterialTheme.typography.labelLarge,
      )
    }
  }
}

@Composable
private fun StatusRow(label: String, value: String) {
  Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
    Text(text = label, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    Text(text = value, style = AtaGoTabularStyle, color = MaterialTheme.colorScheme.onSurface)
  }
}
