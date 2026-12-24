package id.atago.pos.feature.onboarding

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.SyncStatusBanner

/**
 * Honestly separated from `recover_vault_with_code` (`H4` same-device `vault_recovery.bin`).
 * `execute_phone_rescue` (`12B-5γ4`) requires an enrolled replacement phone receiving a
 * server-signed `StoreRosterSnapshot` and `rkyv` catalog snapshot (binding exposed in a later slice).
 */
@Composable
fun RestoreNewPhoneScreen(
  onBack: () -> Unit,
  onGoToScanQr: () -> Unit,
) {
  Column(
    modifier =
      Modifier.fillMaxSize()
        .safeDrawingPadding()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = 20.dp, vertical = 16.dp),
    verticalArrangement = Arrangement.spacedBy(16.dp),
  ) {
    IconButton(onClick = onBack) {
      Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Kembali")
    }
    Text(
      text = "Pindah ke HP Pengganti Baru",
      style = MaterialTheme.typography.headlineMedium,
    )
    Text(
      text = "Alur ini khusus untuk HP baru yang belum terhubung ke toko. Kode pemulihan brankas hanya dipakai di HP lama yang masih menyimpan berkas brankas.",
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    SyncStatusBanner(
      message =
        "Langkah otomatis pindah data katalog (Phone Rescue) sedang menunggu sambungan binding server/LAN. " +
          "Data keranjang lokal yang belum sempat tersinkron dari HP rusak tidak dapat dipulihkan dari server.",
      tone = BannerTone.WARNING,
    )

    Surface(
      modifier = Modifier.fillMaxWidth(),
      shape = RoundedCornerShape(14.dp),
      color = MaterialTheme.colorScheme.surface,
      border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
    ) {
      Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Langkah Aman Saat Ini", style = MaterialTheme.typography.titleMedium)
        Text(
          "1. Siapkan QR undangan dari HP pemilik atau perangkat toko aktif.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
          "2. Daftarkan HP pengganti lewat Pindai QR Toko.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
          "3. Setelah disetujui pemilik, HP akan menyinkronkan katalog dan siap melayani kasir.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      }
    }

    Spacer(modifier = Modifier.height(8.dp))
    Button(
      onClick = onGoToScanQr,
      modifier = Modifier.fillMaxWidth().height(50.dp),
      shape = RoundedCornerShape(12.dp),
    ) {
      Text("Pindai QR Toko Sekarang", style = MaterialTheme.typography.labelLarge)
    }
  }
}
