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
import androidx.compose.material.icons.outlined.PhonelinkSetup
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Storefront
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import id.atago.pos.runtime.NativeRuntimeBootstrap
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.ui.components.AtaGoBrandLogo
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.SyncStatusBanner

@Composable
fun WelcomeScreen(
  state: SessionGateState,
  onRegisterStore: () -> Unit,
  onScanQr: () -> Unit,
  onRestoreNewPhone: () -> Unit,
) {
  Column(
    modifier =
      Modifier.fillMaxSize()
        .safeDrawingPadding()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = 20.dp, vertical = 24.dp),
    verticalArrangement = Arrangement.spacedBy(16.dp),
  ) {
    Spacer(modifier = Modifier.height(8.dp))
    AtaGoBrandLogo(
      modifier =
        Modifier.height(72.dp).align(Alignment.CenterHorizontally),
    )
    Spacer(modifier = Modifier.height(4.dp))
    Text(
      text = "AtaGO Kasir",
      style = MaterialTheme.typography.headlineLarge,
      color = MaterialTheme.colorScheme.primary,
    )
    Text(
      text = "Kasir tetap jalan meski sinyal mati. Data toko tersimpan aman di HP ini.",
      style = MaterialTheme.typography.bodyLarge,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    if (!state.nativeLibraryLoaded) {
      SyncStatusBanner(
        message = NativeRuntimeBootstrap.NATIVE_NOT_PACKAGED_MESSAGE,
        tone = BannerTone.WARNING,
      )
    }
    state.errorMessage?.let { msg ->
      SyncStatusBanner(message = msg, tone = BannerTone.ERROR)
    }

    Spacer(modifier = Modifier.height(8.dp))

    Surface(
      shape = RoundedCornerShape(14.dp),
      color = MaterialTheme.colorScheme.surface,
      border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
      modifier = Modifier.fillMaxWidth(),
    ) {
      Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(
          text = "Pemilik Toko Baru",
          style = MaterialTheme.typography.titleMedium,
          color = MaterialTheme.colorScheme.onSurface,
        )
        Text(
          text = "Daftarkan toko baru Anda langsung dari HP utama, lalu buat PIN pemilik.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Button(
          onClick = onRegisterStore,
          modifier = Modifier.fillMaxWidth().height(50.dp),
          shape = RoundedCornerShape(12.dp),
          colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
        ) {
          Icon(Icons.Outlined.Storefront, contentDescription = null)
          Spacer(modifier = Modifier.padding(horizontal = 4.dp))
          Text("Daftar Toko Baru", style = MaterialTheme.typography.labelLarge)
        }
      }
    }

    Surface(
      shape = RoundedCornerShape(14.dp),
      color = MaterialTheme.colorScheme.surface,
      border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
      modifier = Modifier.fillMaxWidth(),
    ) {
      Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(
          text = "Gabung sebagai Kasir",
          style = MaterialTheme.typography.titleMedium,
          color = MaterialTheme.colorScheme.onSurface,
        )
        Text(
          text = "Pindai QR dari HP pemilik untuk menghubungkan HP kasir ke toko.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedButton(
          onClick = onScanQr,
          modifier = Modifier.fillMaxWidth().height(50.dp),
          shape = RoundedCornerShape(12.dp),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary),
        ) {
          Icon(Icons.Outlined.QrCodeScanner, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
          Spacer(modifier = Modifier.padding(horizontal = 4.dp))
          Text(
            "Pindai QR Toko",
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.primary,
          )
        }
      }
    }

    TextButton(
      onClick = onRestoreNewPhone,
      modifier = Modifier.fillMaxWidth(),
    ) {
      Icon(Icons.Outlined.PhonelinkSetup, contentDescription = null)
      Spacer(modifier = Modifier.padding(horizontal = 4.dp))
      Text("Pindah ke HP Pengganti Baru")
    }
  }
}

