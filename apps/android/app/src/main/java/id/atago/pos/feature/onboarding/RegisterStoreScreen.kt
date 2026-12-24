package id.atago.pos.feature.onboarding

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.AddPhotoAlternate
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import id.atago.pos.runtime.LogoProcessResult
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.runtime.StoreLogoProcessor
import id.atago.pos.runtime.VaultMetadataStore
import id.atago.pos.ui.components.AtaGoBrandLogo
import id.atago.pos.ui.components.AtaGoOutlinedTextField
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.SyncStatusBanner
import id.atago.pos.ui.theme.AtaGoMonoStyle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val DEFAULT_INDUSTRY_PRESET_ID = "SEMBAKO_GROSIR"

/**
 * Self-service store registration mapped 1:1 to `DirectGenesisRequest` (`POST /v1/genesis/direct`):
 * - `store_name`
 * - `industry_preset_id` (currently `SEMBAKO_GROSIR`, server allowlist)
 * - `whatsapp_e164`
 * - `email` (optional)
 *
 * Local-only receipt profile (never sent to `POST /v1/genesis/direct`):
 * - `storeAddress` (printed below store name on thermal receipts)
 * - `logoDraftPath` (selected via Android Photo Picker without broad storage permissions)
 *
 * Secondary toggle reveals the 12-digit claim activation flow (`prepare_claim_genesis`).
 */
@Composable
fun RegisterStoreScreen(
  state: SessionGateState,
  initialCode: String = "",
  onBack: () -> Unit,
  onLogoDraftSelected: (String) -> Unit = {},
  onLogoDraftRemoved: () -> Unit = {},
  onLogoError: (String) -> Unit = {},
  onContinueDirectToPin: (
    storeName: String,
    industryPresetId: String,
    whatsappE164: String,
    email: String?,
    storeAddress: String,
    logoDraftPath: String?,
  ) -> Unit,
  onPrepareClaim: (String) -> Unit,
  onContinueToPin: () -> Unit,
  onScanQr: () -> Unit,
) {
  val context = LocalContext.current
  val coroutineScope = rememberCoroutineScope()
  var showClaimMode by remember(initialCode) { mutableStateOf(initialCode.isNotBlank()) }
  var storeName by remember { mutableStateOf(state.pendingDirectDraft?.storeName.orEmpty()) }
  val industryPresetId = DEFAULT_INDUSTRY_PRESET_ID
  var whatsapp by remember { mutableStateOf(state.pendingDirectDraft?.whatsappE164.orEmpty()) }
  var email by remember { mutableStateOf(state.pendingDirectDraft?.email.orEmpty()) }
  var storeAddress by remember {
    mutableStateOf(
      state.pendingDirectDraft?.storeAddress?.ifEmpty { state.draftStoreAddress }
        ?: state.draftStoreAddress
    )
  }
  var logoDraftPath by remember(state.draftLogoPath) {
    mutableStateOf(state.pendingDirectDraft?.logoDraftPath ?: state.draftLogoPath)
  }
  var isProcessingLogo by remember { mutableStateOf(false) }
  var localLogoError by remember { mutableStateOf<String?>(null) }
  var claimCode by remember(initialCode) { mutableStateOf(initialCode) }

  val logoPreviewBitmap =
    remember(logoDraftPath) { StoreLogoProcessor.decodeLocalLogo(logoDraftPath) }

  val photoPickerLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
      if (uri == null) return@rememberLauncherForActivityResult
      isProcessingLogo = true
      localLogoError = null
      coroutineScope.launch {
        val result = withContext(Dispatchers.IO) { StoreLogoProcessor.importDraftLogo(context, uri) }
        isProcessingLogo = false
        when (result) {
          is LogoProcessResult.Success -> {
            val savedPath = result.file.absolutePath
            logoDraftPath = savedPath
            onLogoDraftSelected(savedPath)
          }
          is LogoProcessResult.Error -> {
            localLogoError = result.userMessage
            onLogoError(result.userMessage)
          }
        }
      }
    }

  Column(
    modifier =
      Modifier.fillMaxSize()
        .safeDrawingPadding()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = 20.dp, vertical = 16.dp),
    verticalArrangement = Arrangement.spacedBy(16.dp),
  ) {
    Row(
      modifier = Modifier.fillMaxWidth(),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      IconButton(onClick = onBack) {
        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Kembali")
      }
      AtaGoBrandLogo(modifier = Modifier.height(34.dp))
    }
    Text(
      text = if (showClaimMode) "Aktifkan dengan Kode 12 Digit" else "Daftar Toko Baru",
      style = MaterialTheme.typography.headlineMedium,
      color = MaterialTheme.colorScheme.onBackground,
    )
    Text(
      text =
        if (showClaimMode) {
          "Masukkan 12 karakter kode aktivasi toko (XXXX-XXXX-XXXX) dari QR atau kartu aktivasi."
        } else {
          "Isi data toko Anda. Setelah ini Anda akan membuat PIN pemilik untuk mengamankan data di HP ini."
        },
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    state.errorMessage?.let { msg ->
      SyncStatusBanner(message = msg, tone = BannerTone.ERROR)
    }
    localLogoError?.let { msg ->
      if (msg != state.errorMessage) {
        SyncStatusBanner(message = msg, tone = BannerTone.ERROR)
      }
    }
    state.infoMessage?.let { msg ->
      SyncStatusBanner(message = msg, tone = BannerTone.INFO)
    }

    if (!showClaimMode) {
      AtaGoOutlinedTextField(
        value = storeName,
        onValueChange = { storeName = it.take(80) },
        label = { Text("Nama Toko") },
        placeholder = { Text("Contoh: Warung Berkah Jaya") },
        singleLine = true,
        enabled = !state.isBusy,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
      )

      AtaGoOutlinedTextField(
        value = "Warung Sembako & Grosir",
        onValueChange = {},
        label = { Text("Jenis Usaha") },
        readOnly = true,
        singleLine = true,
        enabled = !state.isBusy,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
      )

      AtaGoOutlinedTextField(
        value = whatsapp,
        onValueChange = { whatsapp = it.take(16) },
        label = { Text("Nomor WhatsApp Pemilik") },
        placeholder = { Text("+6281234567890 atau 081234567890") },
        singleLine = true,
        enabled = !state.isBusy,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
      )

      AtaGoOutlinedTextField(
        value = email,
        onValueChange = { email = it.take(254) },
        label = { Text("Email Pemilik (Opsional)") },
        placeholder = { Text("nama@contoh.id") },
        singleLine = true,
        enabled = !state.isBusy,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
      )

      AtaGoOutlinedTextField(
        value = storeAddress,
        onValueChange = { storeAddress = it.take(VaultMetadataStore.MAX_STORE_ADDRESS_LENGTH) },
        label = { Text("Alamat Toko / Kwitansi (Opsional)") },
        placeholder = { Text("Jl. Melati No. 12\nKel. Sukamaju, Bandung") },
        supportingText = { Text("Dicetak pada bagian atas struk/kwitansi") },
        singleLine = false,
        minLines = 2,
        maxLines = 3,
        enabled = !state.isBusy,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
      )

      Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
      ) {
        Column(
          modifier = Modifier.padding(14.dp),
          verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          Text(
            text = "Logo Toko / Warung (Opsional)",
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurface,
          )
          Text(
            text = "Hanya disimpan lokal di HP ini untuk pratinjau & cetak struk thermal 58mm.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )

          if (logoPreviewBitmap != null) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
              Surface(
                shape = RoundedCornerShape(8.dp),
                color = MaterialTheme.colorScheme.surfaceVariant,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
              ) {
                Box(
                  modifier = Modifier.size(64.dp).padding(6.dp),
                  contentAlignment = Alignment.Center,
                ) {
                  Image(
                    bitmap = logoPreviewBitmap.asImageBitmap(),
                    contentDescription = "Pratinjau logo toko",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.fillMaxSize(),
                  )
                }
              }
              Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                  onClick = {
                    photoPickerLauncher.launch(
                      PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                    )
                  },
                  enabled = !state.isBusy && !isProcessingLogo,
                  shape = RoundedCornerShape(10.dp),
                ) {
                  Text("Ganti")
                }
                TextButton(
                  onClick = {
                    localLogoError = null
                    logoDraftPath = null
                    onLogoDraftRemoved()
                  },
                  enabled = !state.isBusy && !isProcessingLogo,
                ) {
                  Text("Hapus", color = MaterialTheme.colorScheme.error)
                }
              }
            }
          } else {
            OutlinedButton(
              onClick = {
                photoPickerLauncher.launch(
                  PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                )
              },
              enabled = !state.isBusy && !isProcessingLogo,
              modifier = Modifier.fillMaxWidth().height(46.dp),
              shape = RoundedCornerShape(10.dp),
            ) {
              if (isProcessingLogo) {
                CircularProgressIndicator(
                  modifier = Modifier.size(18.dp),
                  strokeWidth = 2.dp,
                )
              } else {
                Icon(Icons.Outlined.AddPhotoAlternate, contentDescription = null)
                Spacer(modifier = Modifier.padding(horizontal = 4.dp))
                Text("Pilih Logo Toko")
              }
            }
          }
        }
      }

      Button(
        onClick = {
          onContinueDirectToPin(
            storeName,
            industryPresetId,
            whatsapp,
            email.trim().ifEmpty { null },
            storeAddress.trim(),
            logoDraftPath,
          )
        },
        enabled = !state.isBusy && !isProcessingLogo && storeName.isNotBlank() && whatsapp.isNotBlank(),
        modifier = Modifier.fillMaxWidth().height(50.dp),
        shape = RoundedCornerShape(12.dp),
      ) {
        Text("Lanjut Buat PIN Pemilik", style = MaterialTheme.typography.labelLarge)
      }

      TextButton(
        onClick = { showClaimMode = true },
        enabled = !state.isBusy,
        modifier = Modifier.fillMaxWidth(),
      ) {
        Text("Punya kode aktivasi 12 digit?")
      }
    } else {
      AtaGoOutlinedTextField(
        value = claimCode,
        onValueChange = { claimCode = it.uppercase().take(14) },
        label = { Text("Kode Aktivasi Toko") },
        placeholder = { Text("XXXX-XXXX-XXXX") },
        singleLine = true,
        enabled = !state.isBusy,
        textStyle = AtaGoMonoStyle,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
      )

      Button(
        onClick = { onPrepareClaim(claimCode) },
        enabled = !state.isBusy && claimCode.isNotBlank(),
        modifier = Modifier.fillMaxWidth().height(50.dp),
        shape = RoundedCornerShape(12.dp),
      ) {
        if (state.isBusy) {
          CircularProgressIndicator(
            modifier = Modifier.height(20.dp),
            color = MaterialTheme.colorScheme.onPrimary,
          )
        } else {
          Text("Periksa Kode Toko", style = MaterialTheme.typography.labelLarge)
        }
      }

      state.claimPreview?.let { preview ->
        Surface(
          modifier = Modifier.fillMaxWidth(),
          shape = RoundedCornerShape(14.dp),
          color = MaterialTheme.colorScheme.primaryContainer,
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.3f)),
        ) {
          Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
              text = "Toko Ditemukan",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
            Text(
              text = preview.storeName,
              style = MaterialTheme.typography.titleLarge,
              color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
            Spacer(modifier = Modifier.height(8.dp))
            Button(
              onClick = onContinueToPin,
              modifier = Modifier.fillMaxWidth().height(48.dp),
              shape = RoundedCornerShape(12.dp),
            ) {
              Text("Lanjut Buat PIN Pemilik", style = MaterialTheme.typography.labelLarge)
            }
          }
        }
      }

      OutlinedButton(
        onClick = onScanQr,
        enabled = !state.isBusy,
        modifier = Modifier.fillMaxWidth().height(46.dp),
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.outlinedButtonColors(),
      ) {
        Text("Pindai QR Aktivasi")
      }

      TextButton(
        onClick = { showClaimMode = false },
        enabled = !state.isBusy,
        modifier = Modifier.fillMaxWidth(),
      ) {
        Text("Kembali ke Daftar Toko Baru")
      }
    }
  }
}
