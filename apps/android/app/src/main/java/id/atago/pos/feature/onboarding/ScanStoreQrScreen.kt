package id.atago.pos.feature.onboarding

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.OptIn
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.mlkit.vision.barcode.BarcodeScanner
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.ui.components.AtaGoOutlinedTextField
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.SyncStatusBanner
import id.atago.pos.ui.theme.AtaGoMonoStyle
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Offline-capable QR scanner backed by CameraX `ImageAnalysis` + bundled Google ML Kit
 * Barcode Scanning (`FORMAT_QR_CODE` only).
 */
@Composable
fun ScanStoreQrScreen(
  state: SessionGateState,
  onBack: () -> Unit,
  onQrDecoded: (rawUri: String) -> Unit,
  onSubmitJoinCode: (joinCode: String, displayName: String) -> Unit,
) {
  val context = LocalContext.current
  val lifecycleOwner = LocalLifecycleOwner.current
  var hasCameraPermission by remember {
    mutableStateOf(
      ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
        PackageManager.PERMISSION_GRANTED
    )
  }
  var manualCode by remember { mutableStateOf("") }
  var displayName by remember { mutableStateOf("") }
  val alreadyHandled = remember { AtomicBoolean(false) }
  val analysisExecutor = remember { Executors.newSingleThreadExecutor() }
  val barcodeScanner = remember {
    val options =
      BarcodeScannerOptions.Builder()
        .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
        .build()
    BarcodeScanning.getClient(options)
  }

  DisposableEffect(Unit) {
    onDispose {
      barcodeScanner.close()
      analysisExecutor.shutdown()
    }
  }

  val permissionLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
      hasCameraPermission = granted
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
      text = "Pindai QR Toko",
      style = MaterialTheme.typography.headlineMedium,
    )
    Text(
      text = "Arahkan kamera ke QR dari HP pemilik, atau ketik kode gabung secara manual.",
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    state.errorMessage?.let { SyncStatusBanner(message = it, tone = BannerTone.ERROR) }

    Surface(
      modifier = Modifier.fillMaxWidth().height(240.dp),
      shape = RoundedCornerShape(14.dp),
      color = MaterialTheme.colorScheme.surfaceVariant,
      border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
    ) {
      if (hasCameraPermission) {
        AndroidView(
          factory = { ctx ->
            val previewView = PreviewView(ctx)
            val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
            cameraProviderFuture.addListener(
              {
                val cameraProvider = cameraProviderFuture.get()
                val preview =
                  Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                  }
                val analyzer =
                  ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                    .also { analysis ->
                      analysis.setAnalyzer(analysisExecutor) { imageProxy ->
                        processQrFrame(
                          scanner = barcodeScanner,
                          imageProxy = imageProxy,
                          onFound = { text ->
                            if (alreadyHandled.compareAndSet(false, true)) {
                              previewView.post { onQrDecoded(text) }
                            }
                          },
                        )
                      }
                    }
                runCatching {
                  cameraProvider.unbindAll()
                  cameraProvider.bindToLifecycle(
                    lifecycleOwner,
                    CameraSelector.DEFAULT_BACK_CAMERA,
                    preview,
                    analyzer,
                  )
                }
              },
              ContextCompat.getMainExecutor(ctx),
            )
            previewView
          },
          modifier = Modifier.fillMaxSize(),
        )
      } else {
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
          Button(onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) }) {
            Text("Izinkan Kamera untuk Pindai QR")
          }
        }
      }
    }

    Spacer(modifier = Modifier.height(4.dp))
    Text(
      text = "Atau Masukkan Kode Gabung Manual",
      style = MaterialTheme.typography.titleMedium,
    )
    AtaGoOutlinedTextField(
      value = manualCode,
      onValueChange = { manualCode = it.uppercase().take(14) },
      label = { Text("Kode Gabung (XXXX-XXXX-XXXX)") },
      singleLine = true,
      textStyle = AtaGoMonoStyle,
      modifier = Modifier.fillMaxWidth(),
      shape = RoundedCornerShape(12.dp),
    )
    AtaGoOutlinedTextField(
      value = displayName,
      onValueChange = { displayName = it.take(40) },
      label = { Text("Nama Kasir / HP Ini") },
      placeholder = { Text("Mis. Kasir Depan") },
      singleLine = true,
      modifier = Modifier.fillMaxWidth(),
      shape = RoundedCornerShape(12.dp),
    )
    Button(
      onClick = { onSubmitJoinCode(manualCode, displayName) },
      enabled = !state.isBusy && manualCode.isNotBlank() && displayName.isNotBlank(),
      modifier = Modifier.fillMaxWidth().height(50.dp),
      shape = RoundedCornerShape(12.dp),
    ) {
      Text("Kirim Permintaan Gabung", style = MaterialTheme.typography.labelLarge)
    }
  }
}

@OptIn(ExperimentalGetImage::class)
private fun processQrFrame(
  scanner: BarcodeScanner,
  imageProxy: ImageProxy,
  onFound: (String) -> Unit,
) {
  val mediaImage = imageProxy.image
  if (mediaImage == null) {
    imageProxy.close()
    return
  }
  val inputImage = InputImage.fromMediaImage(mediaImage, imageProxy.imageInfo.rotationDegrees)
  scanner
    .process(inputImage)
    .addOnSuccessListener { barcodes ->
      val value = barcodes.firstNotNullOfOrNull { it.rawValue?.takeIf(String::isNotBlank) }
      if (value != null) {
        onFound(value)
      }
    }
    .addOnCompleteListener {
      imageProxy.close()
    }
}
