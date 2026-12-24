package id.atago.pos.ui

import android.util.Size
import android.view.ViewGroup
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.FlashOff
import androidx.compose.material.icons.filled.FlashOn
import androidx.compose.material.icons.filled.Keyboard
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.mlkit.vision.barcode.BarcodeScanner
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import id.atago.pos.R
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.delay

/** Penanda jumlah modal in-window yang terbuka agar scanner global dijeda sementara. */
internal object HardwareScanBlocker {
  private val activeCount = AtomicInteger(0)

  fun acquire() {
    activeCount.incrementAndGet()
  }

  fun release() {
    activeCount.updateAndGet { current -> if (current > 0) current - 1 else 0 }
  }

  fun isBlocked(): Boolean = activeCount.get() > 0
}

@Composable
fun BarcodeScannerDialog(
  hasCameraPermission: Boolean,
  startInManualMode: Boolean,
  onRequestCameraPermission: () -> Unit,
  onSubmitBarcode: (String) -> Unit,
  onDismiss: () -> Unit,
) {
  val haptic = LocalHapticFeedback.current
  var manualMode by rememberSaveable {
    mutableStateOf(startInManualMode || !hasCameraPermission)
  }
  var pendingCameraSwitch by rememberSaveable { mutableStateOf(false) }
  var manualInput by rememberSaveable { mutableStateOf("") }
  val hasEmitted = remember { AtomicBoolean(false) }
  val focusRequester = remember { FocusRequester() }

  LaunchedEffect(hasCameraPermission) {
    if (hasCameraPermission && pendingCameraSwitch) {
      manualMode = false
      pendingCameraSwitch = false
    } else if (!hasCameraPermission && !manualMode) {
      manualMode = true
    }
  }

  LaunchedEffect(manualMode) {
    if (manualMode) {
      delay(120)
      runCatching { focusRequester.requestFocus() }
    }
  }

  val emitBarcode: (String) -> Unit = { raw ->
    val cleaned = raw.replace("\r", "").replace("\n", "").trim()
    if (cleaned.isNotEmpty() && hasEmitted.compareAndSet(false, true)) {
      haptic.performHapticFeedback(HapticFeedbackType.LongPress)
      onSubmitBarcode(cleaned)
      onDismiss()
    }
  }

  Dialog(
    onDismissRequest = onDismiss,
    properties = DialogProperties(usePlatformDefaultWidth = false),
  ) {
    Card(
      shape = RoundedCornerShape(20.dp),
      colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
      elevation = CardDefaults.cardElevation(defaultElevation = 8.dp),
      modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp).widthIn(max = 520.dp),
    ) {
      Column(
        modifier = Modifier.fillMaxWidth().padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
      ) {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
          Text(
            text = if (manualMode) "Input Kode Barcode" else "Scan Barcode",
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
          )
          Text(
            text =
              if (manualMode) {
                "Masukkan kode barang jika barcode rusak atau sulit dipindai."
              } else {
                "Arahkan kamera ke barcode atau QR produk."
              },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }

        if (!manualMode && hasCameraPermission) {
          CameraBarcodePreview(
            hasEmitted = hasEmitted,
            onBarcodeDetected = { code ->
              haptic.performHapticFeedback(HapticFeedbackType.LongPress)
              onSubmitBarcode(code)
              onDismiss()
            },
            onSwitchToManual = { manualMode = true },
          )
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            TextButton(
              onClick = { manualMode = true },
              contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
              modifier = Modifier.minimumInteractiveComponentSize().testTag("barcode_mode_manual"),
            ) {
              Icon(
                imageVector = Icons.Filled.Keyboard,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
              )
              Spacer(modifier = Modifier.width(6.dp))
              Text("Input kode manual")
            }
            TextButton(
              onClick = onDismiss,
              modifier = Modifier.minimumInteractiveComponentSize(),
            ) {
              Text(stringResource(R.string.stepup_cancel_button))
            }
          }
        } else {
          if (!hasCameraPermission) {
            Surface(
              shape = RoundedCornerShape(12.dp),
              color = MaterialTheme.colorScheme.secondaryContainer,
              modifier = Modifier.fillMaxWidth(),
            ) {
              Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Text(
                  text = "Izin kamera belum aktif. Anda tetap bisa ketik kode secara manual.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSecondaryContainer,
                  modifier = Modifier.weight(1f),
                )
                TextButton(
                  onClick = {
                    pendingCameraSwitch = true
                    onRequestCameraPermission()
                  },
                  contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                ) {
                  Text("Izinkan")
                }
              }
            }
          }

          OutlinedTextField(
            value = manualInput,
            onValueChange = { incoming ->
              if (incoming.contains('\n') || incoming.contains('\r')) {
                val cleaned = incoming.replace("\r", "").replace("\n", "")
                manualInput = cleaned
                if (cleaned.isNotBlank()) {
                  emitBarcode(cleaned)
                }
              } else {
                manualInput = incoming
              }
            },
            label = { Text("SKU / Barcode") },
            placeholder = { Text("Contoh: 8992761136024") },
            singleLine = true,
            keyboardOptions =
              KeyboardOptions(
                keyboardType = KeyboardType.Ascii,
                imeAction = ImeAction.Done,
              ),
            keyboardActions = KeyboardActions(onDone = { emitBarcode(manualInput) }),
            modifier =
              Modifier.fillMaxWidth()
                .focusRequester(focusRequester)
                .onPreviewKeyEvent { event ->
                  if (
                    event.type == KeyEventType.KeyDown &&
                      (event.key == Key.Enter || event.key == Key.NumPadEnter)
                  ) {
                    emitBarcode(manualInput)
                    true
                  } else {
                    false
                  }
                }
                .testTag("barcode_manual_input"),
          )

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            if (hasCameraPermission) {
              TextButton(
                onClick = {
                  pendingCameraSwitch = false
                  manualMode = false
                },
                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                modifier = Modifier.minimumInteractiveComponentSize().testTag("barcode_mode_camera"),
              ) {
                Icon(
                  imageVector = Icons.Filled.CameraAlt,
                  contentDescription = null,
                  modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("Kamera")
              }
            } else {
              Spacer(modifier = Modifier.width(1.dp))
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
              TextButton(
                onClick = onDismiss,
                modifier = Modifier.minimumInteractiveComponentSize(),
              ) {
                Text(stringResource(R.string.stepup_cancel_button))
              }
              Spacer(modifier = Modifier.width(8.dp))
              Button(
                onClick = { emitBarcode(manualInput) },
                enabled = manualInput.isNotBlank(),
                modifier =
                  Modifier.minimumInteractiveComponentSize().testTag("barcode_manual_submit"),
              ) {
                Text("Masukkan")
              }
            }
          }
        }
      }
    }
  }
}

@Composable
private fun CameraBarcodePreview(
  hasEmitted: AtomicBoolean,
  onBarcodeDetected: (String) -> Unit,
  onSwitchToManual: () -> Unit,
) {
  val context = LocalContext.current
  val lifecycleOwner = LocalLifecycleOwner.current
  val mainExecutor = remember(context) { ContextCompat.getMainExecutor(context) }

  val previewView = remember(context) {
    PreviewView(context).apply {
      layoutParams =
        ViewGroup.LayoutParams(
          ViewGroup.LayoutParams.MATCH_PARENT,
          ViewGroup.LayoutParams.MATCH_PARENT,
        )
      scaleType = PreviewView.ScaleType.FILL_CENTER
      implementationMode = PreviewView.ImplementationMode.COMPATIBLE
    }
  }

  var cameraReady by remember { mutableStateOf(false) }
  var cameraError by remember { mutableStateOf<String?>(null) }
  var boundCamera by remember { mutableStateOf<Camera?>(null) }
  var hasFlashUnit by remember { mutableStateOf(false) }
  var torchEnabled by remember { mutableStateOf(false) }

  DisposableEffect(lifecycleOwner, previewView) {
    val disposed = AtomicBoolean(false)
    val analysisExecutor = Executors.newSingleThreadExecutor()
    val scannerOptions =
      BarcodeScannerOptions.Builder()
        .setBarcodeFormats(
          Barcode.FORMAT_EAN_13,
          Barcode.FORMAT_EAN_8,
          Barcode.FORMAT_UPC_A,
          Barcode.FORMAT_UPC_E,
          Barcode.FORMAT_CODE_128,
          Barcode.FORMAT_CODE_39,
          Barcode.FORMAT_CODE_93,
          Barcode.FORMAT_ITF,
          Barcode.FORMAT_QR_CODE,
        )
        .build()
    val scanner = BarcodeScanning.getClient(scannerOptions)

    var cameraProvider: ProcessCameraProvider? = null
    var imageAnalysis: ImageAnalysis? = null

    val providerFuture = ProcessCameraProvider.getInstance(context)
    providerFuture.addListener(
      {
        if (disposed.get()) return@addListener
        val provider =
          runCatching { providerFuture.get() }
            .getOrElse {
              cameraError = "Kamera gagal dibuka. Gunakan input kode manual."
              return@addListener
            }
        cameraProvider = provider

        if (!provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)) {
          cameraError = "Kamera belakang tidak tersedia di perangkat ini."
          return@addListener
        }

        val preview =
          Preview.Builder().build().also { it.surfaceProvider = previewView.surfaceProvider }

        val resolutionSelector =
          ResolutionSelector.Builder()
            .setResolutionStrategy(
              ResolutionStrategy(
                Size(1280, 720),
                ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
              ),
            )
            .build()

        val analysis =
          ImageAnalysis.Builder()
            .setResolutionSelector(resolutionSelector)
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .build()
            .also { useCase ->
              useCase.setAnalyzer(analysisExecutor) { imageProxy ->
                analyzeBarcodeFrame(
                  imageProxy = imageProxy,
                  scanner = scanner,
                  disposed = disposed,
                  hasEmitted = hasEmitted,
                  onDetected = { code ->
                    mainExecutor.execute {
                      if (!disposed.get()) {
                        onBarcodeDetected(code)
                      }
                    }
                  },
                )
              }
            }
        imageAnalysis = analysis

        runCatching {
          provider.unbindAll()
          val camera =
            provider.bindToLifecycle(
              lifecycleOwner,
              CameraSelector.DEFAULT_BACK_CAMERA,
              preview,
              analysis,
            )
          boundCamera = camera
          hasFlashUnit = camera.cameraInfo.hasFlashUnit()
          cameraReady = true
          cameraError = null
        }.onFailure {
          cameraError = "Gagal memulai pratinjau kamera. Coba input kode manual."
        }
      },
      mainExecutor,
    )

    onDispose {
      disposed.set(true)
      runCatching { boundCamera?.cameraControl?.enableTorch(false) }
      boundCamera = null
      hasFlashUnit = false
      torchEnabled = false
      runCatching { imageAnalysis?.clearAnalyzer() }
      runCatching { cameraProvider?.unbindAll() }
      runCatching { scanner.close() }
      runCatching { analysisExecutor.shutdown() }
    }
  }

  Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
    Box(
      modifier =
        Modifier.fillMaxWidth()
          .height(280.dp)
          .clip(RoundedCornerShape(14.dp))
          .background(Color.Black)
          .testTag("barcode_camera_preview"),
    ) {
      AndroidView(
        factory = { previewView },
        modifier = Modifier.fillMaxSize(),
      )

      if (cameraReady && cameraError == null) {
        Box(
          modifier =
            Modifier.align(Alignment.Center)
              .fillMaxWidth(0.76f)
              .height(132.dp)
              .border(
                width = 2.dp,
                color = Color.White.copy(alpha = 0.85f),
                shape = RoundedCornerShape(12.dp),
              ),
        ) {
          Box(
            modifier =
              Modifier.align(Alignment.Center)
                .fillMaxWidth(0.88f)
                .height(2.dp)
                .background(Color(0xFF4ADE80).copy(alpha = 0.9f)),
          )
        }
      }

      if (hasFlashUnit && cameraError == null) {
        IconButton(
          onClick = {
            val next = !torchEnabled
            torchEnabled = next
            boundCamera?.cameraControl?.enableTorch(next)
          },
          colors =
            IconButtonDefaults.iconButtonColors(
              containerColor = Color.Black.copy(alpha = 0.55f),
              contentColor = Color.White,
            ),
          modifier = Modifier.align(Alignment.TopEnd).padding(10.dp),
        ) {
          Icon(
            imageVector = if (torchEnabled) Icons.Filled.FlashOn else Icons.Filled.FlashOff,
            contentDescription = if (torchEnabled) "Matikan lampu" else "Nyalakan lampu",
          )
        }
      }

      if (!cameraReady && cameraError == null) {
        Column(
          modifier =
            Modifier.fillMaxSize()
              .background(Color.Black.copy(alpha = 0.72f))
              .padding(16.dp),
          horizontalAlignment = Alignment.CenterHorizontally,
          verticalArrangement = Arrangement.Center,
        ) {
          CircularProgressIndicator(color = Color.White)
          Spacer(modifier = Modifier.height(10.dp))
          Text(
            text = "Menyiapkan kamera...",
            color = Color.White,
            style = MaterialTheme.typography.bodyMedium,
          )
        }
      }

      cameraError?.let { errorText ->
        Column(
          modifier =
            Modifier.fillMaxSize()
              .background(Color.Black.copy(alpha = 0.86f))
              .padding(20.dp),
          horizontalAlignment = Alignment.CenterHorizontally,
          verticalArrangement = Arrangement.Center,
        ) {
          Text(
            text = errorText,
            color = Color.White,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
          )
          Spacer(modifier = Modifier.height(12.dp))
          OutlinedButton(
            onClick = onSwitchToManual,
            border = BorderStroke(1.dp, Color.White.copy(alpha = 0.7f)),
          ) {
            Text(text = "Input kode manual", color = Color.White)
          }
        }
      }
    }

    Text(
      text = "Offline: EAN-13, EAN-8, UPC, Code 128/39, ITF, dan QR.",
      style = MaterialTheme.typography.bodySmall,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
      textAlign = TextAlign.Center,
      modifier = Modifier.fillMaxWidth(),
    )
  }
}

@androidx.annotation.OptIn(ExperimentalGetImage::class)
private fun analyzeBarcodeFrame(
  imageProxy: androidx.camera.core.ImageProxy,
  scanner: BarcodeScanner,
  disposed: AtomicBoolean,
  hasEmitted: AtomicBoolean,
  onDetected: (String) -> Unit,
) {
  val mediaImage = imageProxy.image
  if (mediaImage == null || disposed.get() || hasEmitted.get()) {
    imageProxy.close()
    return
  }
  val inputImage =
    InputImage.fromMediaImage(mediaImage, imageProxy.imageInfo.rotationDegrees)
  runCatching {
    scanner
      .process(inputImage)
      .addOnSuccessListener { barcodes ->
        if (disposed.get() || hasEmitted.get()) return@addOnSuccessListener
        val raw =
          barcodes.firstNotNullOfOrNull { it.rawValue?.trim()?.takeIf(String::isNotEmpty) }
        if (raw != null && hasEmitted.compareAndSet(false, true)) {
          onDetected(raw)
        }
      }
      .addOnCompleteListener {
        imageProxy.close()
      }
  }.onFailure {
    imageProxy.close()
  }
}
