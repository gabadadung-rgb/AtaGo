package id.atago.pos

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.res.stringResource
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.ffi.LocalContractEngine
import id.atago.pos.ffi.NativeLibraryLoader
import id.atago.pos.hal.AndroidThermalPrinterHal
import id.atago.pos.hal.DefaultBarcodeScannerHal
import id.atago.pos.security.AndroidBiometricVaultGate
import id.atago.pos.security.AndroidDeviceSecretBridge
import id.atago.pos.security.AndroidHardwareKeystoreManager
import id.atago.pos.security.AndroidMonotonicClockBridge
import id.atago.pos.ui.CashierScreen
import id.atago.pos.ui.LockPinScreen
import id.atago.pos.ui.PosUiState
import id.atago.pos.ui.PosViewModel
import id.atago.pos.ui.theme.AtaGoTheme

/**
 * Main entry point extending [FragmentActivity] as required by `androidx.biometric.BiometricPrompt`.
 * Enforces `FLAG_SECURE` whenever the vault is locked/sensitive or the step-up PIN dialog is open.
 */
class MainActivity : FragmentActivity() {

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    enableEdgeToEdge()

    val keystoreManager = AndroidHardwareKeystoreManager()
    val biometricGate = AndroidBiometricVaultGate(this, keystoreManager)
    val secretBridge = AndroidDeviceSecretBridge(applicationContext)
    val clockBridge = AndroidMonotonicClockBridge()
    val printerHal = AndroidThermalPrinterHal(applicationContext)
    val nativeLoaded = NativeLibraryLoader.isLoaded()
    // Simulation engine is used explicitly until `libatago_ffi.so` is packaged in jniLibs/.
    val engine =
      if (nativeLoaded) {
        LocalContractEngine(initialProtectionLabel = "Native Ready (Menunggu Binding UniFFI)")
      } else {
        LocalContractEngine()
      }
    // Keep references reachable for AN-3 onboarding / native bridge wiring.
    check(clockBridge.nowMonoMs() >= 0UL)
    val _vaultDir = secretBridge.let { AndroidDeviceSecretBridge.defaultVaultDir(applicationContext) }
    val viewModel =
      PosViewModel(
        engine = engine,
        keystorePort = keystoreManager,
        printerHal = printerHal,
        scannerHal = DefaultBarcodeScannerHal(),
      )

    setContent {
      val uiState by viewModel.uiState.collectAsStateWithLifecycle()

      LaunchedEffect(uiState.engineState.vaultStatus, uiState.stepUpDialogOpen) {
        if (shouldEnableFlagSecure(uiState)) {
          window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
          window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
      }

      AtaGoRootApp(
        uiState = uiState,
        viewModel = viewModel,
        biometricGate = biometricGate,
      )
    }
  }

  companion object {
    fun shouldEnableFlagSecure(uiState: PosUiState): Boolean =
      uiState.engineState.vaultStatus != FfiVaultStatus.UNLOCKED || uiState.stepUpDialogOpen
  }
}

@Composable
fun AtaGoRootApp(
  uiState: PosUiState,
  viewModel: PosViewModel,
  biometricGate: id.atago.pos.security.BiometricGatePort?,
) {
  AtaGoTheme {
    if (uiState.engineState.vaultStatus == FfiVaultStatus.UNLOCKED) {
      CashierScreen(uiState = uiState, viewModel = viewModel)
    } else {
      val bioTitle = stringResource(R.string.vault_biometric_prompt_title)
      val bioSubtitle = stringResource(R.string.vault_biometric_prompt_subtitle)
      val bioCancel = stringResource(R.string.vault_biometric_prompt_cancel)
      LockPinScreen(
        uiState = uiState,
        biometricGate = biometricGate,
        onSubmitPin = viewModel::submitVaultPin,
        onUnlockBiometricHardware = {
          if (biometricGate != null) {
            viewModel.unlockHardwareWithBiometrics(
              biometricGate = biometricGate,
              title = bioTitle,
              subtitle = bioSubtitle,
              cancelText = bioCancel,
            )
          }
        },
        onDismissBanner = viewModel::dismissBanner,
      )
    }
  }
}
