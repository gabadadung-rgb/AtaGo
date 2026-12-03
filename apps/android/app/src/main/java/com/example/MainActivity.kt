package com.example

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
import com.example.ffi.FfiVaultStatus
import com.example.ffi.LocalContractEngine
import com.example.hal.AndroidThermalPrinterHal
import com.example.hal.DefaultBarcodeScannerHal
import com.example.security.AndroidBiometricVaultGate
import com.example.security.AndroidHardwareKeystoreManager
import com.example.ui.CashierScreen
import com.example.ui.LockPinScreen
import com.example.ui.PosUiState
import com.example.ui.PosViewModel
import com.example.ui.theme.AtaGoTheme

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
    val printerHal = AndroidThermalPrinterHal(applicationContext)
    val engine = LocalContractEngine()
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
  biometricGate: com.example.security.BiometricGatePort?,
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
