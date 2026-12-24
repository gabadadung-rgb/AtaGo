package id.atago.pos

import android.os.Bundle
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.Modifier
import androidx.core.view.WindowCompat
import androidx.fragment.app.FragmentActivity
import id.atago.pos.navigation.AtaGoNavHost
import id.atago.pos.runtime.AtagoLiveSessionController
import id.atago.pos.runtime.VaultMetadataStore
import id.atago.pos.security.AndroidDeviceSecretBridge
import id.atago.pos.security.AndroidMonotonicClockBridge
import id.atago.pos.ui.theme.AtaGoTheme

/**
 * Production entry point for `id.atago.pos` (`AN-3a`).
 * Strictly zero mock engine (`LocalContractEngine` removed from launch path).
 */
class MainActivity : FragmentActivity() {

  private var sessionController: AtagoLiveSessionController? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    enableEdgeToEdge(
      statusBarStyle = SystemBarStyle.auto(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT),
      navigationBarStyle = SystemBarStyle.auto(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT),
    )

    val vaultDir = AndroidDeviceSecretBridge.defaultVaultDir(applicationContext)
    val secretBridge = AndroidDeviceSecretBridge(applicationContext)
    val clockBridge = AndroidMonotonicClockBridge()
    val metadataStore = VaultMetadataStore(vaultDir)

    val controller =
      AtagoLiveSessionController(
        vaultDir = vaultDir,
        metadataStore = metadataStore,
        secretBridge = secretBridge,
        clockBridge = clockBridge,
        promoteDraftLogo = { draftPath ->
          id.atago.pos.runtime.StoreLogoProcessor.commitDraftLogo(applicationContext, draftPath)
        },
      )
    sessionController = controller

    setContent {
      val darkTheme = isSystemInDarkTheme()
      SideEffect {
        val controllerCompat = WindowCompat.getInsetsController(window, window.decorView)
        controllerCompat.isAppearanceLightStatusBars = !darkTheme
        controllerCompat.isAppearanceLightNavigationBars = !darkTheme
      }
      AtaGoTheme(darkTheme = darkTheme) {
        Surface(
          modifier = Modifier.fillMaxSize(),
          color = MaterialTheme.colorScheme.background,
          contentColor = MaterialTheme.colorScheme.onBackground,
        ) {
          AtaGoNavHost(controller = controller)
        }
      }
    }
  }

  override fun onDestroy() {
    sessionController?.dispose()
    sessionController = null
    super.onDestroy()
  }

  companion object {
    fun shouldEnableFlagSecure(uiState: id.atago.pos.ui.PosUiState): Boolean =
      uiState.engineState.vaultStatus != id.atago.pos.ffi.FfiVaultStatus.UNLOCKED ||
        uiState.stepUpDialogOpen
  }
}

@androidx.compose.runtime.Composable
fun AtaGoRootApp(
  uiState: id.atago.pos.ui.PosUiState,
  viewModel: id.atago.pos.ui.PosViewModel,
  biometricGate: id.atago.pos.security.BiometricGatePort?,
) {
  AtaGoTheme {
    Surface(
      modifier = Modifier.fillMaxSize(),
      color = MaterialTheme.colorScheme.background,
      contentColor = MaterialTheme.colorScheme.onBackground,
    ) {
      if (uiState.engineState.vaultStatus == id.atago.pos.ffi.FfiVaultStatus.UNLOCKED) {
        id.atago.pos.ui.CashierScreen(uiState = uiState, viewModel = viewModel)
      } else {
        val bioTitle = androidx.compose.ui.res.stringResource(R.string.vault_biometric_prompt_title)
        val bioSubtitle =
          androidx.compose.ui.res.stringResource(R.string.vault_biometric_prompt_subtitle)
        val bioCancel = androidx.compose.ui.res.stringResource(R.string.vault_biometric_prompt_cancel)
        id.atago.pos.ui.LockPinScreen(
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
}
