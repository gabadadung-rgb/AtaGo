package id.atago.pos.security

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

enum class BiometricUseCase {
  /** Allowed: accelerates unlocking hardware keystore wrapper under VaultTierPolicy. */
  HARDWARE_KEY_ACCELERATION,
  /** Forbidden: switching cashier shift MUST always authenticate new actor's PIN. */
  SHIFT_CHANGE,
  /** Forbidden: step-up approval MUST carry second actor's PIN + signature. */
  STEP_UP_APPROVAL,
}

sealed interface BiometricGateResult {
  data object HardwareKeyUnlocked : BiometricGateResult
  data class Denied(val reason: String) : BiometricGateResult
}

interface BiometricGatePort {
  fun canAuthenticateHardwareKey(): Boolean
  fun requestHardwareUnlock(
    useCase: BiometricUseCase,
    title: String,
    subtitle: String,
    cancelText: String,
    onResult: (BiometricGateResult) -> Unit,
  )
}

/**
 * Enforces `ADR-0138` boundary: OS biometrics can ONLY unlock hardware keystore wrapping
 * for the current session acceleration and NEVER replace actor PIN or second-actor step-up.
 */
class AndroidBiometricVaultGate(
  private val activity: FragmentActivity,
  private val keystorePort: HardwareKeystorePort,
) : BiometricGatePort {

  override fun canAuthenticateHardwareKey(): Boolean {
    val manager = BiometricManager.from(activity)
    val result = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    return result == BiometricManager.BIOMETRIC_SUCCESS
  }

  override fun requestHardwareUnlock(
    useCase: BiometricUseCase,
    title: String,
    subtitle: String,
    cancelText: String,
    onResult: (BiometricGateResult) -> Unit,
  ) {
    val policyRejection = validateBiometricUseCase(useCase)
    if (policyRejection != null) {
      onResult(BiometricGateResult.Denied(policyRejection))
      return
    }
    if (!canAuthenticateHardwareKey()) {
      onResult(
        BiometricGateResult.Denied(
          "Biometrik kuat belum aktif di perangkat; gunakan PIN aktor."
        )
      )
      return
    }
    val executor = ContextCompat.getMainExecutor(activity)
    val prompt =
      BiometricPrompt(
        activity,
        executor,
        object : BiometricPrompt.AuthenticationCallback() {
          override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            onResult(BiometricGateResult.HardwareKeyUnlocked)
          }

          override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
            onResult(BiometricGateResult.Denied(errString.toString()))
          }

          override fun onAuthenticationFailed() {
            // BiometricPrompt stays open for retry; no fallback bypass granted.
          }
        },
      )
    val info =
      BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
        .setNegativeButtonText(cancelText)
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        .build()

    val cipher = keystorePort.createUnwrapCipher()
    if (cipher != null) {
      prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    } else {
      prompt.authenticate(info)
    }
  }

  companion object {
    fun validateBiometricUseCase(useCase: BiometricUseCase): String? =
      when (useCase) {
        BiometricUseCase.HARDWARE_KEY_ACCELERATION -> null
        BiometricUseCase.SHIFT_CHANGE ->
          "Biometrik OS tidak dapat menggantikan PIN aktor saat ganti shift kasir."
        BiometricUseCase.STEP_UP_APPROVAL ->
          "Biometrik OS tidak dapat menggantikan tanda tangan PIN aktor kedua (step-up)."
      }
  }
}
