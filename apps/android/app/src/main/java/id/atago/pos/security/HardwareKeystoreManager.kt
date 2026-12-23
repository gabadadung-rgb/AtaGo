package id.atago.pos.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import id.atago.pos.ffi.FfiProtectionLevel
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

data class HardwareKeystoreStatus(
  val protectionLevel: FfiProtectionLevel,
  val hardwareBacked: Boolean,
  val isStrongBoxBacked: Boolean,
  val label: String,
  val diagnostic: String,
)

/**
 * Android Keystore wrapper enforcing `StrongBox` with controlled `TEE` fallback,
 * and strict fail-closed rejection on software-only devices (`SAD-v0.4.7 §6.1`).
 */
interface HardwareKeystorePort {
  fun inspectOrProvisionDeviceKey(requireBiometricAuth: Boolean = false): HardwareKeystoreStatus
  fun createUnwrapCipher(): Cipher?
}

class AndroidHardwareKeystoreManager(
  private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : HardwareKeystorePort {

  override fun inspectOrProvisionDeviceKey(requireBiometricAuth: Boolean): HardwareKeystoreStatus {
    return try {
      val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
      val key =
        (keyStore.getKey(keyAlias, null) as? SecretKey)
          ?: generateDeviceWrappingKey(requireBiometricAuth)
      verifyKeySecurity(key)
    } catch (ex: Exception) {
      HardwareKeystoreStatus(
        protectionLevel = FfiProtectionLevel.UNAVAILABLE,
        hardwareBacked = false,
        isStrongBoxBacked = false,
        label = "Tanpa Hardware Keystore",
        diagnostic = ex.message ?: "AndroidKeyStore tidak tersedia",
      )
    }
  }

  override fun createUnwrapCipher(): Cipher? {
    return try {
      val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
      val key = keyStore.getKey(keyAlias, null) as? SecretKey ?: return null
      val status = verifyKeySecurity(key)
      if (!status.hardwareBacked) return null
      Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
    } catch (_: Exception) {
      null
    }
  }

  private fun generateDeviceWrappingKey(requireBiometricAuth: Boolean): SecretKey {
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      try {
        generator.init(buildSpec(useStrongBox = true, requireBiometricAuth = requireBiometricAuth))
        return generator.generateKey()
      } catch (_: StrongBoxUnavailableException) {
        // Controlled fallback to TEE on devices without dedicated StrongBox HSM.
      }
    }
    generator.init(buildSpec(useStrongBox = false, requireBiometricAuth = requireBiometricAuth))
    return generator.generateKey()
  }

  private fun buildSpec(useStrongBox: Boolean, requireBiometricAuth: Boolean): KeyGenParameterSpec {
    val builder =
      KeyGenParameterSpec.Builder(
          keyAlias,
          KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setRandomizedEncryptionRequired(true)
        .setKeySize(256)
        .setUserAuthenticationRequired(requireBiometricAuth)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && useStrongBox) {
      builder.setIsStrongBoxBacked(true)
    }
    return builder.build()
  }

  @Suppress("DEPRECATION")
  private fun verifyKeySecurity(secretKey: SecretKey): HardwareKeystoreStatus {
    val factory = SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE)
    val info = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
    val securityLevel =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        info.securityLevel
      } else {
        -1
      }
    val isStrongBox =
      Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
        securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
    val isHardware =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
          securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
      } else {
        info.isInsideSecureHardware
      }

    if (!isHardware) {
      return HardwareKeystoreStatus(
        protectionLevel = FfiProtectionLevel.UNAVAILABLE,
        hardwareBacked = false,
        isStrongBoxBacked = false,
        label = "Perangkat Lunak (Ditolak)",
        diagnostic = "Kunci tidak berada di StrongBox atau TEE.",
      )
    }

    return HardwareKeystoreStatus(
      protectionLevel = FfiProtectionLevel.HARDWARE,
      hardwareBacked = true,
      isStrongBoxBacked = isStrongBox,
      label = if (isStrongBox) "StrongBox Hardware" else "TEE Hardware",
      diagnostic = "Terverifikasi di modul keamanan perangkat keras.",
    )
  }

  private companion object {
    const val ANDROID_KEYSTORE = "AndroidKeyStore"
    const val DEFAULT_KEY_ALIAS = "atago_vault_device_wrap_v1"
    const val TRANSFORMATION =
      "${KeyProperties.KEY_ALGORITHM_AES}/${KeyProperties.BLOCK_MODE_GCM}/${KeyProperties.ENCRYPTION_PADDING_NONE}"
  }
}
