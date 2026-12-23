package id.atago.pos.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Thrown when `device_secret.sealed` exists on disk, but the hardware wrapping key was wiped,
 * permanently invalidated, or failed AES-GCM authentication (`ADR-0065`, `ADR-0180`).
 *
 * Mapped strictly to `FfiClientError.KeystoreReset` — callers MUST NOT silently recreate a secret.
 */
class DeviceSecretResetException :
  Exception("Kunci perangkat keras telah direset atau tidak lagi valid.")

/**
 * Thrown when hardware keystore operations fail for non-reset reasons (e.g. software-only device,
 * unavailable StrongBox/TEE, or I/O error).
 */
class DeviceSecretUnavailableException(message: String) : Exception(message)

/**
 * Port mirroring `crates/atago-ffi/src/device_secret.rs::FfiDeviceSecretBridge`.
 * Returned [ByteArray] buffers are always 32 bytes and MUST be zeroized by callers after use.
 */
interface DeviceSecretStoragePort {
  /** Loads existing 32-byte device-bound secret or creates and seals a new one atomically. */
  fun loadOrCreateSecret(): ByteArray

  /**
   * Loads an existing 32-byte secret WITHOUT ever creating a new one.
   * Throws [DeviceSecretResetException] if the ciphertext exists but the hardware key was reset
   * or authentication failed.
   */
  fun loadExistingSecret(): ByteArray

  /**
   * Deletes the wrapping key alias and `device_secret.sealed`.
   * Called ONLY for `HighValue` tier `WipeAfter(5)` (`ADR-0180`).
   */
  fun destroySecret()
}

/**
 * Internal seam enabling deterministic JVM/Robolectric unit tests without relying on a physical
 * AndroidKeyStore daemon.
 */
interface DeviceSecretWrappingKeyPort {
  fun hasKey(): Boolean
  fun ensureHardwareKey()
  fun encryptAesGcm(plaintext: ByteArray): Pair<ByteArray, ByteArray>
  fun decryptAesGcm(iv: ByteArray, ciphertextWithTag: ByteArray): ByteArray
  fun deleteKey()
}

/**
 * Real `AndroidKeyStore` AES-256-GCM wrapping key (`StrongBox` with controlled `TEE` fallback,
 * fail-closed on software-only devices).
 */
class AndroidKeystoreWrappingKey(
  private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : DeviceSecretWrappingKeyPort {

  override fun hasKey(): Boolean {
    val ks = loadKeyStore()
    return ks.containsAlias(keyAlias) && (ks.getKey(keyAlias, null) is SecretKey)
  }

  override fun ensureHardwareKey() {
    val ks = loadKeyStore()
    val existing = ks.getKey(keyAlias, null) as? SecretKey
    val key = existing ?: generateHardwareKey()
    if (!isHardwareBacked(key)) {
      deleteKey()
      throw DeviceSecretUnavailableException(
        "Perangkat tanpa StrongBox atau TEE ditolak (fail-closed)."
      )
    }
  }

  override fun encryptAesGcm(plaintext: ByteArray): Pair<ByteArray, ByteArray> {
    val ks = loadKeyStore()
    val key =
      ks.getKey(keyAlias, null) as? SecretKey
        ?: throw DeviceSecretResetException()
    if (!isHardwareBacked(key)) {
      throw DeviceSecretUnavailableException(
        "Kunci perangkat tidak berada di StrongBox atau TEE."
      )
    }
    val cipher = Cipher.getInstance(TRANSFORMATION)
    cipher.init(Cipher.ENCRYPT_MODE, key)
    val iv = cipher.iv
    val ciphertext = cipher.doFinal(plaintext)
    return Pair(iv, ciphertext)
  }

  override fun decryptAesGcm(iv: ByteArray, ciphertextWithTag: ByteArray): ByteArray {
    val ks = loadKeyStore()
    val key =
      ks.getKey(keyAlias, null) as? SecretKey
        ?: throw DeviceSecretResetException()
    val cipher = Cipher.getInstance(TRANSFORMATION)
    val spec = GCMParameterSpec(GCM_TAG_BITS, iv)
    return try {
      cipher.init(Cipher.DECRYPT_MODE, key, spec)
      cipher.doFinal(ciphertextWithTag)
    } catch (_: KeyPermanentlyInvalidatedException) {
      throw DeviceSecretResetException()
    } catch (_: AEADBadTagException) {
      throw DeviceSecretResetException()
    }
  }

  override fun deleteKey() {
    runCatching {
      val ks = loadKeyStore()
      if (ks.containsAlias(keyAlias)) {
        ks.deleteEntry(keyAlias)
      }
    }
  }

  private fun loadKeyStore(): KeyStore =
    KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

  private fun generateHardwareKey(): SecretKey {
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      try {
        generator.init(buildKeySpec(useStrongBox = true))
        return generator.generateKey()
      } catch (_: StrongBoxUnavailableException) {
        // Controlled fallback to TEE on devices without dedicated StrongBox HSM.
      }
    }
    generator.init(buildKeySpec(useStrongBox = false))
    return generator.generateKey()
  }

  private fun buildKeySpec(useStrongBox: Boolean): KeyGenParameterSpec {
    val builder =
      KeyGenParameterSpec.Builder(
          keyAlias,
          KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setRandomizedEncryptionRequired(true)
        .setKeySize(256)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && useStrongBox) {
      builder.setIsStrongBoxBacked(true)
    }
    return builder.build()
  }

  @Suppress("DEPRECATION")
  private fun isHardwareBacked(secretKey: SecretKey): Boolean {
    val factory = SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE)
    val info = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
        info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
    } else {
      info.isInsideSecureHardware
    }
  }

  companion object {
    const val ANDROID_KEYSTORE = "AndroidKeyStore"
    const val DEFAULT_KEY_ALIAS = "atago_device_secret_wrap_v1"
    const val TRANSFORMATION =
      "${KeyProperties.KEY_ALGORITHM_AES}/${KeyProperties.BLOCK_MODE_GCM}/${KeyProperties.ENCRYPTION_PADDING_NONE}"
    const val GCM_IV_LEN = 12
    const val GCM_TAG_BITS = 128
  }
}

/**
 * Hardware-backed 32-byte `device_bound_secret` manager storing `iv(12) || ciphertext_with_tag`
 * inside `context.noBackupFilesDir/atago_vault/device_secret.sealed` (`ADR-0065`, `ADR-0180`).
 *
 * Strictly zero-secret logging: never prints secret bytes, IVs, or key material.
 */
class AndroidDeviceSecretBridge(
  private val vaultDir: File,
  private val wrappingKey: DeviceSecretWrappingKeyPort = AndroidKeystoreWrappingKey(),
  private val secureRandom: SecureRandom = SecureRandom(),
) : DeviceSecretStoragePort {

  private val sealedFile: File = File(vaultDir, SEALED_SECRET_FILE)
  private val lock = Any()

  constructor(
    context: Context,
    keyAlias: String = AndroidKeystoreWrappingKey.DEFAULT_KEY_ALIAS,
  ) : this(
    vaultDir = defaultVaultDir(context),
    wrappingKey = AndroidKeystoreWrappingKey(keyAlias),
  )

  override fun loadOrCreateSecret(): ByteArray {
    synchronized(lock) {
      if (sealedFile.exists()) {
        return loadExistingLocked()
      }
      if (!vaultDir.exists() && !vaultDir.mkdirs()) {
        throw DeviceSecretUnavailableException("Direktori vault perangkat tidak dapat dibuat.")
      }
      wrappingKey.ensureHardwareKey()
      val secret = ByteArray(DEVICE_SECRET_LEN)
      var ciphertext: ByteArray? = null
      var iv: ByteArray? = null
      try {
        secureRandom.nextBytes(secret)
        val encrypted = wrappingKey.encryptAesGcm(secret)
        iv = encrypted.first
        ciphertext = encrypted.second
        if (iv.size != AndroidKeystoreWrappingKey.GCM_IV_LEN) {
          throw DeviceSecretUnavailableException("Panjang IV AES-GCM tidak valid.")
        }
        writeAtomically(iv, ciphertext)
        return secret.copyOf()
      } finally {
        secret.fill(0)
        iv?.fill(0)
        ciphertext?.fill(0)
      }
    }
  }

  override fun loadExistingSecret(): ByteArray {
    synchronized(lock) {
      if (!sealedFile.exists()) {
        throw DeviceSecretUnavailableException("Berkas secret perangkat tidak ditemukan.")
      }
      return loadExistingLocked()
    }
  }

  override fun destroySecret() {
    synchronized(lock) {
      wrappingKey.deleteKey()
      if (sealedFile.exists()) {
        sealedFile.delete()
      }
      val tmpFile = File(vaultDir, "$SEALED_SECRET_FILE.tmp")
      if (tmpFile.exists()) {
        tmpFile.delete()
      }
    }
  }

  private fun loadExistingLocked(): ByteArray {
    if (!wrappingKey.hasKey()) {
      throw DeviceSecretResetException()
    }
    val blob =
      try {
        sealedFile.readBytes()
      } catch (_: IOException) {
        throw DeviceSecretUnavailableException("Berkas secret perangkat tidak dapat dibaca.")
      }
    var iv: ByteArray? = null
    var ciphertext: ByteArray? = null
    var decrypted: ByteArray? = null
    try {
      if (blob.size <= AndroidKeystoreWrappingKey.GCM_IV_LEN + GCM_TAG_LEN_BYTES) {
        throw DeviceSecretResetException()
      }
      iv = blob.copyOfRange(0, AndroidKeystoreWrappingKey.GCM_IV_LEN)
      ciphertext = blob.copyOfRange(AndroidKeystoreWrappingKey.GCM_IV_LEN, blob.size)
      decrypted =
        try {
          wrappingKey.decryptAesGcm(iv, ciphertext)
        } catch (ex: DeviceSecretResetException) {
          throw ex
        } catch (_: KeyPermanentlyInvalidatedException) {
          throw DeviceSecretResetException()
        } catch (_: AEADBadTagException) {
          throw DeviceSecretResetException()
        } catch (_: Exception) {
          throw DeviceSecretUnavailableException("Gagal membuka secret perangkat.")
        }
      if (decrypted.size != DEVICE_SECRET_LEN) {
        throw DeviceSecretResetException()
      }
      return decrypted.copyOf()
    } finally {
      blob.fill(0)
      iv?.fill(0)
      ciphertext?.fill(0)
      decrypted?.fill(0)
    }
  }

  private fun writeAtomically(iv: ByteArray, ciphertext: ByteArray) {
    val tmpFile = File(vaultDir, "$SEALED_SECRET_FILE.tmp")
    FileOutputStream(tmpFile).use { fos ->
      fos.write(iv)
      fos.write(ciphertext)
      fos.fd.sync()
    }
    try {
      Files.move(
        tmpFile.toPath(),
        sealedFile.toPath(),
        StandardCopyOption.REPLACE_EXISTING,
        StandardCopyOption.ATOMIC_MOVE,
      )
    } catch (_: IOException) {
      if (!tmpFile.renameTo(sealedFile)) {
        tmpFile.delete()
        throw DeviceSecretUnavailableException("Gagal menyimpan secret perangkat secara atomik.")
      }
    }
  }

  companion object {
    const val VAULT_SUBDIR = "atago_vault"
    const val SEALED_SECRET_FILE = "device_secret.sealed"
    const val DEVICE_SECRET_LEN = 32
    private const val GCM_TAG_LEN_BYTES = 16

    fun defaultVaultDir(context: Context): File = File(context.noBackupFilesDir, VAULT_SUBDIR)
  }
}
