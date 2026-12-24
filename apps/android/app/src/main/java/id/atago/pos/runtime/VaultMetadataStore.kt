package id.atago.pos.runtime

import android.content.Context
import id.atago.pos.BuildConfig
import id.atago.pos.security.AndroidDeviceSecretBridge
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Properties

/**
 * Non-secret device bootstrap metadata persisted in `noBackupFilesDir` after onboarding succeeds.
 * Never stores PINs, DEKs, recovery codes, or signing seeds.
 */
data class VaultBootstrapMetadata(
  val tenantIdHex: String,
  val deviceIdHex: String,
  val storeName: String,
  val serverBaseUrl: String,
  val spkiPinsBase64: List<String>,
  val isHighValueTier: Boolean,
)

/**
 * Local-only store receipt branding profile (address + internal sanitized logo path).
 * Stored strictly on-device; never sent over `POST /v1/genesis/direct` or any sync wire contract.
 */
data class StoreReceiptProfile(
  val storeAddress: String = "",
  val logoPath: String? = null,
) {
  val hasLogo: Boolean get() = !logoPath.isNullOrBlank()
  val hasAddress: Boolean get() = storeAddress.isNotBlank()
}

/**
 * Atomic file store for [VaultBootstrapMetadata] (strictly non-secret config only).
 */
class VaultMetadataStore(
  private val vaultDir: File,
) {
  constructor(context: Context) : this(AndroidDeviceSecretBridge.defaultVaultDir(context))

  private val metadataFile: File = File(vaultDir, METADATA_FILE)

  fun load(): VaultBootstrapMetadata? {
    if (!metadataFile.isFile) return null
    val props = Properties()
    return runCatching {
      metadataFile.inputStream().use { props.load(it) }
      val tenant = props.getProperty(KEY_TENANT_ID).orEmpty().trim()
      val device = props.getProperty(KEY_DEVICE_ID).orEmpty().trim()
      val storeName = props.getProperty(KEY_STORE_NAME).orEmpty().trim()
      val serverUrl = props.getProperty(KEY_SERVER_URL).orEmpty().trim()
        .ifEmpty { defaultServerConfig().serverBaseUrl }
      val pinsRaw = props.getProperty(KEY_SPKI_PINS).orEmpty().trim()
      val pins = parsePinsCsv(pinsRaw).ifEmpty { defaultServerConfig().spkiPinsBase64 }
      val isHighValue = props.getProperty(KEY_HIGH_VALUE).equals("true", ignoreCase = true)
      if (tenant.isEmpty() || device.isEmpty() || storeName.isEmpty()) return null
      VaultBootstrapMetadata(
        tenantIdHex = tenant,
        deviceIdHex = device,
        storeName = storeName,
        serverBaseUrl = serverUrl,
        spkiPinsBase64 = pins,
        isHighValueTier = isHighValue,
      )
    }.getOrNull()
  }

  fun save(meta: VaultBootstrapMetadata) {
    if (!vaultDir.exists()) {
      vaultDir.mkdirs()
    }
    val props = Properties()
    if (metadataFile.isFile) {
      runCatching { metadataFile.inputStream().use { props.load(it) } }
    }
    props.setProperty(KEY_TENANT_ID, meta.tenantIdHex)
    props.setProperty(KEY_DEVICE_ID, meta.deviceIdHex)
    props.setProperty(KEY_STORE_NAME, meta.storeName)
    props.setProperty(KEY_SERVER_URL, meta.serverBaseUrl)
    props.setProperty(KEY_SPKI_PINS, meta.spkiPinsBase64.joinToString(","))
    props.setProperty(KEY_HIGH_VALUE, meta.isHighValueTier.toString())
    val tmp = File(vaultDir, "$METADATA_FILE.tmp")
    FileOutputStream(tmp).use { fos ->
      props.store(fos, "AtaGO non-secret vault bootstrap metadata")
      fos.fd.sync()
    }
    runCatching {
      Files.move(
        tmp.toPath(),
        metadataFile.toPath(),
        StandardCopyOption.REPLACE_EXISTING,
        StandardCopyOption.ATOMIC_MOVE,
      )
    }.onFailure {
      if (!tmp.renameTo(metadataFile)) {
        tmp.delete()
      }
    }
  }

  fun loadServerConfig(): ServerConnectionConfig {
    val fallback = defaultServerConfig()
    if (!metadataFile.isFile) return fallback
    val props = Properties()
    return runCatching {
      metadataFile.inputStream().use { props.load(it) }
      val serverUrl = props.getProperty(KEY_SERVER_URL).orEmpty().trim()
        .ifEmpty { fallback.serverBaseUrl }
      val pinsRaw = props.getProperty(KEY_SPKI_PINS).orEmpty().trim()
      val pins = parsePinsCsv(pinsRaw).ifEmpty { fallback.spkiPinsBase64 }
      ServerConnectionConfig(
        serverBaseUrl = serverUrl,
        spkiPinsBase64 = pins,
        caPemBase64 = fallback.caPemBase64,
      )
    }.getOrDefault(fallback)
  }

  fun saveServerConfig(config: ServerConnectionConfig) {
    if (!vaultDir.exists()) {
      vaultDir.mkdirs()
    }
    val props = Properties()
    if (metadataFile.isFile) {
      runCatching { metadataFile.inputStream().use { props.load(it) } }
    }
    props.setProperty(KEY_SERVER_URL, config.serverBaseUrl.trim())
    props.setProperty(KEY_SPKI_PINS, config.spkiPinsBase64.joinToString(","))
    val tmp = File(vaultDir, "$METADATA_FILE.tmp")
    FileOutputStream(tmp).use { fos ->
      props.store(fos, "AtaGO non-secret vault bootstrap metadata")
      fos.fd.sync()
    }
    runCatching {
      Files.move(
        tmp.toPath(),
        metadataFile.toPath(),
        StandardCopyOption.REPLACE_EXISTING,
        StandardCopyOption.ATOMIC_MOVE,
      )
    }.onFailure {
      if (!tmp.renameTo(metadataFile)) {
        tmp.delete()
      }
    }
  }

  fun loadReceiptProfile(): StoreReceiptProfile {
    if (!metadataFile.isFile) return StoreReceiptProfile()
    val props = Properties()
    return runCatching {
      metadataFile.inputStream().use { props.load(it) }
      val address = props.getProperty(KEY_STORE_ADDRESS).orEmpty().trim()
      val logoPath = props.getProperty(KEY_STORE_LOGO_PATH).orEmpty().trim().ifEmpty { null }
      StoreReceiptProfile(storeAddress = address, logoPath = logoPath)
    }.getOrDefault(StoreReceiptProfile())
  }

  fun saveReceiptProfile(profile: StoreReceiptProfile) {
    if (!vaultDir.exists()) {
      vaultDir.mkdirs()
    }
    val props = Properties()
    if (metadataFile.isFile) {
      runCatching { metadataFile.inputStream().use { props.load(it) } }
    }
    props.setProperty(KEY_STORE_ADDRESS, profile.storeAddress.trim().take(MAX_STORE_ADDRESS_LENGTH))
    if (profile.logoPath.isNullOrBlank()) {
      props.remove(KEY_STORE_LOGO_PATH)
    } else {
      props.setProperty(KEY_STORE_LOGO_PATH, profile.logoPath.trim())
    }
    val tmp = File(vaultDir, "$METADATA_FILE.tmp")
    FileOutputStream(tmp).use { fos ->
      props.store(fos, "AtaGO non-secret vault bootstrap metadata")
      fos.fd.sync()
    }
    runCatching {
      Files.move(
        tmp.toPath(),
        metadataFile.toPath(),
        StandardCopyOption.REPLACE_EXISTING,
        StandardCopyOption.ATOMIC_MOVE,
      )
    }.onFailure {
      if (!tmp.renameTo(metadataFile)) {
        tmp.delete()
      }
    }
  }

  /**
   * Reusable update hook for store settings screen (address and/or logo path).
   */
  fun updateReceiptProfile(
    storeAddress: String? = null,
    logoPath: String? = null,
    replaceLogo: Boolean = false,
  ): StoreReceiptProfile {
    val current = loadReceiptProfile()
    val next =
      StoreReceiptProfile(
        storeAddress = storeAddress?.trim()?.take(MAX_STORE_ADDRESS_LENGTH) ?: current.storeAddress,
        logoPath = if (replaceLogo) logoPath?.trim()?.ifEmpty { null } else current.logoPath,
      )
    saveReceiptProfile(next)
    return next
  }

  fun clearReceiptLogo(): StoreReceiptProfile {
    val current = loadReceiptProfile()
    val next = current.copy(logoPath = null)
    saveReceiptProfile(next)
    return next
  }

  companion object {
    const val METADATA_FILE = "vault_bootstrap.properties"
    const val MAX_STORE_ADDRESS_LENGTH = 200
    private const val KEY_TENANT_ID = "tenant_id_hex"
    private const val KEY_DEVICE_ID = "device_id_hex"
    private const val KEY_STORE_NAME = "store_name"
    private const val KEY_SERVER_URL = "server_base_url"
    private const val KEY_SPKI_PINS = "spki_pins_b64"
    private const val KEY_HIGH_VALUE = "is_high_value_tier"
    private const val KEY_STORE_ADDRESS = "store_address"
    private const val KEY_STORE_LOGO_PATH = "store_logo_path"

    fun parsePinsCsv(raw: String): List<String> =
      if (raw.isBlank()) emptyList()
      else raw.split(",").map { it.trim() }.filter { it.isNotEmpty() }

    fun defaultServerConfig(): ServerConnectionConfig =
      ServerConnectionConfig(
        serverBaseUrl = BuildConfig.ATAGO_SERVER_BASE_URL.trim(),
        spkiPinsBase64 = parsePinsCsv(BuildConfig.ATAGO_SERVER_SPKI_PINS),
        caPemBase64 = BuildConfig.ATAGO_SERVER_CA_PEM_BASE64.trim(),
      )
  }
}

data class ServerConnectionConfig(
  val serverBaseUrl: String = "",
  val spkiPinsBase64: List<String> = emptyList(),
  val caPemBase64: String = "",
) {
  override fun toString(): String =
    "ServerConnectionConfig(hasServerUrl=${serverBaseUrl.isNotBlank()}, spkiPinCount=${spkiPinsBase64.size}, hasCaPem=${caPemBase64.isNotBlank()})"
}
