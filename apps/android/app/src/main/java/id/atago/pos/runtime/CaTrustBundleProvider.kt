package id.atago.pos.runtime

import id.atago.pos.ffi.FfiClientError
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Resolves the public X.509 CA trust bundle passed to the static OpenSSL TLS 1.3 stack in Rust.
 *
 * - When build-time `ATAGO_SERVER_CA_PEM_BASE64` is configured (dev self-signed / custom CA),
 *   decodes and validates it strictly.
 * - Otherwise (production), exports only public root CA issuers from the Android system
 *   [TrustManagerFactory] in memory so static OpenSSL on Android 17 verifies public certificates
 *   without relying on host `--prefix` CA paths.
 *
 * Never logs PEM contents and never touches private keys.
 */
object CaTrustBundleProvider {
  private const val PEM_BEGIN = "-----BEGIN CERTIFICATE-----"
  private const val PEM_END = "-----END CERTIFICATE-----"
  private const val PEM_LINE_LEN = 64

  fun resolveCaPemBytes(configuredBase64: String): ByteArray {
    val decoded = decodeCaPemBase64(configuredBase64)
    if (decoded != null) return decoded
    return loadSystemTrustBundlePem()
  }

  fun decodeCaPemBase64(rawBase64: String): ByteArray? {
    val compact = rawBase64.filterNot { it.isWhitespace() }
    if (compact.isEmpty()) return null
    val decoded =
      try {
        Base64.getDecoder().decode(compact)
      } catch (_: IllegalArgumentException) {
        throw FfiClientError.InvalidInput("Format Base64 sertifikat CA tidak valid.")
      }
    if (decoded.isEmpty()) {
      throw FfiClientError.InvalidInput("Bundle sertifikat CA tidak boleh kosong.")
    }
    val text = decoded.toString(StandardCharsets.US_ASCII)
    if (!text.contains(PEM_BEGIN) || !text.contains(PEM_END)) {
      throw FfiClientError.InvalidInput("Sertifikat CA bukan format PEM X.509 yang valid.")
    }
    return decoded
  }

  fun encodeCertificatesToPem(certs: Collection<X509Certificate>): ByteArray {
    if (certs.isEmpty()) {
      throw FfiClientError.InvalidInput("Daftar root CA sistem kosong.")
    }
    val encoder = Base64.getMimeEncoder(PEM_LINE_LEN, "\n".toByteArray(StandardCharsets.US_ASCII))
    val sb = StringBuilder(certs.size * 1024)
    for (cert in certs) {
      sb.append(PEM_BEGIN).append('\n')
      sb.append(encoder.encodeToString(cert.encoded)).append('\n')
      sb.append(PEM_END).append('\n')
    }
    return sb.toString().toByteArray(StandardCharsets.US_ASCII)
  }

  fun loadSystemTrustBundlePem(): ByteArray {
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    tmf.init(null as KeyStore?)
    val certs = ArrayList<X509Certificate>()
    for (tm in tmf.trustManagers) {
      if (tm is X509TrustManager) {
        certs.addAll(tm.acceptedIssuers)
      }
    }
    return encodeCertificatesToPem(certs)
  }
}
