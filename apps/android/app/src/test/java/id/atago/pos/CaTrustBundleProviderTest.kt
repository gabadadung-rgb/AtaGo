package id.atago.pos

import id.atago.pos.ffi.FfiClientError
import id.atago.pos.runtime.CaTrustBundleProvider
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class CaTrustBundleProviderTest {

  private fun firstSystemRootCert(): X509Certificate {
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    tmf.init(null as KeyStore?)
    for (tm in tmf.trustManagers) {
      if (tm is X509TrustManager && tm.acceptedIssuers.isNotEmpty()) {
        return tm.acceptedIssuers.first()
      }
    }
    throw IllegalStateException("No system root CA certificate available in test JVM")
  }

  @Test
  fun decodeCaPemBase64ReturnsNullWhenBlank() {
    assertNull(CaTrustBundleProvider.decodeCaPemBase64(""))
    assertNull(CaTrustBundleProvider.decodeCaPemBase64("   \n\t  "))
  }

  @Test
  fun decodeCaPemBase64RejectsInvalidBase64AndNonPem() {
    try {
      CaTrustBundleProvider.decodeCaPemBase64("!!!not-base64!!!")
      fail("Expected InvalidInput for malformed Base64")
    } catch (_: FfiClientError.InvalidInput) {
      // expected
    }

    val nonPemB64 = Base64.getEncoder().encodeToString("hello world".toByteArray(StandardCharsets.UTF_8))
    try {
      CaTrustBundleProvider.decodeCaPemBase64(nonPemB64)
      fail("Expected InvalidInput for non-PEM payload")
    } catch (_: FfiClientError.InvalidInput) {
      // expected
    }
  }

  @Test
  fun encodeCertificatesToPemRejectsEmptyCollection() {
    try {
      CaTrustBundleProvider.encodeCertificatesToPem(emptyList())
      fail("Expected InvalidInput for empty cert list")
    } catch (_: FfiClientError.InvalidInput) {
      // expected
    }
  }

  @Test
  fun encodeAndDecodeCaPemBase64RoundTripsRealCertificate() {
    val cert = firstSystemRootCert()
    val pemBytes = CaTrustBundleProvider.encodeCertificatesToPem(listOf(cert))
    val pemText = pemBytes.toString(StandardCharsets.US_ASCII)
    assertTrue(pemText.startsWith("-----BEGIN CERTIFICATE-----\n"))
    assertTrue(pemText.trimEnd().endsWith("-----END CERTIFICATE-----"))

    val b64 = Base64.getEncoder().encodeToString(pemBytes)
    val decoded = CaTrustBundleProvider.decodeCaPemBase64(b64)
    assertNotNull(decoded)
    assertArrayEquals(pemBytes, decoded)

    val resolved = CaTrustBundleProvider.resolveCaPemBytes(b64)
    assertArrayEquals(pemBytes, resolved)

    val systemBundle = CaTrustBundleProvider.resolveCaPemBytes("")
    assertTrue(systemBundle.toString(StandardCharsets.US_ASCII).contains("-----BEGIN CERTIFICATE-----"))
  }
}
