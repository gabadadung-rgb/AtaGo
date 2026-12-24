package id.atago.pos.security

import uniffi.atago_ffi.FfiClientException
import uniffi.atago_ffi.FfiDeviceSecretBridge
import uniffi.atago_ffi.FfiMonotonicClockBridge

/**
 * Adapts [DeviceSecretStoragePort] (StrongBox/TEE AES-256-GCM wrapping key)
 * to the UniFFI-generated [FfiDeviceSecretBridge] foreign trait.
 */
class UniffiDeviceSecretBridge(
  private val delegate: DeviceSecretStoragePort,
) : FfiDeviceSecretBridge {

  override fun loadOrCreateSecret(): ByteArray =
    try {
      delegate.loadOrCreateSecret()
    } catch (ex: DeviceSecretResetException) {
      throw FfiClientException.KeystoreReset(
        ex.message ?: "Kunci perangkat keras telah direset atau tidak lagi valid."
      )
    } catch (ex: DeviceSecretUnavailableException) {
      throw FfiClientException.HardwareSecurityRequired(
        ex.message ?: "StrongBox atau TEE tidak tersedia pada perangkat ini."
      )
    } catch (ex: Throwable) {
      throw FfiClientException.EngineFailure(
        ex.message ?: "Gagal membaca atau membuat secret perangkat."
      )
    }

  override fun loadExistingSecret(): ByteArray =
    try {
      delegate.loadExistingSecret()
    } catch (ex: DeviceSecretResetException) {
      throw FfiClientException.KeystoreReset(
        ex.message ?: "Kunci perangkat keras telah direset atau tidak lagi valid."
      )
    } catch (ex: DeviceSecretUnavailableException) {
      throw FfiClientException.HardwareSecurityRequired(
        ex.message ?: "StrongBox atau TEE tidak tersedia pada perangkat ini."
      )
    } catch (ex: Throwable) {
      throw FfiClientException.EngineFailure(
        ex.message ?: "Gagal membaca secret perangkat yang sudah ada."
      )
    }

  override fun destroySecret() {
    try {
      delegate.destroySecret()
    } catch (ex: Throwable) {
      throw FfiClientException.EngineFailure(
        ex.message ?: "Gagal menghapus secret perangkat."
      )
    }
  }
}

/**
 * Adapts [MonotonicClockPort] (`SystemClock.elapsedRealtime()`)
 * to the UniFFI-generated [FfiMonotonicClockBridge] foreign trait.
 */
class UniffiMonotonicClockBridge(
  private val delegate: MonotonicClockPort,
) : FfiMonotonicClockBridge {

  override fun nowMonoMs(): ULong =
    try {
      delegate.nowMonoMs()
    } catch (ex: MonotonicClockUnavailableException) {
      throw FfiClientException.EngineFailure(
        ex.message ?: "Jam monotonik perangkat belum tersedia."
      )
    } catch (ex: Throwable) {
      throw FfiClientException.EngineFailure(
        ex.message ?: "Gagal membaca jam monotonik perangkat."
      )
    }
}
