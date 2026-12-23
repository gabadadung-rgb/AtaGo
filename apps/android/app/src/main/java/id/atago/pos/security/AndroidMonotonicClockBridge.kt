package id.atago.pos.security

import android.os.SystemClock

/**
 * Thrown when the host monotonic clock is unavailable or reports an invalid negative reading.
 */
class MonotonicClockUnavailableException(message: String) : Exception(message)

/**
 * Suspend-aware monotonic clock port matching `crates/atago-ffi/src/clock.rs::FfiMonotonicClockBridge`.
 */
interface MonotonicClockPort {
  /** Returns milliseconds elapsed since boot including deep sleep. */
  fun nowMonoMs(): ULong
}

/**
 * Android monotonic clock bridge strictly backed by [SystemClock.elapsedRealtime] (`ADR-0177`).
 *
 * Continues ticking during deep sleep and is immune to NTP / manual wall-clock jumps.
 * NEVER uses `System.currentTimeMillis()`, `SystemClock.uptimeMillis()`, or `System.nanoTime()`.
 */
class AndroidMonotonicClockBridge(
  private val elapsedRealtimeMsProvider: () -> Long = { SystemClock.elapsedRealtime() },
) : MonotonicClockPort {

  override fun nowMonoMs(): ULong {
    val rawMs = elapsedRealtimeMsProvider()
    if (rawMs < 0L) {
      throw MonotonicClockUnavailableException("Jam monotonik perangkat belum tersedia.")
    }
    return rawMs.toULong()
  }

  /**
   * Detects whether a reboot / monotonic rollback occurred compared to a previously observed anchor.
   */
  fun didRollbackSince(previousMonoMs: ULong): Boolean = nowMonoMs() < previousMonoMs

  /**
   * Returns true if at least [idleTimeoutMs] milliseconds elapsed since [lastActivityMonoMs]
   * OR if a monotonic rollback occurred (fail-closed lock).
   */
  fun isIdleExpiredOrRolledBack(lastActivityMonoMs: ULong, idleTimeoutMs: ULong): Boolean {
    val now = nowMonoMs()
    if (now < lastActivityMonoMs) return true
    return (now - lastActivityMonoMs) >= idleTimeoutMs
  }
}
