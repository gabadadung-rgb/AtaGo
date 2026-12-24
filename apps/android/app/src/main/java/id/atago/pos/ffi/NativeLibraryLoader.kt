package id.atago.pos.ffi

/**
 * Loads `libatago_ffi.so` once on demand and reports accurately whether native Rust FFI is active.
 */
object NativeLibraryLoader {
  private const val LIBRARY_NAME = "atago_mobile_ffi"

  @Volatile
  private var attempted: Boolean = false

  @Volatile
  private var loaded: Boolean = false

  fun isLoaded(): Boolean {
    if (!attempted) {
      synchronized(this) {
        if (!attempted) {
          loaded =
            try {
              System.loadLibrary(LIBRARY_NAME)
              true
            } catch (_: UnsatisfiedLinkError) {
              false
            } catch (_: SecurityException) {
              false
            }
          attempted = true
        }
      }
    }
    return loaded
  }
}
