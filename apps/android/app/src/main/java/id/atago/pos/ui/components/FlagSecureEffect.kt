package id.atago.pos.ui.components

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.WindowManager
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.platform.LocalContext

/**
 * Enables `WindowManager.LayoutParams.FLAG_SECURE` while this composable is in composition.
 * Used on every PIN screen, step-up supervisor modal, and recovery code screen.
 */
@Composable
fun FlagSecureEffect(enabled: Boolean = true) {
  val context = LocalContext.current
  DisposableEffect(context, enabled) {
    val activity = context.findActivity()
    if (enabled) {
      activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
    onDispose {
      if (enabled) {
        activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
      }
    }
  }
}

private tailrec fun Context.findActivity(): Activity? =
  when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
  }
