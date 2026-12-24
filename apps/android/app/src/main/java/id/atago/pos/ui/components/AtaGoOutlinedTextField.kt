package id.atago.pos.ui.components

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp

/**
 * Adaptive high-contrast [OutlinedTextField] wired strictly to semantic
 * [MaterialTheme.colorScheme] tokens so typed text, labels, placeholders,
 * borders, icons, cursor, and errors remain legible in both Light and Dark modes.
 */
@Composable
fun AtaGoOutlinedTextField(
  value: String,
  onValueChange: (String) -> Unit,
  modifier: Modifier = Modifier,
  enabled: Boolean = true,
  readOnly: Boolean = false,
  textStyle: TextStyle = LocalTextStyle.current,
  label: @Composable (() -> Unit)? = null,
  placeholder: @Composable (() -> Unit)? = null,
  leadingIcon: @Composable (() -> Unit)? = null,
  trailingIcon: @Composable (() -> Unit)? = null,
  supportingText: @Composable (() -> Unit)? = null,
  isError: Boolean = false,
  visualTransformation: VisualTransformation = VisualTransformation.None,
  keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
  keyboardActions: KeyboardActions = KeyboardActions.Default,
  singleLine: Boolean = false,
  maxLines: Int = if (singleLine) 1 else Int.MAX_VALUE,
  minLines: Int = 1,
  shape: Shape = RoundedCornerShape(12.dp),
) {
  val scheme = MaterialTheme.colorScheme
  val colors =
    OutlinedTextFieldDefaults.colors(
      focusedTextColor = scheme.onSurface,
      unfocusedTextColor = scheme.onSurface,
      disabledTextColor = scheme.onSurface.copy(alpha = 0.6f),
      errorTextColor = scheme.onSurface,
      focusedContainerColor = scheme.surface,
      unfocusedContainerColor = scheme.surface,
      disabledContainerColor = scheme.surfaceVariant,
      errorContainerColor = scheme.surface,
      cursorColor = scheme.primary,
      errorCursorColor = scheme.error,
      focusedBorderColor = scheme.primary,
      unfocusedBorderColor = scheme.outline,
      disabledBorderColor = scheme.outline.copy(alpha = 0.5f),
      errorBorderColor = scheme.error,
      focusedLabelColor = scheme.primary,
      unfocusedLabelColor = scheme.onSurfaceVariant,
      disabledLabelColor = scheme.onSurfaceVariant.copy(alpha = 0.7f),
      errorLabelColor = scheme.error,
      focusedPlaceholderColor = scheme.onSurfaceVariant,
      unfocusedPlaceholderColor = scheme.onSurfaceVariant,
      disabledPlaceholderColor = scheme.onSurfaceVariant.copy(alpha = 0.6f),
      errorPlaceholderColor = scheme.onSurfaceVariant,
      focusedLeadingIconColor = scheme.onSurfaceVariant,
      unfocusedLeadingIconColor = scheme.onSurfaceVariant,
      disabledLeadingIconColor = scheme.onSurfaceVariant.copy(alpha = 0.6f),
      errorLeadingIconColor = scheme.error,
      focusedTrailingIconColor = scheme.onSurfaceVariant,
      unfocusedTrailingIconColor = scheme.onSurfaceVariant,
      disabledTrailingIconColor = scheme.onSurfaceVariant.copy(alpha = 0.6f),
      errorTrailingIconColor = scheme.error,
      focusedSupportingTextColor = scheme.onSurfaceVariant,
      unfocusedSupportingTextColor = scheme.onSurfaceVariant,
      disabledSupportingTextColor = scheme.onSurfaceVariant.copy(alpha = 0.6f),
      errorSupportingTextColor = scheme.error,
    )

  OutlinedTextField(
    value = value,
    onValueChange = onValueChange,
    modifier = modifier,
    enabled = enabled,
    readOnly = readOnly,
    textStyle = textStyle.copy(color = if (enabled) scheme.onSurface else scheme.onSurface.copy(alpha = 0.6f)),
    label = label,
    placeholder = placeholder,
    leadingIcon = leadingIcon,
    trailingIcon = trailingIcon,
    supportingText = supportingText,
    isError = isError,
    visualTransformation = visualTransformation,
    keyboardOptions = keyboardOptions,
    keyboardActions = keyboardActions,
    singleLine = singleLine,
    maxLines = maxLines,
    minLines = minLines,
    shape = shape,
    colors = colors,
  )
}
