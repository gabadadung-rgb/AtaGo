package id.atago.pos.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import id.atago.pos.R
import id.atago.pos.ffi.FfiReceiptViewState
import id.atago.pos.ffi.FfiStepUpReason
import id.atago.pos.hal.EscPosReceiptEncoder
import id.atago.pos.hal.PrinterHealth
import id.atago.pos.ui.theme.NumericTabularStyle
import id.atago.pos.ui.theme.ReceiptMonoStyle
import androidx.compose.runtime.DisposableEffect
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import id.atago.pos.ffi.FfiCatalogItemView

/**
 * In-window M3 modal container so `MainActivity`'s `FLAG_SECURE` protects sensitive
 * modals (especially [StepUpVoidModal]) without spawning an unprotected secondary window.
 */
@Composable
private fun PosModalContainer(
  title: String,
  onDismiss: () -> Unit,
  content: @Composable ColumnScope.() -> Unit,
) {
  DisposableEffect(Unit) {
    HardwareScanBlocker.acquire()
    onDispose { HardwareScanBlocker.release() }
  }
  BackHandler(onBack = onDismiss)
  val backdropInteraction = remember { MutableInteractionSource() }

  Box(
    modifier = Modifier.fillMaxSize().padding(0.dp),
    contentAlignment = Alignment.Center,
  ) {
    Box(
      modifier =
        Modifier.fillMaxSize()
          .background(MaterialTheme.colorScheme.scrim.copy(alpha = 0.52f))
          .clickable(
            interactionSource = backdropInteraction,
            indication = null,
            onClick = onDismiss,
          )
    )
    Surface(
      shape = MaterialTheme.shapes.large,
      color = MaterialTheme.colorScheme.surface,
      tonalElevation = 6.dp,
      shadowElevation = 8.dp,
      modifier =
        Modifier.fillMaxWidth()
          .padding(16.dp)
          .widthIn(max = 480.dp)
          .pointerInput(Unit) {
            awaitPointerEventScope {
              while (true) {
                val event = awaitPointerEvent()
                event.changes.forEach { it.consume() }
              }
            }
          },
    ) {
      Column(
        modifier = Modifier.padding(20.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
      ) {
        Text(text = title, style = MaterialTheme.typography.titleLarge)
        content()
      }
    }
  }
}

@Composable
fun CashCheckoutDialog(
  totalFormatted: String,
  totalMinor: Long,
  cashInputDigits: String,
  onCashDigitsChanged: (String) -> Unit,
  onExactCash: () -> Unit,
  onConfirm: () -> Unit,
  onDismiss: () -> Unit,
) {
  PosModalContainer(
    title = stringResource(R.string.checkout_sheet_title),
    onDismiss = onDismiss,
  ) {
    Text(
      text = "${stringResource(R.string.cart_total_label)}: $totalFormatted",
      style = MaterialTheme.typography.titleMedium,
      color = MaterialTheme.colorScheme.primary,
    )
    OutlinedTextField(
      value = cashInputDigits,
      onValueChange = onCashDigitsChanged,
      label = { Text(stringResource(R.string.checkout_cash_received_label)) },
      singleLine = true,
      keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
      textStyle = NumericTabularStyle,
      modifier = Modifier.fillMaxWidth().testTag("checkout_cash_input"),
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
      OutlinedButton(
        onClick = onExactCash,
        modifier =
          Modifier.minimumInteractiveComponentSize().testTag("checkout_exact_cash_button"),
      ) {
        Text(stringResource(R.string.checkout_exact_cash_button))
      }
      OutlinedButton(
        onClick = { onCashDigitsChanged("100000") },
        modifier = Modifier.minimumInteractiveComponentSize().testTag("checkout_100k_button"),
      ) {
        Text("Rp 100.000")
      }
    }
    Spacer(modifier = Modifier.height(4.dp))
    Row(
      modifier = Modifier.fillMaxWidth(),
      horizontalArrangement = Arrangement.End,
    ) {
      TextButton(
        onClick = onDismiss,
        modifier = Modifier.minimumInteractiveComponentSize().testTag("checkout_cancel_button"),
      ) {
        Text(stringResource(R.string.stepup_cancel_button))
      }
      val parsed = cashInputDigits.toLongOrNull() ?: 0L
      Button(
        onClick = onConfirm,
        enabled = parsed >= totalMinor && totalMinor > 0L,
        modifier =
          Modifier.padding(start = 8.dp)
            .minimumInteractiveComponentSize()
            .testTag("checkout_confirm_button"),
      ) {
        Text(stringResource(R.string.checkout_confirm_button))
      }
    }
  }
}

@Composable
fun ReceiptPreviewDialog(
  receipt: FfiReceiptViewState,
  printerHealth: PrinterHealth,
  printerMessage: String?,
  onPrint: () -> Unit,
  onReprint: () -> Unit,
  onRequestVoidStepUp: (String) -> Unit,
  onDismiss: () -> Unit,
  storeLogoPath: String? = null,
  storeAddress: String = "",
) {
  val receiptText =
    remember(receipt, storeAddress) {
      EscPosReceiptEncoder.renderPlainText(receipt, storeAddress = storeAddress)
    }

  PosModalContainer(
    title = stringResource(R.string.receipt_sheet_title),
    onDismiss = onDismiss,
  ) {
    val statusLabel =
      when (printerHealth) {
        PrinterHealth.READY -> stringResource(R.string.printer_status_ready)
        PrinterHealth.DISCONNECTED -> stringResource(R.string.printer_status_disconnected)
        PrinterHealth.PAPER_OUT -> stringResource(R.string.printer_error_paper_out)
      }
    Card(
      colors =
        CardDefaults.cardColors(
          containerColor =
            if (printerHealth == PrinterHealth.READY) MaterialTheme.colorScheme.primaryContainer
            else MaterialTheme.colorScheme.errorContainer
        )
    ) {
      Text(
        text = printerMessage ?: statusLabel,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.padding(10.dp).testTag("receipt_printer_status"),
      )
    }

    if (!storeLogoPath.isNullOrBlank()) {
      id.atago.pos.ui.components.ThermalPaperPreview(
        lines = receiptText.lines(),
        storeLogoPath = storeLogoPath,
        storeAddress = "",
        modifier = Modifier.testTag("receipt_verbatim_text"),
      )
    } else {
      Text(
        text = receiptText,
        style = ReceiptMonoStyle,
        color = MaterialTheme.colorScheme.onSurface,
        modifier =
          Modifier.fillMaxWidth()
            .background(
              MaterialTheme.colorScheme.surfaceVariant,
              shape = MaterialTheme.shapes.small,
            )
            .padding(12.dp)
            .testTag("receipt_verbatim_text"),
      )
    }

    Row(
      modifier = Modifier.fillMaxWidth(),
      horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      Button(
        onClick = onPrint,
        modifier =
          Modifier.weight(1f)
            .minimumInteractiveComponentSize()
            .testTag("receipt_print_button"),
      ) {
        Text(stringResource(R.string.receipt_print_button))
      }
      OutlinedButton(
        onClick = onReprint,
        modifier =
          Modifier.weight(1f)
            .minimumInteractiveComponentSize()
            .testTag("receipt_reprint_button"),
      ) {
        Text(stringResource(R.string.receipt_reprint_button))
      }
    }

    if (!receipt.isReversal) {
      OutlinedButton(
        onClick = { onRequestVoidStepUp(receipt.eventIdHex) },
        modifier =
          Modifier.fillMaxWidth()
            .minimumInteractiveComponentSize()
            .testTag("receipt_void_button"),
      ) {
        Text(
          text = stringResource(R.string.receipt_void_button),
          color = MaterialTheme.colorScheme.error,
        )
      }
    }

    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
      TextButton(
        onClick = onDismiss,
        modifier = Modifier.minimumInteractiveComponentSize().testTag("receipt_close_button"),
      ) {
        Text(stringResource(R.string.receipt_close_button))
      }
    }
  }
}

@Composable
fun StepUpVoidModal(
  initialReason: FfiStepUpReason,
  isBusy: Boolean,
  onSubmit: (approverActorIdHex: String, approverPinBytes: ByteArray, reason: FfiStepUpReason) -> Unit,
  onDismiss: () -> Unit,
) {
  var approverId by rememberSaveable { mutableStateOf("actor-spv-01") }
  var selectedReason by remember { mutableStateOf(initialReason) }

  PosModalContainer(
    title = stringResource(R.string.stepup_title),
    onDismiss = onDismiss,
  ) {
    Text(
      text = stringResource(R.string.stepup_desc),
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    OutlinedTextField(
      value = approverId,
      onValueChange = { approverId = it },
      label = { Text(stringResource(R.string.stepup_approver_id_label)) },
      singleLine = true,
      modifier = Modifier.fillMaxWidth().testTag("stepup_approver_input"),
    )
    Text(
      text = stringResource(R.string.stepup_reason_label),
      style = MaterialTheme.typography.labelLarge,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
      listOf(
          FfiStepUpReason.STOCK_ADJUSTMENT_OVER_THRESHOLD,
          FfiStepUpReason.DISCOUNT_OVER_THRESHOLD,
        )
        .forEach { reason ->
          FilterChip(
            selected = selectedReason == reason,
            onClick = { selectedReason = reason },
            label = { Text(reason.label) },
          )
        }
    }
    SecurePinKeypad(
      submitLabel = stringResource(R.string.stepup_confirm_button),
      enabled = approverId.isNotBlank(),
      isBusy = isBusy,
      submitButtonTag = "stepup_confirm_button",
      keyTagPrefix = "stepup_pin",
      onSubmitPin = { pinBytes -> onSubmit(approverId.trim(), pinBytes, selectedReason) },
    )
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
      TextButton(
        onClick = onDismiss,
        modifier = Modifier.minimumInteractiveComponentSize().testTag("stepup_cancel_button"),
      ) {
        Text(stringResource(R.string.stepup_cancel_button))
      }
    }
  }
}

@Composable
fun ManualBarcodeDialog(
  onSubmitBarcode: (String) -> Unit,
  onDismiss: () -> Unit,
) {
  var barcodeInput by rememberSaveable { mutableStateOf("") }
  PosModalContainer(
    title = stringResource(R.string.action_manual_barcode),
    onDismiss = onDismiss,
  ) {
    OutlinedTextField(
      value = barcodeInput,
      onValueChange = { barcodeInput = it },
      label = { Text("SKU / EAN Barcode") },
      singleLine = true,
      modifier = Modifier.fillMaxWidth().testTag("barcode_manual_input"),
    )
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
      TextButton(
        onClick = onDismiss,
        modifier = Modifier.minimumInteractiveComponentSize(),
      ) {
        Text(stringResource(R.string.stepup_cancel_button))
      }
      Button(
        onClick = {
          onSubmitBarcode(barcodeInput)
          onDismiss()
        },
        enabled = barcodeInput.isNotBlank(),
        modifier =
          Modifier.padding(start = 8.dp)
            .minimumInteractiveComponentSize()
            .testTag("barcode_submit_button"),
      ) {
        Text("Tambah")
      }
    }
  }
}

/**
 * Form tambah produk ringkas (tanpa field harga modal / HPP) dengan kontras aman Light & Dark mode.
 */
@Composable
fun AddProductDialog(
  isBusy: Boolean,
  errorMessage: String?,
  onSubmit: (itemName: String, sellingPriceDigits: String, sku: String) -> Unit,
  onDismiss: () -> Unit,
) {
  var nameInput by rememberSaveable { mutableStateOf("") }
  var priceInput by rememberSaveable { mutableStateOf("") }
  var skuInput by rememberSaveable { mutableStateOf("") }
  val localValid = nameInput.trim().isNotEmpty() && (priceInput.toLongOrNull() ?: 0L) > 0L

  PosModalContainer(
    title = stringResource(R.string.add_product_title),
    onDismiss = onDismiss,
  ) {
    id.atago.pos.ui.components.AtaGoOutlinedTextField(
      value = nameInput,
      onValueChange = { nameInput = it },
      label = { Text(stringResource(R.string.add_product_name_label)) },
      placeholder = { Text(stringResource(R.string.add_product_name_placeholder)) },
      singleLine = true,
      enabled = !isBusy,
      modifier = Modifier.fillMaxWidth().testTag("add_product_name_input"),
    )
    id.atago.pos.ui.components.AtaGoOutlinedTextField(
      value = priceInput,
      onValueChange = { raw -> priceInput = raw.filter { it.isDigit() } },
      label = { Text(stringResource(R.string.add_product_price_label)) },
      placeholder = { Text(stringResource(R.string.add_product_price_placeholder)) },
      singleLine = true,
      enabled = !isBusy,
      keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
      textStyle = NumericTabularStyle,
      modifier = Modifier.fillMaxWidth().testTag("add_product_price_input"),
    )
    id.atago.pos.ui.components.AtaGoOutlinedTextField(
      value = skuInput,
      onValueChange = { skuInput = it },
      label = { Text(stringResource(R.string.add_product_sku_label)) },
      placeholder = { Text(stringResource(R.string.add_product_sku_placeholder)) },
      singleLine = true,
      enabled = !isBusy,
      modifier = Modifier.fillMaxWidth().testTag("add_product_sku_input"),
    )
    if (!errorMessage.isNullOrBlank()) {
      Text(
        text = errorMessage,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.error,
        modifier = Modifier.testTag("add_product_error_text"),
      )
    }
    Row(
      modifier = Modifier.fillMaxWidth(),
      horizontalArrangement = Arrangement.End,
    ) {
      TextButton(
        onClick = onDismiss,
        enabled = !isBusy,
        modifier = Modifier.minimumInteractiveComponentSize().testTag("add_product_cancel_button"),
      ) {
        Text(stringResource(R.string.stepup_cancel_button))
      }
      Button(
        onClick = { onSubmit(nameInput, priceInput, skuInput) },
        enabled = !isBusy && localValid,
        modifier =
          Modifier.padding(start = 8.dp)
            .minimumInteractiveComponentSize()
            .testTag("add_product_save_button"),
      ) {
        Text(stringResource(R.string.add_product_save_button))
      }
    }
  }
}

@Composable
fun EditProductDialog(
  item: FfiCatalogItemView,
  isBusy: Boolean,
  errorMessage: String?,
  onSubmit: (itemName: String, sellingPriceDigits: String, sku: String) -> Unit,
  onDeactivate: () -> Unit,
  onDismiss: () -> Unit,
) {
  var nameInput by rememberSaveable(item.itemIdHex) { mutableStateOf(item.itemName.orEmpty()) }
  var priceInput by rememberSaveable(item.itemIdHex) {
    mutableStateOf(item.sellingPriceMinor.toString())
  }
  var skuInput by rememberSaveable(item.itemIdHex) { mutableStateOf(item.sku.orEmpty()) }
  var confirmDeactivate by rememberSaveable(item.itemIdHex) { mutableStateOf(false) }
  val localValid = nameInput.trim().isNotEmpty() && (priceInput.toLongOrNull() ?: 0L) > 0L

  PosModalContainer(
    title =
      if (confirmDeactivate) {
        stringResource(R.string.edit_product_deactivate_confirm_title)
      } else {
        stringResource(R.string.edit_product_title)
      },
    onDismiss = {
      if (confirmDeactivate) {
        confirmDeactivate = false
      } else {
        onDismiss()
      }
    },
  ) {
    if (confirmDeactivate) {
      Text(
        text = stringResource(R.string.edit_product_deactivate_confirm_desc),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
      if (!errorMessage.isNullOrBlank()) {
        Text(
          text = errorMessage,
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.error,
          modifier = Modifier.testTag("edit_product_error_text"),
        )
      }
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
      ) {
        TextButton(
          onClick = { confirmDeactivate = false },
          enabled = !isBusy,
          modifier = Modifier.minimumInteractiveComponentSize(),
        ) {
          Text(stringResource(R.string.stepup_cancel_button))
        }
        Button(
          onClick = onDeactivate,
          enabled = !isBusy,
          colors =
            ButtonDefaults.buttonColors(
              containerColor = MaterialTheme.colorScheme.error,
              contentColor = MaterialTheme.colorScheme.onError,
            ),
          modifier =
            Modifier.padding(start = 8.dp)
              .minimumInteractiveComponentSize()
              .testTag("edit_product_confirm_deactivate_button"),
        ) {
          Text(stringResource(R.string.edit_product_deactivate_confirm_yes))
        }
      }
    } else {
      id.atago.pos.ui.components.AtaGoOutlinedTextField(
        value = nameInput,
        onValueChange = { nameInput = it },
        label = { Text(stringResource(R.string.add_product_name_label)) },
        placeholder = { Text(stringResource(R.string.add_product_name_placeholder)) },
        singleLine = true,
        enabled = !isBusy,
        modifier = Modifier.fillMaxWidth().testTag("edit_product_name_input"),
      )
      id.atago.pos.ui.components.AtaGoOutlinedTextField(
        value = priceInput,
        onValueChange = { raw -> priceInput = raw.filter { it.isDigit() } },
        label = { Text(stringResource(R.string.add_product_price_label)) },
        placeholder = { Text(stringResource(R.string.add_product_price_placeholder)) },
        singleLine = true,
        enabled = !isBusy,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        textStyle = NumericTabularStyle,
        modifier = Modifier.fillMaxWidth().testTag("edit_product_price_input"),
      )
      id.atago.pos.ui.components.AtaGoOutlinedTextField(
        value = skuInput,
        onValueChange = { skuInput = it },
        label = { Text(stringResource(R.string.add_product_sku_label)) },
        placeholder = { Text(stringResource(R.string.add_product_sku_placeholder)) },
        singleLine = true,
        enabled = !isBusy,
        modifier = Modifier.fillMaxWidth().testTag("edit_product_sku_input"),
      )
      Text(
        text = stringResource(R.string.edit_product_sku_keep_hint),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
      if (!errorMessage.isNullOrBlank()) {
        Text(
          text = errorMessage,
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.error,
          modifier = Modifier.testTag("edit_product_error_text"),
        )
      }
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
      ) {
        TextButton(
          onClick = onDismiss,
          enabled = !isBusy,
          modifier = Modifier.minimumInteractiveComponentSize(),
        ) {
          Text(stringResource(R.string.stepup_cancel_button))
        }
        Button(
          onClick = { onSubmit(nameInput, priceInput, skuInput) },
          enabled = !isBusy && localValid,
          modifier =
            Modifier.padding(start = 8.dp)
              .minimumInteractiveComponentSize()
              .testTag("edit_product_save_button"),
        ) {
          Text(stringResource(R.string.add_product_save_button))
        }
      }
      HorizontalDivider()
      TextButton(
        onClick = { confirmDeactivate = true },
        enabled = !isBusy,
        modifier =
          Modifier.fillMaxWidth()
            .minimumInteractiveComponentSize()
            .testTag("edit_product_deactivate_button"),
      ) {
        Text(
          text = stringResource(R.string.edit_product_deactivate_button),
          color = MaterialTheme.colorScheme.error,
        )
      }
    }
  }
}

/**
 * Pratinjau kop struk toko (logo grayscale + alamat multi-baris dari pendaftaran) tanpa perlu
 * transaksi. Hanya menampilkan data profil toko yang tersimpan; tidak ada data barang/harga palsu.
 */
@Composable
fun StoreReceiptPreviewDialog(
  storeName: String,
  storeAddress: String,
  storeLogoPath: String?,
  onDismiss: () -> Unit,
) {
  PosModalContainer(
    title = stringResource(R.string.store_receipt_preview_title),
    onDismiss = onDismiss,
  ) {
    Text(
      text = stringResource(R.string.store_receipt_preview_note),
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    val rule = "-".repeat(32)
    id.atago.pos.ui.components.ThermalPaperPreview(
      lines = listOf(storeName, rule, "Rincian belanja tercetak di sini", rule, "Terima kasih"),
      storeLogoPath = storeLogoPath,
      storeAddress = storeAddress,
      modifier = Modifier.testTag("store_receipt_preview"),
    )
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
      TextButton(
        onClick = onDismiss,
        modifier = Modifier.minimumInteractiveComponentSize().testTag("store_receipt_close_button"),
      ) {
        Text(stringResource(R.string.receipt_close_button))
      }
    }
  }
}
