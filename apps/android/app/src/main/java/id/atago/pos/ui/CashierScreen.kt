package id.atago.pos.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.LockClock
import androidx.compose.material.icons.filled.PointOfSale
import androidx.compose.material.icons.filled.Print
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Remove
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.ShoppingCart
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import id.atago.pos.R
import id.atago.pos.ffi.FfiCatalogItemView
import id.atago.pos.ffi.FfiQtyInputRule
import id.atago.pos.hal.PrinterHealth
import id.atago.pos.ui.theme.NumericTabularStyle

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CashierScreen(
  uiState: PosUiState,
  viewModel: PosViewModel,
  modifier: Modifier = Modifier,
) {
  val context = LocalContext.current
  var showManualBarcodeDialog by rememberSaveable { mutableStateOf(false) }
  var permissionNotice by rememberSaveable { mutableStateOf<String?>(null) }

  val cameraPermissionLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
      if (granted) {
        showManualBarcodeDialog = true
      } else {
        permissionNotice = context.getString(R.string.hal_permission_denied)
        showManualBarcodeDialog = true
      }
    }

  val bluetoothPermissionLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
      if (granted) {
        viewModel.connectBluetoothPrinter(null)
      } else {
        permissionNotice = context.getString(R.string.hal_permission_denied)
      }
    }

  fun onScanBarcodeClick() {
    val granted =
      ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
        PackageManager.PERMISSION_GRANTED
    if (granted) {
      showManualBarcodeDialog = true
    } else {
      cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
    }
  }

  fun onConnectBluetoothClick() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      val granted =
        ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) ==
          PackageManager.PERMISSION_GRANTED
      if (granted) {
        viewModel.connectBluetoothPrinter(null)
      } else {
        bluetoothPermissionLauncher.launch(Manifest.permission.BLUETOOTH_CONNECT)
      }
    } else {
      viewModel.connectBluetoothPrinter(null)
    }
  }

  Box(modifier = modifier.fillMaxSize()) {
    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
      val isExpanded = maxWidth >= 700.dp

      Scaffold(
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        topBar = {
          TopAppBar(
            colors =
              TopAppBarDefaults.topAppBarColors(
                containerColor = MaterialTheme.colorScheme.surface,
                titleContentColor = MaterialTheme.colorScheme.onSurface,
              ),
            title = {
              Column {
                Text(
                  text = uiState.engineState.storeName,
                  style = MaterialTheme.typography.titleMedium,
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis,
                )
                Text(
                  text =
                    "${uiState.engineState.activeActorIdHex ?: "-"} • Epoch #${uiState.engineState.sessionEpoch}",
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            },
            actions = {
              IconButton(
                onClick = { viewModel.triggerIdleLock() },
                modifier = Modifier.minimumInteractiveComponentSize().testTag("idle_lock_button"),
              ) {
                Icon(
                  imageVector = Icons.Filled.LockClock,
                  contentDescription = "Simulasi Kunci Idle",
                )
              }
              OutlinedButton(
                onClick = { viewModel.lockShiftChange() },
                modifier =
                  Modifier.padding(end = 8.dp)
                    .minimumInteractiveComponentSize()
                    .testTag("shift_lock_button"),
              ) {
                Icon(
                  imageVector = Icons.Filled.SwapHoriz,
                  contentDescription = stringResource(R.string.action_lock_shift),
                  modifier = Modifier.padding(end = 4.dp),
                )
                Text(stringResource(R.string.action_lock_shift))
              }
            },
          )
        },
        bottomBar = {
          if (!isExpanded) {
            NavigationBar {
              PosBottomNavigationItems(
                activeTab = uiState.activeTab,
                pendingOutbox = uiState.engineState.outbox.pendingCount,
                onSelectTab = viewModel::selectTab,
              )
            }
          }
        },
      ) { innerPadding ->
        Row(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
          if (isExpanded) {
            NavigationRail {
              PosRailNavigationItems(
                activeTab = uiState.activeTab,
                pendingOutbox = uiState.engineState.outbox.pendingCount,
                onSelectTab = viewModel::selectTab,
              )
            }
          }

          Column(modifier = Modifier.weight(1f).fillMaxHeight()) {
            val banner = uiState.statusBanner ?: permissionNotice
            if (!banner.isNullOrBlank()) {
              Card(
                onClick = {
                  permissionNotice = null
                  viewModel.dismissBanner()
                },
                colors =
                  CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.secondaryContainer,
                    contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                  ),
                modifier =
                  Modifier.fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 6.dp)
                    .testTag("cashier_banner"),
              ) {
                Text(
                  text = banner,
                  style = MaterialTheme.typography.bodyMedium,
                  modifier = Modifier.padding(12.dp),
                )
              }
            }

            when (uiState.activeTab) {
              PosTab.CASHIER ->
                CashierRegisterContent(
                  uiState = uiState,
                  isExpanded = isExpanded,
                  viewModel = viewModel,
                  onScanBarcodeClick = ::onScanBarcodeClick,
                )
              PosTab.OUTBOX ->
                OutboxSyncContent(
                  uiState = uiState,
                  onSyncNow = viewModel::syncNow,
                  onOpenLastReceipt = {
                    uiState.lastPrintableReceipt?.let { viewModel.openReceiptPreview(it) }
                  },
                )
              PosTab.HARDWARE ->
                HardwareHalContent(
                  uiState = uiState,
                  onConnectBluetooth = ::onConnectBluetoothClick,
                  onTogglePaperOut = viewModel::simulatePrinterPaperOut,
                  onReprintLast = viewModel::reprintLastReceipt,
                  onTestBarcode = { viewModel.onBarcodeScanned("8991001000011") },
                )
            }
          }
        }
      }
    }

    if (uiState.checkoutDialogOpen) {
      CashCheckoutDialog(
        totalFormatted = uiState.engineState.cart.totalFormatted,
        totalMinor = uiState.engineState.cart.totalMinor,
        cashInputDigits = uiState.cashInputDigits,
        onCashDigitsChanged = viewModel::updateCashInputDigits,
        onExactCash = {
          viewModel.updateCashInputDigits(uiState.engineState.cart.totalMinor.toString())
        },
        onConfirm = viewModel::confirmCashCheckout,
        onDismiss = viewModel::dismissCheckoutSheet,
      )
    }

    val activeReceipt = uiState.activeReceipt
    if (uiState.receiptDialogOpen && activeReceipt != null) {
      ReceiptPreviewDialog(
        receipt = activeReceipt,
        printerHealth = uiState.printerHealth,
        printerMessage = uiState.printerMessage,
        onPrint = viewModel::printCurrentReceipt,
        onReprint = viewModel::reprintLastReceipt,
        onRequestVoidStepUp = viewModel::openStepUpVoidModal,
        onDismiss = viewModel::dismissReceiptDialog,
      )
    }

    if (uiState.stepUpDialogOpen) {
      StepUpVoidModal(
        initialReason = uiState.stepUpReason,
        isBusy = uiState.isBusy,
        onSubmit = viewModel::submitStepUpVoid,
        onDismiss = viewModel::dismissStepUpModal,
      )
    }

    if (showManualBarcodeDialog) {
      ManualBarcodeDialog(
        onSubmitBarcode = viewModel::onBarcodeScanned,
        onDismiss = { showManualBarcodeDialog = false },
      )
    }
  }
}

@Composable
private fun PosRailNavigationItems(
  activeTab: PosTab,
  pendingOutbox: Long,
  onSelectTab: (PosTab) -> Unit,
) {
  val tabs =
    listOf(
      Triple(PosTab.CASHIER, R.string.nav_cashier, Icons.Filled.PointOfSale),
      Triple(PosTab.OUTBOX, R.string.nav_outbox, Icons.Filled.Sync),
      Triple(PosTab.HARDWARE, R.string.nav_hardware, Icons.Filled.Settings),
    )
  tabs.forEach { (tab, labelRes, icon) ->
    val labelText = stringResource(labelRes)
    NavigationRailItem(
      selected = activeTab == tab,
      onClick = { onSelectTab(tab) },
      icon = { NavTabIcon(tab = tab, icon = icon, label = labelText, pendingOutbox = pendingOutbox) },
      label = { Text(labelText) },
      modifier = Modifier.testTag("nav_tab_${tab.name.lowercase()}"),
    )
  }
}

@Composable
private fun androidx.compose.foundation.layout.RowScope.PosBottomNavigationItems(
  activeTab: PosTab,
  pendingOutbox: Long,
  onSelectTab: (PosTab) -> Unit,
) {
  val tabs =
    listOf(
      Triple(PosTab.CASHIER, R.string.nav_cashier, Icons.Filled.PointOfSale),
      Triple(PosTab.OUTBOX, R.string.nav_outbox, Icons.Filled.Sync),
      Triple(PosTab.HARDWARE, R.string.nav_hardware, Icons.Filled.Settings),
    )
  tabs.forEach { (tab, labelRes, icon) ->
    val labelText = stringResource(labelRes)
    NavigationBarItem(
      selected = activeTab == tab,
      onClick = { onSelectTab(tab) },
      icon = { NavTabIcon(tab = tab, icon = icon, label = labelText, pendingOutbox = pendingOutbox) },
      label = { Text(labelText) },
      modifier = Modifier.testTag("nav_tab_${tab.name.lowercase()}"),
    )
  }
}

@Composable
private fun NavTabIcon(
  tab: PosTab,
  icon: androidx.compose.ui.graphics.vector.ImageVector,
  label: String,
  pendingOutbox: Long,
) {
  if (tab == PosTab.OUTBOX && pendingOutbox > 0L) {
    BadgedBox(badge = { Badge { Text(pendingOutbox.toString()) } }) {
      Icon(imageVector = icon, contentDescription = label)
    }
  } else {
    Icon(imageVector = icon, contentDescription = label)
  }
}

@Composable
private fun CashierRegisterContent(
  uiState: PosUiState,
  isExpanded: Boolean,
  viewModel: PosViewModel,
  onScanBarcodeClick: () -> Unit,
) {
  val filteredCatalog =
    remember(uiState.engineState.catalog, uiState.searchQuery) {
      val query = uiState.searchQuery.trim()
      if (query.isEmpty()) {
        uiState.engineState.catalog
      } else {
        uiState.engineState.catalog.filter {
          (it.itemName?.contains(query, ignoreCase = true) == true) ||
            (it.sku?.contains(query, ignoreCase = true) == true)
        }
      }
    }

  if (isExpanded) {
    Row(
      modifier = Modifier.fillMaxSize().padding(16.dp),
      horizontalArrangement = Arrangement.spacedBy(16.dp),
    ) {
      Column(modifier = Modifier.weight(1.3f).fillMaxHeight()) {
        SearchAndScanBar(
          searchQuery = uiState.searchQuery,
          onSearchChanged = viewModel::updateSearchQuery,
          onScanBarcode = onScanBarcodeClick,
        )
        Spacer(modifier = Modifier.height(12.dp))
        CatalogList(
          items = filteredCatalog,
          onAddItem = { viewModel.addToCart(it.itemIdHex) },
          modifier = Modifier.weight(1f),
        )
      }

      CartPanel(
        uiState = uiState,
        onIncrement = { id, currentQty -> viewModel.setCartQty(id, currentQty + FfiQtyInputRule.QTY_SCALE) },
        onDecrement = { id, currentQty -> viewModel.setCartQty(id, currentQty - FfiQtyInputRule.QTY_SCALE) },
        onClear = viewModel::clearCart,
        onOpenCheckout = viewModel::openCheckoutSheet,
        onOpenLastReceipt = {
          uiState.lastPrintableReceipt?.let { viewModel.openReceiptPreview(it) }
        },
        modifier = Modifier.weight(1f).fillMaxHeight(),
      )
    }
  } else {
    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp, vertical = 10.dp)) {
      SearchAndScanBar(
        searchQuery = uiState.searchQuery,
        onSearchChanged = viewModel::updateSearchQuery,
        onScanBarcode = onScanBarcodeClick,
      )
      Spacer(modifier = Modifier.height(10.dp))
      CatalogList(
        items = filteredCatalog,
        onAddItem = { viewModel.addToCart(it.itemIdHex) },
        modifier = Modifier.weight(1f),
      )
      Spacer(modifier = Modifier.height(10.dp))
      CompactCartFooter(
        uiState = uiState,
        onClear = viewModel::clearCart,
        onOpenCheckout = viewModel::openCheckoutSheet,
        onOpenLastReceipt = {
          uiState.lastPrintableReceipt?.let { viewModel.openReceiptPreview(it) }
        },
      )
    }
  }
}

@Composable
private fun SearchAndScanBar(
  searchQuery: String,
  onSearchChanged: (String) -> Unit,
  onScanBarcode: () -> Unit,
) {
  Row(
    modifier = Modifier.fillMaxWidth(),
    horizontalArrangement = Arrangement.spacedBy(8.dp),
    verticalAlignment = Alignment.CenterVertically,
  ) {
    OutlinedTextField(
      value = searchQuery,
      onValueChange = onSearchChanged,
      placeholder = { Text(stringResource(R.string.search_catalog_hint)) },
      leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
      singleLine = true,
      modifier = Modifier.weight(1f).testTag("catalog_search_input"),
    )
    OutlinedButton(
      onClick = onScanBarcode,
      modifier = Modifier.height(54.dp).minimumInteractiveComponentSize().testTag("scan_barcode_button"),
    ) {
      Icon(
        imageVector = Icons.Filled.QrCodeScanner,
        contentDescription = stringResource(R.string.action_scan_barcode),
      )
    }
  }
}

@Composable
private fun CatalogList(
  items: List<FfiCatalogItemView>,
  onAddItem: (FfiCatalogItemView) -> Unit,
  modifier: Modifier = Modifier,
) {
  if (items.isEmpty()) {
    Card(
      colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
      modifier = modifier.fillMaxWidth(),
    ) {
      Column(
        modifier = Modifier.padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
      ) {
        Text(stringResource(R.string.catalog_empty_title), style = MaterialTheme.typography.titleMedium)
        Text(
          stringResource(R.string.catalog_empty_desc),
          style = MaterialTheme.typography.bodyMedium,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      }
    }
    return
  }

  LazyColumn(
    modifier = modifier.fillMaxWidth(),
    contentPadding = PaddingValues(bottom = 8.dp),
    verticalArrangement = Arrangement.spacedBy(8.dp),
  ) {
    items(items, key = { it.itemIdHex }) { item ->
      Card(
        onClick = { onAddItem(item) },
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        modifier = Modifier.fillMaxWidth().testTag("catalog_item_${item.itemIdHex}"),
      ) {
        Row(
          modifier = Modifier.fillMaxWidth().padding(14.dp),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(
              text = item.itemName ?: item.itemIdHex,
              style = MaterialTheme.typography.titleMedium,
            )
            Text(
              text = "SKU: ${item.sku ?: "-"} • Stok: ${item.availableStockFormatted} ${item.baseUomCode}",
              style = MaterialTheme.typography.bodyMedium,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (item.oversellFlag) {
              Badge(
                containerColor = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer,
              ) {
                Text(
                  text = stringResource(R.string.stock_oversell_badge),
                  modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                )
              }
            }
          }
          Spacer(modifier = Modifier.width(8.dp))
          Text(
            text = item.sellingPriceFormatted,
            style = NumericTabularStyle,
            color = MaterialTheme.colorScheme.primary,
          )
        }
      }
    }
  }
}

@Composable
private fun CompactCartFooter(
  uiState: PosUiState,
  onClear: () -> Unit,
  onOpenCheckout: () -> Unit,
  onOpenLastReceipt: () -> Unit,
) {
  val cart = uiState.engineState.cart
  Card(
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    elevation = CardDefaults.cardElevation(defaultElevation = 4.dp),
    modifier = Modifier.fillMaxWidth().testTag("compact_cart_footer"),
  ) {
    Column(
      modifier = Modifier.padding(14.dp),
      verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Row(
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Icon(Icons.Filled.ShoppingCart, contentDescription = null)
          Text(
            text =
              if (cart.lines.isEmpty()) stringResource(R.string.cart_empty)
              else "${cart.totalLines} item",
            style = MaterialTheme.typography.bodyMedium,
          )
        }
        Text(
          text = cart.totalFormatted,
          style = NumericTabularStyle,
          color = MaterialTheme.colorScheme.primary,
          modifier = Modifier.testTag("cart_total_text"),
        )
      }

      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        if (cart.lines.isNotEmpty()) {
          OutlinedButton(
            onClick = onClear,
            modifier = Modifier.minimumInteractiveComponentSize().testTag("cart_clear_button"),
          ) {
            Text(stringResource(R.string.cart_clear_button))
          }
        } else if (uiState.lastPrintableReceipt != null) {
          OutlinedButton(
            onClick = onOpenLastReceipt,
            modifier =
              Modifier.minimumInteractiveComponentSize().testTag("open_last_receipt_button"),
          ) {
            Icon(Icons.Filled.Print, contentDescription = null, modifier = Modifier.padding(end = 4.dp))
            Text(stringResource(R.string.receipt_reprint_button))
          }
        }
        Button(
          onClick = onOpenCheckout,
          enabled = cart.lines.isNotEmpty(),
          modifier =
            Modifier.weight(1f)
              .minimumInteractiveComponentSize()
              .testTag("cart_checkout_button"),
        ) {
          Text(stringResource(R.string.cart_checkout_button))
        }
      }
    }
  }
}

@Composable
private fun CartPanel(
  uiState: PosUiState,
  onIncrement: (String, Long) -> Unit,
  onDecrement: (String, Long) -> Unit,
  onClear: () -> Unit,
  onOpenCheckout: () -> Unit,
  onOpenLastReceipt: () -> Unit,
  modifier: Modifier = Modifier,
) {
  val cart = uiState.engineState.cart
  Card(
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
    modifier = modifier,
  ) {
    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Text(stringResource(R.string.cart_title), style = MaterialTheme.typography.titleLarge)
        if (cart.lines.isNotEmpty()) {
          IconButton(
            onClick = onClear,
            modifier = Modifier.minimumInteractiveComponentSize().testTag("cart_clear_button"),
          ) {
            Icon(
              imageVector = Icons.Filled.DeleteOutline,
              contentDescription = stringResource(R.string.cart_clear_button),
            )
          }
        }
      }

      HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

      if (cart.lines.isEmpty()) {
        Column(
          modifier = Modifier.weight(1f).fillMaxWidth(),
          verticalArrangement = Arrangement.Center,
          horizontalAlignment = Alignment.CenterHorizontally,
        ) {
          Text(
            text = stringResource(R.string.cart_empty),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
      } else {
        LazyColumn(
          modifier = Modifier.weight(1f).fillMaxWidth(),
          verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          items(cart.lines, key = { it.itemIdHex }) { line ->
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Column(modifier = Modifier.weight(1f)) {
                Text(line.itemName, style = MaterialTheme.typography.bodyLarge)
                Text(
                  text = "${line.unitPriceFormatted} x ${line.qtyFormatted}",
                  style = MaterialTheme.typography.bodyMedium,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
              Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(
                  onClick = { onDecrement(line.itemIdHex, line.qtyScaled) },
                  modifier = Modifier.minimumInteractiveComponentSize(),
                ) {
                  Icon(Icons.Filled.Remove, contentDescription = "Kurangi")
                }
                Text(line.subtotalFormatted, style = NumericTabularStyle)
                IconButton(
                  onClick = { onIncrement(line.itemIdHex, line.qtyScaled) },
                  modifier = Modifier.minimumInteractiveComponentSize(),
                ) {
                  Icon(Icons.Filled.Add, contentDescription = "Tambah")
                }
              }
            }
          }
        }
      }

      HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Text(stringResource(R.string.cart_total_label), style = MaterialTheme.typography.titleMedium)
        Text(
          text = cart.totalFormatted,
          style = NumericTabularStyle,
          color = MaterialTheme.colorScheme.primary,
          modifier = Modifier.testTag("cart_total_text"),
        )
      }

      Spacer(modifier = Modifier.height(10.dp))

      if (uiState.lastPrintableReceipt != null && cart.lines.isEmpty()) {
        OutlinedButton(
          onClick = onOpenLastReceipt,
          modifier =
            Modifier.fillMaxWidth()
              .padding(bottom = 8.dp)
              .minimumInteractiveComponentSize()
              .testTag("open_last_receipt_button"),
        ) {
          Text(stringResource(R.string.receipt_reprint_button))
        }
      }

      Button(
        onClick = onOpenCheckout,
        enabled = cart.lines.isNotEmpty(),
        modifier =
          Modifier.fillMaxWidth()
            .height(52.dp)
            .minimumInteractiveComponentSize()
            .testTag("cart_checkout_button"),
      ) {
        Text(stringResource(R.string.cart_checkout_button))
      }
    }
  }
}

@Composable
private fun OutboxSyncContent(
  uiState: PosUiState,
  onSyncNow: () -> Unit,
  onOpenLastReceipt: () -> Unit,
) {
  val outbox = uiState.engineState.outbox
  Column(
    modifier = Modifier.fillMaxSize().padding(16.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    Text(stringResource(R.string.outbox_title), style = MaterialTheme.typography.titleLarge)

    Card(modifier = Modifier.fillMaxWidth()) {
      Column(
        modifier = Modifier.padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
      ) {
        Text("Pending: ${outbox.pendingCount}", style = NumericTabularStyle)
        Text("Terkonfirmasi Server: ${outbox.ackedCount}", style = NumericTabularStyle)
        Text("Ditolak: ${outbox.rejectedCount}", style = NumericTabularStyle)
        if (outbox.chainBlocked) {
          Text(
            text = stringResource(R.string.outbox_chain_blocked),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodyMedium,
          )
        }
      }
    }

    Button(
      onClick = onSyncNow,
      modifier = Modifier.fillMaxWidth().minimumInteractiveComponentSize().testTag("sync_now_button"),
    ) {
      Icon(Icons.Filled.Sync, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
      Text(stringResource(R.string.action_sync_now))
    }

    if (uiState.lastPrintableReceipt != null) {
      OutlinedButton(
        onClick = onOpenLastReceipt,
        modifier =
          Modifier.fillMaxWidth()
            .minimumInteractiveComponentSize()
            .testTag("outbox_last_receipt_button"),
      ) {
        Text("Lihat / Batalkan Struk Terakhir (${uiState.lastPrintableReceipt.totalFormatted})")
      }
    }
  }
}

@Composable
private fun HardwareHalContent(
  uiState: PosUiState,
  onConnectBluetooth: () -> Unit,
  onTogglePaperOut: (Boolean) -> Unit,
  onReprintLast: () -> Unit,
  onTestBarcode: () -> Unit,
) {
  Column(
    modifier = Modifier.fillMaxSize().padding(16.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    Text(stringResource(R.string.hal_title), style = MaterialTheme.typography.titleLarge)

    Card(modifier = Modifier.fillMaxWidth()) {
      Column(
        modifier = Modifier.padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
      ) {
        Text("Keystore: ${uiState.keystoreStatus.label}", style = MaterialTheme.typography.titleMedium)
        Text(
          text = uiState.keystoreStatus.diagnostic,
          style = MaterialTheme.typography.bodyMedium,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
          text = "Status Printer: ${uiState.printerHealth.name}",
          style = MaterialTheme.typography.labelLarge,
        )
        uiState.printerMessage?.let {
          Text(it, style = MaterialTheme.typography.bodyMedium)
        }
      }
    }

    OutlinedButton(
      onClick = onConnectBluetooth,
      modifier =
        Modifier.fillMaxWidth()
          .minimumInteractiveComponentSize()
          .testTag("hal_connect_bt_button"),
    ) {
      Icon(Icons.Filled.Bluetooth, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
      Text(stringResource(R.string.hal_printer_connect_bt))
    }

    Card(modifier = Modifier.fillMaxWidth()) {
      Row(
        modifier = Modifier.fillMaxWidth().padding(16.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Text(stringResource(R.string.hal_printer_sim_paper_out))
        Switch(
          checked = uiState.printerHealth == PrinterHealth.PAPER_OUT,
          onCheckedChange = onTogglePaperOut,
          modifier = Modifier.testTag("sim_paper_out_switch"),
        )
      }
    }

    Row(
      modifier = Modifier.fillMaxWidth(),
      horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      OutlinedButton(
        onClick = onReprintLast,
        enabled = uiState.lastPrintableReceipt != null,
        modifier =
          Modifier.weight(1f)
            .minimumInteractiveComponentSize()
            .testTag("hal_reprint_button"),
      ) {
        Text(stringResource(R.string.receipt_reprint_button))
      }
      OutlinedButton(
        onClick = onTestBarcode,
        modifier =
          Modifier.weight(1f)
            .minimumInteractiveComponentSize()
            .testTag("hal_test_barcode_button"),
      ) {
        Text(stringResource(R.string.hal_scanner_test))
      }
    }
  }
}
