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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Lock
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
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.KeyCharacterMap
import android.view.KeyEvent as AndroidKeyEvent
import android.view.Window
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Close
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import android.content.Intent
import android.speech.RecognizerIntent
import android.widget.Toast
import androidx.compose.material.icons.filled.Mic

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CashierScreen(
  uiState: PosUiState,
  viewModel: PosViewModel,
  modifier: Modifier = Modifier,
  actorLabel: String? = null,
  storeNameFallback: String = "",
  onLockSession: (() -> Unit)? = null,
) {
  val context = LocalContext.current
  var showStorePreview by rememberSaveable { mutableStateOf(false) }
  val lockSession: () -> Unit = onLockSession ?: { viewModel.lockShiftChange() }
  val resolvedStoreName =
    uiState.engineState.storeName.takeIf { it.isNotBlank() && it != "AtaGO Kasir" }
      ?: storeNameFallback.ifBlank { stringResource(R.string.app_name) }
  var showBarcodeScannerDialog by rememberSaveable { mutableStateOf(false) }
  var barcodeDialogStartManual by rememberSaveable { mutableStateOf(false) }
  var hasCameraPermission by remember {
    mutableStateOf(
      ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
        PackageManager.PERMISSION_GRANTED,
    )
  }
  var permissionNotice by rememberSaveable { mutableStateOf<String?>(null) }

  val cameraPermissionLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
      hasCameraPermission = granted
      if (granted) {
        barcodeDialogStartManual = false
        permissionNotice = null
        showBarcodeScannerDialog = true
      } else {
        barcodeDialogStartManual = true
        permissionNotice = context.getString(R.string.hal_permission_denied)
        showBarcodeScannerDialog = true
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
    hasCameraPermission = granted
    if (granted) {
      barcodeDialogStartManual = false
      showBarcodeScannerDialog = true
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

  var latestSearchText by remember { mutableStateOf(uiState.searchQuery) }
  latestSearchText = uiState.searchQuery
  val hardwareScanEnabled =
    uiState.activeTab == PosTab.CASHIER &&
      !showStorePreview &&
      !showBarcodeScannerDialog &&
      !uiState.stepUpDialogOpen &&
      !uiState.addProductDialogOpen

  HardwareBarcodeScannerListener(
    enabled = hardwareScanEnabled,
    onBarcodeScanned = { code ->
      viewModel.onBarcodeScanned(code)
      val q = latestSearchText
      if (q.trim().equals(code, ignoreCase = true)) {
        latestSearchText = ""
        viewModel.updateSearchQuery("")
      } else if (q.endsWith(code, ignoreCase = true)) {
        val trimmed = q.dropLast(code.length)
        latestSearchText = trimmed
        viewModel.updateSearchQuery(trimmed)
      }
    },
  )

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
                  text = resolvedStoreName,
                  style = MaterialTheme.typography.titleMedium,
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis,
                  modifier = Modifier.testTag("cashier_store_name"),
                )
                Text(
                  text = cashierHeaderSubtitle(uiState, actorLabel),
                  style = MaterialTheme.typography.labelMedium,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis,
                  modifier = Modifier.testTag("cashier_sync_badge"),
                )
              }
            },
            actions = {
              IconButton(
                onClick = { showStorePreview = true },
                modifier =
                  Modifier.minimumInteractiveComponentSize().testTag("store_receipt_preview_button"),
              ) {
                Icon(
                  imageVector = Icons.Filled.Print,
                  contentDescription = stringResource(R.string.action_store_receipt_preview),
                )
              }
              OutlinedButton(
                onClick = lockSession,
                modifier =
                  Modifier.padding(end = 8.dp)
                    .minimumInteractiveComponentSize()
                    .testTag("shift_lock_button"),
              ) {
                Icon(
                  imageVector = Icons.Filled.Lock,
                  contentDescription = null,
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
                Row(
                  modifier =
                    Modifier.fillMaxWidth()
                      .padding(start = 12.dp, top = 8.dp, bottom = 8.dp, end = 4.dp),
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                  Text(
                    text = banner,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f),
                  )
                  Icon(
                    imageVector = Icons.Filled.Close,
                    contentDescription = "Tutup pesan",
                    modifier = Modifier.padding(8.dp),
                  )
                }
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
                  onReprintLast = viewModel::reprintLastReceipt,
                )
            }
          }
        }
      }
    }

    if (showStorePreview) {
      StoreReceiptPreviewDialog(
        storeName = resolvedStoreName,
        storeAddress = uiState.storeReceiptProfile.storeAddress,
        storeLogoPath = uiState.storeReceiptProfile.logoPath,
        onDismiss = { showStorePreview = false },
      )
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
        storeLogoPath = uiState.storeReceiptProfile.logoPath,
        storeAddress = uiState.storeReceiptProfile.storeAddress,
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

    if (showBarcodeScannerDialog) {
      BarcodeScannerDialog(
        hasCameraPermission = hasCameraPermission,
        startInManualMode = barcodeDialogStartManual || !hasCameraPermission,
        onRequestCameraPermission = {
          cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        },
        onSubmitBarcode = viewModel::onBarcodeScanned,
        onDismiss = { showBarcodeScannerDialog = false },
      )
    }

    if (uiState.addProductDialogOpen) {
      AddProductDialog(
        isBusy = uiState.isBusy,
        errorMessage = uiState.addProductError,
        onSubmit = viewModel::submitAddProduct,
        onDismiss = viewModel::dismissAddProductDialog,
      )
    }

    uiState.editingProduct?.let { target ->
      EditProductDialog(
        item = target,
        isBusy = uiState.isBusy,
        errorMessage = uiState.editProductError,
        onSubmit = { name, priceDigits, sku ->
          viewModel.submitEditProduct(target.itemIdHex, name, priceDigits, sku)
        },
        onDeactivate = { viewModel.deactivateProduct(target) },
        onDismiss = viewModel::dismissEditProductDialog,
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
      Triple(PosTab.HARDWARE, R.string.nav_hardware, Icons.Filled.Print),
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
      Triple(PosTab.HARDWARE, R.string.nav_hardware, Icons.Filled.Print),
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
  val handleSearchCodeSubmit: (String) -> Unit = { raw ->
    val code = raw.trim()
    if (code.isNotEmpty()) {
      val exactSkuMatch =
        uiState.engineState.catalog.any { it.sku?.equals(code, ignoreCase = true) == true }
      val looksLikeBarcode = code.length >= 4 && code.all(Char::isDigit)
      if (exactSkuMatch || looksLikeBarcode) {
        viewModel.onBarcodeScanned(code)
        viewModel.updateSearchQuery("")
      } else {
        viewModel.submitCatalogSearch(code)
      }
    }
  }

  val filteredCatalog =
    remember(uiState.engineState.catalog, uiState.searchQuery, uiState.searchResults) {
      val query = uiState.searchQuery.trim()
      if (query.isEmpty()) {
        uiState.engineState.catalog
      } else {
        val activeById = uiState.engineState.catalog.associateBy { it.itemIdHex }
        uiState.searchResults
          ?.mapNotNull { activeById[it.itemIdHex] }
          ?: uiState.engineState.catalog.filter {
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
          onSubmitSearchCode = handleSearchCodeSubmit,
          onScanBarcode = onScanBarcodeClick,
          onAddProduct = viewModel::openAddProductDialog,
        )
        Spacer(modifier = Modifier.height(12.dp))
        CatalogList(
          items = filteredCatalog,
          onAddItem = { viewModel.addToCart(it.itemIdHex) },
          onEditProduct = viewModel::openEditProductDialog,
          onAddProduct = viewModel::openAddProductDialog,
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
        onSubmitSearchCode = handleSearchCodeSubmit,
        onScanBarcode = onScanBarcodeClick,
        onAddProduct = viewModel::openAddProductDialog,
      )
      Spacer(modifier = Modifier.height(10.dp))
      CatalogList(
        items = filteredCatalog,
        onAddItem = { viewModel.addToCart(it.itemIdHex) },
        onEditProduct = viewModel::openEditProductDialog,
        onAddProduct = viewModel::openAddProductDialog,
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
  onSubmitSearchCode: (String) -> Unit,
  onScanBarcode: () -> Unit,
  onAddProduct: () -> Unit,
) {
  val context = LocalContext.current
  val focusManager = LocalFocusManager.current
  val keyboardController = LocalSoftwareKeyboardController.current
  val submitSearch: () -> Unit = {
    onSubmitSearchCode(searchQuery.trim())
    keyboardController?.hide()
    focusManager.clearFocus()
  }
  val voiceLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
      if (result.resultCode == Activity.RESULT_OK) {
        val spoken =
          result.data
            ?.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS)
            ?.firstOrNull()
            ?.trim()
        if (!spoken.isNullOrEmpty()) {
          onSearchChanged(spoken)
          onSubmitSearchCode(spoken)
        }
      }
    }
  val launchVoiceSearch: () -> Unit = {
    val intent =
      Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
        putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
        putExtra(RecognizerIntent.EXTRA_LANGUAGE, "id-ID")
        putExtra(RecognizerIntent.EXTRA_PROMPT, "Sebutkan nama barang…")
      }
    runCatching { voiceLauncher.launch(intent) }
      .onFailure {
        Toast.makeText(
            context,
            "Layanan suara tidak tersedia di perangkat ini.",
            Toast.LENGTH_SHORT,
          )
          .show()
      }
  }
  Column(
    modifier = Modifier.fillMaxWidth(),
    verticalArrangement = Arrangement.spacedBy(8.dp),
  ) {
    Row(
      modifier = Modifier.fillMaxWidth(),
      horizontalArrangement = Arrangement.spacedBy(8.dp),
      verticalAlignment = Alignment.CenterVertically,
    ) {
      OutlinedTextField(
        value = searchQuery,
        onValueChange = { incoming ->
          if (incoming.contains('\n') || incoming.contains('\r')) {
            val cleaned = incoming.replace("\r", "").replace("\n", "").trim()
            if (cleaned.isNotEmpty()) {
              onSubmitSearchCode(cleaned)
            }
          } else {
            onSearchChanged(incoming)
          }
        },
        placeholder = { Text(stringResource(R.string.search_catalog_hint)) },
        leadingIcon = {
          IconButton(
            onClick = submitSearch,
            modifier = Modifier.testTag("catalog_search_submit_button"),
          ) {
            Icon(
              imageVector = Icons.Filled.Search,
              contentDescription = "Cari barang",
            )
          }
        },
        trailingIcon = {
          if (searchQuery.isNotEmpty()) {
            IconButton(
              onClick = { onSearchChanged("") },
              modifier = Modifier.testTag("catalog_search_clear_button"),
            ) {
              Icon(
                imageVector = Icons.Filled.Close,
                contentDescription = "Hapus pencarian",
              )
            }
          } else {
            IconButton(
              onClick = launchVoiceSearch,
              modifier = Modifier.testTag("voice_search_button"),
            ) {
              Icon(
                imageVector = Icons.Filled.Mic,
                contentDescription = "Cari dengan suara",
              )
            }
          }
        },
        singleLine = true,
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
        keyboardActions = KeyboardActions(onSearch = { submitSearch() }),
        modifier = Modifier.weight(1f).testTag("catalog_search_input"),
      )
      OutlinedButton(
        onClick = onScanBarcode,
        contentPadding = androidx.compose.foundation.layout.PaddingValues(0.dp),
        modifier = Modifier.size(52.dp).testTag("scan_barcode_button"),
      ) {
        Icon(
          imageVector = Icons.Filled.QrCodeScanner,
          contentDescription = stringResource(R.string.action_scan_barcode),
        )
      }
      OutlinedButton(
        onClick = onAddProduct,
        modifier = Modifier.height(54.dp).minimumInteractiveComponentSize().testTag("add_product_bar_button"),
      ) {
        Icon(
          imageVector = Icons.Filled.Add,
          contentDescription = stringResource(R.string.action_add_product),
        )
      }
    }
  }
}

@Composable
private fun CatalogList(
  items: List<FfiCatalogItemView>,
  onAddItem: (FfiCatalogItemView) -> Unit,
  onEditProduct: (FfiCatalogItemView) -> Unit,
  onAddProduct: () -> Unit,
  modifier: Modifier = Modifier,
) {
  if (items.isEmpty()) {
    Card(
      colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
      modifier = modifier.fillMaxWidth(),
    ) {
      Column(
        modifier = Modifier.padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        Text(stringResource(R.string.catalog_empty_title), style = MaterialTheme.typography.titleMedium)
        Text(
          stringResource(R.string.catalog_empty_desc),
          style = MaterialTheme.typography.bodyMedium,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Button(
          onClick = onAddProduct,
          modifier = Modifier.minimumInteractiveComponentSize().testTag("add_product_empty_button"),
        ) {
          Icon(
            imageVector = Icons.Filled.Add,
            contentDescription = null,
            modifier = Modifier.padding(end = 6.dp),
          )
          Text(stringResource(R.string.action_add_product))
        }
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
          IconButton(
            onClick = { onEditProduct(item) },
            modifier = Modifier.minimumInteractiveComponentSize().testTag("edit_product_${item.itemIdHex}"),
          ) {
            Icon(
              imageVector = Icons.Filled.Edit,
              contentDescription = stringResource(R.string.edit_product_action_cd),
              tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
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
        Text("Menunggu terkirim: ${outbox.pendingCount}", style = NumericTabularStyle)
        Text("Sudah diterima server: ${outbox.ackedCount}", style = NumericTabularStyle)
        Text("Ditolak server: ${outbox.rejectedCount}", style = NumericTabularStyle)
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
        Text("Lihat Struk Terakhir (${uiState.lastPrintableReceipt.totalFormatted})")
      }
    }
  }
}

@Composable
private fun HardwareHalContent(
  uiState: PosUiState,
  onConnectBluetooth: () -> Unit,
  onReprintLast: () -> Unit,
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
        Text("Keamanan perangkat: ${uiState.keystoreStatus.label}", style = MaterialTheme.typography.titleMedium)
        Text(
          text = uiState.keystoreStatus.diagnostic,
          style = MaterialTheme.typography.bodyMedium,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
          text = "Status printer: ${printerHealthLabel(uiState.printerHealth)}",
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

    Row(
      modifier = Modifier.fillMaxWidth(),
      horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      OutlinedButton(
        onClick = onReprintLast,
        enabled = uiState.lastPrintableReceipt != null,
        modifier =
          Modifier.fillMaxWidth()
            .minimumInteractiveComponentSize()
            .testTag("hal_reprint_button"),
      ) {
        Text(stringResource(R.string.receipt_reprint_button))
      }
    }
  }
}

private fun cashierHeaderSubtitle(uiState: PosUiState, actorLabel: String?): String {
  val engine = uiState.engineState
  val parts = mutableListOf<String>()
  actorLabel?.takeIf { it.isNotBlank() }?.let { parts.add(it) }
  parts.add(if (engine.lastSyncError == null) "Online" else "Offline")
  val queued = engine.outbox.pendingCount
  if (queued > 0L) parts.add("$queued antrean")
  return parts.joinToString(" • ")
}

private fun printerHealthLabel(health: PrinterHealth): String =
  when (health) {
    PrinterHealth.READY -> "Siap"
    PrinterHealth.DISCONNECTED -> "Belum terhubung"
    PrinterHealth.PAPER_OUT -> "Kertas habis"
  }

@Composable
private fun HardwareBarcodeScannerListener(
  enabled: Boolean,
  onBarcodeScanned: (String) -> Unit,
) {
  val context = LocalContext.current
  val currentEnabled by rememberUpdatedState(enabled)
  val currentOnScan by rememberUpdatedState(onBarcodeScanned)
  val window = remember(context) { context.findHostingActivity()?.window }

  DisposableEffect(window) {
    val targetWindow = window ?: return@DisposableEffect onDispose {}
    val originalCallback = targetWindow.callback ?: return@DisposableEffect onDispose {}

    val buffer = StringBuilder()
    var lastCharEventTime = 0L
    var consumeNextEnterUp = false

    val wrapper =
      HardwareBarcodeWindowCallback(originalCallback) { event ->
        val key = event.keyCode
        val isEnter =
          key == AndroidKeyEvent.KEYCODE_ENTER || key == AndroidKeyEvent.KEYCODE_NUMPAD_ENTER

        if (isEnter && event.action == AndroidKeyEvent.ACTION_UP && consumeNextEnterUp) {
          consumeNextEnterUp = false
          return@HardwareBarcodeWindowCallback true
        }

        if (event.repeatCount > 0) return@HardwareBarcodeWindowCallback false

        val isVirtual =
          event.deviceId == KeyCharacterMap.VIRTUAL_KEYBOARD ||
            (event.flags and AndroidKeyEvent.FLAG_SOFT_KEYBOARD) != 0 ||
            runCatching { event.device?.isVirtual == true }.getOrDefault(false)
        if (isVirtual) return@HardwareBarcodeWindowCallback false

        if (!currentEnabled || HardwareScanBlocker.isBlocked()) {
          buffer.setLength(0)
          lastCharEventTime = 0L
          return@HardwareBarcodeWindowCallback false
        }

        if (event.action != AndroidKeyEvent.ACTION_DOWN) {
          return@HardwareBarcodeWindowCallback false
        }

        val now = event.eventTime
        if (isEnter) {
          val code = buffer.toString().trim()
          val gap = now - lastCharEventTime
          val looksValid = code.length >= 4 || (code.length >= 3 && code.all(Char::isDigit))
          buffer.setLength(0)
          lastCharEventTime = 0L
          if (looksValid && gap in 0L..350L) {
            consumeNextEnterUp = true
            currentOnScan(code)
            return@HardwareBarcodeWindowCallback true
          }
          return@HardwareBarcodeWindowCallback false
        }

        val unicode = event.unicodeChar
        if (unicode in 0x20..0x7E) {
          if (lastCharEventTime != 0L && now - lastCharEventTime > 180L) {
            buffer.setLength(0)
          }
          buffer.append(unicode.toChar())
          lastCharEventTime = now
        }
        false
      }

    targetWindow.callback = wrapper
    onDispose {
      if (targetWindow.callback === wrapper) {
        targetWindow.callback = originalCallback
      }
    }
  }
}

private class HardwareBarcodeWindowCallback(
  private val original: Window.Callback,
  private val onKeyEvent: (AndroidKeyEvent) -> Boolean,
) : Window.Callback by original {
  override fun dispatchKeyEvent(event: AndroidKeyEvent): Boolean {
    if (onKeyEvent(event)) return true
    return original.dispatchKeyEvent(event)
  }
}

private tailrec fun Context.findHostingActivity(): Activity? =
  when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findHostingActivity()
    else -> null
  }
