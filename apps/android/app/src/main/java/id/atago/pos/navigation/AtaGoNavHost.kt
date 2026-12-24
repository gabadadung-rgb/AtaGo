package id.atago.pos.navigation

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.navigation
import androidx.navigation.compose.rememberNavController
import id.atago.pos.feature.gate.OfflineRescueScreen
import id.atago.pos.feature.gate.OpenShiftScreen
import id.atago.pos.feature.gate.RecoverVaultAccessScreen
import id.atago.pos.feature.gate.UnlockPinScreen
import id.atago.pos.feature.onboarding.CreateOwnerPinScreen
import id.atago.pos.feature.onboarding.RecoveryCodeScreen
import id.atago.pos.feature.onboarding.RegisterStoreScreen
import id.atago.pos.feature.onboarding.RestoreNewPhoneScreen
import id.atago.pos.feature.onboarding.ScanStoreQrScreen
import id.atago.pos.feature.onboarding.WaitingApprovalScreen
import id.atago.pos.feature.onboarding.WelcomeScreen
import id.atago.pos.ffi.FfiSessionLockReason
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.compose.viewModel
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.hal.AndroidThermalPrinterHal
import id.atago.pos.runtime.AtagoLiveSessionController
import id.atago.pos.runtime.SessionGateState
import id.atago.pos.security.AndroidHardwareKeystoreManager
import id.atago.pos.ui.CashierScreen
import id.atago.pos.ui.PosViewModel
import id.atago.pos.runtime.OnboardingQrKind
import id.atago.pos.runtime.RecoveryOutcome
import id.atago.pos.ui.components.BannerTone
import id.atago.pos.ui.components.SyncStatusBanner

/**
 * Root Compose NavHost organizing the 6 AtaGO NavGraphs (`onboarding`, `gate`, `pos`,
 * `cashier_ops`, `owner_ops`, `owner_stock`). Reactive to the live engine state via [SessionGateRouter].
 */
@Composable
fun AtaGoNavHost(controller: AtagoLiveSessionController) {
  val navController = rememberNavController()
  val state by controller.state.collectAsStateWithLifecycle()
  var scannedClaimCode by remember { mutableStateOf("") }

  val initialGraph =
    remember {
      when (SessionGateRouter.resolveDestination(state)) {
        AtaGoRoute.OnboardingWelcome,
        AtaGoRoute.WaitingApproval -> AtaGoRoute.GRAPH_ONBOARDING
        AtaGoRoute.UnlockPin,
        AtaGoRoute.RecoverVaultAccess,
        AtaGoRoute.OfflineRescue,
        AtaGoRoute.OpenShift -> AtaGoRoute.GRAPH_GATE
        else -> AtaGoRoute.GRAPH_POS
      }
    }

  // Enforce automatic lock / recovery navigation whenever Rust state changes.
  LaunchedEffect(state.vaultStatus, state.enrollmentState) {
    val destination = SessionGateRouter.resolveDestination(state)
    val currentRoute = navController.currentBackStackEntry?.destination?.route
    val lockedRoutes =
      setOf(
        AtaGoRoute.UnlockPin.route,
        AtaGoRoute.RecoverVaultAccess.route,
        AtaGoRoute.OfflineRescue.route,
      )
    if (destination in listOf(AtaGoRoute.UnlockPin, AtaGoRoute.OfflineRescue) &&
      currentRoute != null &&
      currentRoute.startsWith("pos/") &&
      currentRoute !in lockedRoutes
    ) {
      navController.navigate(destination.route) {
        popUpTo(0) { inclusive = true }
      }
    }
  }

  NavHost(navController = navController, startDestination = initialGraph) {
    navigation(
      startDestination =
        if (SessionGateRouter.resolveDestination(state) == AtaGoRoute.WaitingApproval) {
          AtaGoRoute.WaitingApproval.route
        } else {
          AtaGoRoute.OnboardingWelcome.route
        },
      route = AtaGoRoute.GRAPH_ONBOARDING,
    ) {
      composable(AtaGoRoute.OnboardingWelcome.route) {
        WelcomeScreen(
          state = state,
          onRegisterStore = {
            controller.clearMessages()
            navController.navigate(AtaGoRoute.RegisterStore.route)
          },
          onScanQr = {
            controller.clearMessages()
            navController.navigate(AtaGoRoute.ScanStoreQr.route)
          },
          onRestoreNewPhone = {
            controller.clearMessages()
            navController.navigate(AtaGoRoute.RestoreNewPhone.route)
          },
        )
      }
      composable(AtaGoRoute.RegisterStore.route) {
        RegisterStoreScreen(
          state = state,
          initialCode = scannedClaimCode,
          onBack = {
            controller.clearDraftLogo()
            navController.popBackStack()
          },
          onLogoDraftSelected = { path -> controller.updateDraftLogoPath(path) },
          onLogoDraftRemoved = { controller.clearDraftLogo() },
          onLogoError = { msg -> controller.setError(msg) },
          onContinueDirectToPin = { storeName, presetId, whatsapp, email, storeAddress, logoDraftPath ->
            if (controller.setDirectStoreDraft(storeName, presetId, whatsapp, email, storeAddress, logoDraftPath)) {
              navController.navigate(AtaGoRoute.CreateOwnerPin.route)
            }
          },
          onPrepareClaim = { code ->
            controller.prepareClaimGenesis(code) {}
          },
          onContinueToPin = {
            navController.navigate(AtaGoRoute.CreateOwnerPin.route)
          },
          onScanQr = {
            navController.navigate(AtaGoRoute.ScanStoreQr.route)
          },
        )
      }
      composable(AtaGoRoute.CreateOwnerPin.route) {
        CreateOwnerPinScreen(
          state = state,
          onBack = { navController.popBackStack() },
          onCommitOwnerPin = { pinBytes, isHighValue ->
            controller.commitOwnerRegistration(pinBytes, isHighValue) { hasRecoveryCode ->
              if (hasRecoveryCode) {
                navController.navigate(AtaGoRoute.RecoveryCode.route) {
                  popUpTo(AtaGoRoute.GRAPH_ONBOARDING) { inclusive = true }
                }
              } else {
                navController.navigate(AtaGoRoute.UnlockPin.route) {
                  popUpTo(0) { inclusive = true }
                }
              }
            }
          },
        )
      }
      composable(AtaGoRoute.RecoveryCode.route) {
        RecoveryCodeScreen(
          state = state,
          onConfirmedSaved = {
            controller.acknowledgeRecoveryCodeShown()
            navController.navigate(AtaGoRoute.UnlockPin.route) {
              popUpTo(0) { inclusive = true }
            }
          },
        )
      }
      composable(AtaGoRoute.ScanStoreQr.route) {
        ScanStoreQrScreen(
          state = state,
          onBack = { navController.popBackStack() },
          onQrDecoded = { rawUri ->
            controller.parseQrUri(rawUri) { parsed ->
              when (parsed.kind) {
                OnboardingQrKind.CLAIM -> {
                  scannedClaimCode = parsed.code12
                  navController.navigate(AtaGoRoute.RegisterStore.route)
                }
                OnboardingQrKind.JOIN -> {
                  controller.setError(
                    "Kode gabung terbaca (${parsed.code12}). Masukkan nama kasir lalu tekan Kirim Permintaan Gabung."
                  )
                }
              }
            }
          },
          onSubmitJoinCode = { joinCode, displayName ->
            controller.submitJoinRequest(joinCode, displayName) {
              navController.navigate(AtaGoRoute.WaitingApproval.route) {
                popUpTo(AtaGoRoute.GRAPH_ONBOARDING) { inclusive = true }
              }
            }
          },
        )
      }
      composable(AtaGoRoute.WaitingApproval.route) {
        WaitingApprovalScreen(
          state = state,
          onCheckApprovalWithPin = { cashierPinBytes ->
            controller.pollJoinApproval(cashierPinBytes) {
              navController.navigate(AtaGoRoute.UnlockPin.route) {
                popUpTo(0) { inclusive = true }
              }
            }
          },
        )
      }
      composable(AtaGoRoute.RestoreNewPhone.route) {
        RestoreNewPhoneScreen(
          onBack = { navController.popBackStack() },
          onGoToScanQr = { navController.navigate(AtaGoRoute.ScanStoreQr.route) },
        )
      }
    }

    navigation(
      startDestination =
        when (SessionGateRouter.resolveDestination(state)) {
          AtaGoRoute.OfflineRescue -> AtaGoRoute.OfflineRescue.route
          AtaGoRoute.RecoverVaultAccess -> AtaGoRoute.RecoverVaultAccess.route
          AtaGoRoute.OpenShift -> AtaGoRoute.OpenShift.route
          else -> AtaGoRoute.UnlockPin.route
        },
      route = AtaGoRoute.GRAPH_GATE,
    ) {
      composable(AtaGoRoute.UnlockPin.route) {
        UnlockPinScreen(
          state = state,
          onSubmitPin = { actorIdHex, pinBytes ->
            controller.unlockWithPin(actorIdHex, pinBytes) {
              val next =
                if (controller.state.value.activeShift == null) AtaGoRoute.OpenShift.route
                else AtaGoRoute.PosHome.route
              navController.navigate(next) {
                popUpTo(0) { inclusive = true }
              }
            }
          },
          onRecoverAccess = {
            controller.clearMessages()
            navController.navigate(AtaGoRoute.RecoverVaultAccess.route)
          },
          onReloadActors = { controller.refreshBootstrapState() },
        )
      }
      composable(AtaGoRoute.RecoverVaultAccess.route) {
        RecoverVaultAccessScreen(
          state = state,
          onBack = { navController.popBackStack() },
          onRecover = { code, newPin ->
            controller.recoverVaultWithCode(code, newPin) { outcome ->
              val next =
                if (outcome == RecoveryOutcome.RECOVERY_DRAIN_ONLY) {
                  AtaGoRoute.OfflineRescue.route
                } else {
                  AtaGoRoute.UnlockPin.route
                }
              navController.navigate(next) {
                popUpTo(0) { inclusive = true }
              }
            }
          },
        )
      }
      composable(AtaGoRoute.OfflineRescue.route) {
        OfflineRescueScreen(
          state = state,
          onTriggerDrainSync = { controller.triggerDrainSync() },
        )
      }
      composable(AtaGoRoute.OpenShift.route) {
        OpenShiftScreen(
          state = state,
          onOpenShift = { openingCashMinor ->
            controller.openShift(openingCashMinor) {
              navController.navigate(AtaGoRoute.PosHome.route) {
                popUpTo(0) { inclusive = true }
              }
            }
          },
          onLockBack = {
            controller.lockSession(FfiSessionLockReason.SHIFT_CHANGE)
            navController.navigate(AtaGoRoute.UnlockPin.route) {
              popUpTo(0) { inclusive = true }
            }
          },
        )
      }
    }

    navigation(startDestination = AtaGoRoute.PosHome.route, route = AtaGoRoute.GRAPH_POS) {
      composable(AtaGoRoute.PosHome.route) {
        LiveCashierRoute(
          controller = controller,
          gateState = state,
          onLocked = {
            navController.navigate(AtaGoRoute.UnlockPin.route) {
              popUpTo(0) { inclusive = true }
            }
          },
        )
      }
    }

    navigation(
      startDestination = AtaGoRoute.CashierOpsMenu.route,
      route = AtaGoRoute.GRAPH_CASHIER_OPS,
    ) {
      composable(AtaGoRoute.CashierOpsMenu.route) {
        ComingSoonScreen(
          title = "Menu Kasir",
          message = "Menu tambahan kasir akan segera tersedia.",
          onLock = { controller.lockSession(FfiSessionLockReason.SHIFT_CHANGE) },
        )
      }
    }

    navigation(
      startDestination = AtaGoRoute.OwnerOpsHome.route,
      route = AtaGoRoute.GRAPH_OWNER_OPS,
    ) {
      composable(AtaGoRoute.OwnerOpsHome.route) {
        ComingSoonScreen(
          title = "Ruang Pemilik",
          message = "Ruang pemilik akan segera tersedia.",
          onLock = { controller.lockSession(FfiSessionLockReason.SHIFT_CHANGE) },
        )
      }
    }

    navigation(
      startDestination = AtaGoRoute.OwnerStockHome.route,
      route = AtaGoRoute.GRAPH_OWNER_STOCK,
    ) {
      composable(AtaGoRoute.OwnerStockHome.route) {
        ComingSoonScreen(
          title = "Stok & Laporan",
          message = "Stok dan laporan akan segera tersedia.",
          onLock = { controller.lockSession(FfiSessionLockReason.SHIFT_CHANGE) },
        )
      }
    }
  }
}

@Composable
private fun ComingSoonScreen(
  title: String,
  message: String,
  onLock: () -> Unit,
) {
  Column(
    modifier = Modifier.fillMaxSize().safeDrawingPadding().padding(20.dp),
    verticalArrangement = Arrangement.spacedBy(16.dp),
  ) {
    Text(text = title, style = MaterialTheme.typography.headlineMedium)
    SyncStatusBanner(message = message, tone = BannerTone.INFO)
    Spacer(modifier = Modifier.height(8.dp))
    Button(onClick = onLock, modifier = Modifier.fillMaxWidth().height(50.dp)) {
      Text("Kunci Sesi Kasir")
    }
  }
}


/**
 * Live cashier route: binds [CashierScreen] to the active native engine handle through
 * [NativeAtagoEngineAdapter]. Never falls back to sample data; if the engine is unavailable the
 * user sees an honest message and can lock/exit.
 */
@Composable
private fun LiveCashierRoute(
  controller: AtagoLiveSessionController,
  gateState: SessionGateState,
  onLocked: () -> Unit,
) {
  val adapter = remember(controller) { controller.createCashierEngineAdapter() }
  if (adapter == null) {
    ComingSoonScreen(
      title = gateState.storeName.ifBlank { "Kasir" },
      message = "Mesin kasir belum siap di perangkat ini. Kunci sesi lalu buka kembali aplikasi.",
      onLock = {
        controller.lockSession(FfiSessionLockReason.SHIFT_CHANGE)
        onLocked()
      },
    )
    return
  }
  val context = LocalContext.current.applicationContext
  val viewModel: PosViewModel =
    viewModel(
      factory =
        object : ViewModelProvider.Factory {
          @Suppress("UNCHECKED_CAST")
          override fun <T : ViewModel> create(modelClass: Class<T>): T =
            PosViewModel(
              engine = adapter,
              keystorePort = AndroidHardwareKeystoreManager(),
              printerHal =
                AndroidThermalPrinterHal(
                  context = context,
                  receiptProfileProvider = { controller.receiptMetadataStore.loadReceiptProfile() },
                ),
              metadataStore = controller.receiptMetadataStore,
            ) as T
        }
    )
  val uiState by viewModel.uiState.collectAsStateWithLifecycle()

  // Engine-side lock (idle timeout, clock rollback, ...) must drive the shared gate + navigation.
  LaunchedEffect(uiState.engineState.vaultStatus) {
    val status = uiState.engineState.vaultStatus
    if (status == FfiVaultStatus.LOCKED) {
      controller.lockSession(uiState.engineState.lockReason ?: FfiSessionLockReason.IDLE_TIMEOUT)
      onLocked()
    }
  }

  CashierScreen(
    uiState = uiState,
    viewModel = viewModel,
    actorLabel = actorRoleLabel(gateState),
    storeNameFallback = gateState.storeName,
    onLockSession = {
      controller.lockSession(FfiSessionLockReason.IDLE_TIMEOUT)
      onLocked()
    },
  )
}

private fun actorRoleLabel(state: SessionGateState): String? {
  val role =
    state.actorSlots.firstOrNull { it.actorIdHex == state.activeActorIdHex }?.roleLabel
      ?: return null
  return when (role.trim().uppercase()) {
    "PEMILIK", "OWNER" -> "Pemilik"
    "KASIR", "CASHIER" -> "Kasir"
    else -> role.trim().lowercase().replaceFirstChar { it.uppercase() }
  }
}
