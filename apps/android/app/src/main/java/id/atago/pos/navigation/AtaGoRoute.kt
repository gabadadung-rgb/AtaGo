package id.atago.pos.navigation

/**
 * Strongly typed navigation routes grouped into the 6 AtaGO NavGraphs.
 */
sealed class AtaGoRoute(val route: String) {
  // Group 1: Onboarding (`FfiOnboardingHandle`)
  data object OnboardingWelcome : AtaGoRoute("onboarding/welcome")
  data object RegisterStore : AtaGoRoute("onboarding/register_store")
  data object CreateOwnerPin : AtaGoRoute("onboarding/create_owner_pin")
  data object RecoveryCode : AtaGoRoute("onboarding/recovery_code")
  data object ScanStoreQr : AtaGoRoute("onboarding/scan_qr")
  data object WaitingApproval : AtaGoRoute("onboarding/waiting_approval")
  data object RestoreNewPhone : AtaGoRoute("onboarding/restore_new_phone")

  // Group 2: Gate (`FfiLiveEngineHandle`)
  data object UnlockPin : AtaGoRoute("gate/unlock_pin")
  data object RecoverVaultAccess : AtaGoRoute("gate/recover_vault")
  data object OfflineRescue : AtaGoRoute("gate/offline_rescue")
  data object OpenShift : AtaGoRoute("gate/open_shift")

  // Group 3: POS (`Session<Cashier>`, Zero-HPP) — full screens wired in AN-3b
  data object PosHome : AtaGoRoute("pos/home")

  // Group 4: Cashier Ops — full screens wired in AN-3b
  data object CashierOpsMenu : AtaGoRoute("cashier_ops/menu")

  // Group 5: Owner Ops — full screens wired in AN-3c
  data object OwnerOpsHome : AtaGoRoute("owner_ops/home")

  // Group 6: Owner Stock — full screens wired in AN-3c
  data object OwnerStockHome : AtaGoRoute("owner_stock/home")

  companion object {
    const val GRAPH_ONBOARDING = "graph_onboarding"
    const val GRAPH_GATE = "graph_gate"
    const val GRAPH_POS = "graph_pos"
    const val GRAPH_CASHIER_OPS = "graph_cashier_ops"
    const val GRAPH_OWNER_OPS = "graph_owner_ops"
    const val GRAPH_OWNER_STOCK = "graph_owner_stock"
  }
}

