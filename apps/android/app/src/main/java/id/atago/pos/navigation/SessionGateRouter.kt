package id.atago.pos.navigation

import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.runtime.EnrollmentDiskState
import id.atago.pos.runtime.SessionGateState

/**
 * Pure deterministic router mapping live Rust disk/vault state to the active entry route.
 */
object SessionGateRouter {
  fun resolveDestination(state: SessionGateState): AtaGoRoute =
    when (state.enrollmentState) {
      EnrollmentDiskState.UNENROLLED,
      EnrollmentDiskState.CORRUPT -> AtaGoRoute.OnboardingWelcome
      EnrollmentDiskState.PENDING_JOIN -> AtaGoRoute.WaitingApproval
      EnrollmentDiskState.ENROLLED ->
        when (state.vaultStatus) {
          FfiVaultStatus.RECOVERY_DRAIN_ONLY -> AtaGoRoute.OfflineRescue
          FfiVaultStatus.WIPED_LOCKED,
          FfiVaultStatus.RE_ENROLL_REQUIRED -> AtaGoRoute.RecoverVaultAccess
          FfiVaultStatus.UNLOCKED ->
            if (state.activeShift == null) AtaGoRoute.OpenShift else AtaGoRoute.PosHome
          FfiVaultStatus.NOT_PROVISIONED,
          FfiVaultStatus.LOCKED -> AtaGoRoute.UnlockPin
        }
    }
}
