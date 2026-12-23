package id.atago.pos.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import id.atago.pos.R
import id.atago.pos.ffi.FfiSessionLockReason
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.security.BiometricGatePort

@Composable
fun LockPinScreen(
  uiState: PosUiState,
  biometricGate: BiometricGatePort?,
  onSubmitPin: (ByteArray, String) -> Unit,
  onUnlockBiometricHardware: () -> Unit,
  onDismissBanner: () -> Unit,
  modifier: Modifier = Modifier,
) {
  val vaultStatus = uiState.engineState.vaultStatus
  val lockReason = uiState.engineState.lockReason
  val hardwareBacked = uiState.keystoreStatus.hardwareBacked
  var actorIdHex by rememberSaveable { mutableStateOf("actor-kasir-01") }

  val title =
    when (vaultStatus) {
      FfiVaultStatus.NOT_PROVISIONED -> stringResource(R.string.vault_title_provision)
      FfiVaultStatus.WIPED_LOCKED -> stringResource(R.string.vault_title_wiped)
      else -> stringResource(R.string.vault_title_locked)
    }

  val subtitle =
    when {
      lockReason == FfiSessionLockReason.SHIFT_CHANGE ->
        stringResource(R.string.vault_subtitle_shift_change)
      else -> stringResource(R.string.vault_subtitle_pin_only)
    }

  val canOfferBiometricAcceleration =
    hardwareBacked &&
      vaultStatus == FfiVaultStatus.LOCKED &&
      lockReason != FfiSessionLockReason.SHIFT_CHANGE &&
      biometricGate?.canAuthenticateHardwareKey() == true

  Scaffold(modifier = modifier.fillMaxSize()) { innerPadding ->
    Box(
      modifier =
        Modifier.fillMaxSize()
          .background(
            Brush.verticalGradient(
              colors =
                listOf(
                  MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
                  MaterialTheme.colorScheme.background,
                  MaterialTheme.colorScheme.background,
                )
            )
          )
          .padding(innerPadding)
          .padding(horizontal = 20.dp, vertical = 16.dp),
      contentAlignment = Alignment.TopCenter,
    ) {
      Column(
        modifier =
          Modifier.fillMaxWidth()
            .widthIn(max = 520.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(16.dp),
      ) {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Row(
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Box(
              modifier =
                Modifier.size(48.dp)
                  .background(
                    color = MaterialTheme.colorScheme.primary,
                    shape = MaterialTheme.shapes.medium,
                  ),
              contentAlignment = Alignment.Center,
            ) {
              Icon(
                imageVector = Icons.Filled.Lock,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onPrimary,
              )
            }
            Column {
              Text(
                text = uiState.engineState.storeName,
                style = MaterialTheme.typography.titleLarge,
              )
              Text(
                text = "Epoch #${uiState.engineState.sessionEpoch}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
          }

          AssistChip(
            onClick = {},
            label = { Text(uiState.keystoreStatus.label) },
            leadingIcon = {
              Icon(
                imageVector =
                  if (hardwareBacked) Icons.Filled.VerifiedUser else Icons.Filled.GppBad,
                contentDescription = stringResource(R.string.vault_hardware_verified),
              )
            },
          )
        }

        if (!hardwareBacked) {
          Card(
            colors =
              CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer,
              ),
            modifier = Modifier.fillMaxWidth().testTag("hardware_fail_closed_banner"),
          ) {
            Text(
              text = stringResource(R.string.vault_hardware_unavailable),
              style = MaterialTheme.typography.bodyMedium,
              modifier = Modifier.padding(16.dp),
            )
          }
        }

        if (lockReason != null) {
          val reasonText =
            when (lockReason) {
              FfiSessionLockReason.IDLE_TIMEOUT -> stringResource(R.string.lock_reason_idle)
              FfiSessionLockReason.SHIFT_CHANGE -> stringResource(R.string.lock_reason_shift)
              FfiSessionLockReason.CLOCK_ROLLBACK -> stringResource(R.string.lock_reason_rollback)
              FfiSessionLockReason.PIN_WIPE -> stringResource(R.string.lock_reason_pin_wipe)
              FfiSessionLockReason.RECOVERY_WIPE -> stringResource(R.string.lock_reason_recovery_wipe)
            }
          Card(
            colors =
              CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.secondaryContainer,
                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
              ),
            modifier = Modifier.fillMaxWidth().testTag("lock_reason_card"),
          ) {
            Text(
              text = reasonText,
              style = MaterialTheme.typography.bodyMedium,
              modifier = Modifier.padding(14.dp),
            )
          }
        }

        if (!uiState.statusBanner.isNullOrBlank()) {
          Card(
            onClick = onDismissBanner,
            colors =
              CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer,
              ),
            modifier = Modifier.fillMaxWidth().testTag("vault_status_banner"),
          ) {
            Text(
              text = uiState.statusBanner,
              style = MaterialTheme.typography.bodyMedium,
              modifier = Modifier.padding(14.dp),
            )
          }
        }

        Card(
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
          ) {
            Text(text = title, style = MaterialTheme.typography.headlineMedium)
            Text(
              text = subtitle,
              style = MaterialTheme.typography.bodyMedium,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            if (vaultStatus != FfiVaultStatus.NOT_PROVISIONED) {
              OutlinedTextField(
                value = actorIdHex,
                onValueChange = { actorIdHex = it },
                label = { Text(stringResource(R.string.vault_actor_id_label)) },
                singleLine = true,
                enabled = hardwareBacked && vaultStatus != FfiVaultStatus.WIPED_LOCKED,
                modifier = Modifier.fillMaxWidth().testTag("vault_actor_input"),
              )
            }

            if (canOfferBiometricAcceleration) {
              OutlinedButton(
                onClick = onUnlockBiometricHardware,
                modifier =
                  Modifier.fillMaxWidth()
                    .minimumInteractiveComponentSize()
                    .testTag("vault_biometric_button"),
              ) {
                Icon(
                  imageVector = Icons.Filled.Fingerprint,
                  contentDescription = stringResource(R.string.vault_biometric_unlock_button),
                  modifier = Modifier.padding(end = 8.dp),
                )
                Text(stringResource(R.string.vault_biometric_unlock_button))
              }
            }

            val submitLabel =
              if (vaultStatus == FfiVaultStatus.NOT_PROVISIONED) {
                stringResource(R.string.pin_provision_button)
              } else {
                stringResource(R.string.pin_submit_button)
              }

            SecurePinKeypad(
              submitLabel = submitLabel,
              enabled = hardwareBacked && vaultStatus != FfiVaultStatus.WIPED_LOCKED,
              isBusy = uiState.isBusy,
              submitButtonTag = "pin_submit_button",
              keyTagPrefix = "vault_pin",
              onSubmitPin = { pinBytes -> onSubmitPin(pinBytes, actorIdHex.trim()) },
            )
          }
        }
      }
    }
  }
}
