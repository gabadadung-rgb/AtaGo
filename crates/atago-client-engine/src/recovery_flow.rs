//! Orchestrator for `H4-eta1` vault recovery flows (`RFC vault-recovery-v1` §5.4, §6.1–§6.5, `D10`, `D11`).
//!
//! Connects `FileRecoveryStore`, `FileWipeStateStore`, `resolve_recovery_mode`,
//! `reset_owner_pin_with_recovery`, `open_recovery_drain_only`, `mark_re_enroll_required`,
//! `verify_paired_recovery_identity`, `RecoveryVaultDb::purge_for_recovery_drain`,
//! and `outbox_drain_status` with integer-only arithmetic and strict lint hygiene.

use std::path::Path;

use atago_core::constants::{KDF_SECRET_LEN, VAULT_NONCE_LEN, VAULT_SALT_LEN};
use atago_core::ports::DeviceSecretPort;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::error::{StoreError, VaultV2Error};
use atago_core::vault_v2::ports::{
    KeyringV2StorePort, PinStateStoreV2Port, RecoveryStorePort, WipeStateStorePort,
};
use atago_core::vault_v2::recovery_mode::{
    resolve_recovery_mode, KeyringStatus, RecoveryModeDecision, RecoveryModeInput, WipeStateStatus,
};
use atago_core::vault_v2::recovery_ops::{
    mark_re_enroll_required, open_recovery_drain_only, reset_owner_pin_with_recovery, DrainKeys,
    OpenDrainRequest, ResetPinPorts, ResetPinRequest,
};
use atago_core::vault_v2::types::{DeviceId as V2DeviceId, TenantId as V2TenantId};
use atago_core::vault_v2::vault_recovery::RecoveryHeader;
use atago_core::vault_v2::wipe_state::{decode_wipe_state, WipeState};
use atago_vault_sql::vault_recovery_sql::{
    verify_paired_recovery_identity, OutboxDrainStatus, PurgedExternalTenderWarning,
    RecoveryVaultDb,
};
use atago_vault_store::vault_recovery_store::{FileRecoveryStore, FileWipeStateStore};
use zeroize::Zeroizing;

use crate::error::ClientEngineError;
use crate::types::VaultUiStatus;

/// Lifecycle state of a [`RecoveryDrainSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryDrainState {
    RecoveryDrainOnly,
    ReEnrollRequired,
}

/// Parameters required to inspect the §5.4 recovery mode matrix for a vault directory.
pub struct RecoveryModeContext<'a> {
    pub tier: VaultTierPolicy,
    pub tenant_id: [u8; 16],
    pub device_id: [u8; 16],
    pub device_secret: Option<&'a [u8; KDF_SECRET_LEN]>,
    pub keyring_status: KeyringStatus,
    pub recovery_store: &'a FileRecoveryStore,
    pub wipe_state_store: &'a FileWipeStateStore,
    pub vault_db_path: &'a Path,
}

/// Parameters for `ResetPinAndContinue` with cross-checking against both DB files.
pub struct RecoveryResetRequest<'a> {
    pub tier: VaultTierPolicy,
    pub tenant_id: [u8; 16],
    pub device_id: [u8; 16],
    pub recovery_code: &'a str,
    pub new_owner_pin: Zeroizing<Vec<u8>>,
    pub new_salt: [u8; VAULT_SALT_LEN],
    pub new_nonce: [u8; VAULT_NONCE_LEN],
    pub vault_db_path: &'a Path,
    pub owner_db_path: &'a Path,
}

/// Classifies `vault_wipe_state.bin` fail-closed against `device_bound_secret` and identity.
pub fn classify_wipe_state_status(
    wipe_state_store: &FileWipeStateStore,
    device_secret: Option<&[u8; KDF_SECRET_LEN]>,
    tenant_id: [u8; 16],
    device_id: [u8; 16],
) -> WipeStateStatus {
    let Some(secret) = device_secret else {
        return WipeStateStatus::Absent;
    };
    let bytes = match wipe_state_store.load_bytes() {
        Ok(None) => return WipeStateStatus::Absent,
        Ok(Some(b)) => b,
        Err(StoreError::Corrupt | StoreError::IoFailure) => return WipeStateStatus::Corrupt,
    };
    match decode_wipe_state(&bytes, secret, V2TenantId(tenant_id), V2DeviceId(device_id)) {
        Ok(record) => WipeStateStatus::Valid(record.state),
        Err(_) => WipeStateStatus::Corrupt,
    }
}

/// Evaluates the RFC §5.4 recovery mode matrix for the current disk state.
pub fn inspect_recovery_mode_for_dir(ctx: &RecoveryModeContext<'_>) -> RecoveryModeDecision {
    let wipe_state_status = classify_wipe_state_status(
        ctx.wipe_state_store,
        ctx.device_secret,
        ctx.tenant_id,
        ctx.device_id,
    );
    resolve_recovery_mode(RecoveryModeInput {
        tier: ctx.tier,
        device_secret_present: ctx.device_secret.is_some(),
        wipe_state_status,
        keyring_status: ctx.keyring_status,
        recovery_file_present: ctx.recovery_store.exists(),
        vault_db_present: ctx.vault_db_path.is_file(),
    })
}

/// Maps a [`RecoveryModeDecision`] to an optional [`VaultUiStatus`] override.
pub const fn recovery_mode_ui_status(decision: RecoveryModeDecision) -> Option<VaultUiStatus> {
    match decision {
        RecoveryModeDecision::RecoveryDrainOnly => Some(VaultUiStatus::RecoveryDrainOnly),
        RecoveryModeDecision::ReEnrollRequired => Some(VaultUiStatus::ReEnrollRequired),
        RecoveryModeDecision::WipedLocked | RecoveryModeDecision::HighValueRecoveryForbidden => {
            Some(VaultUiStatus::WipedLocked)
        }
        RecoveryModeDecision::NotProvisioned => Some(VaultUiStatus::NotProvisioned),
        RecoveryModeDecision::Normal | RecoveryModeDecision::ResetPinAndContinueAllowed => None,
    }
}

fn ensure_reset_preconditions(
    req: &RecoveryResetRequest<'_>,
    secret: &[u8; KDF_SECRET_LEN],
    wipe_state_store: &FileWipeStateStore,
) -> Result<(), ClientEngineError> {
    if req.tier == VaultTierPolicy::HighValue {
        return Err(VaultV2Error::PolicyNotAllowedForTier.into());
    }
    match classify_wipe_state_status(wipe_state_store, Some(secret), req.tenant_id, req.device_id) {
        WipeStateStatus::Valid(WipeState::ReEnrollRequired) => {
            Err(VaultV2Error::ReEnrollRequired.into())
        }
        WipeStateStatus::Valid(WipeState::RecoveryDrainOnly) | WipeStateStatus::Corrupt => {
            Err(VaultV2Error::WipeStateBlocksReset.into())
        }
        WipeStateStatus::Absent | WipeStateStatus::Valid(WipeState::None) => Ok(()),
    }
}

fn verify_paired_db_for_reset(
    req: &RecoveryResetRequest<'_>,
    secret: &[u8; KDF_SECRET_LEN],
    recovery_store: &FileRecoveryStore,
    wipe_state_store: &FileWipeStateStore,
) -> Result<(), ClientEngineError> {
    let drain_req = OpenDrainRequest {
        tier: req.tier,
        tenant_id: V2TenantId(req.tenant_id),
        device_id: V2DeviceId(req.device_id),
        recovery_code: req.recovery_code,
        device_secret: Some(secret),
    };
    let (_header, drain_keys) =
        open_recovery_drain_only(&drain_req, recovery_store, wipe_state_store)?;
    let device_id = atago_core::ids::DeviceId::from_bytes(req.device_id);
    let _paired = verify_paired_recovery_identity(
        req.vault_db_path,
        drain_keys.dek_main(),
        req.owner_db_path,
        drain_keys.dek_owner(),
        &req.tenant_id,
        &device_id,
    )?;
    Ok(())
}

/// Executes `ResetPinAndContinue` fail-closed after checking tier and `AGWS`,
/// then verifying `(tenant_id, device_id)` across both `owner_vault.db` and `vault.db`.
pub fn reset_owner_pin_with_cross_check<S, K, P>(
    req: &RecoveryResetRequest<'_>,
    secret_port: &S,
    keyring_store: &mut K,
    pin_state_store: &mut P,
    recovery_store: &FileRecoveryStore,
    wipe_state_store: &FileWipeStateStore,
) -> Result<(), ClientEngineError>
where
    S: DeviceSecretPort,
    K: KeyringV2StorePort,
    P: PinStateStoreV2Port,
{
    let secret = secret_port.device_secret()?;
    ensure_reset_preconditions(req, &secret, wipe_state_store)?;
    verify_paired_db_for_reset(req, &secret, recovery_store, wipe_state_store)?;
    let mut ports = ResetPinPorts {
        secret_port,
        keyring_store,
        pin_state_store,
        recovery_store,
        wipe_state_store,
    };
    reset_owner_pin_with_recovery(
        &ResetPinRequest {
            tier: req.tier,
            tenant_id: V2TenantId(req.tenant_id),
            device_id: V2DeviceId(req.device_id),
            recovery_code: req.recovery_code,
            new_owner_pin: &req.new_owner_pin,
            new_salt: req.new_salt,
            new_nonce: req.new_nonce,
        },
        &mut ports,
    )?;
    Ok(())
}

/// Active `RecoveryDrainOnly` / `ReEnrollRequired` session holding zero signing keys.
///
/// Structurally blocks signing and writing new `local_events` (`D6`, `D7`, `D11`).
pub struct RecoveryDrainSession {
    tier: VaultTierPolicy,
    tenant_id: [u8; 16],
    device_id: [u8; 16],
    header: RecoveryHeader,
    vault_db: RecoveryVaultDb,
    state: RecoveryDrainState,
    warnings: Vec<PurgedExternalTenderWarning>,
    drain_status: OutboxDrainStatus,
}

impl RecoveryDrainSession {
    pub fn header(&self) -> &RecoveryHeader {
        &self.header
    }

    pub fn state(&self) -> RecoveryDrainState {
        self.state
    }

    pub fn ui_status(&self) -> VaultUiStatus {
        match self.state {
            RecoveryDrainState::RecoveryDrainOnly => VaultUiStatus::RecoveryDrainOnly,
            RecoveryDrainState::ReEnrollRequired => VaultUiStatus::ReEnrollRequired,
        }
    }

    pub fn purged_warnings(&self) -> &[PurgedExternalTenderWarning] {
        &self.warnings
    }

    pub fn drain_status(&self) -> OutboxDrainStatus {
        self.drain_status
    }

    pub fn unrecoverable_needs_recovery_count(&self) -> usize {
        self.drain_status.unrecoverable_needs_recovery_count
    }

    pub fn has_mldsa65_seed_blob(&self) -> Result<bool, ClientEngineError> {
        Ok(self.vault_db.has_mldsa65_seed_blob()?)
    }

    /// Always fails closed: signing and writing new events are forbidden in recovery drain.
    pub fn ensure_signing_allowed(&self) -> Result<(), ClientEngineError> {
        Err(ClientEngineError::VaultV2(VaultV2Error::ReEnrollRequired))
    }

    /// Always fails closed: transitioning back to `Active` or `ResetPinAndContinue` is forbidden.
    pub fn ensure_reset_allowed(&self) -> Result<(), ClientEngineError> {
        Err(ClientEngineError::VaultV2(VaultV2Error::ReEnrollRequired))
    }

    /// Re-checks `outbox_drain_status` and performs the one-way transition to
    /// `ReEnrollRequired` once `PENDING == 0 && SENT == 0` (`D11`).
    pub fn refresh_drain_status<S: DeviceSecretPort>(
        &mut self,
        secret_port: Option<&S>,
        wipe_state_store: &mut FileWipeStateStore,
    ) -> Result<RecoveryDrainState, ClientEngineError> {
        self.drain_status = self.vault_db.outbox_drain_status()?;
        if self.state == RecoveryDrainState::RecoveryDrainOnly
            && self.drain_status.is_outbox_drained()
        {
            self.transition_to_re_enroll_required(secret_port, wipe_state_store)?;
        }
        Ok(self.state)
    }

    fn transition_to_re_enroll_required<S: DeviceSecretPort>(
        &mut self,
        secret_port: Option<&S>,
        wipe_state_store: &mut FileWipeStateStore,
    ) -> Result<(), ClientEngineError> {
        self.state = RecoveryDrainState::ReEnrollRequired;
        if let Some(port) = secret_port {
            mark_re_enroll_required(
                self.tier,
                V2TenantId(self.tenant_id),
                V2DeviceId(self.device_id),
                port,
                wipe_state_store,
            )?;
        }
        Ok(())
    }
}

/// Parameters for opening a [`RecoveryDrainSession`] (`vault_recovery.bin` -> drain-only).
pub struct OpenDrainSessionRequest<'a> {
    pub tier: VaultTierPolicy,
    pub tenant_id: [u8; 16],
    pub device_id: [u8; 16],
    pub recovery_code: &'a str,
    pub vault_db_path: &'a Path,
    pub owner_db_path: &'a Path,
}

/// Opens `RecoveryDrainOnly` (including OS keystore reset when `secret_port` is `None`),
/// verifies paired identity across `owner_vault.db` & `vault.db`, runs the atomic purge
/// **before** reading the outbox queue, and enforces the one-way `ReEnrollRequired` gate.
pub fn open_recovery_drain_session<S: DeviceSecretPort>(
    req: &OpenDrainSessionRequest<'_>,
    secret_port: Option<&S>,
    recovery_store: &FileRecoveryStore,
    wipe_state_store: &mut FileWipeStateStore,
) -> Result<RecoveryDrainSession, ClientEngineError> {
    let device_secret = secret_port.and_then(|p| p.device_secret().ok());
    let (header, drain_keys) = open_recovery_drain_only(
        &OpenDrainRequest {
            tier: req.tier,
            tenant_id: V2TenantId(req.tenant_id),
            device_id: V2DeviceId(req.device_id),
            recovery_code: req.recovery_code,
            device_secret: device_secret.as_deref(),
        },
        recovery_store,
        wipe_state_store,
    )?;
    let (vault_db, warnings, drain_status) = open_and_purge_paired_db(req, &drain_keys)?;
    let state = if drain_status.is_outbox_drained() {
        RecoveryDrainState::ReEnrollRequired
    } else {
        RecoveryDrainState::RecoveryDrainOnly
    };
    let mut session = RecoveryDrainSession {
        tier: req.tier,
        tenant_id: req.tenant_id,
        device_id: req.device_id,
        header,
        vault_db,
        state,
        warnings,
        drain_status,
    };
    if session.state == RecoveryDrainState::ReEnrollRequired && device_secret.is_some() {
        session.transition_to_re_enroll_required(secret_port, wipe_state_store)?;
    }
    Ok(session)
}

fn open_and_purge_paired_db(
    req: &OpenDrainSessionRequest<'_>,
    drain_keys: &DrainKeys,
) -> Result<
    (
        RecoveryVaultDb,
        Vec<PurgedExternalTenderWarning>,
        OutboxDrainStatus,
    ),
    ClientEngineError,
> {
    let device_id = atago_core::ids::DeviceId::from_bytes(req.device_id);
    let mut vault_db = verify_paired_recovery_identity(
        req.vault_db_path,
        drain_keys.dek_main(),
        req.owner_db_path,
        drain_keys.dek_owner(),
        &req.tenant_id,
        &device_id,
    )?;
    let warnings = vault_db.purge_for_recovery_drain()?;
    let drain_status = vault_db.outbox_drain_status()?;
    Ok((vault_db, warnings, drain_status))
}
