//! Crash-safe vault provisioning (ADR-0066 F3, ADR-0067).
//!
//! Order:
//! 1. Inspect `store.load()` and `vault_dek.blob` existence before writing to disk.
//! 2. Seal the DEK in RAM (`seal_vault`).
//! 3. Persist `pin_state.bin` with `failures = 0` (`sync_all` + `sync_parent_dir`) first so an
//!    orphan `vault_dek.blob` without `pin_state.bin` (F3) can never exist.
//! 4. Write `vault_dek.blob` durably (`sync_all` + `sync_parent_dir`). If step 4 fails or crashes,
//!    a subsequent `provision_vault` call sees `Provisioned { failures: 0 }` without a blob and
//!    completes the blob write cleanly.

use atago_core::argon2id::KdfParams;
use atago_core::constants::VAULT_DEK_LEN;
use atago_core::error::DomainError;
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::vault_blob::{seal_vault, VaultBlob, VaultContext};
use atago_core::vault_policy::{
    evaluate_device_protection_with_options, validate_new_pin_length, ProtectionAssessment,
    VaultPolicyOptions,
};

use crate::io::StoreIo;
use crate::state_store::FilePinStateStore;
use crate::vault_meta::VaultProtectionMeta;

/// Cryptographic and context inputs for [`provision_vault`].
pub struct ProvisionParams<'a, S: DeviceSecretPort, E: EntropyPort> {
    pub dek: &'a [u8; VAULT_DEK_LEN],
    pub pin: &'a [u8],
    pub ctx: &'a VaultContext<'a>,
    pub kdf_params: KdfParams,
    pub secret_port: &'a S,
    pub entropy: &'a mut E,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProvisionAction {
    FreshProvision,
    RetryBlobWrite,
}

fn decide_provision<I: StoreIo>(
    store: &FilePinStateStore<I>,
) -> Result<ProvisionAction, DomainError> {
    match store.load()? {
        StoredPinState::NotProvisioned => Ok(ProvisionAction::FreshProvision),
        StoredPinState::Provisioned { failures: 0 } if !store.has_dek_blob() => {
            Ok(ProvisionAction::RetryBlobWrite)
        }
        StoredPinState::Provisioned { .. } => Err(DomainError::VaultAlreadyProvisioned),
        StoredPinState::Unreadable => Err(DomainError::PinStoreUnavailable),
    }
}

/// Provisions a new vault on disk or resumes an interrupted blob write from `Provisioned { 0 }`.
pub fn provision_vault<I: StoreIo, S: DeviceSecretPort, E: EntropyPort>(
    store: &mut FilePinStateStore<I>,
    params: ProvisionParams<'_, S, E>,
) -> Result<VaultBlob, DomainError> {
    let action = decide_provision(store)?;
    let blob = seal_vault(
        params.dek,
        params.pin,
        params.ctx,
        params.kdf_params,
        params.secret_port,
        params.entropy,
    )?;
    if matches!(action, ProvisionAction::FreshProvision) {
        store.persist(0)?;
    }
    store.write_dek_blob(&blob)?;
    Ok(blob)
}

/// Policy-enforced vault provisioning (ADR-0104):
/// 1. Enforces `MIN_VAULT_PIN_LEN` and evaluates `DeviceSecurityPort`.
/// 2. Persists `pin_state.bin` (`failures = 0`) first if fresh.
/// 3. Persists authenticated pre-login `vault_meta.bin`.
/// 4. Persists `vault_dek.blob`.
pub fn provision_vault_with_policy<I, S, P, E>(
    store: &mut FilePinStateStore<I>,
    dek: &[u8; VAULT_DEK_LEN],
    pin: &[u8],
    ctx: &VaultContext<'_>,
    secret_port: &S,
    security_port: &P,
    entropy: &mut E,
) -> Result<(VaultBlob, ProtectionAssessment), DomainError>
where
    I: StoreIo,
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    E: EntropyPort,
{
    provision_vault_with_options(
        store,
        dek,
        pin,
        ctx,
        secret_port,
        security_port,
        VaultPolicyOptions::default(),
        entropy,
    )
}

/// Policy-enforced vault provisioning with explicit high-value tenant & fallback audit options
/// (`ADR-0116`).
#[allow(clippy::too_many_arguments)]
pub fn provision_vault_with_options<I, S, P, E>(
    store: &mut FilePinStateStore<I>,
    dek: &[u8; VAULT_DEK_LEN],
    pin: &[u8],
    ctx: &VaultContext<'_>,
    secret_port: &S,
    security_port: &P,
    options: VaultPolicyOptions,
    entropy: &mut E,
) -> Result<(VaultBlob, ProtectionAssessment), DomainError>
where
    I: StoreIo,
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    E: EntropyPort,
{
    validate_new_pin_length(pin)?;
    let assessment = evaluate_device_protection_with_options(security_port, options)?;
    let action = decide_provision(store)?;
    let blob = seal_vault(dek, pin, ctx, assessment.required_kdf, secret_port, entropy)?;
    if matches!(action, ProvisionAction::FreshProvision) {
        store.persist(0)?;
    }
    let meta = VaultProtectionMeta::from_assessment(&assessment);
    store.write_vault_meta(&meta, ctx)?;
    store.write_dek_blob(&blob)?;
    Ok((blob, assessment))
}
