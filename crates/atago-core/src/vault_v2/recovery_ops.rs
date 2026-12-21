//! Pure H4-epsilon recovery operations (`docs/rfc/vault-recovery-v1.md` §2, §6.1–§6.5).
//!
//! Additive to `H1`–`H3` APIs: preserves `PinGateOutcome`, `WipeOutcome`, and
//! `NoRecoveryRegistered` untouched for downstream compatibility.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::constants::{
    KDF_SECRET_LEN, MIN_VAULT_PIN_LEN, VAULT_DEK_LEN, VAULT_NONCE_LEN, VAULT_SALT_LEN,
};
use crate::ports::DeviceSecretPort;
use crate::vault_policy::VaultTierPolicy;
use crate::vault_v2::aad::build_slot_aad;
use crate::vault_v2::bundle::OwnerBundle;
use crate::vault_v2::consts::WIPE_THRESHOLD_STANDARD_RECOVERY;
use crate::vault_v2::error::{StoreError, VaultV2Error};
use crate::vault_v2::kek::seal_bundle;
use crate::vault_v2::keyring_codec::{decode_keyring, encode_keyring};
use crate::vault_v2::keyring_ops::probe_cashiers_constant_work;
use crate::vault_v2::pin_gate::PinGate;
use crate::vault_v2::pin_machine::record_attempt_success;
use crate::vault_v2::pin_state_codec::{decode_pin_state, encode_pin_state};
use crate::vault_v2::ports::{
    AnchoredServerTimePort, DeviceSecretDestroyPort, KeyringV2StorePort, MonotonicClockPort,
    PinStateStoreV2Port, RecoveryRegistration, RecoveryStorePort, WipeStateStorePort,
};
use crate::vault_v2::recovery_code::{
    decode_recovery_code, encode_recovery_code, format_recovery_code_grouped,
    format_recovery_code_qr,
};
use crate::vault_v2::types::{
    ActorId, DeviceId, KeySlot, LoadedPinState, PinGateOutcome, PinStateV2, RoleClass, SlotStatus,
    TenantId, VaultKeyringV2, WipeOutcome,
};
use crate::vault_v2::vault_recovery::{
    unwrap_recovery_bundle, wrap_recovery_bundle, RecoveryBundle, RecoveryError, RecoveryHeader,
    RECOVERY_SECRET_LEN,
};
use crate::vault_v2::wipe_state::{
    decode_wipe_state, encode_wipe_state, WipeState, WipeStateRecord,
};

/// One-time display codes produced when registering `vault_recovery.bin`.
pub struct RecoveryCodes {
    pub code56: Zeroizing<String>,
    pub grouped: Zeroizing<String>,
    pub qr: Zeroizing<String>,
}

impl fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryCodes(<redacted>)")
    }
}

/// Request parameters for [`register_recovery_bundle`].
pub struct RegisterRecoveryRequest<'a> {
    pub tier: VaultTierPolicy,
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub owner_actor_id: ActorId,
    pub bundle: &'a RecoveryBundle,
    pub recovery_secret: &'a [u8; RECOVERY_SECRET_LEN],
    pub nonce: &'a [u8; VAULT_NONCE_LEN],
}

/// Wraps and persists `vault_recovery.bin` for non-`HighValue` tenants only.
/// Returns Crockford Base32 (`56`-char + grouped + QR) wrapped in `Zeroizing`.
pub fn register_recovery_bundle(
    req: &RegisterRecoveryRequest<'_>,
    recovery_store: &mut impl RecoveryStorePort,
) -> Result<RecoveryCodes, VaultV2Error> {
    if req.tier == VaultTierPolicy::HighValue {
        return Err(VaultV2Error::PolicyNotAllowedForTier);
    }
    let header = RecoveryHeader::new(req.tenant_id, req.device_id, req.owner_actor_id);
    let wrapped = wrap_recovery_bundle(&header, req.bundle, req.recovery_secret, req.nonce)
        .map_err(|_| VaultV2Error::SealFailed)?;
    let code56 = encode_recovery_code(req.recovery_secret);
    let grouped =
        format_recovery_code_grouped(&code56).map_err(|_| VaultV2Error::InvalidRecoveryCode)?;
    let qr = format_recovery_code_qr(req.recovery_secret);
    recovery_store
        .persist_bytes(&wrapped)
        .map_err(|_| VaultV2Error::PortFailure)?;
    Ok(RecoveryCodes {
        code56,
        grouped,
        qr,
    })
}

/// Distinct outcome for recovery-aware unlock so `H4-η` maps `RecoveryWiped`
/// to `SessionLockReason::RecoveryWipe` instead of `PinWipe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryGateOutcome {
    Unlocked { len: usize },
    WrongPin { backoff_ms: u64 },
    Locked { remaining_ms: u64 },
    HighValueWiped(WipeOutcome),
    RecoveryWiped,
    NotEnrolled,
}

/// Input parameters for [`unlock_into_with_recovery`].
pub struct RecoveryUnlockRequest<'a> {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub actor_id: ActorId,
    pub pin: &'a [u8],
    pub has_v1_blob: bool,
}

/// Port bundle for [`unlock_into_with_recovery`].
pub struct RecoveryUnlockPorts<'a, S, C, T, K, P, D, W, R> {
    pub secret_port: &'a S,
    pub clock_port: &'a C,
    pub server_time_port: &'a T,
    pub keyring_store: &'a mut K,
    pub pin_state_store: &'a mut P,
    pub destroy_port: &'a mut D,
    pub wipe_state_store: &'a mut W,
    pub recovery: &'a R,
}

/// Recovery-aware unlock wrapper implementing `WipeAfter(10)` without altering `PinGate::unlock_into`.
///
/// Write-ahead order on failure #10: persist `vault_wipe_state.bin = RecoveryDrainOnly (1)` FIRST,
/// then zero+delete `VaultKeyringV2`. Never calls `DeviceSecretDestroyPort`.
pub fn unlock_into_with_recovery<S, C, T, K, P, D, W, R>(
    gate: &PinGate,
    req: &RecoveryUnlockRequest<'_>,
    dst: &mut [u8],
    ports: &mut RecoveryUnlockPorts<'_, S, C, T, K, P, D, W, R>,
) -> Result<RecoveryGateOutcome, VaultV2Error>
where
    S: DeviceSecretPort,
    C: MonotonicClockPort,
    T: AnchoredServerTimePort,
    K: KeyringV2StorePort,
    P: PinStateStoreV2Port,
    D: DeviceSecretDestroyPort,
    W: WipeStateStorePort,
    R: RecoveryRegistration,
{
    if gate.tier() == VaultTierPolicy::HighValue && ports.recovery.is_registered() {
        return Err(VaultV2Error::PolicyNotAllowedForTier);
    }
    if let Some(early) = enforce_pre_unlock_wipe_state(gate, req, ports)? {
        return Ok(early);
    }
    let outcome = gate.unlock_into(
        req.actor_id,
        req.pin,
        dst,
        req.has_v1_blob,
        ports.secret_port,
        ports.clock_port,
        ports.server_time_port,
        ports.keyring_store,
        ports.pin_state_store,
        ports.destroy_port,
    )?;
    map_recovery_gate_outcome(gate, req, outcome, ports)
}

fn enforce_pre_unlock_wipe_state<S, C, T, K, P, D, W, R>(
    gate: &PinGate,
    req: &RecoveryUnlockRequest<'_>,
    ports: &mut RecoveryUnlockPorts<'_, S, C, T, K, P, D, W, R>,
) -> Result<Option<RecoveryGateOutcome>, VaultV2Error>
where
    S: DeviceSecretPort,
    K: KeyringV2StorePort,
    W: WipeStateStorePort,
    R: RecoveryRegistration,
{
    let bytes = match ports.wipe_state_store.load_bytes() {
        Ok(None) => return Ok(None),
        Ok(Some(b)) => b,
        Err(StoreError::Corrupt) => return handle_corrupt_or_drain_wipe_state(gate, ports),
        Err(StoreError::IoFailure) => return Err(VaultV2Error::PortFailure),
    };
    let secret = ports
        .secret_port
        .device_secret()
        .map_err(VaultV2Error::from_platform_domain_error)?;
    match decode_wipe_state(&bytes, &secret, req.tenant_id, req.device_id) {
        Ok(rec) if rec.state == WipeState::None => Ok(None),
        Ok(rec) if rec.state == WipeState::ReEnrollRequired => Err(VaultV2Error::ReEnrollRequired),
        Ok(_) | Err(_) => handle_corrupt_or_drain_wipe_state(gate, ports),
    }
}

fn handle_corrupt_or_drain_wipe_state<S, C, T, K, P, D, W, R>(
    gate: &PinGate,
    ports: &mut RecoveryUnlockPorts<'_, S, C, T, K, P, D, W, R>,
) -> Result<Option<RecoveryGateOutcome>, VaultV2Error>
where
    K: KeyringV2StorePort,
    R: RecoveryRegistration,
{
    if gate.tier() != VaultTierPolicy::HighValue && ports.recovery.is_registered() {
        ports
            .keyring_store
            .zero_and_delete()
            .map_err(|_| VaultV2Error::WipeFailed)?;
        return Ok(Some(RecoveryGateOutcome::RecoveryWiped));
    }
    Err(VaultV2Error::WipeStateBlocksReset)
}

fn map_recovery_gate_outcome<S, C, T, K, P, D, W, R>(
    gate: &PinGate,
    req: &RecoveryUnlockRequest<'_>,
    outcome: PinGateOutcome,
    ports: &mut RecoveryUnlockPorts<'_, S, C, T, K, P, D, W, R>,
) -> Result<RecoveryGateOutcome, VaultV2Error>
where
    S: DeviceSecretPort,
    K: KeyringV2StorePort,
    P: PinStateStoreV2Port,
    W: WipeStateStorePort,
    R: RecoveryRegistration,
{
    match outcome {
        PinGateOutcome::Unlocked { len } => Ok(RecoveryGateOutcome::Unlocked { len }),
        PinGateOutcome::Locked { remaining_ms } => Ok(RecoveryGateOutcome::Locked { remaining_ms }),
        PinGateOutcome::Wiped(w) => Ok(RecoveryGateOutcome::HighValueWiped(w)),
        PinGateOutcome::NotEnrolled => Ok(RecoveryGateOutcome::NotEnrolled),
        PinGateOutcome::WrongPin { backoff_ms } => {
            if should_trigger_recovery_wipe(gate, req, ports)? {
                let secret = ports
                    .secret_port
                    .device_secret()
                    .map_err(VaultV2Error::from_platform_domain_error)?;
                execute_recovery_wipe_sequence(
                    req.tenant_id,
                    req.device_id,
                    &secret,
                    ports.wipe_state_store,
                    ports.keyring_store,
                )?;
                return Ok(RecoveryGateOutcome::RecoveryWiped);
            }
            Ok(RecoveryGateOutcome::WrongPin { backoff_ms })
        }
    }
}

fn should_trigger_recovery_wipe<S, C, T, K, P, D, W, R>(
    gate: &PinGate,
    req: &RecoveryUnlockRequest<'_>,
    ports: &RecoveryUnlockPorts<'_, S, C, T, K, P, D, W, R>,
) -> Result<bool, VaultV2Error>
where
    S: DeviceSecretPort,
    P: PinStateStoreV2Port,
    R: RecoveryRegistration,
{
    if gate.tier() == VaultTierPolicy::HighValue
        || !ports.recovery.is_registered()
        || gate.policy().wipe_after() != Some(WIPE_THRESHOLD_STANDARD_RECOVERY)
    {
        return Ok(false);
    }
    let Some(ps_raw) = ports
        .pin_state_store
        .load_bytes()
        .map_err(|_| VaultV2Error::PortFailure)?
    else {
        return Ok(false);
    };
    let secret = ports
        .secret_port
        .device_secret()
        .map_err(VaultV2Error::from_platform_domain_error)?;
    Ok(matches!(
        decode_pin_state(&ps_raw, &secret, req.tenant_id, req.device_id),
        LoadedPinState::Valid(st)
            if st.device_failed_count >= u16::from(WIPE_THRESHOLD_STANDARD_RECOVERY)
    ))
}

/// Write-ahead `WipeAfter(10)` sequence:
/// 1. Persist `vault_wipe_state.bin = RecoveryDrainOnly (1)`.
/// 2. Zero and delete `VaultKeyringV2`.
///
/// Never calls `DeviceSecretDestroyPort` and never deletes `pin_state.bin`,
/// `vault_recovery.bin`, or `vault_wipe_state.bin`.
pub fn execute_recovery_wipe_sequence(
    tenant_id: TenantId,
    device_id: DeviceId,
    device_secret: &[u8; KDF_SECRET_LEN],
    wipe_state_store: &mut impl WipeStateStorePort,
    keyring_store: &mut impl KeyringV2StorePort,
) -> Result<(), VaultV2Error> {
    let record = WipeStateRecord {
        tenant_id,
        device_id,
        state: WipeState::RecoveryDrainOnly,
    };
    let encoded = encode_wipe_state(&record, device_secret);
    wipe_state_store
        .persist_bytes(&encoded)
        .map_err(|_| VaultV2Error::WipeFailed)?;
    keyring_store
        .zero_and_delete()
        .map_err(|_| VaultV2Error::WipeFailed)
}

/// Input parameters for [`reset_owner_pin_with_recovery`].
pub struct ResetPinRequest<'a> {
    pub tier: VaultTierPolicy,
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub recovery_code: &'a str,
    pub new_owner_pin: &'a [u8],
    pub new_salt: [u8; VAULT_SALT_LEN],
    pub new_nonce: [u8; VAULT_NONCE_LEN],
}

/// Port bundle for [`reset_owner_pin_with_recovery`].
pub struct ResetPinPorts<'a, S, K, P, R, W> {
    pub secret_port: &'a S,
    pub keyring_store: &'a mut K,
    pub pin_state_store: &'a mut P,
    pub recovery_store: &'a R,
    pub wipe_state_store: &'a W,
}

/// Pure `ResetPinAndContinue` flow (`docs/rfc/vault-recovery-v1.md` §6.3, D10).
/// `RecoveryBundle` is automatically zeroized when this function returns.
pub fn reset_owner_pin_with_recovery<S, K, P, R, W>(
    req: &ResetPinRequest<'_>,
    ports: &mut ResetPinPorts<'_, S, K, P, R, W>,
) -> Result<(), VaultV2Error>
where
    S: DeviceSecretPort,
    K: KeyringV2StorePort,
    P: PinStateStoreV2Port,
    R: RecoveryStorePort,
    W: WipeStateStorePort,
{
    validate_reset_preconditions(req)?;
    let secret = ports
        .secret_port
        .device_secret()
        .map_err(VaultV2Error::from_platform_domain_error)?;
    ensure_wipe_state_allows_reset(
        ports.wipe_state_store,
        &secret,
        req.tenant_id,
        req.device_id,
    )?;
    let mut keyring =
        load_keyring_for_reset(ports.keyring_store, &secret, req.tenant_id, req.device_id)?;
    let owner_actor_id = find_active_owner_id(&keyring)?;
    let pin_state =
        load_valid_pin_state(ports.pin_state_store, &secret, req.tenant_id, req.device_id)?;
    let (header, bundle) = open_recovery_from_code(ports.recovery_store, req.recovery_code)?;
    verify_reset_identity(&header, req.tenant_id, req.device_id, owner_actor_id)?;
    let (collided, _) = probe_cashiers_constant_work(&keyring, req.new_owner_pin, &secret)?;
    if collided {
        return Err(VaultV2Error::OwnerPinMustDifferFromCashier);
    }
    rewrap_owner_from_bundle(&mut keyring, owner_actor_id, req, &bundle, &secret)?;
    persist_reset_state(&keyring, &pin_state, owner_actor_id, &secret, ports)
}

fn validate_reset_preconditions(req: &ResetPinRequest<'_>) -> Result<(), VaultV2Error> {
    if req.tier == VaultTierPolicy::HighValue {
        return Err(VaultV2Error::PolicyNotAllowedForTier);
    }
    if req.new_owner_pin.len() < MIN_VAULT_PIN_LEN {
        return Err(VaultV2Error::PinTooShort);
    }
    Ok(())
}

fn ensure_wipe_state_allows_reset(
    wipe_state_store: &impl WipeStateStorePort,
    secret: &[u8; KDF_SECRET_LEN],
    tenant_id: TenantId,
    device_id: DeviceId,
) -> Result<(), VaultV2Error> {
    let bytes = match wipe_state_store.load_bytes() {
        Ok(None) => return Ok(()),
        Ok(Some(b)) => b,
        Err(StoreError::Corrupt) => return Err(VaultV2Error::WipeStateBlocksReset),
        Err(StoreError::IoFailure) => return Err(VaultV2Error::PortFailure),
    };
    let record = decode_wipe_state(&bytes, secret, tenant_id, device_id)
        .map_err(|_| VaultV2Error::WipeStateBlocksReset)?;
    match record.state {
        WipeState::None => Ok(()),
        WipeState::RecoveryDrainOnly => Err(VaultV2Error::WipeStateBlocksReset),
        WipeState::ReEnrollRequired => Err(VaultV2Error::ReEnrollRequired),
    }
}

fn load_keyring_for_reset(
    keyring_store: &impl KeyringV2StorePort,
    secret: &[u8; KDF_SECRET_LEN],
    tenant_id: TenantId,
    device_id: DeviceId,
) -> Result<VaultKeyringV2, VaultV2Error> {
    let raw = keyring_store
        .load_bytes()
        .map_err(|_| VaultV2Error::PortFailure)?
        .ok_or(VaultV2Error::NotEnrolled)?;
    let kr = decode_keyring(&raw, secret)?;
    if kr.tenant_id != tenant_id || kr.device_id != device_id {
        return Err(VaultV2Error::InvalidKeyring);
    }
    Ok(kr)
}

fn find_active_owner_id(keyring: &VaultKeyringV2) -> Result<ActorId, VaultV2Error> {
    keyring
        .slots
        .iter()
        .find(|s| s.role == RoleClass::Owner && s.status == SlotStatus::Active)
        .map(|s| s.actor_id)
        .ok_or(VaultV2Error::SlotNotFoundOrRevoked)
}

fn load_valid_pin_state(
    pin_state_store: &impl PinStateStoreV2Port,
    secret: &[u8; KDF_SECRET_LEN],
    tenant_id: TenantId,
    device_id: DeviceId,
) -> Result<PinStateV2, VaultV2Error> {
    let raw = pin_state_store
        .load_bytes()
        .map_err(|_| VaultV2Error::PortFailure)?
        .ok_or(VaultV2Error::StateWriteFailed)?;
    match decode_pin_state(&raw, secret, tenant_id, device_id) {
        LoadedPinState::Valid(st) => Ok(st),
        _ => Err(VaultV2Error::StateWriteFailed),
    }
}

fn open_recovery_from_code(
    recovery_store: &impl RecoveryStorePort,
    recovery_code: &str,
) -> Result<(RecoveryHeader, RecoveryBundle), VaultV2Error> {
    let secret =
        decode_recovery_code(recovery_code).map_err(|_| VaultV2Error::InvalidRecoveryCode)?;
    let raw = recovery_store
        .load_bytes()
        .map_err(|_| VaultV2Error::PortFailure)?
        .ok_or(VaultV2Error::RecoveryNotRegistered)?;
    unwrap_recovery_bundle(&raw, &secret).map_err(map_recovery_error)
}

fn verify_reset_identity(
    header: &RecoveryHeader,
    tenant_id: TenantId,
    device_id: DeviceId,
    owner_actor_id: ActorId,
) -> Result<(), VaultV2Error> {
    if header.tenant_id != tenant_id
        || header.device_id != device_id
        || header.owner_actor_id != owner_actor_id
    {
        return Err(VaultV2Error::RecoveryIdentityMismatch);
    }
    Ok(())
}

fn rewrap_owner_from_bundle(
    keyring: &mut VaultKeyringV2,
    owner_actor_id: ActorId,
    req: &ResetPinRequest<'_>,
    bundle: &RecoveryBundle,
    secret: &[u8; KDF_SECRET_LEN],
) -> Result<(), VaultV2Error> {
    let owner_bundle = OwnerBundle::new(
        *bundle.dek_main(),
        *bundle.owner_actor_ed25519_seed(),
        *bundle.dek_owner(),
    )?;
    let slot = find_active_owner_slot_mut(keyring, owner_actor_id)?;
    let aad = build_slot_aad(
        req.tenant_id,
        req.device_id,
        owner_actor_id,
        RoleClass::Owner,
    );
    slot.wrapped_bundle = seal_bundle(
        req.new_owner_pin,
        secret,
        &req.new_salt,
        &req.new_nonce,
        slot.kdf_params,
        &aad,
        owner_bundle.as_bytes(),
    )?;
    slot.salt = req.new_salt;
    slot.nonce = req.new_nonce;
    keyring.generation = keyring.generation.saturating_add(1);
    Ok(())
}

fn find_active_owner_slot_mut(
    keyring: &mut VaultKeyringV2,
    owner_actor_id: ActorId,
) -> Result<&mut KeySlot, VaultV2Error> {
    keyring
        .slots
        .iter_mut()
        .find(|s| {
            s.actor_id == owner_actor_id
                && s.role == RoleClass::Owner
                && s.status == SlotStatus::Active
        })
        .ok_or(VaultV2Error::SlotNotFoundOrRevoked)
}

fn persist_reset_state<S, K, P, R, W>(
    keyring: &VaultKeyringV2,
    pin_state: &PinStateV2,
    owner_actor_id: ActorId,
    secret: &[u8; KDF_SECRET_LEN],
    ports: &mut ResetPinPorts<'_, S, K, P, R, W>,
) -> Result<(), VaultV2Error>
where
    K: KeyringV2StorePort,
    P: PinStateStoreV2Port,
{
    let kr_bytes = encode_keyring(keyring, secret)?;
    ports
        .keyring_store
        .persist_bytes(&kr_bytes)
        .map_err(|_| VaultV2Error::PortFailure)?;
    let reset_ps = record_attempt_success(pin_state, owner_actor_id);
    let ps_bytes = encode_pin_state(&reset_ps, secret)?;
    ports
        .pin_state_store
        .persist_bytes(&ps_bytes)
        .map_err(|_| VaultV2Error::StateWriteFailed)
}

/// Drain-only key pair extracted from `vault_recovery.bin`.
/// Structurally excludes `owner_actor_ed25519_seed` so callers cannot sign new events.
pub struct DrainKeys {
    dek_main: [u8; VAULT_DEK_LEN],
    dek_owner: [u8; VAULT_DEK_LEN],
}

impl Zeroize for DrainKeys {
    fn zeroize(&mut self) {
        self.dek_main.zeroize();
        self.dek_owner.zeroize();
    }
}

impl Drop for DrainKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DrainKeys {}

impl fmt::Debug for DrainKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DrainKeys(<redacted>)")
    }
}

impl DrainKeys {
    pub fn dek_main(&self) -> &[u8; VAULT_DEK_LEN] {
        &self.dek_main
    }

    pub fn dek_owner(&self) -> &[u8; VAULT_DEK_LEN] {
        &self.dek_owner
    }
}

/// Request parameters for [`open_recovery_drain_only`].
pub struct OpenDrainRequest<'a> {
    pub tier: VaultTierPolicy,
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub recovery_code: &'a str,
    /// Optional: pass `None` after OS keystore reset (`device_bound_secret` unavailable).
    pub device_secret: Option<&'a [u8; KDF_SECRET_LEN]>,
}

/// Opens `vault_recovery.bin` in `RecoveryDrainOnly` mode (§6.4).
/// Immediately drops/zeroizes `owner_actor_ed25519_seed` and returns only `(DEK_main, DEK_owner)`.
pub fn open_recovery_drain_only(
    req: &OpenDrainRequest<'_>,
    recovery_store: &impl RecoveryStorePort,
    wipe_state_store: &impl WipeStateStorePort,
) -> Result<(RecoveryHeader, DrainKeys), VaultV2Error> {
    if req.tier == VaultTierPolicy::HighValue {
        return Err(VaultV2Error::PolicyNotAllowedForTier);
    }
    check_not_re_enroll_required(req, wipe_state_store)?;
    let (header, bundle) = open_recovery_from_code(recovery_store, req.recovery_code)?;
    if header.tenant_id != req.tenant_id || header.device_id != req.device_id {
        return Err(VaultV2Error::RecoveryIdentityMismatch);
    }
    let keys = DrainKeys {
        dek_main: *bundle.dek_main(),
        dek_owner: *bundle.dek_owner(),
    };
    drop(bundle);
    Ok((header, keys))
}

fn check_not_re_enroll_required(
    req: &OpenDrainRequest<'_>,
    wipe_state_store: &impl WipeStateStorePort,
) -> Result<(), VaultV2Error> {
    let Some(secret) = req.device_secret else {
        return Ok(());
    };
    let bytes = match wipe_state_store.load_bytes() {
        Ok(None) | Err(StoreError::Corrupt) => return Ok(()),
        Ok(Some(b)) => b,
        Err(StoreError::IoFailure) => return Err(VaultV2Error::PortFailure),
    };
    if let Ok(record) = decode_wipe_state(&bytes, secret, req.tenant_id, req.device_id) {
        if record.state == WipeState::ReEnrollRequired {
            return Err(VaultV2Error::ReEnrollRequired);
        }
    }
    Ok(())
}

/// One-way transition persisting `WipeState::ReEnrollRequired (2)` after drain completes (§6.5, D11).
pub fn mark_re_enroll_required(
    tier: VaultTierPolicy,
    tenant_id: TenantId,
    device_id: DeviceId,
    secret_port: &impl DeviceSecretPort,
    wipe_state_store: &mut impl WipeStateStorePort,
) -> Result<(), VaultV2Error> {
    if tier == VaultTierPolicy::HighValue {
        return Err(VaultV2Error::PolicyNotAllowedForTier);
    }
    let secret = secret_port
        .device_secret()
        .map_err(VaultV2Error::from_platform_domain_error)?;
    let record = WipeStateRecord {
        tenant_id,
        device_id,
        state: WipeState::ReEnrollRequired,
    };
    let encoded = encode_wipe_state(&record, &secret);
    wipe_state_store
        .persist_bytes(&encoded)
        .map_err(|_| VaultV2Error::WipeFailed)
}

fn map_recovery_error(err: RecoveryError) -> VaultV2Error {
    match err {
        RecoveryError::InvalidRecoveryCode => VaultV2Error::InvalidRecoveryCode,
        _ => VaultV2Error::RecoveryDecryptionFailed,
    }
}
