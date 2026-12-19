//! Internal helper steps for `keyring_ops` (keeps files `< 500` lines and functions `<= 40` lines).

use zeroize::{Zeroize, Zeroizing};

use crate::argon2id::KdfParams;
use crate::constants::{
    ED25519_SEED_LEN, KDF_SECRET_LEN, MIN_VAULT_PIN_LEN, VAULT_DEK_LEN, VAULT_NONCE_LEN,
    VAULT_SALT_LEN,
};
use crate::ports::{DeviceSecretPort, EntropyPort};
use crate::vault_v2::aad::build_slot_aad;
use crate::vault_v2::bundle::{CashierBundle, OwnerBundle};
use crate::vault_v2::consts::{
    MAX_ACTIVE_CASHIER_SLOTS, MAX_KEY_SLOTS, OWNER_BUNDLE_PLAINTEXT_LEN,
};
use crate::vault_v2::error::VaultV2Error;
use crate::vault_v2::kek::{open_bundle_into, seal_bundle, OpenBundleRequest};
use crate::vault_v2::keyring_codec::{decode_keyring, encode_keyring};
use crate::vault_v2::pin_machine::{
    evaluate_owner_change_timer, install_owner_change_timer, prune_orphan_actors,
};
use crate::vault_v2::pin_state_codec::{decode_pin_state, encode_pin_state};
use crate::vault_v2::ports::{KeyringV2StorePort, PinStateStoreV2Port};
use crate::vault_v2::types::{
    ActorId, DeviceId, KeySlot, LoadedPinState, PinGateOutcome, RoleClass, SlotStatus, TenantId,
    VaultKeyringV2,
};

pub(super) fn validate_pin_min_len(pin: &[u8]) -> Result<(), VaultV2Error> {
    if pin.len() < MIN_VAULT_PIN_LEN {
        return Err(VaultV2Error::PinTooShort);
    }
    Ok(())
}

pub(super) fn fill_entropy(
    entropy: &mut impl EntropyPort,
    dst: &mut [u8],
) -> Result<(), VaultV2Error> {
    entropy
        .fill(dst)
        .map_err(VaultV2Error::from_platform_domain_error)
}

pub(super) fn fetch_secret(
    port: &impl DeviceSecretPort,
) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, VaultV2Error> {
    port.device_secret()
        .map_err(VaultV2Error::from_platform_domain_error)
}

pub(super) fn load_checked_keyring(
    store: &impl KeyringV2StorePort,
    secret: &[u8; KDF_SECRET_LEN],
    tenant_id: TenantId,
    device_id: DeviceId,
) -> Result<VaultKeyringV2, VaultV2Error> {
    let raw = store
        .load_bytes()
        .map_err(|_| VaultV2Error::PortFailure)?
        .ok_or(VaultV2Error::NotEnrolled)?;
    let kr = decode_keyring(&raw, secret)?;
    if kr.tenant_id != tenant_id || kr.device_id != device_id {
        return Err(VaultV2Error::InvalidKeyring);
    }
    Ok(kr)
}

pub(super) fn build_owner_slot(
    ids: (TenantId, DeviceId, ActorId),
    pin: &[u8],
    seed: &[u8; ED25519_SEED_LEN],
    kdf_params: KdfParams,
    secret: &[u8; KDF_SECRET_LEN],
    entropy: &mut impl EntropyPort,
) -> Result<KeySlot, VaultV2Error> {
    let (mut dek_main, mut dek_owner) = (
        Zeroizing::new([0u8; VAULT_DEK_LEN]),
        Zeroizing::new([0u8; VAULT_DEK_LEN]),
    );
    let (mut salt, mut nonce) = ([0u8; VAULT_SALT_LEN], [0u8; VAULT_NONCE_LEN]);
    fill_entropy(entropy, &mut *dek_main)?;
    fill_entropy(entropy, &mut *dek_owner)?;
    fill_entropy(entropy, &mut salt)?;
    fill_entropy(entropy, &mut nonce)?;
    let bundle = OwnerBundle::new(*dek_main, *seed, *dek_owner)?;
    let aad = build_slot_aad(ids.0, ids.1, ids.2, RoleClass::Owner);
    let wrapped = seal_bundle(
        pin,
        secret,
        &salt,
        &nonce,
        kdf_params,
        &aad,
        bundle.as_bytes(),
    )?;
    Ok(KeySlot {
        actor_id: ids.2,
        role: RoleClass::Owner,
        status: SlotStatus::Active,
        salt,
        kdf_params,
        nonce,
        wrapped_bundle: wrapped,
    })
}

pub(super) fn check_cashier_enroll_allowed(
    keyring: &VaultKeyringV2,
    cashier_actor_id: ActorId,
) -> Result<(), VaultV2Error> {
    if keyring.slots.iter().any(|s| s.actor_id == cashier_actor_id) {
        return Err(VaultV2Error::DuplicateActorId);
    }
    let active_cashiers = keyring
        .slots
        .iter()
        .filter(|s| s.role == RoleClass::Cashier && s.status == SlotStatus::Active)
        .count();
    if keyring.slots.len() >= MAX_KEY_SLOTS || active_cashiers >= MAX_ACTIVE_CASHIER_SLOTS {
        return Err(VaultV2Error::SlotLimitExceeded);
    }
    Ok(())
}

pub(super) fn reject_if_matches_owner(
    keyring: &VaultKeyringV2,
    cashier_pin: &[u8],
    secret: &[u8; KDF_SECRET_LEN],
) -> Result<(), VaultV2Error> {
    let Some(owner) = keyring
        .slots
        .iter()
        .find(|s| s.role == RoleClass::Owner && s.status == SlotStatus::Active)
    else {
        return Ok(());
    };
    let mut probe_dst = Zeroizing::new([0u8; OWNER_BUNDLE_PLAINTEXT_LEN]);
    let aad = build_slot_aad(
        keyring.tenant_id,
        keyring.device_id,
        owner.actor_id,
        RoleClass::Owner,
    );
    let req = OpenBundleRequest {
        pin: cashier_pin,
        device_secret: secret,
        salt: &owner.salt,
        nonce: &owner.nonce,
        params: owner.kdf_params,
        aad: &aad,
        wrapped: &owner.wrapped_bundle,
    };
    if open_bundle_into(&req, &mut *probe_dst)? {
        return Err(VaultV2Error::CashierPinMustDifferFromOwner);
    }
    Ok(())
}

pub(super) fn build_cashier_slot(
    ids: (TenantId, DeviceId, ActorId),
    pin: &[u8],
    seed: &[u8; ED25519_SEED_LEN],
    dek_main: &[u8; VAULT_DEK_LEN],
    kdf_params: KdfParams,
    secret: &[u8; KDF_SECRET_LEN],
    entropy: &mut impl EntropyPort,
) -> Result<KeySlot, VaultV2Error> {
    let (mut salt, mut nonce) = ([0u8; VAULT_SALT_LEN], [0u8; VAULT_NONCE_LEN]);
    fill_entropy(entropy, &mut salt)?;
    fill_entropy(entropy, &mut nonce)?;
    let bundle = CashierBundle::new(*dek_main, *seed);
    let aad = build_slot_aad(ids.0, ids.1, ids.2, RoleClass::Cashier);
    let wrapped = seal_bundle(
        pin,
        secret,
        &salt,
        &nonce,
        kdf_params,
        &aad,
        bundle.as_bytes(),
    )?;
    Ok(KeySlot {
        actor_id: ids.2,
        role: RoleClass::Cashier,
        status: SlotStatus::Active,
        salt,
        kdf_params,
        nonce,
        wrapped_bundle: wrapped,
    })
}

pub(super) fn prune_pin_state_after_revoke(
    keyring: &VaultKeyringV2,
    secret: &[u8; KDF_SECRET_LEN],
    pin_state_store: &mut impl PinStateStoreV2Port,
) -> Result<(), VaultV2Error> {
    let Some(ps_bytes) = pin_state_store
        .load_bytes()
        .map_err(|_| VaultV2Error::PortFailure)?
    else {
        return Ok(());
    };
    let LoadedPinState::Valid(mut state) =
        decode_pin_state(&ps_bytes, secret, keyring.tenant_id, keyring.device_id)
    else {
        return Ok(());
    };
    if prune_orphan_actors(&mut state, keyring) {
        let encoded = encode_pin_state(&state, secret)?;
        pin_state_store
            .persist_bytes(&encoded)
            .map_err(|_| VaultV2Error::StateWriteFailed)?;
    }
    Ok(())
}

pub(super) fn check_owner_change_throttle(
    keyring: &VaultKeyringV2,
    secret: &[u8; KDF_SECRET_LEN],
    now_mono_ms: u64,
    server_us: Option<i64>,
    pin_state_store: &mut impl PinStateStoreV2Port,
) -> Result<(), VaultV2Error> {
    let Some(ps_bytes) = pin_state_store
        .load_bytes()
        .map_err(|_| VaultV2Error::PortFailure)?
    else {
        return Ok(());
    };
    let LoadedPinState::Valid(mut st) =
        decode_pin_state(&ps_bytes, secret, keyring.tenant_id, keyring.device_id)
    else {
        return Ok(());
    };
    let (dirty, remaining) = evaluate_owner_change_timer(&mut st, now_mono_ms, server_us);
    if dirty {
        let encoded = encode_pin_state(&st, secret)?;
        pin_state_store
            .persist_bytes(&encoded)
            .map_err(|_| VaultV2Error::StateWriteFailed)?;
    }
    match remaining {
        Some(remaining_ms) => Err(VaultV2Error::OwnerPinChangeThrottled { remaining_ms }),
        None => Ok(()),
    }
}

pub(super) fn write_ahead_owner_throttle(
    keyring: &VaultKeyringV2,
    secret: &[u8; KDF_SECRET_LEN],
    now_mono_ms: u64,
    server_us: Option<i64>,
    pin_state_store: &mut impl PinStateStoreV2Port,
) -> Result<(), VaultV2Error> {
    let ps_bytes = pin_state_store
        .load_bytes()
        .map_err(|_| VaultV2Error::PortFailure)?
        .ok_or(VaultV2Error::StateWriteFailed)?;
    let LoadedPinState::Valid(mut state) =
        decode_pin_state(&ps_bytes, secret, keyring.tenant_id, keyring.device_id)
    else {
        return Err(VaultV2Error::StateWriteFailed);
    };
    install_owner_change_timer(&mut state, now_mono_ms, server_us);
    let bytes = encode_pin_state(&state, secret)?;
    pin_state_store
        .persist_bytes(&bytes)
        .map_err(|_| VaultV2Error::StateWriteFailed)
}

pub(super) fn rewrap_and_persist_owner(
    keyring: &mut VaultKeyringV2,
    owner_actor_id: ActorId,
    new_pin: &[u8],
    owner_plain: &[u8],
    secret: &[u8; KDF_SECRET_LEN],
    entropy: &mut impl EntropyPort,
    keyring_store: &mut impl KeyringV2StorePort,
) -> Result<(), VaultV2Error> {
    let (mut new_salt, mut new_nonce) = ([0u8; VAULT_SALT_LEN], [0u8; VAULT_NONCE_LEN]);
    fill_entropy(entropy, &mut new_salt)?;
    fill_entropy(entropy, &mut new_nonce)?;
    let Some(slot) = keyring.slots.iter_mut().find(|s| {
        s.actor_id == owner_actor_id && s.role == RoleClass::Owner && s.status == SlotStatus::Active
    }) else {
        return Err(VaultV2Error::SlotNotFoundOrRevoked);
    };
    let aad = build_slot_aad(
        keyring.tenant_id,
        keyring.device_id,
        owner_actor_id,
        RoleClass::Owner,
    );
    slot.wrapped_bundle = seal_bundle(
        new_pin,
        secret,
        &new_salt,
        &new_nonce,
        slot.kdf_params,
        &aad,
        owner_plain,
    )?;
    slot.salt = new_salt;
    slot.nonce = new_nonce;
    keyring.generation = keyring.generation.saturating_add(1);
    let updated = encode_keyring(keyring, secret)?;
    keyring_store
        .persist_bytes(&updated)
        .map_err(|_| VaultV2Error::PortFailure)
}

pub(super) fn map_unlock_outcome(outcome: PinGateOutcome) -> Result<(), VaultV2Error> {
    match outcome {
        PinGateOutcome::Unlocked { .. } => Ok(()),
        PinGateOutcome::WrongPin { backoff_ms } => Err(VaultV2Error::WrongPin { backoff_ms }),
        PinGateOutcome::Locked { remaining_ms } => Err(VaultV2Error::Locked { remaining_ms }),
        PinGateOutcome::Wiped(_) | PinGateOutcome::NotEnrolled => Err(VaultV2Error::NotEnrolled),
    }
}

pub(super) fn clear_revoked_slot(slot: &mut KeySlot) {
    slot.status = SlotStatus::Revoked;
    slot.salt = [0u8; VAULT_SALT_LEN];
    slot.nonce = [0u8; VAULT_NONCE_LEN];
    slot.wrapped_bundle.zeroize();
    slot.wrapped_bundle.clear();
}
