//! Keyring lifecycle operations: `enroll_owner`, `enroll_cashier`, `revoke_cashier_slot`,
//! and the locked 5-step `change_owner_pin` sequence.

use zeroize::{Zeroize, Zeroizing};

use crate::argon2id::KdfParams;
use crate::constants::{ED25519_SEED_LEN, KDF_SECRET_LEN, VAULT_DEK_LEN};
use crate::ports::{DeviceSecretPort, EntropyPort};
use crate::vault_policy::VaultTierPolicy;
use crate::vault_v2::aad::build_slot_aad;
use crate::vault_v2::consts::{CASHIER_BUNDLE_PLAINTEXT_LEN, OWNER_BUNDLE_PLAINTEXT_LEN};
use crate::vault_v2::error::VaultV2Error;
use crate::vault_v2::kek::{check_kdf_for_tier, open_bundle_into, OpenBundleRequest};
use crate::vault_v2::keyring_codec::{decode_keyring, encode_keyring};
use crate::vault_v2::keyring_ops_helpers::{
    build_cashier_slot, build_owner_slot, check_cashier_enroll_allowed,
    check_owner_change_throttle, clear_revoked_slot, fetch_secret, load_checked_keyring,
    map_unlock_outcome, prune_pin_state_after_revoke, reject_if_matches_owner,
    rewrap_and_persist_owner, validate_pin_min_len, write_ahead_owner_throttle,
};
use crate::vault_v2::pin_gate::PinGate;
use crate::vault_v2::pin_state_codec::encode_pin_state;
use crate::vault_v2::ports::{
    AnchoredServerTimePort, DeviceSecretDestroyPort, KeyringV2StorePort, MonotonicClockPort,
    PinStateStoreV2Port,
};
use crate::vault_v2::types::{
    ActorId, DeviceId, PinStateV2, RoleClass, SlotStatus, TenantId, VaultKeyringV2,
};

/// Enrolls the initial Owner slot.
/// Write order is locked: persist initial `pin_state` FIRST, then persist `VaultKeyringV2`.
#[allow(clippy::too_many_arguments)]
pub fn enroll_owner(
    tenant_id: TenantId,
    device_id: DeviceId,
    owner_actor_id: ActorId,
    owner_pin: &[u8],
    owner_ed25519_seed: &[u8; ED25519_SEED_LEN],
    kdf_params: KdfParams,
    tier: VaultTierPolicy,
    secret_port: &impl DeviceSecretPort,
    entropy: &mut impl EntropyPort,
    keyring_store: &mut impl KeyringV2StorePort,
    pin_state_store: &mut impl PinStateStoreV2Port,
) -> Result<(), VaultV2Error> {
    validate_pin_min_len(owner_pin)?;
    check_kdf_for_tier(kdf_params, tier)?;
    if keyring_store
        .load_bytes()
        .map_err(|_| VaultV2Error::PortFailure)?
        .is_some()
    {
        return Err(VaultV2Error::AlreadyEnrolled);
    }
    let secret = fetch_secret(secret_port)?;
    let ids = (tenant_id, device_id, owner_actor_id);
    let slot = build_owner_slot(
        ids,
        owner_pin,
        owner_ed25519_seed,
        kdf_params,
        &secret,
        entropy,
    )?;
    let keyring = VaultKeyringV2 {
        tenant_id,
        device_id,
        generation: 1,
        slots: vec![slot],
    };
    let ps = encode_pin_state(&PinStateV2::new_empty(tenant_id, device_id), &secret)?;
    pin_state_store
        .persist_bytes(&ps)
        .map_err(|_| VaultV2Error::StateWriteFailed)?;
    let kr = encode_keyring(&keyring, &secret)?;
    keyring_store
        .persist_bytes(&kr)
        .map_err(|_| VaultV2Error::PortFailure)
}

/// Enrolls a Cashier slot after probing the Active Owner slot in-memory to reject PIN collision.
/// Does NOT modify `pin_state`.
#[allow(clippy::too_many_arguments)]
pub fn enroll_cashier(
    tenant_id: TenantId,
    device_id: DeviceId,
    cashier_actor_id: ActorId,
    cashier_pin: &[u8],
    cashier_ed25519_seed: &[u8; ED25519_SEED_LEN],
    dek_main: &[u8; VAULT_DEK_LEN],
    kdf_params: KdfParams,
    tier: VaultTierPolicy,
    secret_port: &impl DeviceSecretPort,
    entropy: &mut impl EntropyPort,
    keyring_store: &mut impl KeyringV2StorePort,
) -> Result<(), VaultV2Error> {
    validate_pin_min_len(cashier_pin)?;
    check_kdf_for_tier(kdf_params, tier)?;
    let secret = fetch_secret(secret_port)?;
    let mut keyring = load_checked_keyring(keyring_store, &secret, tenant_id, device_id)?;
    check_cashier_enroll_allowed(&keyring, cashier_actor_id)?;
    reject_if_matches_owner(&keyring, cashier_pin, &secret)?;
    let slot = build_cashier_slot(
        (tenant_id, device_id, cashier_actor_id),
        cashier_pin,
        cashier_ed25519_seed,
        dek_main,
        kdf_params,
        &secret,
        entropy,
    )?;
    keyring.generation = keyring.generation.saturating_add(1);
    keyring.slots.push(slot);
    let updated = encode_keyring(&keyring, &secret)?;
    keyring_store
        .persist_bytes(&updated)
        .map_err(|_| VaultV2Error::PortFailure)
}

/// Revokes a Cashier slot locally (zeros salt/nonce/bundle, bumps generation), persists keyring
/// FIRST, then prunes that actor's entry from `pin_state`.
pub fn revoke_cashier_slot(
    tenant_id: TenantId,
    device_id: DeviceId,
    cashier_actor_id: ActorId,
    secret_port: &impl DeviceSecretPort,
    keyring_store: &mut impl KeyringV2StorePort,
    pin_state_store: &mut impl PinStateStoreV2Port,
) -> Result<(), VaultV2Error> {
    let secret = fetch_secret(secret_port)?;
    let mut keyring = load_checked_keyring(keyring_store, &secret, tenant_id, device_id)?;
    let Some(slot) = keyring.slots.iter_mut().find(|s| {
        s.actor_id == cashier_actor_id
            && s.role == RoleClass::Cashier
            && s.status == SlotStatus::Active
    }) else {
        return Err(VaultV2Error::SlotNotFoundOrRevoked);
    };
    clear_revoked_slot(slot);
    keyring.generation = keyring.generation.saturating_add(1);
    let updated_kr = encode_keyring(&keyring, &secret)?;
    keyring_store
        .persist_bytes(&updated_kr)
        .map_err(|_| VaultV2Error::PortFailure)?;
    prune_pin_state_after_revoke(&keyring, &secret, pin_state_store)
}

/// Constant-work probe across ALL Active Cashier slots (no early exit, immediate zeroize).
/// Returns `(any_matched, probe_count)`.
pub fn probe_cashiers_constant_work(
    keyring: &VaultKeyringV2,
    candidate_pin: &[u8],
    device_secret: &[u8; KDF_SECRET_LEN],
) -> Result<(bool, usize), VaultV2Error> {
    let mut matched = false;
    let mut probes = 0usize;
    let mut dst = Zeroizing::new([0u8; CASHIER_BUNDLE_PLAINTEXT_LEN]);
    for slot in &keyring.slots {
        if slot.role != RoleClass::Cashier || slot.status != SlotStatus::Active {
            continue;
        }
        let aad = build_slot_aad(
            keyring.tenant_id,
            keyring.device_id,
            slot.actor_id,
            RoleClass::Cashier,
        );
        let req = OpenBundleRequest {
            pin: candidate_pin,
            device_secret,
            salt: &slot.salt,
            nonce: &slot.nonce,
            params: slot.kdf_params,
            aad: &aad,
            wrapped: &slot.wrapped_bundle,
        };
        matched |= open_bundle_into(&req, &mut *dst)?;
        dst.zeroize();
        probes = probes.saturating_add(1);
    }
    Ok((matched, probes))
}

/// Locked 5-step `change_owner_pin` sequence:
/// 1. Fail-fast on active `owner_pin_change_timer` or `new_pin < MIN_VAULT_PIN_LEN`.
/// 2. Verify old Owner PIN through `PinGate` (write-ahead applies normally).
/// 3. Write-ahead `owner_pin_change_timer` (5 min) BEFORE probing cashiers.
/// 4. Constant-work probe against ALL Active Cashier slots (opaque collision error).
/// 5. Re-wrap Owner slot with fresh salt/nonce, bump generation, persist keyring.
#[allow(clippy::too_many_arguments)]
pub fn change_owner_pin(
    owner_actor_id: ActorId,
    old_pin: &[u8],
    new_pin: &[u8],
    gate: &PinGate,
    secret_port: &impl DeviceSecretPort,
    entropy: &mut impl EntropyPort,
    clock_port: &impl MonotonicClockPort,
    server_time_port: &impl AnchoredServerTimePort,
    keyring_store: &mut impl KeyringV2StorePort,
    pin_state_store: &mut impl PinStateStoreV2Port,
    destroy_port: &mut impl DeviceSecretDestroyPort,
) -> Result<(), VaultV2Error> {
    validate_pin_min_len(new_pin)?;
    let secret = fetch_secret(secret_port)?;
    let now_ms = clock_port
        .now_mono_ms()
        .map_err(|_| VaultV2Error::ClockUnavailable)?;
    let server_us = server_time_port.anchored_server_now_micros();
    let kr_bytes = keyring_store
        .load_bytes()
        .map_err(|_| VaultV2Error::PortFailure)?
        .ok_or(VaultV2Error::NotEnrolled)?;
    let mut keyring = decode_keyring(&kr_bytes, &secret)?;
    check_owner_change_throttle(&keyring, &secret, now_ms, server_us, pin_state_store)?;
    let mut owner_plain = Zeroizing::new([0u8; OWNER_BUNDLE_PLAINTEXT_LEN]);
    let unlock = gate.unlock_into(
        owner_actor_id,
        old_pin,
        &mut *owner_plain,
        false,
        secret_port,
        clock_port,
        server_time_port,
        keyring_store,
        pin_state_store,
        destroy_port,
    )?;
    map_unlock_outcome(unlock)?;
    finish_owner_pin_change(
        &mut keyring,
        owner_actor_id,
        new_pin,
        &*owner_plain,
        &secret,
        now_ms,
        server_us,
        entropy,
        keyring_store,
        pin_state_store,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_owner_pin_change(
    keyring: &mut VaultKeyringV2,
    owner_actor_id: ActorId,
    new_pin: &[u8],
    owner_plain: &[u8],
    secret: &[u8; KDF_SECRET_LEN],
    now_ms: u64,
    server_us: Option<i64>,
    entropy: &mut impl EntropyPort,
    keyring_store: &mut impl KeyringV2StorePort,
    pin_state_store: &mut impl PinStateStoreV2Port,
) -> Result<(), VaultV2Error> {
    write_ahead_owner_throttle(keyring, secret, now_ms, server_us, pin_state_store)?;
    let (collided, _) = probe_cashiers_constant_work(keyring, new_pin, secret)?;
    if collided {
        return Err(VaultV2Error::OwnerPinMustDifferFromCashier);
    }
    rewrap_and_persist_owner(
        keyring,
        owner_actor_id,
        new_pin,
        owner_plain,
        secret,
        entropy,
        keyring_store,
    )
}
