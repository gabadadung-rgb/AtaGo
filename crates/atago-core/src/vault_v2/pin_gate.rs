//! Write-ahead `PinGate` orchestrator enforcing `ADR-0176` Rev. 3 (D3a + D3b).

use zeroize::Zeroize;

use crate::argon2id::KdfParams;
use crate::constants::KDF_SECRET_LEN;
use crate::ports::DeviceSecretPort;
use crate::vault_policy::VaultTierPolicy;
use crate::vault_v2::aad::build_slot_aad;
use crate::vault_v2::consts::WIPE_THRESHOLD_HIGH_VALUE;
use crate::vault_v2::error::VaultV2Error;
use crate::vault_v2::generation::{detect_generation, KeyringGeneration};
use crate::vault_v2::kek::{
    check_expected_kdf, check_kdf_for_tier, open_bundle_into, OpenBundleRequest,
};
use crate::vault_v2::keyring_codec::decode_keyring;
use crate::vault_v2::pin_machine::{
    evaluate_timers_for_actor, make_missing_pin_state_lock, prune_orphan_actors,
    record_attempt_success, record_attempt_write_ahead,
};
use crate::vault_v2::pin_policy::PinFailurePolicy;
use crate::vault_v2::pin_state_codec::{decode_pin_state, encode_pin_state, peek_pin_state_magic};
use crate::vault_v2::ports::{
    AnchoredServerTimePort, DeviceSecretDestroyPort, KeyringV2StorePort, MonotonicClockPort,
    PinStateStoreV2Port,
};
use crate::vault_v2::types::{
    ActorId, KeySlot, LoadedPinState, PinGateOutcome, PinStateV2, SlotStatus, VaultKeyringV2,
    WipeOutcome,
};

/// Stateful gate configuration (no hidden clock or storage).
#[derive(Debug, Clone, Copy)]
pub struct PinGate {
    tier: VaultTierPolicy,
    policy: PinFailurePolicy,
    expected_kdf: KdfParams,
}

impl PinGate {
    pub const fn new(
        tier: VaultTierPolicy,
        policy: PinFailurePolicy,
        expected_kdf: KdfParams,
    ) -> Self {
        Self {
            tier,
            policy,
            expected_kdf,
        }
    }

    pub const fn tier(&self) -> VaultTierPolicy {
        self.tier
    }

    pub const fn policy(&self) -> PinFailurePolicy {
        self.policy
    }

    pub const fn expected_kdf(&self) -> KdfParams {
        self.expected_kdf
    }

    /// Executes the locked write-ahead unlock sequence, decrypting directly into `dst`.
    /// On any failure after decryption, `dst` is immediately zeroized.
    #[allow(clippy::too_many_arguments)]
    pub fn unlock_into(
        &self,
        actor_id: ActorId,
        pin: &[u8],
        dst: &mut [u8],
        has_v1_blob: bool,
        secret_port: &impl DeviceSecretPort,
        clock_port: &impl MonotonicClockPort,
        server_time_port: &impl AnchoredServerTimePort,
        keyring_store: &mut impl KeyringV2StorePort,
        pin_state_store: &mut impl PinStateStoreV2Port,
        destroy_port: &mut impl DeviceSecretDestroyPort,
    ) -> Result<PinGateOutcome, VaultV2Error> {
        dst.zeroize();
        let (kr_bytes, ps_raw) = match self.load_and_check_generation(
            has_v1_blob,
            secret_port,
            keyring_store,
            pin_state_store,
            destroy_port,
        )? {
            GenStep::Ready(pair) => pair,
            GenStep::Done(outcome) => return Ok(outcome),
        };
        self.unlock_loaded_v2(
            actor_id,
            pin,
            dst,
            &kr_bytes,
            ps_raw.as_deref(),
            secret_port,
            clock_port,
            server_time_port,
            keyring_store,
            pin_state_store,
            destroy_port,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn unlock_loaded_v2(
        &self,
        actor_id: ActorId,
        pin: &[u8],
        dst: &mut [u8],
        kr_bytes: &[u8],
        ps_raw: Option<&[u8]>,
        secret_port: &impl DeviceSecretPort,
        clock_port: &impl MonotonicClockPort,
        server_time_port: &impl AnchoredServerTimePort,
        keyring_store: &mut impl KeyringV2StorePort,
        pin_state_store: &mut impl PinStateStoreV2Port,
        destroy_port: &mut impl DeviceSecretDestroyPort,
    ) -> Result<PinGateOutcome, VaultV2Error> {
        let device_secret = secret_port
            .device_secret()
            .map_err(VaultV2Error::from_platform_domain_error)?;
        let now_mono_ms = clock_port
            .now_mono_ms()
            .map_err(|_| VaultV2Error::ClockUnavailable)?;
        let server_us = server_time_port.anchored_server_now_micros();
        let keyring = decode_keyring(kr_bytes, &device_secret)?;
        let slot = self.find_active_slot(&keyring, actor_id)?;
        let state = match self.prepare_pin_state(
            ps_raw,
            &keyring,
            actor_id,
            &device_secret,
            now_mono_ms,
            server_us,
            keyring_store,
            pin_state_store,
            destroy_port,
        )? {
            PinStatePrep::Ready(s) => s,
            PinStatePrep::Locked(ms) => return Ok(PinGateOutcome::Locked { remaining_ms: ms }),
            PinStatePrep::Wiped(outcome) => return Ok(PinGateOutcome::Wiped(outcome)),
        };
        self.write_ahead_and_verify(
            &keyring,
            slot,
            &state,
            pin,
            dst,
            now_mono_ms,
            server_us,
            &device_secret,
            keyring_store,
            pin_state_store,
            destroy_port,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_pin_state(
        &self,
        ps_raw: Option<&[u8]>,
        keyring: &VaultKeyringV2,
        actor_id: ActorId,
        device_secret: &[u8; KDF_SECRET_LEN],
        now_mono_ms: u64,
        server_us: Option<i64>,
        keyring_store: &mut impl KeyringV2StorePort,
        pin_state_store: &mut impl PinStateStoreV2Port,
        destroy_port: &mut impl DeviceSecretDestroyPort,
    ) -> Result<PinStatePrep, VaultV2Error> {
        let mut state = match self.load_or_handle_pin_state(
            ps_raw,
            keyring,
            device_secret,
            now_mono_ms,
            server_us,
            keyring_store,
            pin_state_store,
            destroy_port,
        )? {
            PinStatePrep::Ready(s) => s,
            other => return Ok(other),
        };
        let _ = prune_orphan_actors(&mut state, keyring);
        if let Some(remaining_ms) = self.check_active_timers(
            &mut state,
            actor_id,
            now_mono_ms,
            server_us,
            device_secret,
            pin_state_store,
        )? {
            return Ok(PinStatePrep::Locked(remaining_ms));
        }
        Ok(PinStatePrep::Ready(state))
    }

    fn load_and_check_generation(
        &self,
        has_v1_blob: bool,
        secret_port: &impl DeviceSecretPort,
        keyring_store: &mut impl KeyringV2StorePort,
        pin_state_store: &mut impl PinStateStoreV2Port,
        destroy_port: &mut impl DeviceSecretDestroyPort,
    ) -> Result<GenStep, VaultV2Error> {
        let kr_raw = keyring_store
            .load_bytes()
            .map_err(|_| VaultV2Error::PortFailure)?;
        let ps_raw = pin_state_store
            .load_bytes()
            .map_err(|_| VaultV2Error::PortFailure)?;
        let magic = peek_pin_state_magic(ps_raw.as_deref());
        match detect_generation(has_v1_blob, kr_raw.is_some(), magic) {
            KeyringGeneration::MixedGenerations => Err(VaultV2Error::MixedGenerations),
            KeyringGeneration::LegacyPinState => Err(VaultV2Error::LegacyPinState),
            KeyringGeneration::V1 => Err(VaultV2Error::NotEnrolled),
            KeyringGeneration::NotEnrolled => self
                .handle_absent_keyring(ps_raw.as_deref(), secret_port, keyring_store, destroy_port)
                .map(GenStep::Done),
            KeyringGeneration::V2 => match kr_raw {
                Some(kr_bytes) => Ok(GenStep::Ready((kr_bytes, ps_raw))),
                None => Ok(GenStep::Done(PinGateOutcome::NotEnrolled)),
            },
        }
    }

    fn handle_absent_keyring(
        &self,
        ps_raw: Option<&[u8]>,
        secret_port: &impl DeviceSecretPort,
        keyring_store: &mut impl KeyringV2StorePort,
        destroy_port: &mut impl DeviceSecretDestroyPort,
    ) -> Result<PinGateOutcome, VaultV2Error> {
        if self.tier != VaultTierPolicy::HighValue {
            return Ok(PinGateOutcome::NotEnrolled);
        }
        let Some(bytes) = ps_raw else {
            return Ok(PinGateOutcome::NotEnrolled);
        };
        let device_secret = secret_port
            .device_secret()
            .map_err(VaultV2Error::from_platform_domain_error)?;
        if has_high_value_wipe_count(bytes, &device_secret) {
            let wipe = execute_wipe_sequence(keyring_store, destroy_port)?;
            return Ok(PinGateOutcome::Wiped(wipe));
        }
        Ok(PinGateOutcome::NotEnrolled)
    }

    fn find_active_slot<'a>(
        &self,
        keyring: &'a VaultKeyringV2,
        actor_id: ActorId,
    ) -> Result<&'a KeySlot, VaultV2Error> {
        let Some(slot) = keyring
            .slots
            .iter()
            .find(|s| s.actor_id == actor_id && s.status == SlotStatus::Active)
        else {
            return Err(VaultV2Error::SlotNotFoundOrRevoked);
        };
        check_kdf_for_tier(slot.kdf_params, self.tier)?;
        check_expected_kdf(slot.kdf_params, self.expected_kdf)?;
        Ok(slot)
    }

    #[allow(clippy::too_many_arguments)]
    fn load_or_handle_pin_state(
        &self,
        ps_raw: Option<&[u8]>,
        keyring: &VaultKeyringV2,
        device_secret: &[u8; KDF_SECRET_LEN],
        now_mono_ms: u64,
        server_us: Option<i64>,
        keyring_store: &mut impl KeyringV2StorePort,
        pin_state_store: &mut impl PinStateStoreV2Port,
        destroy_port: &mut impl DeviceSecretDestroyPort,
    ) -> Result<PinStatePrep, VaultV2Error> {
        let loaded = match ps_raw {
            None => LoadedPinState::Corrupt,
            Some(bytes) => {
                decode_pin_state(bytes, device_secret, keyring.tenant_id, keyring.device_id)
            }
        };
        match loaded {
            LoadedPinState::Valid(state) => Ok(PinStatePrep::Ready(state)),
            LoadedPinState::LegacyV1 => Err(VaultV2Error::LegacyPinState),
            LoadedPinState::UnsupportedVersion => Err(VaultV2Error::PinStateUnsupported),
            LoadedPinState::Corrupt => self.handle_corrupt_pin_state(
                keyring,
                device_secret,
                now_mono_ms,
                server_us,
                keyring_store,
                pin_state_store,
                destroy_port,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_corrupt_pin_state(
        &self,
        keyring: &VaultKeyringV2,
        device_secret: &[u8; KDF_SECRET_LEN],
        now_mono_ms: u64,
        server_us: Option<i64>,
        keyring_store: &mut impl KeyringV2StorePort,
        pin_state_store: &mut impl PinStateStoreV2Port,
        destroy_port: &mut impl DeviceSecretDestroyPort,
    ) -> Result<PinStatePrep, VaultV2Error> {
        if self.tier == VaultTierPolicy::HighValue {
            let wipe = execute_wipe_sequence(keyring_store, destroy_port)?;
            return Ok(PinStatePrep::Wiped(wipe));
        }
        let locked = make_missing_pin_state_lock(
            keyring.tenant_id,
            keyring.device_id,
            now_mono_ms,
            server_us,
        );
        let remaining = locked.device_timer.backoff_ms;
        let encoded = encode_pin_state(&locked, device_secret)?;
        pin_state_store
            .persist_bytes(&encoded)
            .map_err(|_| VaultV2Error::StateWriteFailed)?;
        Ok(PinStatePrep::Locked(remaining))
    }

    fn check_active_timers(
        &self,
        state: &mut PinStateV2,
        actor_id: ActorId,
        now_mono_ms: u64,
        server_us: Option<i64>,
        device_secret: &[u8; KDF_SECRET_LEN],
        pin_state_store: &mut impl PinStateStoreV2Port,
    ) -> Result<Option<u64>, VaultV2Error> {
        let (dirty, remaining) = evaluate_timers_for_actor(state, actor_id, now_mono_ms, server_us);
        if dirty {
            let encoded = encode_pin_state(state, device_secret)?;
            pin_state_store
                .persist_bytes(&encoded)
                .map_err(|_| VaultV2Error::StateWriteFailed)?;
        }
        Ok(remaining)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_ahead_and_verify(
        &self,
        keyring: &VaultKeyringV2,
        slot: &KeySlot,
        state: &PinStateV2,
        pin: &[u8],
        dst: &mut [u8],
        now_mono_ms: u64,
        server_us: Option<i64>,
        device_secret: &[u8; KDF_SECRET_LEN],
        keyring_store: &mut impl KeyringV2StorePort,
        pin_state_store: &mut impl PinStateStoreV2Port,
        destroy_port: &mut impl DeviceSecretDestroyPort,
    ) -> Result<PinGateOutcome, VaultV2Error> {
        let (next_state, backoff_ms) =
            record_attempt_write_ahead(state, self.policy, slot.actor_id, now_mono_ms, server_us);
        let next_bytes = encode_pin_state(&next_state, device_secret)?;
        pin_state_store
            .persist_bytes(&next_bytes)
            .map_err(|_| VaultV2Error::StateWriteFailed)?;
        let aad = build_slot_aad(
            keyring.tenant_id,
            keyring.device_id,
            slot.actor_id,
            slot.role,
        );
        let req = OpenBundleRequest {
            pin,
            device_secret,
            salt: &slot.salt,
            nonce: &slot.nonce,
            params: slot.kdf_params,
            aad: &aad,
            wrapped: &slot.wrapped_bundle,
        };
        let ok = open_bundle_into(&req, dst)?;
        self.finalize_verify(
            ok,
            &next_state,
            slot.actor_id,
            backoff_ms,
            dst,
            device_secret,
            keyring_store,
            pin_state_store,
            destroy_port,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_verify(
        &self,
        ok: bool,
        next_state: &PinStateV2,
        actor_id: ActorId,
        backoff_ms: u64,
        dst: &mut [u8],
        device_secret: &[u8; KDF_SECRET_LEN],
        keyring_store: &mut impl KeyringV2StorePort,
        pin_state_store: &mut impl PinStateStoreV2Port,
        destroy_port: &mut impl DeviceSecretDestroyPort,
    ) -> Result<PinGateOutcome, VaultV2Error> {
        if ok {
            let reset = record_attempt_success(next_state, actor_id);
            let reset_bytes = encode_pin_state(&reset, device_secret)?;
            if pin_state_store.persist_bytes(&reset_bytes).is_err() {
                dst.zeroize();
                return Err(VaultV2Error::StateWriteFailed);
            }
            return Ok(PinGateOutcome::Unlocked { len: dst.len() });
        }
        dst.zeroize();
        if self.tier == VaultTierPolicy::HighValue
            && next_state.device_failed_count >= u16::from(WIPE_THRESHOLD_HIGH_VALUE)
        {
            let wipe = execute_wipe_sequence(keyring_store, destroy_port)?;
            return Ok(PinGateOutcome::Wiped(wipe));
        }
        Ok(PinGateOutcome::WrongPin { backoff_ms })
    }
}

enum GenStep {
    Ready((Vec<u8>, Option<Vec<u8>>)),
    Done(PinGateOutcome),
}

enum PinStatePrep {
    Ready(PinStateV2),
    Locked(u64),
    Wiped(WipeOutcome),
}

fn has_high_value_wipe_count(bytes: &[u8], device_secret: &[u8; KDF_SECRET_LEN]) -> bool {
    if bytes.len() < 40 {
        return false;
    }
    let Some(t_bytes) = bytes.get(6..22).and_then(|s| <[u8; 16]>::try_from(s).ok()) else {
        return false;
    };
    let Some(d_bytes) = bytes.get(22..38).and_then(|s| <[u8; 16]>::try_from(s).ok()) else {
        return false;
    };
    let loaded = decode_pin_state(
        bytes,
        device_secret,
        crate::vault_v2::types::TenantId(t_bytes),
        crate::vault_v2::types::DeviceId(d_bytes),
    );
    matches!(
        loaded,
        LoadedPinState::Valid(st) if st.device_failed_count >= u16::from(WIPE_THRESHOLD_HIGH_VALUE)
    )
}

/// Idempotent wipe sequence: zero+delete keyring, then destroy device secret.
/// Never deletes `pin_state.bin`.
pub fn execute_wipe_sequence(
    keyring_store: &mut impl KeyringV2StorePort,
    destroy_port: &mut impl DeviceSecretDestroyPort,
) -> Result<WipeOutcome, VaultV2Error> {
    keyring_store
        .zero_and_delete()
        .map_err(|_| VaultV2Error::WipeFailed)?;
    let destroy_outcome = destroy_port
        .destroy_device_secret()
        .map_err(|_| VaultV2Error::WipeFailed)?;
    Ok(WipeOutcome { destroy_outcome })
}
