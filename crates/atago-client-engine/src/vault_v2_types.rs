//! Zeroized request types for `vault_v2` multi-actor keyring intents (`ADR-0176` Rev. 3, D3a + D3b).
//!
//! All `Debug` impls redact PINs, seeds, and colliding actor identities.

use core::fmt;

use atago_core::argon2id::KdfParams;
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::ED25519_SEED_LEN;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as VaultV2ActorId;
use zeroize::Zeroizing;

use crate::types::OwnerSessionProof;

/// Enrolls the initial Owner slot in `vault_keyring_v2.bin` and writes `vault_meta.bin`.
pub struct EnrollOwnerV2Request {
    pub owner_actor_id: VaultV2ActorId,
    pub owner_pin: Zeroizing<Vec<u8>>,
    pub owner_ed25519_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pub kdf_params: KdfParams,
    pub tier_policy: VaultTierPolicy,
    pub requested_policy: RequestedPinPolicy,
}

impl fmt::Debug for EnrollOwnerV2Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollOwnerV2Request")
            .field("owner_pin", &"<redacted>")
            .field("owner_ed25519_seed", &"<redacted>")
            .field("tier_policy", &self.tier_policy)
            .field("requested_policy", &self.requested_policy)
            .finish()
    }
}

/// Enrolls a Cashier slot after rejecting any PIN matching the Active Owner slot.
pub struct EnrollCashierV2Request {
    pub cashier_actor_id: VaultV2ActorId,
    pub cashier_pin: Zeroizing<Vec<u8>>,
    pub cashier_ed25519_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pub kdf_params: KdfParams,
}

impl fmt::Debug for EnrollCashierV2Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollCashierV2Request")
            .field("cashier_pin", &"<redacted>")
            .field("cashier_ed25519_seed", &"<redacted>")
            .finish()
    }
}

/// Revokes a Cashier slot locally without deleting `vault.db` or pending `local_events`.
pub struct RevokeCashierSlotV2Request {
    pub cashier_actor_id: VaultV2ActorId,
}

impl fmt::Debug for RevokeCashierSlotV2Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokeCashierSlotV2Request")
            .field("cashier_actor_id", &"<redacted>")
            .finish()
    }
}

/// Changes the Owner PIN with the locked 5-step throttle and constant-work cashier probe.
pub struct ChangeOwnerPinV2Request {
    pub owner_actor_id: VaultV2ActorId,
    pub old_pin: Zeroizing<Vec<u8>>,
    pub new_pin: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for ChangeOwnerPinV2Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeOwnerPinV2Request")
            .field("old_pin", &"<redacted>")
            .field("new_pin", &"<redacted>")
            .finish()
    }
}

/// Unlocks a Cashier session via `VaultKeyringV2` + `PinGate` into `LockedKeyPage` scratch.
pub struct UnlockVaultV2Request {
    pub actor_id: VaultV2ActorId,
    pub pin: Zeroizing<Vec<u8>>,
    pub cert_validity: CertValidityWindow,
}

impl fmt::Debug for UnlockVaultV2Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockVaultV2Request")
            .field("pin", &"<redacted>")
            .field("cert_validity", &self.cert_validity)
            .finish()
    }
}

/// Unlocks an Owner session via `VaultKeyringV2` + `PinGate`, placing `DEK_owner` in a separate locked page.
pub struct UnlockOwnerVaultV2Request {
    pub actor_id: VaultV2ActorId,
    pub pin: Zeroizing<Vec<u8>>,
    pub cert_validity: CertValidityWindow,
    pub proof: OwnerSessionProof,
}

impl fmt::Debug for UnlockOwnerVaultV2Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockOwnerVaultV2Request")
            .field("pin", &"<redacted>")
            .field("cert_validity", &self.cert_validity)
            .field("proof", &self.proof)
            .finish()
    }
}
