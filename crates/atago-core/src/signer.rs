//! Device and actor Ed25519 signing ports and zeroized software signers (SAD 4.2, 4.8, 6).
//!
//! Deterministic RFC 8032 Ed25519 signing only: no `getrandom`, no hidden clock.
//! Software private seeds are wrapped in `Zeroizing<[u8; 32]>` so key material is wiped on Drop.

use core::fmt;

use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

use crate::constants::{ED25519_PUBKEY_LEN, ED25519_SEED_LEN, ED25519_SIG_LEN};
use crate::error::DomainError;
use crate::ids::{ActorId, DeviceId};

/// Hardware or platform Ed25519 device key signer (SAD 4.2, 6).
/// The private key remains in the platform keystore and is never exported.
pub trait DeviceSignerPort {
    fn device_id(&self) -> DeviceId;
    fn sign_device_preimage(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], DomainError>;
}

/// Unlocked actor Ed25519 key session (SAD 4.2, 4.8, 6).
/// Implementations holding key material in RAM must wipe it on Drop (idle lock or shift change).
pub trait ActorSignerPort {
    fn actor_id(&self) -> ActorId;
    fn sign_actor_preimage(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], DomainError>;
    fn sign_approver_preimage(
        &self,
        approve_preimage: &[u8],
    ) -> Result<[u8; ED25519_SIG_LEN], DomainError>;
}

fn sign_with_seed(seed: &[u8; ED25519_SEED_LEN], message: &[u8]) -> [u8; ED25519_SIG_LEN] {
    let signing_key = SigningKey::from_bytes(seed);
    signing_key.sign(message).to_bytes()
}

fn pubkey_from_seed(seed: &[u8; ED25519_SEED_LEN]) -> [u8; ED25519_PUBKEY_LEN] {
    let signing_key = SigningKey::from_bytes(seed);
    signing_key.verifying_key().to_bytes()
}

/// Software/casual-tier Ed25519 device signer holding a zeroized 32-byte seed.
pub struct SoftwareEd25519DeviceSigner {
    device_id: DeviceId,
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
}

impl fmt::Debug for SoftwareEd25519DeviceSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareEd25519DeviceSigner")
            .field("device_id", &self.device_id)
            .field("seed", &format_args!("<redacted>"))
            .finish()
    }
}

impl SoftwareEd25519DeviceSigner {
    pub fn new(device_id: DeviceId, seed: Zeroizing<[u8; ED25519_SEED_LEN]>) -> Self {
        Self { device_id, seed }
    }

    pub fn public_key_bytes(&self) -> [u8; ED25519_PUBKEY_LEN] {
        pubkey_from_seed(&self.seed)
    }
}

impl DeviceSignerPort for SoftwareEd25519DeviceSigner {
    fn device_id(&self) -> DeviceId {
        self.device_id
    }

    fn sign_device_preimage(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
        Ok(sign_with_seed(&self.seed, preimage))
    }
}

/// Unlocked actor Ed25519 signer holding a zeroized 32-byte seed (wiped from RAM on Drop).
pub struct SoftwareEd25519ActorSigner {
    actor_id: ActorId,
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
}

impl fmt::Debug for SoftwareEd25519ActorSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareEd25519ActorSigner")
            .field("actor_id", &self.actor_id)
            .field("seed", &format_args!("<redacted>"))
            .finish()
    }
}

impl SoftwareEd25519ActorSigner {
    pub fn new(actor_id: ActorId, seed: Zeroizing<[u8; ED25519_SEED_LEN]>) -> Self {
        Self { actor_id, seed }
    }

    pub fn public_key_bytes(&self) -> [u8; ED25519_PUBKEY_LEN] {
        pubkey_from_seed(&self.seed)
    }
}

impl ActorSignerPort for SoftwareEd25519ActorSigner {
    fn actor_id(&self) -> ActorId {
        self.actor_id
    }

    fn sign_actor_preimage(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
        Ok(sign_with_seed(&self.seed, preimage))
    }

    fn sign_approver_preimage(
        &self,
        approve_preimage: &[u8],
    ) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
        Ok(sign_with_seed(&self.seed, approve_preimage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::UUID_LEN;
    use crate::signature::verify_ed25519;

    #[test]
    fn device_and_actor_signers_produce_strictly_verifiable_signatures() -> Result<(), DomainError>
    {
        let device_id = DeviceId::from_bytes([0x11; UUID_LEN]);
        let actor_id = ActorId::from_bytes([0x22; UUID_LEN]);
        let dev_signer =
            SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0xA1; ED25519_SEED_LEN]));
        let act_signer =
            SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0xB2; ED25519_SEED_LEN]));

        let msg = b"sample-device-preimage";
        let dev_sig = dev_signer.sign_device_preimage(msg)?;
        let act_sig = act_signer.sign_actor_preimage(msg)?;
        let app_sig = act_signer.sign_approver_preimage(msg)?;

        verify_ed25519(&dev_signer.public_key_bytes(), msg, &dev_sig)?;
        verify_ed25519(&act_signer.public_key_bytes(), msg, &act_sig)?;
        verify_ed25519(&act_signer.public_key_bytes(), msg, &app_sig)?;
        assert!(!format!("{dev_signer:?}").contains("161"));
        assert!(!format!("{act_signer:?}").contains("178"));
        Ok(())
    }
}
