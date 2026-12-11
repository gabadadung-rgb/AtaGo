//! Device and actor signing ports and zeroized software signers (SAD 4.2, 4.8, 4.10, 6).
//!
//! Deterministic RFC 8032 Ed25519 signing and pure FIPS 204 hedged ML-DSA-65 signing
//! (`ctx = &[]`, 32-byte randomness from `EntropyPort`): no `getrandom`, no hidden clock.
//! Software private seeds are wrapped in `Zeroizing<[u8; 32]>` so key material is wiped on Drop.

use core::fmt;

use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{MlDsa65, Seed, SigningKey as MlDsaSigningKey, B32};
use zeroize::{Zeroize, Zeroizing};

use crate::constants::{
    ED25519_PUBKEY_LEN, ED25519_SEED_LEN, ED25519_SIG_LEN, MLDSA65_EMPTY_CTX_PREFIX,
    MLDSA65_PUBKEY_LEN, MLDSA65_RND_LEN, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN,
};
use crate::error::DomainError;
use crate::ids::{ActorId, DeviceId};
use crate::mldsa_signature::{is_all_zero, is_degenerate_mldsa65_pubkey};
use crate::ports::EntropyPort;

/// Hardware or platform Ed25519 device key signer (SAD 4.2, 6).
/// The private key remains in the platform keystore and is never exported.
pub trait DeviceSignerPort {
    fn device_id(&self) -> DeviceId;
    fn sign_device_preimage(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], DomainError>;
}

/// Device ML-DSA-65 signer (SAD 4.2, 4.10, 6, ADR-0093).
/// Signs the full device preimage in pure FIPS 204 mode with empty context (`&[]`).
pub trait DeviceMldsaSignerPort {
    fn device_id(&self) -> DeviceId;
    fn public_key_bytes(&self) -> [u8; MLDSA65_PUBKEY_LEN];
    fn sign_device_preimage_mldsa65(
        &self,
        preimage: &[u8],
        entropy: &mut dyn EntropyPort,
    ) -> Result<[u8; MLDSA65_SIG_LEN], DomainError>;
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

/// Signs `message` with a raw 32-byte RFC 8032 Ed25519 seed (`ADR-0165`).
pub fn sign_ed25519_with_seed(
    seed: &[u8; ED25519_SEED_LEN],
    message: &[u8],
) -> [u8; ED25519_SIG_LEN] {
    let signing_key = SigningKey::from_bytes(seed);
    signing_key.sign(message).to_bytes()
}

fn pubkey_from_seed(seed: &[u8; ED25519_SEED_LEN]) -> [u8; ED25519_PUBKEY_LEN] {
    let signing_key = SigningKey::from_bytes(seed);
    signing_key.verifying_key().to_bytes()
}

fn mldsa65_pubkey_from_seed(
    seed: &[u8; MLDSA65_SEED_LEN],
) -> Result<[u8; MLDSA65_PUBKEY_LEN], DomainError> {
    let mut seed_arr = Seed::from(*seed);
    let signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_arr);
    seed_arr.zeroize();
    let encoded = signing_key.as_ref().encode();
    let pubkey: [u8; MLDSA65_PUBKEY_LEN] = encoded
        .as_slice()
        .try_into()
        .map_err(|_| DomainError::InvalidPublicKey)?;
    if is_degenerate_mldsa65_pubkey(&pubkey) {
        return Err(DomainError::InvalidPublicKey);
    }
    Ok(pubkey)
}

/// Signs `preimage` using hedged pure FIPS 204 ML-DSA-65 (`ctx = &[]`) with a 32-byte seed (`ADR-0165`).
pub fn sign_mldsa65_with_seed_hedged(
    seed: &[u8; MLDSA65_SEED_LEN],
    preimage: &[u8],
    entropy: &mut dyn EntropyPort,
) -> Result<[u8; MLDSA65_SIG_LEN], DomainError> {
    let mut rnd_bytes = Zeroizing::new([0u8; MLDSA65_RND_LEN]);
    entropy.fill(rnd_bytes.as_mut_slice())?;
    let mut rnd = B32::from(*rnd_bytes);
    let mut seed_arr = Seed::from(*seed);
    let signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_arr);
    seed_arr.zeroize();
    let signature = signing_key
        .expanded_key()
        .sign_internal(&[&MLDSA65_EMPTY_CTX_PREFIX, preimage], &rnd);
    rnd.zeroize();
    let encoded: [u8; MLDSA65_SIG_LEN] = signature
        .encode()
        .as_slice()
        .try_into()
        .map_err(|_| DomainError::MldsaSigningFailed)?;
    if is_all_zero(&encoded) {
        return Err(DomainError::MldsaSigningFailed);
    }
    Ok(encoded)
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

    /// Consumes this signer and yields its `(device_id, zeroized_seed)` for transfer into an
    /// OS-locked key page (`ADR-0165`).
    pub fn into_parts(self) -> (DeviceId, Zeroizing<[u8; ED25519_SEED_LEN]>) {
        (self.device_id, self.seed)
    }
}

impl DeviceSignerPort for SoftwareEd25519DeviceSigner {
    fn device_id(&self) -> DeviceId {
        self.device_id
    }

    fn sign_device_preimage(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
        Ok(sign_ed25519_with_seed(&self.seed, preimage))
    }
}

/// Software ML-DSA-65 device signer holding a zeroized 32-byte seed (ADR-0093).
pub struct SoftwareMldsa65DeviceSigner {
    device_id: DeviceId,
    seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    public_key: [u8; MLDSA65_PUBKEY_LEN],
}

impl fmt::Debug for SoftwareMldsa65DeviceSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareMldsa65DeviceSigner")
            .field("device_id", &self.device_id)
            .field("seed", &format_args!("<redacted>"))
            .finish()
    }
}

impl SoftwareMldsa65DeviceSigner {
    pub fn new(
        device_id: DeviceId,
        seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    ) -> Result<Self, DomainError> {
        let public_key = mldsa65_pubkey_from_seed(&seed)?;
        Ok(Self {
            device_id,
            seed,
            public_key,
        })
    }

    pub fn public_key_bytes(&self) -> [u8; MLDSA65_PUBKEY_LEN] {
        self.public_key
    }

    /// Consumes this signer and yields `(device_id, zeroized_seed, public_key)` for transfer into
    /// an OS-locked key page (`ADR-0165`).
    pub fn into_parts(
        self,
    ) -> (
        DeviceId,
        Zeroizing<[u8; MLDSA65_SEED_LEN]>,
        [u8; MLDSA65_PUBKEY_LEN],
    ) {
        (self.device_id, self.seed, self.public_key)
    }
}

impl DeviceMldsaSignerPort for SoftwareMldsa65DeviceSigner {
    fn device_id(&self) -> DeviceId {
        self.device_id
    }

    fn public_key_bytes(&self) -> [u8; MLDSA65_PUBKEY_LEN] {
        self.public_key
    }

    fn sign_device_preimage_mldsa65(
        &self,
        preimage: &[u8],
        entropy: &mut dyn EntropyPort,
    ) -> Result<[u8; MLDSA65_SIG_LEN], DomainError> {
        sign_mldsa65_with_seed_hedged(&self.seed, preimage, entropy)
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

    /// Consumes this signer and yields `(actor_id, zeroized_seed)` for transfer into an OS-locked
    /// key page (`ADR-0165`).
    pub fn into_parts(self) -> (ActorId, Zeroizing<[u8; ED25519_SEED_LEN]>) {
        (self.actor_id, self.seed)
    }
}

impl ActorSignerPort for SoftwareEd25519ActorSigner {
    fn actor_id(&self) -> ActorId {
        self.actor_id
    }

    fn sign_actor_preimage(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
        Ok(sign_ed25519_with_seed(&self.seed, preimage))
    }

    fn sign_approver_preimage(
        &self,
        approve_preimage: &[u8],
    ) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
        Ok(sign_ed25519_with_seed(&self.seed, approve_preimage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::UUID_LEN;
    use crate::mldsa_signature::verify_mldsa65;
    use crate::signature::verify_ed25519;
    use ml_dsa::{SignatureEncoding, Signer as MlDsaTraitSigner};

    struct SeqEntropy(u8);
    impl EntropyPort for SeqEntropy {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_add(1);
                *b = self.0;
            }
            Ok(())
        }
    }

    struct ZeroEntropy;
    impl EntropyPort for ZeroEntropy {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
            out.fill(0);
            Ok(())
        }
    }

    struct FailEntropy;
    impl EntropyPort for FailEntropy {
        fn fill(&mut self, _out: &mut [u8]) -> Result<(), DomainError> {
            Err(DomainError::EntropyUnavailable)
        }
    }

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

    #[test]
    fn mldsa65_device_signer_produces_hedged_fips204_signatures() -> Result<(), DomainError> {
        let device_id = DeviceId::from_bytes([0x11; UUID_LEN]);
        let seed_bytes = [0xC3; MLDSA65_SEED_LEN];
        let mldsa_signer = SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new(seed_bytes))?;
        let pubkey = mldsa_signer.public_key_bytes();
        let msg = b"sample-device-preimage-for-mldsa65";

        let mut entropy = SeqEntropy(1);
        let sig1 = mldsa_signer.sign_device_preimage_mldsa65(msg, &mut entropy)?;
        let sig2 = mldsa_signer.sign_device_preimage_mldsa65(msg, &mut entropy)?;

        assert!(!is_all_zero(&sig1));
        assert_ne!(sig1, sig2);
        verify_mldsa65(&pubkey, msg, &sig1)?;
        verify_mldsa65(&pubkey, msg, &sig2)?;
        assert_eq!(
            verify_mldsa65(&pubkey, b"tampered", &sig1).err(),
            Some(DomainError::BadSignature)
        );
        assert!(!format!("{mldsa_signer:?}").contains("195"));
        Ok(())
    }

    #[test]
    fn mldsa65_zero_rnd_matches_fips204_pure_deterministic_sign() -> Result<(), DomainError> {
        let device_id = DeviceId::from_bytes([0x12; UUID_LEN]);
        let seed_bytes = [0xD4; MLDSA65_SEED_LEN];
        let mldsa_signer = SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new(seed_bytes))?;
        let msg = b"fips204-empty-ctx-equivalence";

        let sig_hedged_zero = mldsa_signer.sign_device_preimage_mldsa65(msg, &mut ZeroEntropy)?;
        let raw_key = MlDsaSigningKey::<MlDsa65>::from_seed(&Seed::from(seed_bytes));
        let expected_sig = raw_key
            .try_sign(msg)
            .map_err(|_| DomainError::MldsaSigningFailed)?;
        let expected_bytes = expected_sig.to_bytes();

        assert_eq!(sig_hedged_zero.as_slice(), expected_bytes.as_slice());
        Ok(())
    }

    #[test]
    fn mldsa65_signer_propagates_entropy_failure() -> Result<(), DomainError> {
        let device_id = DeviceId::from_bytes([0x13; UUID_LEN]);
        let mldsa_signer =
            SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0xE5; MLDSA65_SEED_LEN]))?;
        assert_eq!(
            mldsa_signer
                .sign_device_preimage_mldsa65(b"msg", &mut FailEntropy)
                .err(),
            Some(DomainError::EntropyUnavailable)
        );
        Ok(())
    }
}
