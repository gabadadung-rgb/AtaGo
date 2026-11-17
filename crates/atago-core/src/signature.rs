//! Pure Ed25519 verification, RFC 8032 (Vektor Emas 001, K1).
//! The message is the full device preimage: not Ed25519ph, not a hash of it.

use crate::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN};
use crate::error::DomainError;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

// TODO(spec): SAD does not say whether verification must reject malleable or small-order
// inputs (strict mode). This uses standard RFC 8032 verification.

pub fn verify_ed25519(
    public_key: &[u8; ED25519_PUBKEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIG_LEN],
) -> Result<(), DomainError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| DomainError::InvalidPublicKey)?;
    let parsed = Signature::from_bytes(signature);
    key.verify(message, &parsed)
        .map_err(|_| DomainError::BadSignature)
}
