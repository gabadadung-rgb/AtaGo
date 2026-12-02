//! Pure Ed25519 verification, RFC 8032 (Vektor Emas 001, K1).
//! The message is the full device preimage: not Ed25519ph, not a hash of it.
//! Verification is strict (ADR-0008): small-order keys and malleable signatures are rejected.

use crate::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN};
use crate::error::DomainError;
#[cfg(not(kani))]
use ed25519_dalek::Signature;
use ed25519_dalek::VerifyingKey;

#[cfg(not(kani))]
pub fn verify_ed25519(
    public_key: &[u8; ED25519_PUBKEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIG_LEN],
) -> Result<(), DomainError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| DomainError::InvalidPublicKey)?;
    let parsed = Signature::from_bytes(signature);
    key.verify_strict(message, &parsed)
        .map_err(|_| DomainError::BadSignature)
}

/// Deterministic pure stub for Kani model checking (ADR-0134); real Ed25519 is covered by
/// Golden Vectors 001..004 and unit/property tests under `#[cfg(not(kani))]`.
#[cfg(kani)]
pub fn verify_ed25519(
    public_key: &[u8; ED25519_PUBKEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIG_LEN],
) -> Result<(), DomainError> {
    if *public_key == [0u8; ED25519_PUBKEY_LEN] {
        return Err(DomainError::InvalidPublicKey);
    }
    if message.is_empty() || signature.first().copied() != Some(1) {
        return Err(DomainError::BadSignature);
    }
    Ok(())
}

/// Validates a 32-byte Ed25519 public key at enrollment time, rejecting wrong lengths,
/// invalid curve encodings, and weak small-order keys (SAD 4.9, 8.1; ADR-0125).
pub fn validate_ed25519_enrollment_key(
    public_key: &[u8],
) -> Result<[u8; ED25519_PUBKEY_LEN], DomainError> {
    let fixed: [u8; ED25519_PUBKEY_LEN] =
        public_key
            .try_into()
            .map_err(|_| DomainError::InvalidLength {
                field: "ed25519_pub",
                expected: ED25519_PUBKEY_LEN,
                actual: public_key.len(),
            })?;
    let key = VerifyingKey::from_bytes(&fixed).map_err(|_| DomainError::InvalidPublicKey)?;
    if key.is_weak() {
        return Err(DomainError::InvalidPublicKey);
    }
    Ok(fixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032 test 1: public key and signature over the empty message.
    const RFC8032_TEST1_PUBLIC: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const RFC8032_TEST1_EMPTY_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    /// All zero bytes except the first byte, which is 1.
    /// As a public key this is the identity point (small order, weak key).
    /// As a signature it means R = identity point and S = 0.
    fn first_byte_one<const N: usize>() -> [u8; N] {
        let mut out = [0u8; N];
        if let Some(first) = out.first_mut() {
            *first = 1;
        }
        out
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn weak_public_key_forged_signature_is_rejected() {
        let identity_key = first_byte_one::<ED25519_PUBKEY_LEN>();
        let forged = first_byte_one::<ED25519_SIG_LEN>();
        let result = verify_ed25519(&identity_key, b"any message", &forged);
        assert_eq!(result, Err(DomainError::BadSignature));
    }

    #[test]
    fn rfc8032_test1_signature_is_accepted() -> TestResult {
        let public =
            <[u8; ED25519_PUBKEY_LEN]>::try_from(hex::decode(RFC8032_TEST1_PUBLIC)?.as_slice())?;
        let signature =
            <[u8; ED25519_SIG_LEN]>::try_from(hex::decode(RFC8032_TEST1_EMPTY_SIG)?.as_slice())?;
        verify_ed25519(&public, b"", &signature)?;
        Ok(())
    }

    #[test]
    fn changed_message_is_rejected() -> TestResult {
        let public =
            <[u8; ED25519_PUBKEY_LEN]>::try_from(hex::decode(RFC8032_TEST1_PUBLIC)?.as_slice())?;
        let signature =
            <[u8; ED25519_SIG_LEN]>::try_from(hex::decode(RFC8032_TEST1_EMPTY_SIG)?.as_slice())?;
        let result = verify_ed25519(&public, b"x", &signature);
        assert_eq!(result, Err(DomainError::BadSignature));
        Ok(())
    }

    #[test]
    fn enrollment_rejects_wrong_length_and_weak_keys() -> TestResult {
        assert_eq!(
            validate_ed25519_enrollment_key(&[0u8; 31]),
            Err(DomainError::InvalidLength {
                field: "ed25519_pub",
                expected: ED25519_PUBKEY_LEN,
                actual: 31,
            })
        );
        let identity_key = first_byte_one::<ED25519_PUBKEY_LEN>();
        assert_eq!(
            validate_ed25519_enrollment_key(&identity_key),
            Err(DomainError::InvalidPublicKey)
        );
        assert_eq!(
            validate_ed25519_enrollment_key(&[0u8; ED25519_PUBKEY_LEN]),
            Err(DomainError::InvalidPublicKey)
        );
        let public =
            <[u8; ED25519_PUBKEY_LEN]>::try_from(hex::decode(RFC8032_TEST1_PUBLIC)?.as_slice())?;
        assert_eq!(validate_ed25519_enrollment_key(&public), Ok(public));
        Ok(())
    }
}
