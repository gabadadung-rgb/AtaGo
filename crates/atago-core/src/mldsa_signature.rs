//! Pure ML-DSA-65 verification (FIPS 204, ML-DSA.Verify), ADR-0034 and ADR-0035.
//!
//! Pure ML-DSA, not HashML-DSA. The context string is empty (`Verifier::verify` uses it, and
//! the tests pin that). The message is the full device preimage, like Ed25519 (K1).
//! Two cheap guards run before any cryptography (ADR-0035 item 7): FIPS 204 `pkDecode`
//! accepts a key whose `t1` is all zero, so the library alone does not refuse it.
//! Verification only: no signing, no randomness.

use crate::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_RHO_LEN, MLDSA65_SIG_LEN};
use crate::error::DomainError;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};

pub(crate) fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

/// True when the `t1` part of the key (everything after `rho`) is all zero (ADR-0035 item 7a, 8.1).
pub fn is_degenerate_mldsa65_pubkey(public_key: &[u8; MLDSA65_PUBKEY_LEN]) -> bool {
    match public_key.get(MLDSA65_RHO_LEN..) {
        Some(t1) => is_all_zero(t1),
        None => true,
    }
}

fn decode_key(public_key: &[u8; MLDSA65_PUBKEY_LEN]) -> Result<VerifyingKey<MlDsa65>, DomainError> {
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public_key.as_slice())
        .map_err(|_| DomainError::InvalidPublicKey)?;
    Ok(VerifyingKey::<MlDsa65>::decode(&encoded))
}

/// A signature that does not decode (FIPS 204 sigDecode) cannot be valid.
fn decode_signature(signature: &[u8; MLDSA65_SIG_LEN]) -> Result<Signature<MlDsa65>, DomainError> {
    let encoded = EncodedSignature::<MlDsa65>::try_from(signature.as_slice())
        .map_err(|_| DomainError::BadSignature)?;
    Signature::<MlDsa65>::decode(&encoded).ok_or(DomainError::BadSignature)
}

/// Verifies an ML-DSA-65 signature with the empty context.
/// `InvalidPublicKey`: degenerate key (`t1` all zero) or a key that does not decode.
/// `BadSignature`: all-zero signature, a signature that does not decode, or a mismatch.
pub fn verify_mldsa65(
    public_key: &[u8; MLDSA65_PUBKEY_LEN],
    message: &[u8],
    signature: &[u8; MLDSA65_SIG_LEN],
) -> Result<(), DomainError> {
    if is_degenerate_mldsa65_pubkey(public_key) {
        return Err(DomainError::InvalidPublicKey);
    }
    if is_all_zero(signature) {
        return Err(DomainError::BadSignature);
    }
    let key = decode_key(public_key)?;
    let parsed = decode_signature(signature)?;
    key.verify(message, &parsed)
        .map_err(|_| DomainError::BadSignature)
}

/// Validates an ML-DSA-65 public key at enrollment time (SAD 4.10, 8.1; ADR-0035, ADR-0125).
/// Rejects wrong lengths, degenerate keys whose `t1` is all zero, and undecodable keys.
pub fn validate_mldsa65_enrollment_key(
    public_key: &[u8],
) -> Result<[u8; MLDSA65_PUBKEY_LEN], DomainError> {
    let fixed: [u8; MLDSA65_PUBKEY_LEN] =
        public_key
            .try_into()
            .map_err(|_| DomainError::InvalidLength {
                field: "mldsa65_pub",
                expected: MLDSA65_PUBKEY_LEN,
                actual: public_key.len(),
            })?;
    if is_degenerate_mldsa65_pubkey(&fixed) {
        return Err(DomainError::InvalidPublicKey);
    }
    let _ = decode_key(&fixed)?;
    Ok(fixed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Seed, SigningKey as MlDsaSigningKey};

    #[test]
    fn enrollment_rejects_wrong_length_and_degenerate_mldsa65() {
        assert_eq!(
            validate_mldsa65_enrollment_key(&[0u8; 1951]),
            Err(DomainError::InvalidLength {
                field: "mldsa65_pub",
                expected: MLDSA65_PUBKEY_LEN,
                actual: 1951,
            })
        );
        assert_eq!(
            validate_mldsa65_enrollment_key(&[0u8; MLDSA65_PUBKEY_LEN]),
            Err(DomainError::InvalidPublicKey)
        );
        let mut rho_nonzero_t1_zero = [0u8; MLDSA65_PUBKEY_LEN];
        if let Some(rho) = rho_nonzero_t1_zero.get_mut(..MLDSA65_RHO_LEN) {
            rho.fill(0xAA);
        }
        assert_eq!(
            validate_mldsa65_enrollment_key(&rho_nonzero_t1_zero),
            Err(DomainError::InvalidPublicKey)
        );
    }

    #[test]
    fn enrollment_accepts_genuine_mldsa65_key() {
        let seed = Seed::from([0x55u8; 32]);
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
        let encoded = sk.as_ref().encode();
        assert_eq!(encoded.as_slice().len(), MLDSA65_PUBKEY_LEN);
        assert!(validate_mldsa65_enrollment_key(encoded.as_slice()).is_ok());
    }
}
