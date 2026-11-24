//! DEK-wrapped client ML-DSA-65 seed blob (ADR-0093, SAD 4.10 & 6).
//!
//! Layout (73 bytes): version (1) || XChaCha20 nonce (24) || encrypted 32-byte seed (32) || tag (16).
//! Wrapping key is derived from the unlocked Vault DEK with `blake3::derive_key` and domain-bound
//! AAD carrying `device_id`. Pure: entropy enters via `EntropyPort` (no `getrandom`).

use chacha20poly1305::{AeadInOut, Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::constants::{
    MLDSA65_SEED_LEN, MLDSA_BLOB_AAD_PREFIX, MLDSA_BLOB_CT_OFF, MLDSA_BLOB_LEN,
    MLDSA_BLOB_NONCE_LEN, MLDSA_BLOB_NONCE_OFF, MLDSA_BLOB_OFF_VERSION, MLDSA_BLOB_TAG_LEN,
    MLDSA_BLOB_TAG_OFF, MLDSA_BLOB_VERSION, MLDSA_WRAP_KEY_CONTEXT, UUID_LEN, VAULT_DEK_LEN,
};
use crate::error::DomainError;
use crate::ids::DeviceId;
use crate::ports::EntropyPort;

const _: () = assert!(MLDSA_BLOB_NONCE_OFF + MLDSA_BLOB_NONCE_LEN == MLDSA_BLOB_CT_OFF);
const _: () = assert!(MLDSA_BLOB_CT_OFF + MLDSA65_SEED_LEN == MLDSA_BLOB_TAG_OFF);
const _: () = assert!(MLDSA_BLOB_TAG_OFF + MLDSA_BLOB_TAG_LEN == MLDSA_BLOB_LEN);

/// Sealed, non-secret ML-DSA-65 seed blob bound to a Vault DEK and `device_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MldsaSeedBlob([u8; MLDSA_BLOB_LEN]);

impl MldsaSeedBlob {
    pub fn as_bytes(&self) -> &[u8; MLDSA_BLOB_LEN] {
        &self.0
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DomainError> {
        let array: [u8; MLDSA_BLOB_LEN] = bytes
            .try_into()
            .map_err(|_| DomainError::InvalidVaultBlob)?;
        Ok(Self(array))
    }
}

struct ParsedMldsaBlob {
    nonce: [u8; MLDSA_BLOB_NONCE_LEN],
    ct: [u8; MLDSA65_SEED_LEN],
    tag: [u8; MLDSA_BLOB_TAG_LEN],
}

fn field<const N: usize>(blob: &[u8], start: usize) -> Result<[u8; N], DomainError> {
    let end = start.checked_add(N).ok_or(DomainError::InvalidVaultBlob)?;
    blob.get(start..end)
        .and_then(|slice| <[u8; N]>::try_from(slice).ok())
        .ok_or(DomainError::InvalidVaultBlob)
}

fn parse_mldsa_blob(blob: &[u8]) -> Result<ParsedMldsaBlob, DomainError> {
    if blob.len() != MLDSA_BLOB_LEN {
        return Err(DomainError::InvalidVaultBlob);
    }
    if field::<1>(blob, MLDSA_BLOB_OFF_VERSION)? != [MLDSA_BLOB_VERSION] {
        return Err(DomainError::InvalidVaultBlob);
    }
    Ok(ParsedMldsaBlob {
        nonce: field(blob, MLDSA_BLOB_NONCE_OFF)?,
        ct: field(blob, MLDSA_BLOB_CT_OFF)?,
        tag: field(blob, MLDSA_BLOB_TAG_OFF)?,
    })
}

fn derive_wrap_key(dek: &[u8; VAULT_DEK_LEN]) -> Zeroizing<[u8; VAULT_DEK_LEN]> {
    Zeroizing::new(blake3::derive_key(MLDSA_WRAP_KEY_CONTEXT, dek))
}

fn build_aad(device_id: &DeviceId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(MLDSA_BLOB_AAD_PREFIX.len() + UUID_LEN);
    aad.extend_from_slice(MLDSA_BLOB_AAD_PREFIX);
    aad.extend_from_slice(device_id.as_bytes());
    aad
}

fn cipher_for(wrap_key: &Zeroizing<[u8; VAULT_DEK_LEN]>) -> Result<XChaCha20Poly1305, DomainError> {
    let key = <&Key>::try_from(wrap_key.as_slice()).map_err(|_| DomainError::VaultSealFailed)?;
    Ok(XChaCha20Poly1305::new(key))
}

fn assemble(
    nonce: &[u8; MLDSA_BLOB_NONCE_LEN],
    ct: &[u8; MLDSA65_SEED_LEN],
    tag: &[u8; MLDSA_BLOB_TAG_LEN],
) -> Result<MldsaSeedBlob, DomainError> {
    let mut out = Vec::with_capacity(MLDSA_BLOB_LEN);
    out.push(MLDSA_BLOB_VERSION);
    out.extend_from_slice(nonce);
    out.extend_from_slice(ct);
    out.extend_from_slice(tag);
    let array: [u8; MLDSA_BLOB_LEN] = out.try_into().map_err(|_| DomainError::VaultSealFailed)?;
    Ok(MldsaSeedBlob(array))
}

/// Wraps a 32-byte ML-DSA-65 seed under a key derived from `dek`, bound to `device_id`.
pub fn seal_mldsa_seed(
    seed: &[u8; MLDSA65_SEED_LEN],
    dek: &[u8; VAULT_DEK_LEN],
    device_id: &DeviceId,
    entropy: &mut impl EntropyPort,
) -> Result<MldsaSeedBlob, DomainError> {
    let mut nonce = [0u8; MLDSA_BLOB_NONCE_LEN];
    entropy.fill(&mut nonce)?;
    let wrap_key = derive_wrap_key(dek);
    let cipher = cipher_for(&wrap_key)?;
    let xnonce = <&XNonce>::try_from(nonce.as_slice()).map_err(|_| DomainError::VaultSealFailed)?;
    let aad = build_aad(device_id);
    let mut buffer = Zeroizing::new(*seed);
    let tag = cipher
        .encrypt_inout_detached(xnonce, &aad, buffer.as_mut_slice().into())
        .map_err(|_| DomainError::VaultSealFailed)?;
    let tag_bytes: [u8; MLDSA_BLOB_TAG_LEN] = tag
        .as_slice()
        .try_into()
        .map_err(|_| DomainError::VaultSealFailed)?;
    assemble(&nonce, &buffer, &tag_bytes)
}

/// Unwraps a 32-byte ML-DSA-65 seed using `dek` and verifies AAD binding to `device_id`.
pub fn open_mldsa_seed(
    blob: &[u8],
    dek: &[u8; VAULT_DEK_LEN],
    device_id: &DeviceId,
) -> Result<Zeroizing<[u8; MLDSA65_SEED_LEN]>, DomainError> {
    let parsed = parse_mldsa_blob(blob)?;
    let wrap_key = derive_wrap_key(dek);
    let cipher = cipher_for(&wrap_key)?;
    let xnonce =
        <&XNonce>::try_from(parsed.nonce.as_slice()).map_err(|_| DomainError::InvalidVaultBlob)?;
    let tag = <&Tag>::try_from(parsed.tag.as_slice()).map_err(|_| DomainError::InvalidVaultBlob)?;
    let aad = build_aad(device_id);
    let mut buffer = Zeroizing::new(parsed.ct);
    cipher
        .decrypt_inout_detached(xnonce, &aad, buffer.as_mut_slice().into(), tag)
        .map_err(|_| DomainError::InvalidVaultBlob)?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct IncEntropy(u8);
    impl EntropyPort for IncEntropy {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_add(5);
                *b = self.0;
            }
            Ok(())
        }
    }

    struct FailingEntropy;
    impl EntropyPort for FailingEntropy {
        fn fill(&mut self, _out: &mut [u8]) -> Result<(), DomainError> {
            Err(DomainError::EntropyUnavailable)
        }
    }

    #[test]
    fn seal_and_open_round_trip() -> Result<(), DomainError> {
        let seed = Zeroizing::new([0x42; MLDSA65_SEED_LEN]);
        let dek = [0xD7; VAULT_DEK_LEN];
        let device_id = DeviceId::from_bytes([0x10; UUID_LEN]);
        let blob = seal_mldsa_seed(&seed, &dek, &device_id, &mut IncEntropy(1))?;
        let opened = open_mldsa_seed(blob.as_bytes(), &dek, &device_id)?;
        assert_eq!(*opened, *seed);
        Ok(())
    }

    #[test]
    fn wrong_dek_or_device_id_or_tamper_fails() -> Result<(), DomainError> {
        let seed = [0x33; MLDSA65_SEED_LEN];
        let dek = [0xAA; VAULT_DEK_LEN];
        let other_dek = [0xAB; VAULT_DEK_LEN];
        let device_a = DeviceId::from_bytes([0x11; UUID_LEN]);
        let device_b = DeviceId::from_bytes([0x12; UUID_LEN]);
        let blob = seal_mldsa_seed(&seed, &dek, &device_a, &mut IncEntropy(7))?;

        assert_eq!(
            open_mldsa_seed(blob.as_bytes(), &other_dek, &device_a).err(),
            Some(DomainError::InvalidVaultBlob)
        );
        assert_eq!(
            open_mldsa_seed(blob.as_bytes(), &dek, &device_b).err(),
            Some(DomainError::InvalidVaultBlob)
        );

        for idx in [0, 1, MLDSA_BLOB_CT_OFF, MLDSA_BLOB_LEN - 1] {
            let mut tampered = *blob.as_bytes();
            if let Some(byte) = tampered.get_mut(idx) {
                *byte ^= 0x01;
            }
            assert_eq!(
                open_mldsa_seed(&tampered, &dek, &device_a).err(),
                Some(DomainError::InvalidVaultBlob)
            );
        }
        if let Some(truncated) = blob.as_bytes().get(..MLDSA_BLOB_LEN - 1) {
            assert_eq!(
                open_mldsa_seed(truncated, &dek, &device_a).err(),
                Some(DomainError::InvalidVaultBlob)
            );
        }
        Ok(())
    }

    #[test]
    fn failing_entropy_returns_entropy_unavailable() {
        let seed = [0x55; MLDSA65_SEED_LEN];
        let dek = [0xBB; VAULT_DEK_LEN];
        let device_id = DeviceId::from_bytes([0x15; UUID_LEN]);
        assert_eq!(
            seal_mldsa_seed(&seed, &dek, &device_id, &mut FailingEntropy).err(),
            Some(DomainError::EntropyUnavailable)
        );
    }
}
