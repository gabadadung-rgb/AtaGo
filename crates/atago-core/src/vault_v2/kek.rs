//! Argon2id KEK derivation, KDF allowlist enforcement, and XChaCha20-Poly1305 slot crypto.

use chacha20poly1305::{AeadInOut, Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::argon2id::{derive_kek, KdfParams};
use crate::constants::{KDF_SALT_LEN, KDF_SECRET_LEN, VAULT_NONCE_LEN, VAULT_TAG_LEN};
use crate::vault_policy::VaultTierPolicy;
use crate::vault_v2::error::VaultV2Error;

/// Allowlist check: only `hardware_tier()` (19456, 2, 1) and `software_tier()` (65536, 3, 4).
pub fn validate_kdf_allowlist(params: KdfParams) -> Result<(), VaultV2Error> {
    if params == KdfParams::hardware_tier() || params == KdfParams::software_tier() {
        Ok(())
    } else {
        Err(VaultV2Error::InvalidKdfParams)
    }
}

/// Rejects software-tier KDF on `VaultTierPolicy::HighValue`.
pub fn check_kdf_for_tier(params: KdfParams, tier: VaultTierPolicy) -> Result<(), VaultV2Error> {
    validate_kdf_allowlist(params)?;
    if tier == VaultTierPolicy::HighValue && params == KdfParams::software_tier() {
        return Err(VaultV2Error::SoftwareKdfDisallowedForHighValue);
    }
    Ok(())
}

/// Rejects any KDF mismatch against the caller's expected parameters (anti-downgrade).
pub fn check_expected_kdf(actual: KdfParams, expected: KdfParams) -> Result<(), VaultV2Error> {
    validate_kdf_allowlist(actual)?;
    validate_kdf_allowlist(expected)?;
    if actual != expected {
        return Err(VaultV2Error::KdfDowngradeRejected);
    }
    Ok(())
}

/// Reuses `crate::argon2id::derive_kek`, binding `device_secret` on both Cashier and Owner.
pub fn derive_slot_kek(
    pin: &[u8],
    device_secret: &[u8; KDF_SECRET_LEN],
    salt: &[u8; KDF_SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultV2Error> {
    validate_kdf_allowlist(params)?;
    derive_kek(pin, device_secret, salt, params).map_err(|_| VaultV2Error::KdfFailed)
}

fn cipher_for(kek: &Zeroizing<[u8; 32]>) -> Result<XChaCha20Poly1305, VaultV2Error> {
    let key = <&Key>::try_from(kek.as_slice()).map_err(|_| VaultV2Error::SealFailed)?;
    Ok(XChaCha20Poly1305::new(key))
}

/// Encrypts `plaintext` into `ciphertext || tag(16)` using XChaCha20-Poly1305.
pub fn seal_bundle(
    pin: &[u8],
    device_secret: &[u8; KDF_SECRET_LEN],
    salt: &[u8; KDF_SALT_LEN],
    nonce: &[u8; VAULT_NONCE_LEN],
    params: KdfParams,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, VaultV2Error> {
    let kek = derive_slot_kek(pin, device_secret, salt, params)?;
    let cipher = cipher_for(&kek)?;
    let xnonce = <&XNonce>::try_from(nonce.as_slice()).map_err(|_| VaultV2Error::SealFailed)?;
    let mut buf = Zeroizing::new(plaintext.to_vec());
    let tag = cipher
        .encrypt_inout_detached(xnonce, aad, buf.as_mut_slice().into())
        .map_err(|_| VaultV2Error::SealFailed)?;
    let mut out = Vec::with_capacity(plaintext.len() + VAULT_TAG_LEN);
    out.extend_from_slice(&buf);
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

/// Parameters for decrypting a wrapped key slot bundle into caller-owned memory.
pub struct OpenBundleRequest<'a> {
    pub pin: &'a [u8],
    pub device_secret: &'a [u8; KDF_SECRET_LEN],
    pub salt: &'a [u8; KDF_SALT_LEN],
    pub nonce: &'a [u8; VAULT_NONCE_LEN],
    pub params: KdfParams,
    pub aad: &'a [u8],
    pub wrapped: &'a [u8],
}

/// Decrypts `req.wrapped` (`ct || tag(16)`) directly into caller-owned `dst` using
/// `AeadInOut::decrypt_inout_detached`.
///
/// On authentication failure, `dst` is immediately zeroized and `Ok(false)` is returned.
pub fn open_bundle_into(req: &OpenBundleRequest<'_>, dst: &mut [u8]) -> Result<bool, VaultV2Error> {
    if req.wrapped.len() != dst.len().saturating_add(VAULT_TAG_LEN) {
        dst.zeroize();
        return Err(VaultV2Error::InvalidBundle);
    }
    let Some((ct, tag_slice)) = req.wrapped.split_at_checked(dst.len()) else {
        dst.zeroize();
        return Err(VaultV2Error::InvalidBundle);
    };
    let kek = derive_slot_kek(req.pin, req.device_secret, req.salt, req.params)?;
    let cipher = cipher_for(&kek)?;
    let xnonce =
        <&XNonce>::try_from(req.nonce.as_slice()).map_err(|_| VaultV2Error::InvalidKeyring)?;
    let tag = <&Tag>::try_from(tag_slice).map_err(|_| VaultV2Error::InvalidKeyring)?;
    dst.copy_from_slice(ct);
    match cipher.decrypt_inout_detached(xnonce, req.aad, dst.into(), tag) {
        Ok(()) => Ok(true),
        Err(_) => {
            dst.zeroize();
            Ok(false)
        }
    }
}
