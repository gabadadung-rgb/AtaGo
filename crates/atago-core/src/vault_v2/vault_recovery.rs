//! Pure recovery vault bundle (`AGVR`, 190 B) and AAD (73 B) contracts (`docs/rfc/vault-recovery-v1.md` §3).
//!
//! No `device_bound_secret`, no OS/filesystem I/O, no OS entropy calls,
//! no floating-point arithmetic, and strictly safe Rust.

use std::fmt;

use chacha20poly1305::{AeadInOut, Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::constants::{ED25519_SEED_LEN, HASH_LEN, UUID_LEN, VAULT_DEK_LEN, VAULT_NONCE_LEN};
use crate::vault_v2::types::{ActorId, DeviceId, TenantId};

pub const VAULT_RECOVERY_FILE_NAME: &str = "vault_recovery.bin";
pub const RECOVERY_MAGIC: [u8; 4] = *b"AGVR";
pub const RECOVERY_FORMAT_VERSION: u16 = 0x0001;
pub const RECOVERY_FILE_LEN: usize = 190;
pub const RECOVERY_KDF_CONTEXT: &str = "ATAGO_VAULT_RECOVERY_V1";
pub const RECOVERY_AAD_PREFIX: &[u8; 23] = b"ATAGO_RECOVERY_WRAP_V1:";
pub const RECOVERY_AAD_LEN: usize = 73;
pub const RECOVERY_BUNDLE_PLAINTEXT_LEN: usize = 96;
pub const RECOVERY_SECRET_LEN: usize = 32;
pub const RECOVERY_TAG_LEN: usize = 16;

const RECOVERY_HEADER_LEN: usize = 4 + 2 + UUID_LEN + UUID_LEN + UUID_LEN;
const RECOVERY_CT_AND_TAG_LEN: usize = RECOVERY_BUNDLE_PLAINTEXT_LEN + RECOVERY_TAG_LEN;

const _: () = assert!(RECOVERY_HEADER_LEN == 54);
const _: () = assert!(RECOVERY_HEADER_LEN + VAULT_NONCE_LEN + RECOVERY_CT_AND_TAG_LEN == 190);
const _: () = assert!(RECOVERY_FILE_LEN == 190);
const _: () = assert!(RECOVERY_AAD_LEN == 23 + UUID_LEN + UUID_LEN + UUID_LEN + 2);
const _: () = assert!(RECOVERY_BUNDLE_PLAINTEXT_LEN == VAULT_DEK_LEN * 2 + ED25519_SEED_LEN);

/// Non-secret identity header of `vault_recovery.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryHeader {
    pub format_version: u16,
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub owner_actor_id: ActorId,
}

impl RecoveryHeader {
    pub fn new(tenant_id: TenantId, device_id: DeviceId, owner_actor_id: ActorId) -> Self {
        Self {
            format_version: RECOVERY_FORMAT_VERSION,
            tenant_id,
            device_id,
            owner_actor_id,
        }
    }
}

/// Errors returned by `vault_recovery` and `recovery_code` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    InvalidLength,
    InvalidMagic,
    UnsupportedVersion,
    InvalidBundle,
    SealFailed,
    DecryptionFailed,
    InvalidRecoveryCode,
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidLength => "Panjang berkas pemulihan tidak sesuai.",
            Self::InvalidMagic => "Tanda format berkas pemulihan tidak dikenali.",
            Self::UnsupportedVersion => "Versi berkas pemulihan belum didukung.",
            Self::InvalidBundle => "Isi paket pemulihan tidak memenuhi batas keamanan.",
            Self::SealFailed => "Pembungkusan berkas pemulihan gagal dijalankan.",
            Self::DecryptionFailed => "Berkas pemulihan gagal dibuka dengan kode yang diberikan.",
            Self::InvalidRecoveryCode => "Kode pemulihan tidak valid atau salah ketik.",
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for RecoveryError {}

/// Distinct plaintext bundle for `vault_recovery.bin`:
/// `DEK_main(32) || DEK_owner(32) || owner_actor_ed25519_seed(32)`.
///
/// Separate from `OwnerBundle` (`DEK_main || actor_ed25519_seed || DEK_owner`) so the two
/// layouts can never be confused.
pub struct RecoveryBundle {
    dek_main: [u8; VAULT_DEK_LEN],
    dek_owner: [u8; VAULT_DEK_LEN],
    owner_actor_ed25519_seed: [u8; ED25519_SEED_LEN],
}

impl Zeroize for RecoveryBundle {
    fn zeroize(&mut self) {
        self.dek_main.zeroize();
        self.dek_owner.zeroize();
        self.owner_actor_ed25519_seed.zeroize();
    }
}

impl Drop for RecoveryBundle {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RecoveryBundle {}

impl fmt::Debug for RecoveryBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryBundle(<redacted>)")
    }
}

impl RecoveryBundle {
    pub fn new(
        dek_main: [u8; VAULT_DEK_LEN],
        dek_owner: [u8; VAULT_DEK_LEN],
        owner_actor_ed25519_seed: [u8; ED25519_SEED_LEN],
    ) -> Result<Self, RecoveryError> {
        if is_all_zero(&dek_main)
            || is_all_zero(&dek_owner)
            || is_all_zero(&owner_actor_ed25519_seed)
            || dek_owner == dek_main
        {
            return Err(RecoveryError::InvalidBundle);
        }
        Ok(Self {
            dek_main,
            dek_owner,
            owner_actor_ed25519_seed,
        })
    }

    pub fn from_bytes(bytes: &[u8; RECOVERY_BUNDLE_PLAINTEXT_LEN]) -> Result<Self, RecoveryError> {
        let Some((dek_main, rest)) = bytes.split_first_chunk::<VAULT_DEK_LEN>() else {
            return Err(RecoveryError::InvalidBundle);
        };
        let Some((dek_owner, seed_slice)) = rest.split_first_chunk::<VAULT_DEK_LEN>() else {
            return Err(RecoveryError::InvalidBundle);
        };
        let seed: [u8; ED25519_SEED_LEN] = seed_slice
            .try_into()
            .map_err(|_| RecoveryError::InvalidBundle)?;
        Self::new(*dek_main, *dek_owner, seed)
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; RECOVERY_BUNDLE_PLAINTEXT_LEN]> {
        let mut out = Zeroizing::new([0u8; RECOVERY_BUNDLE_PLAINTEXT_LEN]);
        let (dek_main_part, rest) = out.split_at_mut(VAULT_DEK_LEN);
        let (dek_owner_part, seed_part) = rest.split_at_mut(VAULT_DEK_LEN);
        dek_main_part.copy_from_slice(&self.dek_main);
        dek_owner_part.copy_from_slice(&self.dek_owner);
        seed_part.copy_from_slice(&self.owner_actor_ed25519_seed);
        out
    }

    pub fn dek_main(&self) -> &[u8; VAULT_DEK_LEN] {
        &self.dek_main
    }

    pub fn dek_owner(&self) -> &[u8; VAULT_DEK_LEN] {
        &self.dek_owner
    }

    pub fn owner_actor_ed25519_seed(&self) -> &[u8; ED25519_SEED_LEN] {
        &self.owner_actor_ed25519_seed
    }
}

/// Derives `RK = blake3::derive_key("ATAGO_VAULT_RECOVERY_V1", recovery_secret)`.
/// Independent of `device_bound_secret`.
pub fn derive_recovery_key(
    recovery_secret: &[u8; RECOVERY_SECRET_LEN],
) -> Zeroizing<[u8; HASH_LEN]> {
    Zeroizing::new(blake3::derive_key(RECOVERY_KDF_CONTEXT, recovery_secret))
}

/// Builds the 73-byte recovery wrap AAD:
/// `b"ATAGO_RECOVERY_WRAP_V1:" (23) || tenant_id(16) || device_id(16) || owner_actor_id(16) || format_version(2 BE)`.
pub fn build_recovery_aad(header: &RecoveryHeader) -> [u8; RECOVERY_AAD_LEN] {
    let mut out = [0u8; RECOVERY_AAD_LEN];
    let (prefix_part, rest) = out.split_at_mut(RECOVERY_AAD_PREFIX.len());
    let (tenant_part, rest) = rest.split_at_mut(UUID_LEN);
    let (device_part, rest) = rest.split_at_mut(UUID_LEN);
    let (owner_part, version_part) = rest.split_at_mut(UUID_LEN);
    prefix_part.copy_from_slice(RECOVERY_AAD_PREFIX);
    tenant_part.copy_from_slice(&header.tenant_id.0);
    device_part.copy_from_slice(&header.device_id.0);
    owner_part.copy_from_slice(&header.owner_actor_id.0);
    version_part.copy_from_slice(&header.format_version.to_be_bytes());
    out
}

/// Parses and validates the non-secret header (`length == 190`, `magic == AGVR`, `version == 0x0001`)
/// without touching `recovery_secret` or performing any AEAD work.
pub fn inspect_recovery_header(bytes: &[u8]) -> Result<RecoveryHeader, RecoveryError> {
    if bytes.len() != RECOVERY_FILE_LEN {
        return Err(RecoveryError::InvalidLength);
    }
    let Some((magic, rest)) = bytes.split_first_chunk::<4>() else {
        return Err(RecoveryError::InvalidLength);
    };
    if magic != &RECOVERY_MAGIC {
        return Err(RecoveryError::InvalidMagic);
    }
    let Some((ver_bytes, rest)) = rest.split_first_chunk::<2>() else {
        return Err(RecoveryError::InvalidLength);
    };
    let format_version = u16::from_be_bytes(*ver_bytes);
    if format_version != RECOVERY_FORMAT_VERSION {
        return Err(RecoveryError::UnsupportedVersion);
    }
    let Some((tenant, rest)) = rest.split_first_chunk::<UUID_LEN>() else {
        return Err(RecoveryError::InvalidLength);
    };
    let Some((device, rest)) = rest.split_first_chunk::<UUID_LEN>() else {
        return Err(RecoveryError::InvalidLength);
    };
    let Some((owner, _)) = rest.split_first_chunk::<UUID_LEN>() else {
        return Err(RecoveryError::InvalidLength);
    };
    Ok(RecoveryHeader {
        format_version,
        tenant_id: TenantId(*tenant),
        device_id: DeviceId(*device),
        owner_actor_id: ActorId(*owner),
    })
}

/// Encrypts `bundle` into the 190-byte `vault_recovery.bin` wire format.
/// Caller supplies both `recovery_secret` and `nonce` from external CSPRNG (`EntropyPort`).
pub fn wrap_recovery_bundle(
    header: &RecoveryHeader,
    bundle: &RecoveryBundle,
    recovery_secret: &[u8; RECOVERY_SECRET_LEN],
    nonce: &[u8; VAULT_NONCE_LEN],
) -> Result<[u8; RECOVERY_FILE_LEN], RecoveryError> {
    if header.format_version != RECOVERY_FORMAT_VERSION {
        return Err(RecoveryError::UnsupportedVersion);
    }
    let rk = derive_recovery_key(recovery_secret);
    let aad = build_recovery_aad(header);
    let mut pt = bundle.to_bytes();
    let tag = encrypt_aead(&rk, nonce, &aad, &mut pt)?;
    Ok(assemble_agvr(header, nonce, &pt, &tag))
}

/// Validates header, derives `RK`, decrypts AEAD, and validates `RecoveryBundle` invariants.
/// Zeroizes intermediate plaintext scratch on both success and failure.
pub fn unwrap_recovery_bundle(
    bytes: &[u8],
    recovery_secret: &[u8; RECOVERY_SECRET_LEN],
) -> Result<(RecoveryHeader, RecoveryBundle), RecoveryError> {
    let header = inspect_recovery_header(bytes)?;
    let (_, rest) = bytes
        .split_first_chunk::<RECOVERY_HEADER_LEN>()
        .ok_or(RecoveryError::InvalidLength)?;
    let (nonce, rest) = rest
        .split_first_chunk::<VAULT_NONCE_LEN>()
        .ok_or(RecoveryError::InvalidLength)?;
    let (ct, tag_slice) = rest
        .split_first_chunk::<RECOVERY_BUNDLE_PLAINTEXT_LEN>()
        .ok_or(RecoveryError::InvalidLength)?;
    let tag: [u8; RECOVERY_TAG_LEN] = tag_slice
        .try_into()
        .map_err(|_| RecoveryError::InvalidLength)?;

    let rk = derive_recovery_key(recovery_secret);
    let aad = build_recovery_aad(&header);
    let mut pt = Zeroizing::new(*ct);
    decrypt_aead(&rk, nonce, &aad, &mut pt, &tag)?;
    let bundle = RecoveryBundle::from_bytes(&pt)?;
    Ok((header, bundle))
}

fn encrypt_aead(
    rk: &Zeroizing<[u8; HASH_LEN]>,
    nonce: &[u8; VAULT_NONCE_LEN],
    aad: &[u8; RECOVERY_AAD_LEN],
    buf: &mut Zeroizing<[u8; RECOVERY_BUNDLE_PLAINTEXT_LEN]>,
) -> Result<[u8; RECOVERY_TAG_LEN], RecoveryError> {
    let key = <&Key>::try_from(rk.as_slice()).map_err(|_| RecoveryError::SealFailed)?;
    let xnonce = <&XNonce>::try_from(nonce.as_slice()).map_err(|_| RecoveryError::SealFailed)?;
    let cipher = XChaCha20Poly1305::new(key);
    let tag = cipher
        .encrypt_inout_detached(xnonce, aad, buf.as_mut_slice().into())
        .map_err(|_| RecoveryError::SealFailed)?;
    tag.as_slice()
        .try_into()
        .map_err(|_| RecoveryError::SealFailed)
}

fn decrypt_aead(
    rk: &Zeroizing<[u8; HASH_LEN]>,
    nonce: &[u8; VAULT_NONCE_LEN],
    aad: &[u8; RECOVERY_AAD_LEN],
    buf: &mut Zeroizing<[u8; RECOVERY_BUNDLE_PLAINTEXT_LEN]>,
    tag: &[u8; RECOVERY_TAG_LEN],
) -> Result<(), RecoveryError> {
    let key = <&Key>::try_from(rk.as_slice()).map_err(|_| RecoveryError::DecryptionFailed)?;
    let xnonce =
        <&XNonce>::try_from(nonce.as_slice()).map_err(|_| RecoveryError::DecryptionFailed)?;
    let aead_tag = <&Tag>::try_from(tag.as_slice()).map_err(|_| RecoveryError::DecryptionFailed)?;
    let cipher = XChaCha20Poly1305::new(key);
    cipher
        .decrypt_inout_detached(xnonce, aad, buf.as_mut_slice().into(), aead_tag)
        .map_err(|_| RecoveryError::DecryptionFailed)
}

fn assemble_agvr(
    header: &RecoveryHeader,
    nonce: &[u8; VAULT_NONCE_LEN],
    ct: &[u8; RECOVERY_BUNDLE_PLAINTEXT_LEN],
    tag: &[u8; RECOVERY_TAG_LEN],
) -> [u8; RECOVERY_FILE_LEN] {
    let mut out = [0u8; RECOVERY_FILE_LEN];
    let (magic_p, rest) = out.split_at_mut(4);
    let (ver_p, rest) = rest.split_at_mut(2);
    let (tenant_p, rest) = rest.split_at_mut(UUID_LEN);
    let (device_p, rest) = rest.split_at_mut(UUID_LEN);
    let (owner_p, rest) = rest.split_at_mut(UUID_LEN);
    let (nonce_p, rest) = rest.split_at_mut(VAULT_NONCE_LEN);
    let (ct_p, tag_p) = rest.split_at_mut(RECOVERY_BUNDLE_PLAINTEXT_LEN);
    magic_p.copy_from_slice(&RECOVERY_MAGIC);
    ver_p.copy_from_slice(&header.format_version.to_be_bytes());
    tenant_p.copy_from_slice(&header.tenant_id.0);
    device_p.copy_from_slice(&header.device_id.0);
    owner_p.copy_from_slice(&header.owner_actor_id.0);
    nonce_p.copy_from_slice(nonce);
    ct_p.copy_from_slice(ct);
    tag_p.copy_from_slice(tag);
    out
}

fn is_all_zero(slice: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in slice {
        acc |= b;
    }
    acc == 0
}
