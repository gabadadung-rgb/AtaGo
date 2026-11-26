//! Wrapped-DEK blob (ADR-0063, ADR-0060 K3-A): 102 bytes, Argon2id KEK, XChaCha20-Poly1305.
//!
//! Layout (offsets in `constants.rs`): version, algorithm, m, t, p (u32 BE), salt, nonce,
//! encrypted DEK, tag. The first 30 bytes are the header and are bound into the AAD together with
//! the device and tenant ids, so changing any parameter on disk fails authentication.
//! Pure: no SQL, no network, no clock. Entropy and the device secret come in through ports.
//!
//! Outcome mapping (K5): a tag mismatch is `OpenOutcome::WrongCredentials`; a malformed blob,
//! unknown version, out-of-bounds KDF parameters or a failing port is an `Err`.
//! Which `Err` spends a PIN attempt is decided by the caller, not here (ADR-0065): `VaultSession`
//! runs `parse_vault_blob` and the port before the gate, and only `open_parsed` runs inside it.

use std::fmt;

use chacha20poly1305::{AeadInOut, Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::argon2id::{derive_kek, KdfParams};
use crate::constants::{
    KDF_SECRET_LEN, VAULT_AAD_PREFIX, VAULT_ALG_ARGON2ID_XCHACHA20, VAULT_BLOB_LEN,
    VAULT_BLOB_VERSION, VAULT_CT_OFF, VAULT_DEK_LEN, VAULT_HEADER_LEN, VAULT_ID_LEN,
    VAULT_NONCE_LEN, VAULT_NONCE_OFF, VAULT_OFF_ALG, VAULT_OFF_M, VAULT_OFF_P, VAULT_OFF_T,
    VAULT_OFF_VERSION, VAULT_SALT_LEN, VAULT_SALT_OFF, VAULT_TAG_LEN, VAULT_TAG_OFF,
};
use crate::error::DomainError;
use crate::ports::{DeviceSecretPort, EntropyPort};

const _: () = assert!(VAULT_TAG_OFF + VAULT_TAG_LEN == VAULT_BLOB_LEN);
const _: () = assert!(VAULT_SALT_OFF + VAULT_SALT_LEN == VAULT_NONCE_OFF);
const _: () = assert!(VAULT_NONCE_OFF + VAULT_NONCE_LEN == VAULT_CT_OFF);
const _: () = assert!(VAULT_CT_OFF + VAULT_DEK_LEN == VAULT_TAG_OFF);
const _: () = assert!(VAULT_SALT_OFF + VAULT_SALT_LEN == VAULT_HEADER_LEN);

/// Ids bound into the AAD. Raw 16-byte arrays (SAD 4.1).
/// TODO(spec): switch to the `ids` types once their byte accessors are confirmed.
#[derive(Debug, Clone, Copy)]
pub struct VaultContext<'a> {
    pub device_id: &'a [u8; VAULT_ID_LEN],
    pub tenant_id: &'a [u8; VAULT_ID_LEN],
}

/// A sealed, non-secret blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultBlob([u8; VAULT_BLOB_LEN]);

impl VaultBlob {
    pub fn as_bytes(&self) -> &[u8; VAULT_BLOB_LEN] {
        &self.0
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DomainError> {
        let array: [u8; VAULT_BLOB_LEN] = bytes
            .try_into()
            .map_err(|_| DomainError::InvalidVaultBlob)?;
        Ok(Self(array))
    }
}

/// Result of opening a blob. No `Debug` derive: it must never print the DEK.
pub enum OpenOutcome {
    Opened(Zeroizing<[u8; VAULT_DEK_LEN]>),
    WrongCredentials,
}

impl fmt::Debug for OpenOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Opened(_) => write!(f, "Opened(<redacted>)"),
            Self::WrongCredentials => write!(f, "WrongCredentials"),
        }
    }
}

/// Output of `parse_vault_blob`. Only for `VaultSession`. Do not raise to `pub` without an ADR.
/// No `Debug`: it holds the sealed material of the blob.
pub(crate) struct ParsedBlob {
    header: [u8; VAULT_HEADER_LEN],
    params: KdfParams,
    salt: [u8; VAULT_SALT_LEN],
    nonce: [u8; VAULT_NONCE_LEN],
    ct: [u8; VAULT_DEK_LEN],
    tag: [u8; VAULT_TAG_LEN],
}

impl ParsedBlob {
    pub(crate) fn params(&self) -> KdfParams {
        self.params
    }
}

fn field<const N: usize>(blob: &[u8], start: usize) -> Result<[u8; N], DomainError> {
    let end = start.checked_add(N).ok_or(DomainError::InvalidVaultBlob)?;
    blob.get(start..end)
        .and_then(|slice| <[u8; N]>::try_from(slice).ok())
        .ok_or(DomainError::InvalidVaultBlob)
}

fn read_u32(blob: &[u8], start: usize) -> Result<u32, DomainError> {
    Ok(u32::from_be_bytes(field::<4>(blob, start)?))
}

/// Length, version and algorithm first; KDF bounds (ADR-0062 D1) before any Argon2id work.
pub(crate) fn parse_vault_blob(blob: &[u8]) -> Result<ParsedBlob, DomainError> {
    if blob.len() != VAULT_BLOB_LEN {
        return Err(DomainError::InvalidVaultBlob);
    }
    if field::<1>(blob, VAULT_OFF_VERSION)? != [VAULT_BLOB_VERSION]
        || field::<1>(blob, VAULT_OFF_ALG)? != [VAULT_ALG_ARGON2ID_XCHACHA20]
    {
        return Err(DomainError::InvalidVaultBlob);
    }
    let params = KdfParams::new(
        read_u32(blob, VAULT_OFF_M)?,
        read_u32(blob, VAULT_OFF_T)?,
        read_u32(blob, VAULT_OFF_P)?,
    )?;
    Ok(ParsedBlob {
        header: field(blob, 0)?,
        params,
        salt: field(blob, VAULT_SALT_OFF)?,
        nonce: field(blob, VAULT_NONCE_OFF)?,
        ct: field(blob, VAULT_CT_OFF)?,
        tag: field(blob, VAULT_TAG_OFF)?,
    })
}

fn build_header(
    params: &KdfParams,
    salt: &[u8; VAULT_SALT_LEN],
) -> Result<[u8; VAULT_HEADER_LEN], DomainError> {
    let mut bytes = Vec::with_capacity(VAULT_HEADER_LEN);
    bytes.push(VAULT_BLOB_VERSION);
    bytes.push(VAULT_ALG_ARGON2ID_XCHACHA20);
    bytes.extend_from_slice(&params.m_cost_kib().to_be_bytes());
    bytes.extend_from_slice(&params.t_cost().to_be_bytes());
    bytes.extend_from_slice(&params.p_cost().to_be_bytes());
    bytes.extend_from_slice(salt);
    bytes.try_into().map_err(|_| DomainError::VaultSealFailed)
}

/// AAD = prefix || device_id || tenant_id || header (30 bytes).
fn build_aad(ctx: &VaultContext<'_>, header: &[u8; VAULT_HEADER_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(VAULT_AAD_PREFIX.len() + 2 * VAULT_ID_LEN + VAULT_HEADER_LEN);
    aad.extend_from_slice(VAULT_AAD_PREFIX);
    aad.extend_from_slice(ctx.device_id);
    aad.extend_from_slice(ctx.tenant_id);
    aad.extend_from_slice(header);
    aad
}

/// References into the KEK and the slices: no extra copy of the key is made outside the cipher,
/// whose own copy is wiped on drop (`zeroize` feature, ADR-0063).
fn cipher_for(kek: &Zeroizing<[u8; 32]>) -> Result<XChaCha20Poly1305, DomainError> {
    let key = <&Key>::try_from(kek.as_slice()).map_err(|_| DomainError::VaultSealFailed)?;
    Ok(XChaCha20Poly1305::new(key))
}

fn encrypt_dek(
    kek: &Zeroizing<[u8; 32]>,
    nonce: &[u8; VAULT_NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8; VAULT_DEK_LEN],
) -> Result<[u8; VAULT_TAG_LEN], DomainError> {
    let cipher = cipher_for(kek)?;
    let nonce = <&XNonce>::try_from(nonce.as_slice()).map_err(|_| DomainError::VaultSealFailed)?;
    let tag = cipher
        .encrypt_inout_detached(nonce, aad, buffer.as_mut_slice().into())
        .map_err(|_| DomainError::VaultSealFailed)?;
    tag.as_slice()
        .try_into()
        .map_err(|_| DomainError::VaultSealFailed)
}

fn assemble(
    header: &[u8; VAULT_HEADER_LEN],
    nonce: &[u8; VAULT_NONCE_LEN],
    ct: &[u8; VAULT_DEK_LEN],
    tag: &[u8; VAULT_TAG_LEN],
) -> Result<VaultBlob, DomainError> {
    let mut bytes = Vec::with_capacity(VAULT_BLOB_LEN);
    bytes.extend_from_slice(header);
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(ct);
    bytes.extend_from_slice(tag);
    let array: [u8; VAULT_BLOB_LEN] = bytes.try_into().map_err(|_| DomainError::VaultSealFailed)?;
    Ok(VaultBlob(array))
}

/// Wraps `dek` under a KEK derived from `password` and the device secret (K4-A).
pub fn seal_vault(
    dek: &[u8; VAULT_DEK_LEN],
    password: &[u8],
    ctx: &VaultContext<'_>,
    params: KdfParams,
    secret_port: &impl DeviceSecretPort,
    entropy: &mut impl EntropyPort,
) -> Result<VaultBlob, DomainError> {
    let mut salt = [0u8; VAULT_SALT_LEN];
    entropy.fill(&mut salt)?;
    let mut nonce = [0u8; VAULT_NONCE_LEN];
    entropy.fill(&mut nonce)?;
    let header = build_header(&params, &salt)?;
    let device_secret = secret_port.device_secret()?;
    let kek = derive_kek(password, &device_secret, &salt, params)?;
    let aad = build_aad(ctx, &header);
    let mut buffer = Zeroizing::new(*dek);
    let tag = encrypt_dek(&kek, &nonce, &aad, &mut buffer)?;
    assemble(&header, &nonce, &buffer, &tag)
}

fn decrypt_dek(
    kek: &Zeroizing<[u8; 32]>,
    nonce: &[u8; VAULT_NONCE_LEN],
    ct: &[u8; VAULT_DEK_LEN],
    tag: &[u8; VAULT_TAG_LEN],
    aad: &[u8],
) -> Result<OpenOutcome, DomainError> {
    let cipher = cipher_for(kek)?;
    let nonce = <&XNonce>::try_from(nonce.as_slice()).map_err(|_| DomainError::InvalidVaultBlob)?;
    let tag = <&Tag>::try_from(tag.as_slice()).map_err(|_| DomainError::InvalidVaultBlob)?;
    let mut buffer = Zeroizing::new(*ct);
    match cipher.decrypt_inout_detached(nonce, aad, buffer.as_mut_slice().into(), tag) {
        Ok(()) => Ok(OpenOutcome::Opened(buffer)),
        Err(_) => Ok(OpenOutcome::WrongCredentials),
    }
}

/// Derives the KEK and decrypts. No port is called here: the caller already fetched the device
/// secret, so a platform failure cannot surface after the attempt was written ahead (ADR-0065).
/// `KdfFailed` and `InvalidKdfParams` from `derive_kek` still happen after `persist(next)`, so
/// they spend an attempt (fail closed, ADR-0065 item 8). Both are practically unreachable because
/// `ParsedBlob` holds validated `KdfParams`.
/// Only for `VaultSession`. Do not raise to `pub` without an ADR.
pub(crate) fn open_parsed(
    parsed: ParsedBlob,
    password: &[u8],
    ctx: &VaultContext<'_>,
    device_secret: &[u8; KDF_SECRET_LEN],
) -> Result<OpenOutcome, DomainError> {
    let kek = derive_kek(password, device_secret, &parsed.salt, parsed.params)?;
    let aad = build_aad(ctx, &parsed.header);
    decrypt_dek(&kek, &parsed.nonce, &parsed.ct, &parsed.tag, &aad)
}

/// Opens a blob. Parsing and KDF bounds are checked before the device secret is requested or any
/// Argon2id work starts, so a hostile blob cannot cost memory or time.
pub fn open_vault(
    blob: &[u8],
    password: &[u8],
    ctx: &VaultContext<'_>,
    secret_port: &impl DeviceSecretPort,
) -> Result<OpenOutcome, DomainError> {
    let parsed = parse_vault_blob(blob)?;
    let device_secret = secret_port.device_secret()?;
    open_parsed(parsed, password, ctx, &device_secret)
}
