//! K3-gamma blackbox seal (ADR-0165): one XChaCha20-Poly1305 message per flush. Pure functions,
//! no I/O. The key is derived from the device secret (not from the DEK), because clock rollback
//! and PIN wipe happen exactly when the DEK is gone.
//!
//! Sealed layout (fixed length): `"AGBB" (4) | version (1) | flush_seq u64 BE (8) | nonce (24) |
//! ciphertext (snapshot length) | tag (16)`. AAD = magic | version | flush_seq | device_id |
//! tenant_id.

use std::fmt;

use atago_core::ports::EntropyPort;
use chacha20poly1305::{AeadInOut, Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::blackbox::{be_array, BlackboxError, BLACKBOX_SNAPSHOT_BYTES};

pub const BLACKBOX_NONCE_BYTES: usize = 24;
pub const BLACKBOX_TAG_BYTES: usize = 16;
pub const BLACKBOX_ID_BYTES: usize = 16;
pub const BLACKBOX_SECRET_BYTES: usize = 32;
const BLACKBOX_MAGIC: [u8; 4] = *b"AGBB";
const BLACKBOX_VERSION: u8 = 1;
const BLACKBOX_KEY_CONTEXT: &str = "ATAGO_BLACKBOX_V1";

const OFFSET_VERSION: usize = 4;
const OFFSET_SEQ: usize = 5;
const OFFSET_NONCE: usize = 13;
const OFFSET_CIPHERTEXT: usize = OFFSET_NONCE + BLACKBOX_NONCE_BYTES;
const OFFSET_TAG: usize = OFFSET_CIPHERTEXT + BLACKBOX_SNAPSHOT_BYTES;
/// Total sealed length: 37-byte header, ciphertext, 16-byte tag.
pub const BLACKBOX_SEALED_BYTES: usize = OFFSET_TAG + BLACKBOX_TAG_BYTES;

/// Identity bound into the key and the AAD. Holds no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlackboxContext {
    pub device_id: [u8; BLACKBOX_ID_BYTES],
    pub tenant_id: [u8; BLACKBOX_ID_BYTES],
}

/// Blackbox key, wiped on drop. `Debug` never prints the bytes.
pub struct BlackboxKey(Zeroizing<[u8; 32]>);

impl fmt::Debug for BlackboxKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlackboxKey(<redacted>)")
    }
}

/// `blake3::derive_key("ATAGO_BLACKBOX_V1", secret || device_id || tenant_id)`.
pub fn derive_blackbox_key(
    secret: &[u8; BLACKBOX_SECRET_BYTES],
    ctx: &BlackboxContext,
) -> BlackboxKey {
    let mut material = Zeroizing::new(Vec::with_capacity(
        BLACKBOX_SECRET_BYTES + 2 * BLACKBOX_ID_BYTES,
    ));
    material.extend_from_slice(secret);
    material.extend_from_slice(&ctx.device_id);
    material.extend_from_slice(&ctx.tenant_id);
    BlackboxKey(Zeroizing::new(blake3::derive_key(
        BLACKBOX_KEY_CONTEXT,
        &material,
    )))
}

/// Result of a successful open. `Debug` prints only the length.
pub struct OpenedBlackbox {
    pub flush_seq: u64,
    pub snapshot: Vec<u8>,
}

impl fmt::Debug for OpenedBlackbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OpenedBlackbox {{ flush_seq: {}, snapshot_len: {} }}",
            self.flush_seq,
            self.snapshot.len()
        )
    }
}

/// Draws a fresh random nonce per flush and refuses an immediate repeat.
#[derive(Default)]
pub struct NonceSource {
    last: Option<[u8; BLACKBOX_NONCE_BYTES]>,
}

impl NonceSource {
    pub fn draw(
        &mut self,
        entropy: &mut impl EntropyPort,
    ) -> Result<[u8; BLACKBOX_NONCE_BYTES], BlackboxError> {
        let mut nonce = [0u8; BLACKBOX_NONCE_BYTES];
        entropy
            .fill(&mut nonce)
            .map_err(|_| BlackboxError::Entropy)?;
        if self.last == Some(nonce) {
            return Err(BlackboxError::NonceRepeated);
        }
        self.last = Some(nonce);
        Ok(nonce)
    }
}

fn build_aad(flush_seq: u64, ctx: &BlackboxContext) -> Vec<u8> {
    let mut aad = Vec::with_capacity(OFFSET_NONCE + 2 * BLACKBOX_ID_BYTES);
    aad.extend_from_slice(&BLACKBOX_MAGIC);
    aad.push(BLACKBOX_VERSION);
    aad.extend_from_slice(&flush_seq.to_be_bytes());
    aad.extend_from_slice(&ctx.device_id);
    aad.extend_from_slice(&ctx.tenant_id);
    aad
}

fn cipher_for(key: &BlackboxKey) -> Result<XChaCha20Poly1305, BlackboxError> {
    let key = <&Key>::try_from(key.0.as_slice()).map_err(|_| BlackboxError::Seal)?;
    Ok(XChaCha20Poly1305::new(key))
}

/// Seals a fixed-length snapshot under an explicit nonce. Callers draw it from `NonceSource`.
pub fn seal_with_nonce(
    key: &BlackboxKey,
    ctx: &BlackboxContext,
    flush_seq: u64,
    nonce: &[u8; BLACKBOX_NONCE_BYTES],
    snapshot: &[u8],
) -> Result<Vec<u8>, BlackboxError> {
    if snapshot.len() != BLACKBOX_SNAPSHOT_BYTES {
        return Err(BlackboxError::InvalidLength);
    }
    let cipher = cipher_for(key)?;
    let xnonce = <&XNonce>::try_from(nonce.as_slice()).map_err(|_| BlackboxError::Seal)?;
    let aad = build_aad(flush_seq, ctx);
    let mut buffer = snapshot.to_vec();
    let tag = cipher
        .encrypt_inout_detached(xnonce, &aad, buffer.as_mut_slice().into())
        .map_err(|_| BlackboxError::Seal)?;
    let mut out = Vec::with_capacity(BLACKBOX_SEALED_BYTES);
    out.extend_from_slice(&BLACKBOX_MAGIC);
    out.push(BLACKBOX_VERSION);
    out.extend_from_slice(&flush_seq.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&buffer);
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

struct SealedParts<'a> {
    flush_seq: u64,
    nonce: &'a [u8],
    ciphertext: &'a [u8],
    tag: &'a [u8],
}

fn split_sealed(sealed: &[u8]) -> Result<SealedParts<'_>, BlackboxError> {
    if sealed.len() != BLACKBOX_SEALED_BYTES {
        return Err(BlackboxError::InvalidLength);
    }
    let header_ok = sealed.get(..OFFSET_VERSION) == Some(BLACKBOX_MAGIC.as_slice())
        && sealed.get(OFFSET_VERSION) == Some(&BLACKBOX_VERSION);
    let flush_seq = be_array(sealed, OFFSET_SEQ).map(u64::from_be_bytes);
    let nonce = sealed.get(OFFSET_NONCE..OFFSET_CIPHERTEXT);
    let ciphertext = sealed.get(OFFSET_CIPHERTEXT..OFFSET_TAG);
    let tag = sealed.get(OFFSET_TAG..);
    match (header_ok, flush_seq, nonce, ciphertext, tag) {
        (true, Some(flush_seq), Some(nonce), Some(ciphertext), Some(tag)) => Ok(SealedParts {
            flush_seq,
            nonce,
            ciphertext,
            tag,
        }),
        _ => Err(BlackboxError::Open),
    }
}

/// Opens a sealed blackbox. Any changed byte, other key or other device/tenant fails.
pub fn open_blackbox(
    key: &BlackboxKey,
    ctx: &BlackboxContext,
    sealed: &[u8],
) -> Result<OpenedBlackbox, BlackboxError> {
    let parts = split_sealed(sealed)?;
    let cipher = cipher_for(key)?;
    let nonce = <&XNonce>::try_from(parts.nonce).map_err(|_| BlackboxError::Open)?;
    let tag = <&Tag>::try_from(parts.tag).map_err(|_| BlackboxError::Open)?;
    let aad = build_aad(parts.flush_seq, ctx);
    let mut buffer = parts.ciphertext.to_vec();
    cipher
        .decrypt_inout_detached(nonce, &aad, buffer.as_mut_slice().into(), tag)
        .map_err(|_| BlackboxError::Open)?;
    Ok(OpenedBlackbox {
        flush_seq: parts.flush_seq,
        snapshot: buffer,
    })
}
