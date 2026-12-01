//! Read-only trusted tenant owner public key loader for Jalur B (ADR-0125, ADR-0133).
//!
//! Format per non-empty non-`#` line: `<32-hex tenant_id> <64-hex ed25519_public_key> [active|grace]`.
//! Every parsed key is verified with `atago_core::signature::validate_ed25519_enrollment_key`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use atago_core::constants::{ED25519_PUBKEY_LEN, UUID_LEN};
use atago_core::signature::validate_ed25519_enrollment_key;

use crate::api_error::ServerError;

const COMMENT_PREFIX: char = '#';
const HEX_CHARS_PER_BYTE: usize = 2;
const HEX_RADIX: u32 = 16;
const NIBBLE_BITS: u32 = 4;
const STATUS_ACTIVE: &str = "active";
const STATUS_GRACE: &str = "grace";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyRole {
    Active,
    Grace,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TenantPubSet {
    active: Option<[u8; ED25519_PUBKEY_LEN]>,
    grace: Vec<[u8; ED25519_PUBKEY_LEN]>,
}

impl TenantPubSet {
    fn contains_pub(&self, key: &[u8; ED25519_PUBKEY_LEN]) -> bool {
        self.active.as_ref() == Some(key) || self.grace.iter().any(|existing| existing == key)
    }

    fn all_trusted(&self) -> Vec<[u8; ED25519_PUBKEY_LEN]> {
        let mut out = Vec::with_capacity(usize::from(self.active.is_some()) + self.grace.len());
        if let Some(active) = self.active {
            out.push(active);
        }
        out.extend(self.grace.iter().copied());
        out
    }
}

/// Lookup source for trusted tenant owner Ed25519 public keys.
pub trait OwnerPubResolver: Send + Sync + 'static {
    /// Returns `Ok(None)` when no active trusted owner key is registered for `tenant_id`.
    fn owner_pub(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Option<[u8; ED25519_PUBKEY_LEN]>, ServerError>;

    /// Returns active followed by grace keys usable to verify pre-rotation certificates.
    fn trusted_owner_pubs(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<[u8; ED25519_PUBKEY_LEN]>, ServerError> {
        Ok(self.owner_pub(tenant_id)?.into_iter().collect())
    }
}

/// Fail-closed resolver used when `--owner-keys` is not configured.
#[derive(Debug, Clone, Copy, Default)]
pub struct EmptyOwnerPubResolver;

impl OwnerPubResolver for EmptyOwnerPubResolver {
    fn owner_pub(
        &self,
        _tenant_id: &[u8; UUID_LEN],
    ) -> Result<Option<[u8; ED25519_PUBKEY_LEN]>, ServerError> {
        Ok(None)
    }
}

/// Parsing and validation errors for the owner public key map file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerKeyConfigError {
    EmptyFile,
    MalformedLine { line: usize },
    InvalidTenantId { line: usize },
    InvalidPublicKey { line: usize },
    WeakOrInvalidPublicKey { line: usize },
    DuplicateTenantKey { line: usize },
}

impl OwnerKeyConfigError {
    /// Returns the 1-based line number when applicable.
    pub const fn line(&self) -> Option<usize> {
        match self {
            Self::MalformedLine { line }
            | Self::InvalidTenantId { line }
            | Self::InvalidPublicKey { line }
            | Self::WeakOrInvalidPublicKey { line }
            | Self::DuplicateTenantKey { line } => Some(*line),
            Self::EmptyFile => None,
        }
    }

    const fn message(&self) -> &'static str {
        match self {
            Self::EmptyFile => {
                "Berkas kunci publik pemilik tenant kosong. Proses belum dimulai."
            }
            Self::MalformedLine { .. } => {
                "baris belum berbentuk 'tenant_id kunci_publik [active|grace]'. Proses belum dimulai."
            }
            Self::InvalidTenantId { .. } => {
                "tenant_id belum berbentuk 32 karakter heksadesimal. Proses belum dimulai."
            }
            Self::InvalidPublicKey { .. } => {
                "kunci publik belum berbentuk 64 karakter heksadesimal. Proses belum dimulai."
            }
            Self::WeakOrInvalidPublicKey { .. } => {
                "kunci publik Ed25519 pemilik tidak valid atau tergolong titik lemah. Proses belum dimulai."
            }
            Self::DuplicateTenantKey { .. } => {
                "tenant_id ini sudah memiliki kunci aktif atau kunci publik yang sama pada baris sebelumnya. Proses belum dimulai."
            }
        }
    }
}

impl fmt::Display for OwnerKeyConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line() {
            Some(line) => write!(f, "Baris {line}: {}", self.message()),
            None => write!(f, "{}", self.message()),
        }
    }
}

impl std::error::Error for OwnerKeyConfigError {}

/// In-memory map of validated tenant owner Ed25519 public keys.
#[derive(Clone, PartialEq, Eq)]
pub struct FileOwnerPubMap {
    keys: BTreeMap<[u8; UUID_LEN], TenantPubSet>,
}

impl FileOwnerPubMap {
    /// Parses and cryptographically validates owner keys from UTF-8 file text.
    pub fn from_str_strict(text: &str) -> Result<Self, OwnerKeyConfigError> {
        let mut keys: BTreeMap<[u8; UUID_LEN], TenantPubSet> = BTreeMap::new();
        for (idx, raw) in text.lines().enumerate() {
            let line = idx.saturating_add(1);
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with(COMMENT_PREFIX) {
                continue;
            }
            let (tenant_id, public_key, role) = parse_key_line(line, trimmed)?;
            let entry = keys.entry(tenant_id).or_default();
            if entry.contains_pub(&public_key) {
                return Err(OwnerKeyConfigError::DuplicateTenantKey { line });
            }
            match role {
                KeyRole::Active => {
                    if entry.active.is_some() {
                        return Err(OwnerKeyConfigError::DuplicateTenantKey { line });
                    }
                    entry.active = Some(public_key);
                }
                KeyRole::Grace => entry.grace.push(public_key),
            }
        }
        if keys.is_empty() {
            return Err(OwnerKeyConfigError::EmptyFile);
        }
        Ok(Self { keys })
    }

    /// Reads and validates owner keys from a filesystem path.
    pub fn load_from_path(path: &Path) -> Result<Self, std::io::Error> {
        let text = std::fs::read_to_string(path)?;
        Self::from_str_strict(&text)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string()))
    }

    /// Returns the number of loaded tenant entries.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` when no keys are stored.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl OwnerPubResolver for FileOwnerPubMap {
    fn owner_pub(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Option<[u8; ED25519_PUBKEY_LEN]>, ServerError> {
        Ok(self.keys.get(tenant_id).and_then(|set| set.active))
    }

    fn trusted_owner_pubs(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<[u8; ED25519_PUBKEY_LEN]>, ServerError> {
        Ok(self
            .keys
            .get(tenant_id)
            .map_or_else(Vec::new, TenantPubSet::all_trusted))
    }
}

impl fmt::Debug for FileOwnerPubMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileOwnerPubMap")
            .field("tenant_count", &self.keys.len())
            .finish()
    }
}

fn parse_key_line(
    line: usize,
    trimmed: &str,
) -> Result<([u8; UUID_LEN], [u8; ED25519_PUBKEY_LEN], KeyRole), OwnerKeyConfigError> {
    let mut parts = trimmed.split_whitespace();
    let (Some(tenant_hex), Some(key_hex)) = (parts.next(), parts.next()) else {
        return Err(OwnerKeyConfigError::MalformedLine { line });
    };
    let role = match (parts.next(), parts.next()) {
        (None, _) => KeyRole::Active,
        (Some(raw), None) => parse_role(raw).ok_or(OwnerKeyConfigError::MalformedLine { line })?,
        (Some(_), Some(_)) => return Err(OwnerKeyConfigError::MalformedLine { line }),
    };
    let tenant_id = parse_hex_array::<UUID_LEN>(tenant_hex)
        .ok_or(OwnerKeyConfigError::InvalidTenantId { line })?;
    let key_bytes = parse_hex_array::<ED25519_PUBKEY_LEN>(key_hex)
        .ok_or(OwnerKeyConfigError::InvalidPublicKey { line })?;
    let validated = validate_ed25519_enrollment_key(&key_bytes)
        .map_err(|_| OwnerKeyConfigError::WeakOrInvalidPublicKey { line })?;
    Ok((tenant_id, validated, role))
}

fn parse_role(raw: &str) -> Option<KeyRole> {
    if raw.eq_ignore_ascii_case(STATUS_ACTIVE) {
        Some(KeyRole::Active)
    } else if raw.eq_ignore_ascii_case(STATUS_GRACE) {
        Some(KeyRole::Grace)
    } else {
        None
    }
}

fn parse_hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    let expected = N.checked_mul(HEX_CHARS_PER_BYTE)?;
    if text.len() != expected {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, rest) = text.as_bytes().as_chunks::<HEX_CHARS_PER_BYTE>();
    if !rest.is_empty() {
        return None;
    }
    for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = hex_digit(hi_b)?;
        let lo = hex_digit(lo_b)?;
        *dst = (hi << NIBBLE_BITS) | lo;
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(HEX_RADIX)
        .and_then(|d| u8::try_from(d).ok())
}
