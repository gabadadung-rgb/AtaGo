//! Read-only file loader for trusted tenant owner public keys (Step 6G-2, ADR-0099,
//! ADR-0100 item 3, ADR-0133).
//!
//! Reads the key file once at startup and serves lookups from memory. Line format:
//! `<32-hex tenant_id> <64-hex ed25519_public_key> [active|grace]`.
//! When omitted, status defaults to `active`. Blank lines and lines starting with `#`
//! are ignored. Line numbers in errors start at 1.

use std::collections::BTreeMap;
use std::fmt;
use std::io::ErrorKind;
use std::path::Path;

use atago_core::signature::validate_ed25519_enrollment_key;

use crate::error::WorkerError;
use crate::owner_keys::TrustedOwnerKeys;
use crate::worker_config::TenantEntry;

const TENANT_ID_LEN: usize = 16;
const PUBLIC_KEY_LEN: usize = 32;
const HEX_CHARS_PER_BYTE: usize = 2;
const COMMENT_PREFIX: char = '#';
const HEX_RADIX: u32 = 16;
const NIBBLE_BITS: u32 = 4;
const STATUS_ACTIVE: &str = "active";
const STATUS_GRACE: &str = "grace";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKeyRole {
    Active,
    Grace,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TenantKeySet {
    active: Option<[u8; PUBLIC_KEY_LEN]>,
    grace: Vec<[u8; PUBLIC_KEY_LEN]>,
}

impl TenantKeySet {
    fn contains_pub(&self, key: &[u8; PUBLIC_KEY_LEN]) -> bool {
        self.active.as_ref() == Some(key) || self.grace.iter().any(|existing| existing == key)
    }

    fn all_trusted(&self) -> Vec<[u8; PUBLIC_KEY_LEN]> {
        let mut out = Vec::with_capacity(usize::from(self.active.is_some()) + self.grace.len());
        if let Some(active) = self.active {
            out.push(active);
        }
        out.extend(self.grace.iter().copied());
        out
    }
}

/// Parsing and validation errors for the owner public key file (ADR-0099 items 2 and 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerKeyConfigError {
    /// The file contains no key entries.
    EmptyFile,
    /// A line does not have two whitespace-separated tokens (plus optional `active`|`grace`).
    MalformedLine { line: usize },
    /// The `tenant_id` token is not 32 hexadecimal characters.
    InvalidTenantId { line: usize },
    /// The public key token is not 64 hexadecimal characters.
    InvalidPublicKey { line: usize },
    /// The public key failed cryptographic curve/weak-key validation.
    WeakOrInvalidPublicKey { line: usize },
    /// The same `tenant_id` has duplicate active or duplicate public key entries.
    DuplicateTenantKey { line: usize },
    /// A tenant listed in the worker configuration has no active key in the key file.
    MissingOwnerKey { tenant_id: [u8; TENANT_ID_LEN] },
}

impl OwnerKeyConfigError {
    /// The 1-based line number associated with this error, when applicable.
    pub fn line(&self) -> Option<usize> {
        match self {
            Self::MalformedLine { line }
            | Self::InvalidTenantId { line }
            | Self::InvalidPublicKey { line }
            | Self::WeakOrInvalidPublicKey { line }
            | Self::DuplicateTenantKey { line } => Some(*line),
            Self::EmptyFile | Self::MissingOwnerKey { .. } => None,
        }
    }

    fn text(&self) -> &'static str {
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
                "tenant_id ini sudah memiliki kunci aktif atau kunci publik yang sama di baris sebelumnya. Proses belum dimulai."
            }
            Self::MissingOwnerKey { .. } => {
                "Ada tenant pada konfigurasi worker yang belum memiliki kunci publik owner aktif. Proses belum dimulai."
            }
        }
    }
}

impl fmt::Display for OwnerKeyConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line() {
            Some(line) => write!(f, "Baris {line}: {}", self.text()),
            None => write!(f, "{}", self.text()),
        }
    }
}

impl std::error::Error for OwnerKeyConfigError {}

/// Startup error when reading or validating the owner public key file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerKeyLoadError {
    /// Reading the file from disk or decoding it as UTF-8 failed.
    ReadFailed { kind: ErrorKind },
    /// The file contents failed validation.
    Config(OwnerKeyConfigError),
}

impl From<OwnerKeyConfigError> for OwnerKeyLoadError {
    fn from(err: OwnerKeyConfigError) -> Self {
        Self::Config(err)
    }
}

impl fmt::Display for OwnerKeyLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadFailed { kind } => write!(
                f,
                "Berkas kunci publik pemilik tenant gagal dibaca ({kind:?}). Proses belum dimulai."
            ),
            Self::Config(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for OwnerKeyLoadError {}

/// In-memory map of trusted tenant owner public keys loaded once at startup (ADR-0099).
#[derive(Clone, PartialEq, Eq)]
pub struct FileOwnerKeys {
    keys: BTreeMap<[u8; TENANT_ID_LEN], TenantKeySet>,
}

impl FileOwnerKeys {
    /// Parses the key file text and verifies that every configured tenant has an active entry.
    pub fn from_str_for_tenants(
        text: &str,
        required_tenants: &[TenantEntry],
    ) -> Result<Self, OwnerKeyConfigError> {
        Self::parse_internal(text, required_tenants, false)
    }

    /// Parses the key file text and validates every Ed25519 key against weak/invalid curve points.
    pub fn from_str_strict_for_tenants(
        text: &str,
        required_tenants: &[TenantEntry],
    ) -> Result<Self, OwnerKeyConfigError> {
        Self::parse_internal(text, required_tenants, true)
    }

    fn parse_internal(
        text: &str,
        required_tenants: &[TenantEntry],
        validate_curve: bool,
    ) -> Result<Self, OwnerKeyConfigError> {
        let mut keys: BTreeMap<[u8; TENANT_ID_LEN], TenantKeySet> = BTreeMap::new();
        for (index, raw) in text.lines().enumerate() {
            let line = index.saturating_add(1);
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with(COMMENT_PREFIX) {
                continue;
            }
            let (tenant_id, public_key, role) = parse_line(line, trimmed, validate_curve)?;
            let entry = keys.entry(tenant_id).or_default();
            if entry.contains_pub(&public_key) {
                return Err(OwnerKeyConfigError::DuplicateTenantKey { line });
            }
            match role {
                FileKeyRole::Active => {
                    if entry.active.is_some() {
                        return Err(OwnerKeyConfigError::DuplicateTenantKey { line });
                    }
                    entry.active = Some(public_key);
                }
                FileKeyRole::Grace => entry.grace.push(public_key),
            }
        }
        if keys.is_empty() {
            return Err(OwnerKeyConfigError::EmptyFile);
        }
        verify_required_tenants(&keys, required_tenants)?;
        Ok(Self { keys })
    }

    /// Reads the owner key file once from disk and validates all configured tenants.
    pub fn load_from_path(
        path: &Path,
        required_tenants: &[TenantEntry],
    ) -> Result<Self, OwnerKeyLoadError> {
        let text = std::fs::read_to_string(path)
            .map_err(|err| OwnerKeyLoadError::ReadFailed { kind: err.kind() })?;
        let keys = Self::from_str_for_tenants(&text, required_tenants)?;
        Ok(keys)
    }

    /// Reads the owner key file once from disk with strict Ed25519 point validation.
    pub fn load_strict_from_path(
        path: &Path,
        required_tenants: &[TenantEntry],
    ) -> Result<Self, OwnerKeyLoadError> {
        let text = std::fs::read_to_string(path)
            .map_err(|err| OwnerKeyLoadError::ReadFailed { kind: err.kind() })?;
        let keys = Self::from_str_strict_for_tenants(&text, required_tenants)?;
        Ok(keys)
    }

    /// Number of distinct tenants loaded in memory.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns true when no keys are stored.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl TrustedOwnerKeys for FileOwnerKeys {
    fn owner_pub(
        &self,
        tenant_id: &[u8; TENANT_ID_LEN],
    ) -> Result<Option<[u8; PUBLIC_KEY_LEN]>, WorkerError> {
        Ok(self.keys.get(tenant_id).and_then(|set| set.active))
    }

    fn trusted_owner_pubs(
        &self,
        tenant_id: &[u8; TENANT_ID_LEN],
    ) -> Result<Vec<[u8; PUBLIC_KEY_LEN]>, WorkerError> {
        Ok(self
            .keys
            .get(tenant_id)
            .map_or_else(Vec::new, TenantKeySet::all_trusted))
    }
}

impl fmt::Debug for FileOwnerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileOwnerKeys")
            .field("tenant_count", &self.keys.len())
            .finish()
    }
}

fn parse_line(
    line: usize,
    trimmed: &str,
    validate_curve: bool,
) -> Result<([u8; TENANT_ID_LEN], [u8; PUBLIC_KEY_LEN], FileKeyRole), OwnerKeyConfigError> {
    let mut parts = trimmed.split_whitespace();
    let (Some(tenant_hex), Some(key_hex)) = (parts.next(), parts.next()) else {
        return Err(OwnerKeyConfigError::MalformedLine { line });
    };
    let role = match (parts.next(), parts.next()) {
        (None, _) => FileKeyRole::Active,
        (Some(raw), None) => parse_role(raw).ok_or(OwnerKeyConfigError::MalformedLine { line })?,
        (Some(_), Some(_)) => return Err(OwnerKeyConfigError::MalformedLine { line }),
    };
    let tenant_id = parse_hex_array::<TENANT_ID_LEN>(tenant_hex)
        .ok_or(OwnerKeyConfigError::InvalidTenantId { line })?;
    let raw_key = parse_hex_array::<PUBLIC_KEY_LEN>(key_hex)
        .ok_or(OwnerKeyConfigError::InvalidPublicKey { line })?;
    let public_key = if validate_curve {
        validate_ed25519_enrollment_key(&raw_key)
            .map_err(|_| OwnerKeyConfigError::WeakOrInvalidPublicKey { line })?
    } else {
        raw_key
    };
    Ok((tenant_id, public_key, role))
}

fn parse_role(raw: &str) -> Option<FileKeyRole> {
    if raw.eq_ignore_ascii_case(STATUS_ACTIVE) {
        Some(FileKeyRole::Active)
    } else if raw.eq_ignore_ascii_case(STATUS_GRACE) {
        Some(FileKeyRole::Grace)
    } else {
        None
    }
}

fn verify_required_tenants(
    keys: &BTreeMap<[u8; TENANT_ID_LEN], TenantKeySet>,
    required_tenants: &[TenantEntry],
) -> Result<(), OwnerKeyConfigError> {
    for tenant in required_tenants {
        let has_active = keys
            .get(&tenant.tenant_id)
            .is_some_and(|set| set.active.is_some());
        if !has_active {
            return Err(OwnerKeyConfigError::MissingOwnerKey {
                tenant_id: tenant.tenant_id,
            });
        }
    }
    Ok(())
}

fn parse_hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    let expected_len = N.checked_mul(HEX_CHARS_PER_BYTE)?;
    if text.len() != expected_len {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, rest) = text.as_bytes().as_chunks::<HEX_CHARS_PER_BYTE>();
    if !rest.is_empty() {
        return None;
    }
    for (slot, pair) in out.iter_mut().zip(pairs) {
        *slot = hex_pair(pair)?;
    }
    Some(out)
}

fn hex_pair(pair: &[u8]) -> Option<u8> {
    let [high, low] = pair else {
        return None;
    };
    Some((hex_digit(*high)? << NIBBLE_BITS) | hex_digit(*low)?)
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(HEX_RADIX)
        .and_then(|digit| u8::try_from(digit).ok())
}
