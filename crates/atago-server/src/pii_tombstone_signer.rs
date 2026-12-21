//! Server tombstone signing port and OpenBao Transit adapter (`H5-zeta`, `U-05`, `N-03`).
//!
//! Keeps its own OpenBao Transit key and token separate from `atago-admit`,
//! `VirtualTerminalSigner`, and `StoreRosterSigner`.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};
use atago_core::pii_envelope::{PiiServerKey, ServerKeyState};
use atago_core::signature::validate_ed25519_enrollment_key;

use crate::api_error::ServerError;
use crate::roster_signer::is_valid_transit_key_name;
use crate::vt_signer::{
    encode_base64_standard, load_openbao_vt_config, parse_vt_transit_signature,
    validate_vt_mtls_crl_params, OpenBaoVtConfig, SelectedVtTransport, TcpVtTransport,
    TlsVtTransport, VtSignerInitError, VtTlsPaths, VtTransitTransport,
};

/// Default OpenBao Transit key name for PII tombstone signing.
pub const DEFAULT_PII_TRANSIT_KEY: &str = "atago-pii-tombstone-ed25519";

const MIN_SERVER_KEYS: usize = 2;
const NIL_UUID: [u8; UUID_LEN] = [0u8; UUID_LEN];
const HEX_CHARS_PER_BYTE: usize = 2;
const HEX_RADIX: u32 = 16;
const NIBBLE_BITS: u32 = 4;
const STATE_ACTIVE: &str = "active";
const STATE_VERIFY_ONLY: &str = "verify_only";

/// Atomic Ed25519 signer for server-issued `PiiTombstone` records (`U-05`, `N-03`).
pub trait PiiTombstoneSigner: Send + Sync + 'static {
    /// Returns the active server key identifier used for new tombstones.
    fn active_key_id(&self) -> [u8; UUID_LEN];

    /// Returns the append-only public key set ordered deterministically by `key_id`.
    fn public_keys(&self) -> &[PiiServerKey];

    /// Signs `preimage` and returns `(server_key_id, ed25519_sig)` atomically.
    fn sign_tombstone(
        &self,
        preimage: &[u8],
    ) -> Result<([u8; UUID_LEN], [u8; ED25519_SIG_LEN]), ServerError>;
}

/// Validates the fail-closed PII server key ring invariants (`N-03`).
pub fn validate_pii_server_keys(keys: &[PiiServerKey]) -> Result<[u8; UUID_LEN], ServerError> {
    if keys.len() < MIN_SERVER_KEYS {
        return Err(ServerError::PiiKeyConfigInvalid);
    }
    let mut seen = BTreeSet::new();
    let mut active_id: Option<[u8; UUID_LEN]> = None;
    for key in keys {
        validate_single_server_key(key, &mut seen, &mut active_id)?;
    }
    active_id.ok_or(ServerError::PiiKeyConfigInvalid)
}

fn validate_single_server_key(
    key: &PiiServerKey,
    seen: &mut BTreeSet<[u8; UUID_LEN]>,
    active_id: &mut Option<[u8; UUID_LEN]>,
) -> Result<(), ServerError> {
    if key.key_id == NIL_UUID || !seen.insert(key.key_id) {
        return Err(ServerError::PiiKeyConfigInvalid);
    }
    validate_ed25519_enrollment_key(&key.ed25519_pub)
        .map_err(|_| ServerError::PiiKeyConfigInvalid)?;
    if key.state == ServerKeyState::Active {
        if active_id.is_some() {
            return Err(ServerError::PiiKeyConfigInvalid);
        }
        *active_id = Some(key.key_id);
    }
    Ok(())
}

/// Sorts server keys deterministically by `key_id` after validating all invariants.
pub fn normalize_pii_server_keys(
    mut keys: Vec<PiiServerKey>,
) -> Result<([u8; UUID_LEN], Vec<PiiServerKey>), ServerError> {
    let active_id = validate_pii_server_keys(&keys)?;
    keys.sort_by_key(|key| key.key_id);
    Ok((active_id, keys))
}

/// Parses `<32-hex key_id> <64-hex ed25519_pub> <active|verify_only>` key ring text.
pub fn parse_pii_server_keys_text(text: &str) -> Result<Vec<PiiServerKey>, ServerError> {
    let mut keys = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        keys.push(parse_key_line(trimmed)?);
    }
    let (_active, sorted) = normalize_pii_server_keys(keys)?;
    Ok(sorted)
}

/// Loads and validates a PII server key ring from a filesystem path.
pub fn load_pii_server_keys_file(path: &Path) -> Result<Vec<PiiServerKey>, std::io::Error> {
    let text = std::fs::read_to_string(path)?;
    parse_pii_server_keys_text(&text).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Konfigurasi kunci publik PII server tidak valid",
        )
    })
}

fn parse_key_line(line: &str) -> Result<PiiServerKey, ServerError> {
    let mut parts = line.split_whitespace();
    let (Some(id_hex), Some(pub_hex), Some(state_str), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ServerError::PiiKeyConfigInvalid);
    };
    let key_id = parse_hex_array::<UUID_LEN>(id_hex).ok_or(ServerError::PiiKeyConfigInvalid)?;
    let ed25519_pub =
        parse_hex_array::<ED25519_PUBKEY_LEN>(pub_hex).ok_or(ServerError::PiiKeyConfigInvalid)?;
    let state = parse_key_state(state_str).ok_or(ServerError::PiiKeyConfigInvalid)?;
    Ok(PiiServerKey {
        key_id,
        ed25519_pub,
        state,
    })
}

fn parse_key_state(raw: &str) -> Option<ServerKeyState> {
    if raw.eq_ignore_ascii_case(STATE_ACTIVE) {
        Some(ServerKeyState::Active)
    } else if raw.eq_ignore_ascii_case(STATE_VERIFY_ONLY) {
        Some(ServerKeyState::VerifyOnly)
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
        let hi = char::from(hi_b)
            .to_digit(HEX_RADIX)
            .and_then(|d| u8::try_from(d).ok())?;
        let lo = char::from(lo_b)
            .to_digit(HEX_RADIX)
            .and_then(|d| u8::try_from(d).ok())?;
        *dst = (hi << NIBBLE_BITS) | lo;
    }
    Some(out)
}

/// OpenBao Transit adapter for `PiiTombstoneSigner`.
pub struct OpenBaoPiiTombstoneSigner<T: VtTransitTransport = SelectedVtTransport> {
    config: OpenBaoVtConfig,
    key_name: String,
    active_key_id: [u8; UUID_LEN],
    keys: Vec<PiiServerKey>,
    transport: T,
}

impl<T: VtTransitTransport> fmt::Debug for OpenBaoPiiTombstoneSigner<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoPiiTombstoneSigner")
            .field("key_count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl OpenBaoPiiTombstoneSigner<SelectedVtTransport> {
    /// Builds the signer from CLI-style paths; `https://` requires a CA certificate.
    pub fn from_paths(
        base_url: &str,
        mount: Option<&str>,
        key_name: Option<&str>,
        keys: Vec<PiiServerKey>,
        token_path: &Path,
        tls: VtTlsPaths<'_>,
    ) -> Result<Self, VtSignerInitError> {
        let config =
            load_openbao_vt_config(base_url, mount, None, None, None, token_path, tls.ca_cert)?;
        validate_vt_mtls_crl_params(config.endpoint.scheme, tls.mtls_crl)?;
        let transport = match tls.ca_cert {
            Some(ca) => SelectedVtTransport::Tls(TlsVtTransport::new_with_mtls(ca, tls.mtls_crl)?),
            None => SelectedVtTransport::Tcp(TcpVtTransport),
        };
        let name = key_name.unwrap_or(DEFAULT_PII_TRANSIT_KEY);
        Self::with_transport(config, name.to_owned(), keys, transport)
    }
}

impl<T: VtTransitTransport> OpenBaoPiiTombstoneSigner<T> {
    /// Builds the signer over an explicit transport after validating the key ring.
    pub fn with_transport(
        config: OpenBaoVtConfig,
        key_name: String,
        keys: Vec<PiiServerKey>,
        transport: T,
    ) -> Result<Self, VtSignerInitError> {
        if !is_valid_transit_key_name(&key_name) {
            return Err(VtSignerInitError::InvalidMountOrPrefix);
        }
        let (active_key_id, sorted) =
            normalize_pii_server_keys(keys).map_err(|_| VtSignerInitError::InvalidMountOrPrefix)?;
        Ok(Self {
            config,
            key_name,
            active_key_id,
            keys: sorted,
            transport,
        })
    }
}

impl<T: VtTransitTransport + 'static> PiiTombstoneSigner for OpenBaoPiiTombstoneSigner<T> {
    fn active_key_id(&self) -> [u8; UUID_LEN] {
        self.active_key_id
    }

    fn public_keys(&self) -> &[PiiServerKey] {
        &self.keys
    }

    fn sign_tombstone(
        &self,
        preimage: &[u8],
    ) -> Result<([u8; UUID_LEN], [u8; ED25519_SIG_LEN]), ServerError> {
        let path = format!("/v1/{}/sign/{}", self.config.mount, self.key_name);
        let input = encode_base64_standard(preimage);
        let body = format!(r#"{{"input":"{input}","prehashed":false}}"#);
        let reply = self
            .transport
            .post_sign(&self.config.endpoint, &path, &self.config.token, &body)
            .map_err(|_| ServerError::PiiSignerUnavailable)?;
        let raw = parse_vt_transit_signature(&reply, ED25519_SIG_LEN)
            .ok_or(ServerError::PiiSignerUnavailable)?;
        let sig = <[u8; ED25519_SIG_LEN]>::try_from(raw.as_slice())
            .map_err(|_| ServerError::PiiSignerUnavailable)?;
        Ok((self.active_key_id, sig))
    }
}
