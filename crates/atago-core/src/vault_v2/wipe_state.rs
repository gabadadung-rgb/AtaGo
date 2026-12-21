//! Pure `vault_wipe_state.bin` (`AGWS`, 71 B) binary codec and MAC verifier
//! (`docs/rfc/vault-recovery-v1.md` §5, D4).
//!
//! Uses `device_bound_secret`-derived BLAKE3 keyed MAC via `vault_v2::aad::{compute_mac, verify_mac_ct}`.

use std::fmt;

use zeroize::Zeroizing;

use crate::constants::{HASH_LEN, KDF_SECRET_LEN, UUID_LEN};
use crate::vault_v2::aad::{compute_mac, verify_mac_ct};
use crate::vault_v2::types::{DeviceId, TenantId};

pub const VAULT_WIPE_STATE_FILE_NAME: &str = "vault_wipe_state.bin";
pub const WIPE_STATE_MAGIC: [u8; 4] = *b"AGWS";
pub const WIPE_STATE_VERSION: u16 = 0x0001;
pub const WIPE_STATE_FILE_LEN: usize = 71;
pub const WIPE_STATE_MAC_CONTEXT: &str = "ATAGO_WIPE_STATE_MAC_V1:";

const WIPE_STATE_BODY_LEN: usize = 4 + 2 + UUID_LEN + UUID_LEN + 1;

const _: () = assert!(WIPE_STATE_BODY_LEN == 39);
const _: () = assert!(WIPE_STATE_BODY_LEN + HASH_LEN == WIPE_STATE_FILE_LEN);

/// Durable wipe state stored in `vault_wipe_state.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WipeState {
    None = 0,
    RecoveryDrainOnly = 1,
    ReEnrollRequired = 2,
}

impl WipeState {
    pub fn to_wire(self) -> u8 {
        self as u8
    }

    pub fn from_wire(tag: u8) -> Result<Self, WipeStateError> {
        match tag {
            0 => Ok(Self::None),
            1 => Ok(Self::RecoveryDrainOnly),
            2 => Ok(Self::ReEnrollRequired),
            _ => Err(WipeStateError::InvalidStateTag),
        }
    }
}

/// Decoded contents of `vault_wipe_state.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WipeStateRecord {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub state: WipeState,
}

/// Errors returned by `vault_wipe_state.bin` decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipeStateError {
    InvalidLength,
    InvalidMagic,
    UnsupportedVersion,
    InvalidStateTag,
    InvalidMac,
    IdentityMismatch,
}

impl fmt::Display for WipeStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidLength => "Panjang berkas status penghapusan tidak sesuai.",
            Self::InvalidMagic => "Tanda format berkas status penghapusan tidak dikenali.",
            Self::UnsupportedVersion => "Versi berkas status penghapusan belum didukung.",
            Self::InvalidStateTag => "Nilai status penghapusan tidak valid.",
            Self::InvalidMac => "Autentikasi berkas status penghapusan gagal.",
            Self::IdentityMismatch => "Identitas perangkat pada status penghapusan tidak cocok.",
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for WipeStateError {}

/// Derives `wipe_mac_key = blake3::derive_key("ATAGO_WIPE_STATE_MAC_V1:", device_bound_secret)`.
pub fn derive_wipe_mac_key(
    device_bound_secret: &[u8; KDF_SECRET_LEN],
) -> Zeroizing<[u8; HASH_LEN]> {
    Zeroizing::new(blake3::derive_key(
        WIPE_STATE_MAC_CONTEXT,
        device_bound_secret,
    ))
}

/// Encodes and authenticates a 71-byte `vault_wipe_state.bin` record.
pub fn encode_wipe_state(
    record: &WipeStateRecord,
    device_bound_secret: &[u8; KDF_SECRET_LEN],
) -> [u8; WIPE_STATE_FILE_LEN] {
    let mut out = [0u8; WIPE_STATE_FILE_LEN];
    let (body, mac_part) = out.split_at_mut(WIPE_STATE_BODY_LEN);
    let (magic_p, rest) = body.split_at_mut(4);
    let (ver_p, rest) = rest.split_at_mut(2);
    let (tenant_p, rest) = rest.split_at_mut(UUID_LEN);
    let (device_p, state_p) = rest.split_at_mut(UUID_LEN);

    magic_p.copy_from_slice(&WIPE_STATE_MAGIC);
    ver_p.copy_from_slice(&WIPE_STATE_VERSION.to_be_bytes());
    tenant_p.copy_from_slice(&record.tenant_id.0);
    device_p.copy_from_slice(&record.device_id.0);
    state_p.copy_from_slice(&[record.state.to_wire()]);

    let key = derive_wipe_mac_key(device_bound_secret);
    let mac = compute_mac(&key, body);
    mac_part.copy_from_slice(&mac);
    out
}

/// Decodes and verifies length, magic, version, state tag, constant-time MAC, and identity binding.
pub fn decode_wipe_state(
    bytes: &[u8],
    device_bound_secret: &[u8; KDF_SECRET_LEN],
    expected_tenant_id: TenantId,
    expected_device_id: DeviceId,
) -> Result<WipeStateRecord, WipeStateError> {
    if bytes.len() != WIPE_STATE_FILE_LEN {
        return Err(WipeStateError::InvalidLength);
    }
    let (body, mac_slice) = bytes
        .split_first_chunk::<WIPE_STATE_BODY_LEN>()
        .ok_or(WipeStateError::InvalidLength)?;
    let record = parse_wipe_state_body(body)?;
    let key = derive_wipe_mac_key(device_bound_secret);
    if !verify_mac_ct(&key, body, mac_slice) {
        return Err(WipeStateError::InvalidMac);
    }
    if record.tenant_id != expected_tenant_id || record.device_id != expected_device_id {
        return Err(WipeStateError::IdentityMismatch);
    }
    Ok(record)
}

fn parse_wipe_state_body(
    body: &[u8; WIPE_STATE_BODY_LEN],
) -> Result<WipeStateRecord, WipeStateError> {
    let (magic, rest) = body
        .split_first_chunk::<4>()
        .ok_or(WipeStateError::InvalidLength)?;
    if magic != &WIPE_STATE_MAGIC {
        return Err(WipeStateError::InvalidMagic);
    }
    let (ver_bytes, rest) = rest
        .split_first_chunk::<2>()
        .ok_or(WipeStateError::InvalidLength)?;
    if u16::from_be_bytes(*ver_bytes) != WIPE_STATE_VERSION {
        return Err(WipeStateError::UnsupportedVersion);
    }
    let (tenant, rest) = rest
        .split_first_chunk::<UUID_LEN>()
        .ok_or(WipeStateError::InvalidLength)?;
    let (device, state_slice) = rest
        .split_first_chunk::<UUID_LEN>()
        .ok_or(WipeStateError::InvalidLength)?;
    let state_byte = *state_slice.first().ok_or(WipeStateError::InvalidLength)?;
    let state = WipeState::from_wire(state_byte)?;
    Ok(WipeStateRecord {
        tenant_id: TenantId(*tenant),
        device_id: DeviceId(*device),
        state,
    })
}
