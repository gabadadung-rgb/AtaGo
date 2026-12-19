//! Domain-separated AAD builder and constant-time BLAKE3 MAC helpers.

use crate::constants::{HASH_LEN, KDF_SECRET_LEN};
use crate::vault_v2::consts::{
    KEYRING_FORMAT_VERSION, KEYRING_MAC_CONTEXT, KEYSLOT_AAD_LEN, KEYSLOT_AAD_PREFIX,
    PIN_STATE_MAC_CONTEXT,
};
use crate::vault_v2::types::{ActorId, DeviceId, RoleClass, TenantId};

/// Builds the 68-byte per-slot AEAD AAD:
/// `b"ATAGO_KEYSLOT_V2:" || tenant_id(16) || device_id(16) || actor_id(16) || role_class(1) || version(2 BE)`.
pub fn build_slot_aad(
    tenant_id: TenantId,
    device_id: DeviceId,
    actor_id: ActorId,
    role: RoleClass,
) -> [u8; KEYSLOT_AAD_LEN] {
    let mut buf = Vec::with_capacity(KEYSLOT_AAD_LEN);
    buf.extend_from_slice(KEYSLOT_AAD_PREFIX);
    buf.extend_from_slice(&tenant_id.0);
    buf.extend_from_slice(&device_id.0);
    buf.extend_from_slice(&actor_id.0);
    buf.push(role.to_wire());
    buf.extend_from_slice(&KEYRING_FORMAT_VERSION.to_be_bytes());
    let mut out = [0u8; KEYSLOT_AAD_LEN];
    out.copy_from_slice(&buf);
    out
}

/// Derives the 32-byte keyed-MAC key for `VaultKeyringV2`.
pub fn derive_keyring_mac_key(device_secret: &[u8; KDF_SECRET_LEN]) -> [u8; HASH_LEN] {
    blake3::derive_key(KEYRING_MAC_CONTEXT, device_secret)
}

/// Derives the 32-byte keyed-MAC key for `pin_state.bin` v2.
pub fn derive_pin_state_mac_key(device_secret: &[u8; KDF_SECRET_LEN]) -> [u8; HASH_LEN] {
    blake3::derive_key(PIN_STATE_MAC_CONTEXT, device_secret)
}

/// Computes BLAKE3 keyed MAC over `data`.
pub fn compute_mac(key: &[u8; HASH_LEN], data: &[u8]) -> [u8; HASH_LEN] {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// Verifies BLAKE3 keyed MAC in constant time via `blake3::Hash` equality.
pub fn verify_mac_ct(key: &[u8; HASH_LEN], data: &[u8], expected: &[u8]) -> bool {
    let Ok(expected_arr) = <[u8; HASH_LEN]>::try_from(expected) else {
        return false;
    };
    let expected_hash = blake3::Hash::from_bytes(expected_arr);
    let actual_hash = blake3::keyed_hash(key, data);
    actual_hash == expected_hash
}
