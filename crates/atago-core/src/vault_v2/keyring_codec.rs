//! MAC-then-parse binary codec for `VaultKeyringV2` (`vault_keyring_v2.bin`).
//!
//! All integers are big-endian. Uses a bounded cursor without raw indexing.

use crate::argon2id::KdfParams;
use crate::constants::{KDF_SECRET_LEN, UUID_LEN, VAULT_NONCE_LEN, VAULT_SALT_LEN};
use crate::vault_v2::aad::{compute_mac, derive_keyring_mac_key, verify_mac_ct};
use crate::vault_v2::consts::{
    CASHIER_BUNDLE_WRAPPED_LEN, KEYRING_FORMAT_VERSION, KEYRING_HEADER_LEN, KEYRING_MAGIC,
    KEYRING_SLOT_FIXED_LEN, MAC_LEN, MAX_ACTIVE_CASHIER_SLOTS, MAX_ACTIVE_OWNER_SLOTS,
    MAX_KEYRING_FILE_BYTES, MAX_KEY_SLOTS, OWNER_BUNDLE_WRAPPED_LEN, REVOKED_BUNDLE_WRAPPED_LEN,
};
use crate::vault_v2::error::VaultV2Error;
use crate::vault_v2::kek::validate_kdf_allowlist;
use crate::vault_v2::types::{
    ActorId, DeviceId, KeySlot, RoleClass, SlotStatus, TenantId, VaultKeyringV2,
};

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], VaultV2Error> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(VaultV2Error::InvalidKeyring)?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or(VaultV2Error::InvalidKeyring)?;
        self.pos = end;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], VaultV2Error> {
        let slice = self.take(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| VaultV2Error::InvalidKeyring)
    }

    fn take_u8(&mut self) -> Result<u8, VaultV2Error> {
        Ok(self.take_array::<1>()?[0])
    }

    fn take_u16_be(&mut self) -> Result<u16, VaultV2Error> {
        Ok(u16::from_be_bytes(self.take_array::<2>()?))
    }

    fn take_u32_be(&mut self) -> Result<u32, VaultV2Error> {
        Ok(u32::from_be_bytes(self.take_array::<4>()?))
    }

    fn take_u64_be(&mut self) -> Result<u64, VaultV2Error> {
        Ok(u64::from_be_bytes(self.take_array::<8>()?))
    }

    fn is_eof(&self) -> bool {
        self.pos == self.data.len()
    }
}

fn validate_slot(slot: &KeySlot) -> Result<(), VaultV2Error> {
    validate_kdf_allowlist(slot.kdf_params)?;
    let expected_len = match (slot.role, slot.status) {
        (RoleClass::Cashier, SlotStatus::Active) => CASHIER_BUNDLE_WRAPPED_LEN,
        (RoleClass::Owner, SlotStatus::Active) => OWNER_BUNDLE_WRAPPED_LEN,
        (_, SlotStatus::Revoked) => REVOKED_BUNDLE_WRAPPED_LEN,
    };
    if slot.wrapped_bundle.len() != expected_len {
        return Err(VaultV2Error::InvalidKeyring);
    }
    if slot.status == SlotStatus::Revoked
        && (slot.salt != [0u8; VAULT_SALT_LEN] || slot.nonce != [0u8; VAULT_NONCE_LEN])
    {
        return Err(VaultV2Error::InvalidKeyring);
    }
    Ok(())
}

/// Validates keyring structural invariants (counts, uniqueness, bundle lengths, KDF allowlist).
pub fn validate_keyring(keyring: &VaultKeyringV2) -> Result<(), VaultV2Error> {
    if keyring.slots.is_empty() || keyring.slots.len() > MAX_KEY_SLOTS {
        return Err(VaultV2Error::SlotLimitExceeded);
    }
    let mut active_owners = 0usize;
    let mut active_cashiers = 0usize;
    let mut seen: Vec<ActorId> = Vec::with_capacity(keyring.slots.len());
    for slot in &keyring.slots {
        if seen.contains(&slot.actor_id) {
            return Err(VaultV2Error::DuplicateActorId);
        }
        seen.push(slot.actor_id);
        validate_slot(slot)?;
        if slot.status == SlotStatus::Active {
            match slot.role {
                RoleClass::Owner => active_owners = active_owners.saturating_add(1),
                RoleClass::Cashier => active_cashiers = active_cashiers.saturating_add(1),
            }
        }
    }
    if active_owners > MAX_ACTIVE_OWNER_SLOTS {
        return Err(VaultV2Error::ActiveOwnerLimitExceeded);
    }
    if active_cashiers > MAX_ACTIVE_CASHIER_SLOTS {
        return Err(VaultV2Error::SlotLimitExceeded);
    }
    Ok(())
}

fn write_slot(out: &mut Vec<u8>, slot: &KeySlot) -> Result<(), VaultV2Error> {
    let bundle_len =
        u16::try_from(slot.wrapped_bundle.len()).map_err(|_| VaultV2Error::InvalidKeyring)?;
    out.extend_from_slice(&slot.actor_id.0);
    out.push(slot.role.to_wire());
    out.push(slot.status.to_wire());
    out.extend_from_slice(&slot.salt);
    out.extend_from_slice(&slot.kdf_params.m_cost_kib().to_be_bytes());
    out.extend_from_slice(&slot.kdf_params.t_cost().to_be_bytes());
    out.extend_from_slice(&slot.kdf_params.p_cost().to_be_bytes());
    out.extend_from_slice(&slot.nonce);
    out.extend_from_slice(&bundle_len.to_be_bytes());
    out.extend_from_slice(&slot.wrapped_bundle);
    Ok(())
}

/// Encodes and MAC-signs a validated `VaultKeyringV2`.
pub fn encode_keyring(
    keyring: &VaultKeyringV2,
    device_secret: &[u8; KDF_SECRET_LEN],
) -> Result<Vec<u8>, VaultV2Error> {
    validate_keyring(keyring)?;
    let slot_count =
        u8::try_from(keyring.slots.len()).map_err(|_| VaultV2Error::SlotLimitExceeded)?;
    let mut out = Vec::with_capacity(
        KEYRING_HEADER_LEN + keyring.slots.len() * KEYRING_SLOT_FIXED_LEN + MAC_LEN,
    );
    out.extend_from_slice(&KEYRING_MAGIC);
    out.extend_from_slice(&KEYRING_FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&keyring.tenant_id.0);
    out.extend_from_slice(&keyring.device_id.0);
    out.extend_from_slice(&keyring.generation.to_be_bytes());
    out.push(slot_count);
    for slot in &keyring.slots {
        write_slot(&mut out, slot)?;
    }
    let key = derive_keyring_mac_key(device_secret);
    let mac = compute_mac(&key, &out);
    out.extend_from_slice(&mac);
    if out.len() > MAX_KEYRING_FILE_BYTES {
        return Err(VaultV2Error::InvalidKeyring);
    }
    Ok(out)
}

fn read_slot(cursor: &mut Cursor<'_>) -> Result<KeySlot, VaultV2Error> {
    let actor_id = ActorId(cursor.take_array::<UUID_LEN>()?);
    let role = RoleClass::from_wire(cursor.take_u8()?)?;
    let status = SlotStatus::from_wire(cursor.take_u8()?)?;
    let salt = cursor.take_array::<VAULT_SALT_LEN>()?;
    let m_cost = cursor.take_u32_be()?;
    let t_cost = cursor.take_u32_be()?;
    let p_cost = cursor.take_u32_be()?;
    let kdf_params =
        KdfParams::new(m_cost, t_cost, p_cost).map_err(|_| VaultV2Error::InvalidKdfParams)?;
    validate_kdf_allowlist(kdf_params)?;
    let nonce = cursor.take_array::<VAULT_NONCE_LEN>()?;
    let bundle_len = usize::from(cursor.take_u16_be()?);
    let wrapped_bundle = cursor.take(bundle_len)?.to_vec();
    let slot = KeySlot {
        actor_id,
        role,
        status,
        salt,
        kdf_params,
        nonce,
        wrapped_bundle,
    };
    validate_slot(&slot)?;
    Ok(slot)
}

fn verify_and_split_keyring<'a>(
    bytes: &'a [u8],
    device_secret: &[u8; KDF_SECRET_LEN],
) -> Result<&'a [u8], VaultV2Error> {
    if bytes.len() < KEYRING_HEADER_LEN + MAC_LEN || bytes.len() > MAX_KEYRING_FILE_BYTES {
        return Err(VaultV2Error::InvalidKeyring);
    }
    let body_len = bytes.len() - MAC_LEN;
    let Some((body, mac_slice)) = bytes.split_at_checked(body_len) else {
        return Err(VaultV2Error::InvalidKeyring);
    };
    let key = derive_keyring_mac_key(device_secret);
    if !verify_mac_ct(&key, body, mac_slice) {
        return Err(VaultV2Error::InvalidKeyring);
    }
    Ok(body)
}

fn read_header(cursor: &mut Cursor<'_>) -> Result<(TenantId, DeviceId, u64, usize), VaultV2Error> {
    if cursor.take_array::<4>()? != KEYRING_MAGIC || cursor.take_u16_be()? != KEYRING_FORMAT_VERSION
    {
        return Err(VaultV2Error::InvalidKeyring);
    }
    let tenant_id = TenantId(cursor.take_array::<UUID_LEN>()?);
    let device_id = DeviceId(cursor.take_array::<UUID_LEN>()?);
    let generation = cursor.take_u64_be()?;
    let slot_count = usize::from(cursor.take_u8()?);
    if slot_count == 0 || slot_count > MAX_KEY_SLOTS {
        return Err(VaultV2Error::InvalidKeyring);
    }
    Ok((tenant_id, device_id, generation, slot_count))
}

/// MAC-then-parse decoder for `VaultKeyringV2`.
pub fn decode_keyring(
    bytes: &[u8],
    device_secret: &[u8; KDF_SECRET_LEN],
) -> Result<VaultKeyringV2, VaultV2Error> {
    let body = verify_and_split_keyring(bytes, device_secret)?;
    let mut cursor = Cursor::new(body);
    let (tenant_id, device_id, generation, slot_count) = read_header(&mut cursor)?;
    let mut slots = Vec::with_capacity(slot_count);
    for _ in 0..slot_count {
        slots.push(read_slot(&mut cursor)?);
    }
    if !cursor.is_eof() {
        return Err(VaultV2Error::InvalidKeyring);
    }
    let keyring = VaultKeyringV2 {
        tenant_id,
        device_id,
        generation,
        slots,
    };
    validate_keyring(&keyring)?;
    Ok(keyring)
}
