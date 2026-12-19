//! Zeroizing plaintext bundle types for `Cashier` (64 B) and `Owner` (96 B).

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{ED25519_SEED_LEN, VAULT_DEK_LEN};
use crate::vault_v2::consts::{CASHIER_BUNDLE_PLAINTEXT_LEN, OWNER_BUNDLE_PLAINTEXT_LEN};
use crate::vault_v2::error::VaultV2Error;

/// `Cashier` plaintext bundle: `DEK_main(32) || actor_ed25519_seed(32)`.
/// Structurally incapable of holding `DEK_owner`.
pub struct CashierBundle([u8; CASHIER_BUNDLE_PLAINTEXT_LEN]);

impl Zeroize for CashierBundle {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for CashierBundle {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CashierBundle {}

impl CashierBundle {
    pub fn new(dek_main: [u8; VAULT_DEK_LEN], actor_ed25519_seed: [u8; ED25519_SEED_LEN]) -> Self {
        let mut bytes = [0u8; CASHIER_BUNDLE_PLAINTEXT_LEN];
        let (dek_part, seed_part) = bytes.split_at_mut(VAULT_DEK_LEN);
        dek_part.copy_from_slice(&dek_main);
        seed_part.copy_from_slice(&actor_ed25519_seed);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; CASHIER_BUNDLE_PLAINTEXT_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; CASHIER_BUNDLE_PLAINTEXT_LEN] {
        &self.0
    }
}

impl fmt::Debug for CashierBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CashierBundle(<redacted>)")
    }
}

/// `Owner` plaintext bundle: `DEK_main(32) || actor_ed25519_seed(32) || DEK_owner(32)`.
pub struct OwnerBundle([u8; OWNER_BUNDLE_PLAINTEXT_LEN]);

impl Zeroize for OwnerBundle {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for OwnerBundle {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OwnerBundle {}

impl OwnerBundle {
    pub fn new(
        dek_main: [u8; VAULT_DEK_LEN],
        actor_ed25519_seed: [u8; ED25519_SEED_LEN],
        dek_owner: [u8; VAULT_DEK_LEN],
    ) -> Result<Self, VaultV2Error> {
        if is_all_zero(&dek_owner) || dek_owner == dek_main {
            return Err(VaultV2Error::InvalidBundle);
        }
        let mut bytes = [0u8; OWNER_BUNDLE_PLAINTEXT_LEN];
        let (dek_main_part, rest) = bytes.split_at_mut(VAULT_DEK_LEN);
        let (seed_part, dek_owner_part) = rest.split_at_mut(ED25519_SEED_LEN);
        dek_main_part.copy_from_slice(&dek_main);
        seed_part.copy_from_slice(&actor_ed25519_seed);
        dek_owner_part.copy_from_slice(&dek_owner);
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; OWNER_BUNDLE_PLAINTEXT_LEN]) -> Result<Self, VaultV2Error> {
        let Some((dek_main, rest)) = bytes.split_first_chunk::<VAULT_DEK_LEN>() else {
            return Err(VaultV2Error::InvalidBundle);
        };
        let Some((_seed, dek_owner_slice)) = rest.split_first_chunk::<ED25519_SEED_LEN>() else {
            return Err(VaultV2Error::InvalidBundle);
        };
        if dek_owner_slice.len() != VAULT_DEK_LEN {
            return Err(VaultV2Error::InvalidBundle);
        }
        if is_all_zero(dek_owner_slice) || dek_owner_slice == dek_main.as_slice() {
            return Err(VaultV2Error::InvalidBundle);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; OWNER_BUNDLE_PLAINTEXT_LEN] {
        &self.0
    }
}

impl fmt::Debug for OwnerBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OwnerBundle(<redacted>)")
    }
}

fn is_all_zero(slice: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in slice {
        acc |= b;
    }
    acc == 0
}
