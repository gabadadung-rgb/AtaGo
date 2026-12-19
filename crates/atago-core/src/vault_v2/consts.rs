//! Named constants for `vault_v2` (ADR-0176 Rev. 3, D3a + D3b).
//!
//! All wire integers are big-endian. No `usize` appears on the wire.

use crate::constants::{
    ED25519_SEED_LEN, HASH_LEN, UUID_LEN, VAULT_DEK_LEN, VAULT_NONCE_LEN, VAULT_SALT_LEN,
    VAULT_TAG_LEN,
};

/// Wire magic for `VaultKeyringV2` (`vault_keyring_v2.bin`).
pub const KEYRING_MAGIC: [u8; 4] = *b"AGKR";
/// Wire format version for `VaultKeyringV2`.
pub const KEYRING_FORMAT_VERSION: u16 = 0x0002;
/// Fixed header size: magic (4) + version (2) + tenant_id (16) + device_id (16) + gen (8) + count (1).
pub const KEYRING_HEADER_LEN: usize = 4 + 2 + UUID_LEN + UUID_LEN + 8 + 1;
/// Fixed per-slot size before `wrapped_bundle`: actor (16) + role (1) + status (1) + salt (16) + kdf (12) + nonce (24) + len (2).
pub const KEYRING_SLOT_FIXED_LEN: usize =
    UUID_LEN + 1 + 1 + VAULT_SALT_LEN + 12 + VAULT_NONCE_LEN + 2;
/// BLAKE3 keyed-hash trailer size.
pub const MAC_LEN: usize = HASH_LEN;

/// Domain-separation context for `VaultKeyringV2` MAC key derivation.
pub const KEYRING_MAC_CONTEXT: &str = "ATAGO_KEYRING_MAC_V2:";
/// Domain-separation prefix for per-slot AEAD AAD (17 bytes).
pub const KEYSLOT_AAD_PREFIX: &[u8; 17] = b"ATAGO_KEYSLOT_V2:";
/// Fixed slot AAD size: prefix (17) + tenant (16) + device (16) + actor (16) + role (1) + version (2).
pub const KEYSLOT_AAD_LEN: usize = 17 + UUID_LEN + UUID_LEN + UUID_LEN + 1 + 2;

/// Hard keyring limits (ADR-0176 D3a).
pub const MAX_KEY_SLOTS: usize = 64;
pub const MAX_ACTIVE_OWNER_SLOTS: usize = 1;
pub const MAX_ACTIVE_CASHIER_SLOTS: usize = 7;
pub const MAX_KEYRING_FILE_BYTES: usize = 16_384;

/// Role class wire tags.
pub const ROLE_CLASS_CASHIER: u8 = 1;
pub const ROLE_CLASS_OWNER: u8 = 2;

/// Slot status wire tags.
pub const SLOT_STATUS_ACTIVE: u8 = 1;
pub const SLOT_STATUS_REVOKED: u8 = 2;

/// Plaintext and wrapped bundle lengths.
pub const CASHIER_BUNDLE_PLAINTEXT_LEN: usize = VAULT_DEK_LEN + ED25519_SEED_LEN;
pub const OWNER_BUNDLE_PLAINTEXT_LEN: usize = VAULT_DEK_LEN + ED25519_SEED_LEN + VAULT_DEK_LEN;
pub const CASHIER_BUNDLE_WRAPPED_LEN: usize = CASHIER_BUNDLE_PLAINTEXT_LEN + VAULT_TAG_LEN;
pub const OWNER_BUNDLE_WRAPPED_LEN: usize = OWNER_BUNDLE_PLAINTEXT_LEN + VAULT_TAG_LEN;
pub const REVOKED_BUNDLE_WRAPPED_LEN: usize = 0;

/// Wire magic for `pin_state.bin` v2.
pub const PIN_STATE_MAGIC: [u8; 4] = *b"AGPS";
/// Wire magic for legacy `pin_state.bin` v1 (checked before MAC verification).
pub const PIN_STATE_V1_MAGIC: [u8; 8] = *b"ATAGOPIN";
/// Wire format version for `pin_state.bin` v2.
pub const PIN_STATE_VERSION: u16 = 0x0002;
/// Domain-separation context for `pin_state.bin` v2 MAC key derivation.
pub const PIN_STATE_MAC_CONTEXT: &str = "ATAGO_PIN_STATE_V2:";

/// `pin_state.bin` v2 layout lengths.
pub const PIN_STATE_HEADER_LEN: usize = 4 + 2 + UUID_LEN + UUID_LEN;
pub const PIN_TIMER_LEN: usize = 8 + 8 + 8 + 1 + 8;
pub const PIN_GLOBAL_BLOCK_LEN: usize = 2 + PIN_TIMER_LEN + PIN_TIMER_LEN;
pub const PIN_ACTOR_ENTRY_LEN: usize = UUID_LEN + 2 + PIN_TIMER_LEN;
pub const PIN_STATE_MIN_LEN: usize = PIN_STATE_HEADER_LEN + PIN_GLOBAL_BLOCK_LEN + 1 + MAC_LEN;
pub const MAX_PIN_ACTOR_ENTRIES: usize = 8;
pub const MAX_PIN_STATE_BYTES: usize = 4_096;

/// Backoff limits and schedules in milliseconds (no floats).
pub const MAX_BACKOFF_MS: u64 = 14_400_000;
pub const MICROS_PER_MS: i64 = 1_000;
pub const MIN_OWNER_PIN_CHANGE_INTERVAL_MS: u64 = 300_000;

/// Per-actor backoff steps (non-HighValue).
pub const ACTOR_BACKOFF_3_MS: u64 = 30_000;
pub const ACTOR_BACKOFF_4_MS: u64 = 120_000;
pub const ACTOR_BACKOFF_5_MS: u64 = 600_000;
pub const ACTOR_BACKOFF_6_MS: u64 = 3_600_000;
pub const ACTOR_BACKOFF_7_PLUS_MS: u64 = MAX_BACKOFF_MS;

/// Device anti-spray global backoff thresholds and durations.
pub const MAX_DEVICE_CONSECUTIVE_PIN_FAILURES: u16 = 15;
pub const SPRAY_BACKOFF_15_MS: u64 = 300_000;
pub const SPRAY_BACKOFF_16_MS: u64 = 1_800_000;
pub const SPRAY_BACKOFF_17_MS: u64 = 3_600_000;
pub const SPRAY_BACKOFF_18_PLUS_MS: u64 = MAX_BACKOFF_MS;
pub const MISSING_PIN_STATE_DEVICE_FAILURES: u16 = 18;

/// Wipe policy thresholds.
pub const WIPE_THRESHOLD_HIGH_VALUE: u8 = 5;
pub const WIPE_THRESHOLD_STANDARD_RECOVERY: u8 = 10;

/// Server timestamp flag values in `BackoffTimer`.
pub const SERVER_FLAG_ABSENT: u8 = 0;
pub const SERVER_FLAG_PRESENT: u8 = 1;

const _: () = assert!(KEYRING_HEADER_LEN == 47);
const _: () = assert!(KEYRING_SLOT_FIXED_LEN == 72);
const _: () = assert!(KEYSLOT_AAD_LEN == 68);
const _: () = assert!(CASHIER_BUNDLE_PLAINTEXT_LEN == 64);
const _: () = assert!(OWNER_BUNDLE_PLAINTEXT_LEN == 96);
const _: () = assert!(CASHIER_BUNDLE_WRAPPED_LEN == 80);
const _: () = assert!(OWNER_BUNDLE_WRAPPED_LEN == 112);
const _: () = assert!(PIN_STATE_HEADER_LEN == 38);
const _: () = assert!(PIN_TIMER_LEN == 33);
const _: () = assert!(PIN_GLOBAL_BLOCK_LEN == 68);
const _: () = assert!(PIN_ACTOR_ENTRY_LEN == 51);
