//! Named constants. No magic numbers in logic (CLAUDE.md section 2, ADR-0066).

use atago_core::constants::VAULT_BLOB_LEN;

/// Bytes per slot: 4096 (F1).
pub const SLOT_STRIDE: usize = 4096;
/// Number of slots in `pin_state.bin`: 2 (A and B, F1).
pub const SLOT_COUNT: usize = 2;
/// Total file length once the file exists: 8192 (F1.5).
pub const PIN_STATE_FILE_LEN: usize = SLOT_STRIDE * SLOT_COUNT;

/// Slot magic, 8 bytes. Frozen once a file has been written (F1.3).
pub const SLOT_MAGIC: [u8; 8] = *b"ATAGOPIN";
/// Slot format version (F1).
pub const SLOT_VERSION: u8 = 1;
/// Sequence number of the first persist. Later persists add 1 (F1.4).
pub const INITIAL_SEQ: u64 = 1;

/// Header length: magic (8) + version (1) + seq (8) + failures (1) = 18 (F1.1).
pub const SLOT_HEADER_LEN: usize = 18;
/// BLAKE3 tag length: 32 (F1).
pub const SLOT_HASH_LEN: usize = 32;
/// Used bytes in a slot: header + hash = 50 (F1.2).
pub const SLOT_TOTAL_LEN: usize = SLOT_HEADER_LEN + SLOT_HASH_LEN;

/// Domain separation for the slot hash (19 bytes, F1.1).
pub const HASH_DOMAIN: &[u8; 19] = b"ATAGO_PIN_STATE_V1:";

/// File name of the PIN counter (F1).
pub const PIN_STATE_FILE_NAME: &str = "pin_state.bin";
/// File name of the wrapped DEK blob (F3).
pub const DEK_BLOB_FILE_NAME: &str = "vault_dek.blob";

/// Unix file mode 0600 when the store creates a file (F1, "No Magic Numbers").
pub const FILE_MODE_UNIX: u32 = 0o600;

/// Re-export for callers that want the wipe length without importing `atago_core`.
pub const WIPE_LEN: usize = VAULT_BLOB_LEN;

/// File name of the pre-login device protection metadata (ADR-0104).
pub const VAULT_META_FILE_NAME: &str = "vault_meta.bin";
/// Magic bytes for `vault_meta.bin` (8 bytes).
pub const VAULT_META_MAGIC: [u8; 8] = *b"ATAGOMTA";
/// Format version for `vault_meta.bin`.
pub const VAULT_META_VERSION: u8 = 1;
/// Domain separation prefix for the BLAKE3 tag in `vault_meta.bin` (19 bytes).
pub const VAULT_META_HASH_DOMAIN: &[u8; 19] = b"ATAGO_VAULT_META_1:";
/// Header length: magic (8) + version (1) + platform (1) + level (1) + passcode (1) = 12.
pub const VAULT_META_HEADER_LEN: usize = 12;
/// Total length of `vault_meta.bin` v1: header (12) + BLAKE3 tag (32) = 44.
pub const VAULT_META_LEN: usize = VAULT_META_HEADER_LEN + SLOT_HASH_LEN;
/// Format version 2 for `vault_meta.bin` with tenant tier & fallback reason (ADR-0116).
pub const VAULT_META_VERSION_V2: u8 = 2;
/// Header length v2: v1 header (12) + tier_policy (1) + windows_fallback_reason (1) = 14.
pub const VAULT_META_HEADER_V2_LEN: usize = 14;
/// Total length of `vault_meta.bin` v2: header (14) + BLAKE3 tag (32) = 46.
pub const VAULT_META_V2_LEN: usize = VAULT_META_HEADER_V2_LEN + SLOT_HASH_LEN;
