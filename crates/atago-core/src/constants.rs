//! Named constants. No magic numbers in logic (CLAUDE.md section 2).

/// Raw UUID / ULID length in bytes (SAD 4.1).
pub const UUID_LEN: usize = 16;
/// Raw hash length in bytes (SAD 4.1).
pub const HASH_LEN: usize = 32;
/// `occurred_at` length in the preimage: int64 big-endian (SAD 4.1).
pub const OCCURRED_AT_LEN: usize = 8;
/// Ed25519 public key length in bytes.
pub const ED25519_PUBKEY_LEN: usize = 32;
/// Ed25519 signature length in bytes (SAD 4.5).
pub const ED25519_SIG_LEN: usize = 64;
/// ML-DSA-65 signature length in bytes (SAD 4.5).
pub const MLDSA65_SIG_LEN: usize = 3309;
/// ML-DSA-65 public key length in bytes (FIPS 204, ADR-0035): rho (32) || t1 (1920).
pub const MLDSA65_PUBKEY_LEN: usize = 1952;
/// Length of the `rho` seed at the start of an ML-DSA-65 public key (FIPS 204, ADR-0035).
pub const MLDSA65_RHO_LEN: usize = 32;
/// Minimum payload `schema` value (SAD 4.1: integer >= 1).
pub const MIN_SCHEMA_VERSION: u64 = 1;

// --- Core admission size limits (ADR-0118 item 1.1; SAD 4.1, 4.7, 5.3) ---
/// Maximum raw CBOR payload size in bytes per event (64 KiB, inclusive).
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 65_536;
/// Maximum CBOR nesting depth during decoding (inclusive).
pub const MAX_CBOR_NESTING_DEPTH: usize = 16;
/// Maximum key-value pairs in a CBOR map or elements in a CBOR array (inclusive).
pub const MAX_CBOR_COLLECTION_ELEMENTS: usize = 256;
/// Maximum number of journal rows in `body.entries` (inclusive).
pub const MAX_JOURNAL_ENTRIES: usize = 128;
/// Maximum raw CBOR capability certificate size in bytes (4 KiB, inclusive).
pub const MAX_CAPABILITY_CERT_BYTES: usize = 4_096;
/// Maximum number of action entries in a capability certificate (inclusive).
pub const MAX_CAPABILITY_ACTIONS: usize = 64;
/// Maximum UTF-8 byte length of each capability action name (inclusive).
pub const MAX_ACTION_NAME_BYTES: usize = 64;

/// Fixed part of the device preimage: device_id || event_id || device_prev_hash || occurred_at.
pub const DEVICE_PREIMAGE_FIXED_LEN: usize = UUID_LEN + UUID_LEN + HASH_LEN + OCCURRED_AT_LEN;
/// Fixed part of the chain preimage: prev_event_hash || device_prev_hash || event_id || occurred_at.
pub const CHAIN_PREIMAGE_FIXED_LEN: usize = HASH_LEN + HASH_LEN + UUID_LEN + OCCURRED_AT_LEN;

/// Payload keys (SAD 4.1).
pub const KEY_SCHEMA: &str = "schema";
pub const KEY_TYPE: &str = "type";
pub const KEY_BODY: &str = "body";
pub const KEY_ACTOR_ID: &str = "actor_id";

/// Exact set of root payload keys (ADR-0011). Any other root key is MALFORMED.
pub const REQUIRED_ROOT_KEYS: &[&str] = &[KEY_SCHEMA, KEY_TYPE, KEY_BODY];

/// Domain-separation prefix for the device chain head (ADR-0004, frozen contract, 21 bytes).
pub const DEVICE_HEAD_PREFIX: &[u8] = b"ATAGO_DEVICE_HEAD_V1:";
/// Device chain head before the first event (K8, ADR-0004): 32 zero bytes, no hash, no prefix.
pub const GENESIS_DEVICE_HEAD: [u8; HASH_LEN] = [0u8; HASH_LEN];

/// Exact body keys that must not appear directly under `body` (ADR-0011 item 3).
pub const FORBIDDEN_BODY_KEYS: &[&str] = &["event_id", "device_prev_hash"];
/// Body keys starting with this prefix are signature fields and are forbidden (ADR-0011 item 3).
pub const FORBIDDEN_BODY_KEY_PREFIX: &str = "sig_";

/// Maximum accepted distance between `occurred_at` and `clock_now`, in minutes (SAD section 5 row 9).
pub const MAX_CLOCK_DRIFT_MINUTES: u64 = 15;
/// Seconds per minute.
pub const SECS_PER_MINUTE: u64 = 60;
/// Microseconds per second.
pub const MICROS_PER_SEC: u64 = 1_000_000;
/// Maximum clock drift in microseconds, inclusive (SAD section 5 row 9, ADR-0018).
pub const MAX_CLOCK_DRIFT_MICROS: u64 = MAX_CLOCK_DRIFT_MINUTES * SECS_PER_MINUTE * MICROS_PER_SEC;

/// Offline window & rollback bounds (ADR-0111).
pub const HOURS_PER_DAY: u64 = 24;
pub const MINS_PER_HOUR: u64 = 60;
pub const DEFAULT_OFFLINE_NORMAL_AGE_HOURS: u64 = 24;
pub const MAX_OFFLINE_NORMAL_AGE_DAYS: u64 = 7;
pub const DEFAULT_ROLLBACK_TOLERANCE_SECS: i64 = 60;
pub const MIN_OFFLINE_NORMAL_AGE_MICROS: i64 =
    (MAX_CLOCK_DRIFT_MINUTES * SECS_PER_MINUTE * MICROS_PER_SEC) as i64;
pub const DEFAULT_OFFLINE_NORMAL_AGE_MICROS: i64 =
    (DEFAULT_OFFLINE_NORMAL_AGE_HOURS * MINS_PER_HOUR * SECS_PER_MINUTE * MICROS_PER_SEC) as i64;
pub const MAX_OFFLINE_NORMAL_AGE_MICROS: i64 = (MAX_OFFLINE_NORMAL_AGE_DAYS
    * HOURS_PER_DAY
    * MINS_PER_HOUR
    * SECS_PER_MINUTE
    * MICROS_PER_SEC) as i64;
pub const DEFAULT_ROLLBACK_TOLERANCE_MICROS: i64 =
    DEFAULT_ROLLBACK_TOLERANCE_SECS * (MICROS_PER_SEC as i64);
pub const MAX_ROLLBACK_TOLERANCE_MICROS: i64 = MIN_OFFLINE_NORMAL_AGE_MICROS;

/// Domain-separation prefix for sealed owner quarantine release commands (ADR-0111 A4.3).
pub const QUARANTINE_RELEASE_PREFIX: &[u8] = b"ATAGO_QUARANTINE_RELEASE_V1:";
pub const QUARANTINE_RELEASE_SCHEMA_VERSION: u64 = 1;
pub const KEY_RELEASE_ID: &str = "release_id";
pub const KEY_ISSUED_AT: &str = "issued_at";
pub const KEY_EVENT_IDS: &str = "event_ids";
/// Capability action for owner release commands. Fixture until SAD fixes action names (ADR-0022, ADR-0111).
// TODO(spec): finalize capability action name in SAD section 14.
pub const RELEASE_QUARANTINE_ACTION: &str = "release_quarantine";

/// Payload body key holding the journal rows (SAD 5.3, ADR-0019).
pub const KEY_ENTRIES: &str = "entries";
/// Journal row keys (ADR-0019). A row has exactly these four keys.
pub const KEY_ENTRY_ID: &str = "entry_id";
pub const KEY_ACCOUNT_CODE: &str = "account_code";
pub const KEY_DIRECTION: &str = "direction";
pub const KEY_AMOUNT_MINOR: &str = "amount_minor";
/// Number of keys in a journal row (ADR-0019 item 7).
pub const JOURNAL_ROW_KEY_COUNT: usize = 4;
/// Journal row direction values, exact and upper case (SAD 5.3, ADR-0019 item 1).
pub const DIRECTION_DEBIT: &str = "DEBIT";
pub const DIRECTION_CREDIT: &str = "CREDIT";
/// Minimum number of rows when `entries` is present (SAD 5.3).
pub const JOURNAL_MIN_ENTRIES: usize = 2;
/// Maximum length of an account code in bytes (SAD 5.3: [A-Z0-9_]{1,32}).
pub const ACCOUNT_CODE_MAX_LEN: usize = 32;
/// Largest accepted `amount_minor`: money is i64 (SAD 1 item 4, ADR-0019 item 4).
pub const MAX_AMOUNT_MINOR: u64 = i64::MAX.unsigned_abs();

/// Domain-separation prefix of the owner signature on a capability certificate
/// (SAD 4.7, ADR-0006, frozen contract, 18 bytes).
pub const CAP_CERT_SIGNATURE_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";
/// Certificate `schema` value: exactly 1 (ADR-0021 item 4).
pub const CAP_CERT_SCHEMA_VERSION: u64 = 1;
/// A certificate root holds exactly six keys (SAD 4.7, ADR-0021 item 4).
pub const CAP_CERT_ROOT_KEY_COUNT: usize = 6;
/// Certificate keys (SAD 4.7). `schema` and `actor_id` reuse `KEY_SCHEMA` and `KEY_ACTOR_ID`.
pub const KEY_TENANT_ID: &str = "tenant_id";
pub const KEY_ACTIONS: &str = "actions";
pub const KEY_NOT_BEFORE: &str = "not_before";
pub const KEY_NOT_AFTER: &str = "not_after";

/// Capability action that lets an actor approve a step-up event (SAD 5.2). Name is a fixture
/// until SAD fixes action names (SAD 14, ADR-0022).
/// Also refused as an event type name by `TypeRegistry` (ADR-0106).
pub const APPROVE_ACTION: &str = "approve";
/// Capability actions of the PII side channel (H5-gamma). Like `APPROVE_ACTION` they are
/// refused as event type names by `TypeRegistry`: PII never enters the ledger.
pub const PII_UPSERT_ACTION: &str = "pii_upsert";
pub const PII_ERASE_ACTION: &str = "pii_erase";
/// Domain-separation prefix of the approver signature (SAD 4.8, ADR-0007, frozen contract, 17 bytes).
pub const APPROVE_SIGNATURE_PREFIX: &[u8] = b"ATAGO_APPROVE_V1:";

/// Payload body key naming the event that this event reverses (SAD 5.1, ADR-0024). Value is a
/// byte string of `UUID_LEN` bytes: the parent `event_id`. Signed, so frozen.
pub const KEY_REVERSAL_OF: &str = "reversal_of";

/// Maximum idle time before the vault locks, in seconds: 5 minutes (SAD 6, ADR-0054 item 3).
/// A tenant may lower it but never switch it off or exceed it.
pub const IDLE_LOCK_TIMEOUT_SECS: u64 = 300;
/// Consecutive wrong PIN entries that wipe the wrapped DEK (SAD 6, ADR-0054 item 8).
pub const MAX_PIN_ATTEMPTS: u8 = 5;

// --- Argon2id KDF (ADR-0060 K2, ADR-0062) ---
pub const KDF_OUTPUT_LEN: usize = 32;
pub const KDF_SALT_LEN: usize = 16;
pub const KDF_SECRET_LEN: usize = 32;

// K2 hardware tier.
pub const KDF_HARDWARE_M_COST_KIB: u32 = 19 * 1024;
pub const KDF_HARDWARE_T_COST: u32 = 2;
pub const KDF_HARDWARE_P_COST: u32 = 1;

// K2 software tier.
pub const KDF_SOFTWARE_M_COST_KIB: u32 = 64 * 1024;
pub const KDF_SOFTWARE_T_COST: u32 = 3;
pub const KDF_SOFTWARE_P_COST: u32 = 4;

// D1 bounds (ADR-0062). Lower bound = K2 hardware tier. Upper bound = owner decision.
pub const KDF_MIN_M_COST_KIB: u32 = 19 * 1024;
pub const KDF_MAX_M_COST_KIB: u32 = 256 * 1024;
pub const KDF_MIN_T_COST: u32 = 2;
pub const KDF_MAX_T_COST: u32 = 10;
pub const KDF_MIN_P_COST: u32 = 1;
pub const KDF_MAX_P_COST: u32 = 8;

/// Wrapped-DEK blob (ADR-0063, ADR-0060 K3-A).
pub const VAULT_BLOB_LEN: usize = 102;
pub const VAULT_BLOB_VERSION: u8 = 1;
/// 1 = Argon2id v0x13 + XChaCha20-Poly1305.
pub const VAULT_ALG_ARGON2ID_XCHACHA20: u8 = 1;
/// AAD domain prefix (15 bytes), frozen contract.
pub const VAULT_AAD_PREFIX: &[u8] = b"ATAGO_VAULT_V1:";
pub const VAULT_HEADER_LEN: usize = 30;
pub const VAULT_SALT_LEN: usize = 16;
pub const VAULT_NONCE_LEN: usize = 24;
pub const VAULT_DEK_LEN: usize = 32;
pub const VAULT_TAG_LEN: usize = 16;
pub const VAULT_ID_LEN: usize = 16;
pub const VAULT_OFF_VERSION: usize = 0;
pub const VAULT_OFF_ALG: usize = 1;
pub const VAULT_OFF_M: usize = 2;
pub const VAULT_OFF_T: usize = 6;
pub const VAULT_OFF_P: usize = 10;
pub const VAULT_SALT_OFF: usize = 14;
pub const VAULT_NONCE_OFF: usize = 30;
pub const VAULT_CT_OFF: usize = 54;
pub const VAULT_TAG_OFF: usize = 86;

/// Domain-separation prefix of the process seal (SAD 4.4, ADR-0005, ADR-0073, ADR-0075, frozen
/// contract, 20 bytes). `atago.apply_admitted()` builds the same bytes in SQL.
pub const ADMIT_SEAL_PREFIX: &[u8] = b"ATAGO_ADMIT_SEAL_V1:";
/// Byte that ends the `decision` label inside the process seal preimage (SAD 4.4).
pub const ADMIT_SEAL_LABEL_END: u8 = b':';
/// Process seal preimage without the `decision` label: prefix || label end || tenant_id ||
/// device_id || event_id || prev_event_hash || event_hash (SAD 4.4).
pub const SEAL_PREIMAGE_FIXED_LEN: usize = ADMIT_SEAL_PREFIX.len()
    + std::mem::size_of::<u8>()
    + UUID_LEN
    + UUID_LEN
    + UUID_LEN
    + HASH_LEN
    + HASH_LEN;

/// Ed25519 private seed length in bytes (RFC 8032).
pub const ED25519_SEED_LEN: usize = 32;
/// Deterministic CBOR envelope keys (SAD 4.5).
pub const KEY_EVENT_ID: &str = "event_id";
pub const KEY_DEVICE_ID: &str = "device_id";
pub const KEY_DEVICE_PREV_HASH: &str = "device_prev_hash";
pub const KEY_OCCURRED_AT: &str = "occurred_at";
pub const KEY_PAYLOAD: &str = "payload";
pub const KEY_SIG_ED25519: &str = "sig_ed25519";
pub const KEY_SIG_MLDSA65: &str = "sig_mldsa65";
pub const KEY_SIG_ACTOR_ED25519: &str = "sig_actor_ed25519";
pub const KEY_SIG_APPROVER_ED25519: &str = "sig_approver_ed25519";
pub const KEY_APPROVER_ACTOR_ID: &str = "approver_actor_id";

/// ML-DSA-65 private seed length in bytes (FIPS 204).
pub const MLDSA65_SEED_LEN: usize = 32;
/// ML-DSA-65 hedged signing randomness length in bytes (FIPS 204).
pub const MLDSA65_RND_LEN: usize = 32;
/// FIPS 204 domain separator for pure ML-DSA with empty context: mode 0x00 || ctx_len 0x00.
pub const MLDSA65_EMPTY_CTX_PREFIX: [u8; 2] = [0x00, 0x00];

/// DEK-wrapped ML-DSA-65 seed blob (ADR-0093): 1 version + 24 nonce + 32 ct + 16 tag = 73 bytes.
pub const MLDSA_BLOB_LEN: usize = 73;
pub const MLDSA_BLOB_VERSION: u8 = 1;
pub const MLDSA_WRAP_KEY_CONTEXT: &str = "ATAGO_MLDSA65_WRAP_V1";
pub const MLDSA_BLOB_AAD_PREFIX: &[u8] = b"ATAGO_MLDSA65_BLOB_V1:";
pub const MLDSA_BLOB_OFF_VERSION: usize = 0;
pub const MLDSA_BLOB_NONCE_OFF: usize = 1;
pub const MLDSA_BLOB_NONCE_LEN: usize = VAULT_NONCE_LEN;
pub const MLDSA_BLOB_CT_OFF: usize = MLDSA_BLOB_NONCE_OFF + MLDSA_BLOB_NONCE_LEN;
pub const MLDSA_BLOB_TAG_OFF: usize = MLDSA_BLOB_CT_OFF + MLDSA65_SEED_LEN;
pub const MLDSA_BLOB_TAG_LEN: usize = VAULT_TAG_LEN;

// --- Vault protection policy (ADR-0104, SAD 6, ADR-0060) ---
pub const MIN_VAULT_PIN_LEN: usize = 6;
pub const MIN_SOFTWARE_VAULT_RAM_MIB: u64 = 1_536;
pub const MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB: u64 = 256;
pub const CASUAL_PROTECTION_LABEL_ID: &str = "perlindungan kasual";

/// Absolute quarantine and pending causal TTL horizon (ADR-0134: 90 days in microseconds).
pub const QUARANTINE_TTL_DAYS: u64 = 90;
pub const QUARANTINE_TTL_MICROS: i64 =
    (QUARANTINE_TTL_DAYS * HOURS_PER_DAY * MINS_PER_HOUR * SECS_PER_MINUTE * MICROS_PER_SEC) as i64;
/// Domain-separation prefix for sealed epoch checkpoint snapshot digests (ADR-0134).
pub const EPOCH_CHECKPOINT_HASH_PREFIX: &[u8] = b"ATAGO_EPOCH_CHECKPOINT_V1:";

/// Domain-separation prefix for sealed owner quarantine dismissal commands (ADR-0041, ADR-0135).
pub const QUARANTINE_DISMISS_PREFIX: &[u8] = b"ATAGO_QUARANTINE_DISMISS_V1:";
pub const QUARANTINE_DISMISS_SCHEMA_VERSION: u64 = 1;
pub const KEY_DISMISS_ID: &str = "dismiss_id";
pub const KEY_REASON: &str = "reason";
/// Capability action for owner quarantine dismissal commands (`DUPLICATE_REVERSAL`).
pub const DISMISS_QUARANTINE_ACTION: &str = "dismiss_quarantine";
/// Domain-separation prefix for V2 epoch checkpoint snapshot digests (ADR-0135).
pub const EPOCH_CHECKPOINT_V2_HASH_PREFIX: &[u8] = b"ATAGO_EPOCH_CHECKPOINT_V2:";
/// Domain-separation prefix for Fase 12B-1A V3 epoch checkpoint snapshots.
pub const EPOCH_CHECKPOINT_V3_HASH_PREFIX: &[u8] = b"ATAGO_EPOCH_CHECKPOINT_V3:";
/// Domain tag for the Fase 12B-1B V4 epoch checkpoint digest (SPEC-12B1B-008).
pub const EPOCH_CHECKPOINT_V4_HASH_PREFIX: &[u8] = b"ATAGO_EPOCH_CHECKPOINT_V4:";
/// Domain separation prefix of the V5 epoch checkpoint snapshot digest (Fase 12B-2).
pub const EPOCH_CHECKPOINT_V5_HASH_PREFIX: &[u8] = b"ATAGO_EPOCH_CHECKPOINT_V5:";
/// Domain separation prefix of the V6 epoch checkpoint snapshot digest (Fase 12B-3, ADR-0168).
pub const EPOCH_CHECKPOINT_V6_HASH_PREFIX: &[u8] = b"ATAGO_EPOCH_CHECKPOINT_V6:";
/// Domain separation prefix for V6 append-only table streaming digests (ADR-0168 D2).
pub const EPOCH_CHECKPOINT_V6_APPEND_DIGEST_PREFIX: &[u8] = b"ATAGO_V6_APPEND_TABLE_V1:";
/// Domain separation prefix for Merkle Mountain Range leaf hashes (ADR-0168 D4).
pub const MMR_LEAF_HASH_PREFIX: &[u8] = b"ATAGO_MMR_LEAF_V1:";
/// Domain separation prefix for Merkle Mountain Range internal node hashes (ADR-0168 D4).
pub const MMR_NODE_HASH_PREFIX: &[u8] = b"ATAGO_MMR_NODE_V1:";
/// Domain separation prefix for Merkle Mountain Range root hashes (ADR-0168 D4).
pub const MMR_ROOT_HASH_PREFIX: &[u8] = b"ATAGO_MMR_ROOT_V1:";
/// Maximum number of MMR peaks for a `u64` leaf count (`popcount(u64) <= 64`).
pub const MAX_MMR_PEAKS: usize = 64;
/// Reserved all-zero location UUID for legacy POS-M1 schema-1 sales/reversals and generic
/// journal events that carry no explicit `location_id` (ADR-0168 D7-B1).
pub const LEGACY_UNSCOPED_LOCATION_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

// --- Fase 12B-1A: inventory master data (RFC 12B-0 v5, chapters 8 to 10) ---
/// Body key that holds the namespaced extensions (`body.ext.<namespace>`).
pub const KEY_EXT: &str = "ext";
/// Extension namespace of inventory, catalog, price and promo events.
pub const EXT_NS_INVENTORY: &str = "inventory";
/// Extension namespace of the second-approver evidence on step-up events.
pub const EXT_NS_STEP_UP: &str = "step_up";
pub const EXT_NS_CONTAINER: &str = "container";
/// Payload `schema` of every Fase 12B event type.
pub const INVENTORY_SCHEMA_VERSION: u64 = 1;
/// Fixed-point scale of quantities: 1 whole unit = 10_000.
pub const INVENTORY_QTY_SCALE: u64 = 10_000;
/// Upper bound of a rate in basis points: 10_000 bps = 100%.
pub const MAX_RATE_BPS: u64 = 10_000;
/// Keys of `body.ext.step_up` (RFC 12B-0 v5 chapter 10.2).
pub const KEY_REASON_CODE: &str = "reason_code";
pub const KEY_THRESHOLD_VALUE: &str = "threshold_value";
pub const KEY_OBSERVED_VALUE: &str = "observed_value";

// --- Fase 12B-2: shift, treasury, equity, & daily close (RFC 12B-0 v5, §10.5) ---
pub const EXT_NS_SHIFT_CASH: &str = "shift_cash";

// --- Fase 12B-3: sale schema 2 (RFC 12B-0 v5, section 10.1) ---
pub const EXT_NS_SEMBAKO_PACK: &str = "sembako_pack";
pub const SALE_V2_SCHEMA_VERSION: u64 = 2;

// --- Fase 12B-3: sales_return (RFC 12B-0 v5, section 10.4) ---
pub const EXT_NS_RETURNS: &str = "returns";

// --- Fase 12B-3: customer credit, deposits, AR/AP (RFC 12B-0 v5, section 10.6) ---
pub const EXT_NS_AR_CREDIT: &str = "ar_credit";
