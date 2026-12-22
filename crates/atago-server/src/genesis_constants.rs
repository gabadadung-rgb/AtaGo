//! Named protocol constants and domain separation prefixes for tenant genesis and
//! zero-hex device enrollment (`ADR-0182`, `RFC tenant-genesis-and-enrollment-v1 §2-§3`).

/// Minimum configurable PoW difficulty target (leading zero bits).
pub const POW_TARGET_BITS_MIN: u8 = 12;
/// Maximum configurable PoW difficulty target (leading zero bits).
pub const POW_TARGET_BITS_MAX: u8 = 26;
/// Default PoW difficulty target calibrated for ~200-400 ms on real client targets.
pub const POW_TARGET_BITS_DEFAULT: u8 = 18;
/// Stateless PoW challenge validity window in seconds (5 minutes).
pub const POW_CHALLENGE_TTL_SECS: i64 = 300;
/// Idempotency record retention window in seconds (24 hours).
pub const GENESIS_IDEMPOTENCY_TTL_SECS: i64 = 86_400;
/// Maximum genesis commits allowed per normalized IP bucket per hour.
pub const GENESIS_RATE_LIMIT_PER_HOUR_PER_IP: i32 = 5;
/// Maximum code verification attempts allowed per normalized IP bucket per minute.
pub const CODE_VERIFY_RATE_LIMIT_PER_MIN_PER_IP: i32 = 15;
/// Maximum active (`PENDING`) join codes allowed per tenant at once.
pub const MAX_ACTIVE_JOIN_CODES_PER_TENANT: i32 = 10;
/// Maximum active devices allowed under the `STANDARD` plan tier.
pub const STANDARD_QUOTA_MAX_DEVICES: i32 = 5;
/// Maximum active actors allowed under the `STANDARD` plan tier.
pub const STANDARD_QUOTA_MAX_ACTORS: i32 = 10;

/// Maximum Unicode scalar characters for `store_name`.
pub const STORE_NAME_MAX_CHARS: usize = 80;
/// Maximum UTF-8 bytes for `store_name`.
pub const STORE_NAME_MAX_BYTES: usize = 320;
/// Maximum Unicode scalar characters for `display_name`.
pub const DISPLAY_NAME_MAX_CHARS: usize = 32;
/// Maximum UTF-8 bytes for `display_name`.
pub const DISPLAY_NAME_MAX_BYTES: usize = 128;
/// Maximum Unicode scalar characters for optional billing `email`.
pub const BILLING_EMAIL_MAX_CHARS: usize = 254;
/// Maximum UTF-8 bytes for optional billing `email`.
pub const BILLING_EMAIL_MAX_BYTES: usize = 254;
/// Minimum digit count after `+` in E.164 WhatsApp number.
pub const WHATSAPP_E164_MIN_DIGITS: usize = 8;
/// Maximum digit count after `+` in E.164 WhatsApp number.
pub const WHATSAPP_E164_MAX_DIGITS: usize = 15;

/// Unambiguous 30-symbol alphabet excluding `0/O/1/I/L/U`.
pub const UNAMBIGUOUS_CODE_ALPHABET: &[u8; 30] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Largest multiple of 30 fitting in `u8` (`8 * 30 = 240`) for unbiased rejection sampling.
pub const UNAMBIGUOUS_REJECTION_BOUND: u8 = 240;
/// Prefix lookup segment length (`30^4 = 810_000` buckets).
pub const CODE_LOOKUP_LEN: usize = 4;
/// Secret segment length (`30^8 = 656.1B` secrets).
pub const CODE_SECRET_LEN: usize = 8;
/// Total unhyphenated human code length (`lookup_4 + secret_8`).
pub const CODE_TOTAL_LEN: usize = CODE_LOOKUP_LEN + CODE_SECRET_LEN;
/// Maximum CSPRNG regeneration retries on `23505` collision of `lookup_code`.
pub const JOIN_CODE_GENERATION_MAX_RETRIES: usize = 5;

/// Pending genesis claim code TTL in seconds (24 hours).
pub const CLAIM_CODE_TTL_SECS: i64 = 86_400;
/// Maximum failed attempts before a claim code is invalidated (`EXPIRED`).
pub const CLAIM_CODE_MAX_ATTEMPTS: i16 = 5;
/// Device enrollment join code TTL in seconds (15 minutes).
pub const JOIN_CODE_TTL_SECS: i64 = 900;
/// Maximum failed attempts before a join code is invalidated (`EXPIRED`).
pub const JOIN_CODE_MAX_ATTEMPTS: i16 = 5;
/// Enrollment request and routing entry TTL in seconds (7 days).
pub const ENROLLMENT_REQUEST_TTL_SECS: i64 = 604_800;
/// Clock skew tolerance in seconds for signed `claim-status` and `renew-request` calls (`±5m`).
pub const ENROLLMENT_STATUS_CLOCK_SKEW_SECS: i64 = 300;

/// Default capability certificate validity window in days.
pub const CERT_DEFAULT_VALIDITY_DAYS: i64 = 30;
/// Maximum capability certificate validity window in days.
pub const CERT_MAX_VALIDITY_DAYS: i64 = 90;
/// Auto-renew lead threshold in days before certificate expiry.
pub const CERT_AUTO_RENEW_THRESHOLD_DAYS: i64 = 7;
/// Microseconds per second.
pub const MICROS_PER_SEC: i64 = 1_000_000;
/// Seconds per day.
pub const SECS_PER_DAY: i64 = 86_400;
/// Hourly MAC key rotation interval in seconds.
pub const POW_MAC_KEY_ROTATION_SECS: i64 = 3_600;

/// Route-level maximum request body size in bytes for `/v1/genesis/*` and `/v1/enrollment/*`.
pub const GENESIS_MAX_BODY_BYTES: usize = 16_384;
/// Maximum expired rows purged per table during bounded opportunistic cleanup.
pub const CLEANUP_BATCH_LIMIT: i32 = 256;

/// Canonical initial industry preset identifier mirrored from `atago-client-engine`.
pub const PRESET_ID_SEMBAKO_GROSIR: &str = "SEMBAKO_GROSIR";

/// Role constant for tenant owner actors.
pub const ROLE_OWNER: &str = "OWNER";
/// Role constant for cashier actors.
pub const ROLE_CASHIER: &str = "CASHIER";
/// Required capability action on the initial Owner certificate.
pub const ACTION_APPROVE: &str = "approve";
/// Mode discriminator for `DirectGenesis`.
pub const GENESIS_MODE_DIRECT: &str = "DIRECT";
/// Mode discriminator for `PendingGenesis`.
pub const GENESIS_MODE_PENDING: &str = "PENDING";

/// Length of random PoW challenge nonce in bytes.
pub const POW_NONCE_LEN: usize = 32;
/// Length of SHA/BLAKE3 hash or MAC digest in bytes.
pub const HASH32_LEN: usize = 32;
/// Length of `PowMacKeyRing` secret key in bytes.
pub const POW_MAC_KEY_LEN: usize = 32;

/// Domain separation prefix for PoW hash evaluation.
pub const DOMAIN_GENESIS_POW: &[u8] = b"ATAGO_GENESIS_POW_V1:";
/// Domain separation prefix for stateless PoW challenge token MAC.
pub const DOMAIN_GENESIS_POW_TOKEN: &[u8] = b"ATAGO_GENESIS_POW_TOK_V1:";
/// Domain separation prefix for genesis idempotency request digest.
pub const DOMAIN_GENESIS_REQUEST_DIGEST: &[u8] = b"ATAGO_GENESIS_REQ_V1:";
/// Domain separation prefix for claim code secret hashing.
pub const DOMAIN_GENESIS_CLAIM_SECRET: &[u8] = b"ATAGO_GENESIS_CLAIM_V1:";
/// Domain separation prefix for join code secret hashing.
pub const DOMAIN_JOIN_CODE_SECRET: &[u8] = b"ATAGO_JOIN_CODE_V1:";
/// Domain separation prefix for Owner Ed25519 Proof of Possession.
pub const DOMAIN_GENESIS_OWNER_POP: &[u8] = b"ATAGO_GENESIS_OWNER_POP_V1:";
/// Domain separation prefix for Device Ed25519 Proof of Possession.
pub const DOMAIN_GENESIS_DEVICE_POP: &[u8] = b"ATAGO_GENESIS_DEVICE_POP_V1:";
/// Domain separation prefix for Device ML-DSA-65 Proof of Possession.
pub const DOMAIN_GENESIS_DEVICE_MLDSA_POP: &[u8] = b"ATAGO_GENESIS_DEVICE_MLDSA_POP_V1:";
/// Domain separation prefix for Actor Ed25519 Proof of Possession.
pub const DOMAIN_ENROLL_ACTOR_POP: &[u8] = b"ATAGO_ENROLL_ACTOR_POP_V1:";
/// Domain separation prefix for signed `claim-status` device requests.
pub const DOMAIN_ENROLL_STATUS: &[u8] = b"ATAGO_ENROLL_STATUS_V1:";
/// Domain separation prefix for 3-key signed `renew-request` calls.
pub const DOMAIN_ENROLL_RENEW_REQUEST: &[u8] = b"ATAGO_ENROLL_RENEW_REQ_V1:";
/// Domain separation prefix for IP bucket hashing.
pub const DOMAIN_GENESIS_IP_BUCKET: &[u8] = b"ATAGO_GENESIS_IP_V1:";

/// QR URI prefix for pending genesis claim codes.
pub const QR_CLAIM_PREFIX: &str = "atago://claim?v=1&c=";
/// QR URI prefix for enrollment join codes.
pub const QR_JOIN_PREFIX: &str = "atago://join?v=1&c=";
