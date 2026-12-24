//! `ADR-0182` zero-hex onboarding (`claim` / `join`), deterministic CBOR wire codec,
//! TLS 1.3 + SPKI-pinned pre-tenant HTTP client, and crash-safe staging.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero floating-point arithmetic, zero secrets in logs/Debug.

pub mod flow;
pub mod qr_uri;
pub mod staging;
pub mod wire;

/// Unambiguous 30-symbol alphabet excluding `0/O/1/I/L/U` (`ADR-0182`, RFC §2).
pub const UNAMBIGUOUS_CODE_ALPHABET: &[u8; 30] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Lookup prefix length (`30^4 = 810_000` buckets).
pub const CODE_LOOKUP_LEN: usize = 4;
/// Secret segment length (`30^8 = 656.1B` secrets).
pub const CODE_SECRET_LEN: usize = 8;
/// Total unhyphenated human code length (`lookup_4 + secret_8`).
pub const CODE_TOTAL_LEN: usize = CODE_LOOKUP_LEN + CODE_SECRET_LEN;

/// Maximum CBOR body size for onboarding routes (`RFC §2`).
pub const GENESIS_MAX_BODY_BYTES: usize = 16_384;
/// Default initial capability certificate validity window in days (`RFC §2`).
pub const CERT_DEFAULT_VALIDITY_DAYS: i64 = 30;
/// Microseconds per second.
pub const MICROS_PER_SEC: i64 = 1_000_000;
/// Seconds per day.
pub const SECS_PER_DAY: i64 = 86_400;
/// Length of 32-byte BLAKE3 digests / hashes.
pub const HASH32_LEN: usize = 32;
/// Required capability action on the initial Owner certificate.
pub const ACTION_APPROVE: &str = "approve";
/// Canonical schema version for all onboarding wire messages.
pub const WIRE_SCHEMA_V1: u64 = 1;

/// Pre-tenant route for requesting a stateless PoW challenge (`ADR-0182`).
pub const ROUTE_GENESIS_CHALLENGE: &str = "/v1/genesis/challenge";
/// Pre-tenant route for self-service store registration with PoW + 3-key PoP (`ADR-0182`).
pub const ROUTE_GENESIS_DIRECT: &str = "/v1/genesis/direct";
/// Pre-tenant route for reading claim metadata without PII.
pub const ROUTE_GENESIS_CLAIM_PREPARE: &str = "/v1/genesis/claim/prepare";
/// Pre-tenant route for committing Owner claim with 3-key PoP.
pub const ROUTE_GENESIS_CLAIM_COMMIT: &str = "/v1/genesis/claim/commit";
/// Pre-tenant route for read-only zero-hex join code preparation (`tenant_id`, `owner_ed25519_pub`, 0 PII).
pub const ROUTE_ENROLLMENT_PREPARE: &str = "/v1/enrollment/prepare";
/// Pre-tenant route for submitting cashier enrollment request.
pub const ROUTE_ENROLLMENT_CLAIM: &str = "/v1/enrollment/claim";
/// Pre-tenant route for polling enrollment request approval status.
pub const ROUTE_ENROLLMENT_CLAIM_STATUS: &str = "/v1/enrollment/claim-status";

/// Length of random PoW challenge nonce in bytes.
pub const POW_NONCE_LEN: usize = 32;
/// Minimum configurable PoW difficulty target (leading zero bits).
pub const POW_TARGET_BITS_MIN: u8 = 12;
/// Maximum configurable PoW difficulty target (leading zero bits).
pub const POW_TARGET_BITS_MAX: u8 = 26;
/// Canonical default industry preset identifier mirrored from `atago-server`.
pub const PRESET_ID_SEMBAKO_GROSIR: &str = "SEMBAKO_GROSIR";

/// Domain separation prefix for PoW hash evaluation.
pub const DOMAIN_GENESIS_POW: &[u8] = b"ATAGO_GENESIS_POW_V1:";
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
/// Domain separation prefix for AEAD-sealed pending join enrollment state.
pub const DOMAIN_PENDING_JOIN_AEAD_KEY: &[u8] = b"ATAGO_PENDING_JOIN_AEAD_V1:";
/// Domain separation prefix for AEAD-sealed `device_ed25519.blob` wrapped under `DEK_main`.
pub const DOMAIN_DEVICE_ED25519_BLOB_KEY: &[u8] = b"ATAGO_DEVICE_ED25519_BLOB_V1:";

/// File names matching `atago-agent` (`e2a31a8`) crash-safe staging layout.
pub const VAULT_META_FILE: &str = "vault_meta.bin";
pub const VAULT_KEYRING_V2_FILE: &str = "vault_keyring_v2.bin";
pub const PIN_STATE_V2_FILE: &str = "pin_state.bin";
pub const VAULT_DB_FILE: &str = "vault.db";
pub const MLDSA_SEED_BLOB_FILE: &str = "mldsa_seed.blob";
pub const DEVICE_ED25519_BLOB_FILE: &str = "device_ed25519.blob";
pub const DEVICE_CERT_CBOR_FILE: &str = "device_cert.cbor";
pub const DEVICE_CERT_SIG_FILE: &str = "device_cert.sig";
pub const VAULT_RECOVERY_BIN_FILE: &str = "vault_recovery.bin";
pub const ENROLLMENT_COMMIT_MARKER_FILE: &str = "enrollment_commit.marker";
pub const PENDING_JOIN_FILE: &str = "pending_join.bin";
pub const STAGING_DIR_NAME: &str = "staging";

pub use flow::{
    build_claim_commit_crypto, build_enrollment_claim_crypto, finalize_approved_join_local_vault,
    finalize_claim_local_vault, generate_ed25519_seed_and_pub, generate_mldsa65_seed_and_pub,
    generate_uuid_v7_bytes, ClaimCryptoBundle, ClaimFinalizeInput, ClaimFinalizeOutcome,
    EnrollmentCryptoBundle, JoinFinalizeInput,
};
pub use qr_uri::{
    normalize_manual_onboarding_code, parse_onboarding_qr_uri, OnboardingQrKind, ParsedOnboardingQr,
};
pub use staging::{
    clear_pending_join_file, commit_enrolled_staging, is_enrolled_on_disk,
    load_pending_join_sealed, open_device_ed25519_seed, save_pending_join_sealed,
    seal_device_ed25519_seed, EnrolledStagingBundle, OnboardingEnrollmentState,
    PendingJoinEnvelope,
};
pub use wire::{
    compute_enroll_mldsa_ctx, compute_join_secret_hash, compute_pow_hash,
    decode_claim_commit_reply, decode_claim_prepare_reply, decode_claim_status_reply,
    decode_direct_genesis_reply, decode_enrollment_claim_reply, decode_enrollment_prepare_reply,
    decode_genesis_challenge_reply, encode_claim_commit_request, encode_claim_prepare_request,
    encode_claim_status_request, encode_direct_genesis_request, encode_enrollment_claim_request,
    encode_enrollment_prepare_request, encode_genesis_challenge_request, leading_zero_bits,
    map_onboarding_server_error, sign_actor_pop, sign_claim_status_pop, sign_device_mldsa_pop,
    sign_device_pop, sign_owner_pop, solve_pow_challenge, ClaimCommitInput, ClaimCommitOutcome,
    ClaimPreparePreview, ClaimStatusKind, ClaimStatusOutcome, DirectGenesisInput,
    DirectGenesisOutcome, EnrollmentClaimInput, EnrollmentClaimOutcome, GenesisChallenge,
    JoinPreparePreview, OnboardingHttpClient, PowProofInput,
};
