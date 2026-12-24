//! Bounded protocol, TLS 1.3, receipt layout, and worker constants for `atago-client-engine`.

use atago_core::constants::IDLE_LOCK_TIMEOUT_SECS;

/// Canonical Jalur A strict TLS 1.3 AEAD ciphersuites (`SAD §2.1`).
pub const STRICT_TLS13_CIPHERSUITES: &str = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
/// Individual TLS 1.3 cipher names allowed post-handshake.
pub const ALLOWED_TLS13_CIPHERS: [&str; 2] =
    ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"];
/// LAN mTLS groups: hybrid only, fail-closed (`ADR-0145`, B4.4).
pub const LAN_TLS13_GROUPS: &str = "X25519MLKEM768";
/// Jalur A/B group offer: hybrid preferred, classical fallback allowed (`ADR-0145` §2.4).
pub const OPPORTUNISTIC_TLS13_GROUPS: &str = "X25519MLKEM768:X25519";
/// Classical TLS 1.3 fallback group for OpenSSL builds without ML-KEM support (e.g. Android OpenSSL 3.0.15).
pub const FALLBACK_TLS13_GROUPS: &str = "X25519";

/// Default vault idle timeout in seconds (300s = 5 minutes).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = IDLE_LOCK_TIMEOUT_SECS;

/// Hard ceiling for Owner vault idle timeout in seconds (`RFC §6`: 120s).
pub const OWNER_IDLE_LOCK_TIMEOUT_SECS: u64 = 120;

/// Minimum monotonic interval between SQLCipher storage-maintenance steps (60 seconds,
/// `SAD §6.1` item 4, `ADR-0165` K3-beta).
pub const STORAGE_MAINTENANCE_MIN_INTERVAL_MICROS: u64 = 60_000_000;

/// Minimum and maximum leaf SPKI pins accepted per endpoint.
pub const MIN_SPKI_PIN_COUNT: usize = 2;
pub const MAX_SPKI_PIN_COUNT: usize = 16;

/// Maximum events sent or polled per Jalur A HTTP batch (`ADR-0113`).
pub const MAX_SYNC_BATCH_EVENTS: usize = 250;

/// Maximum compressed Jalur A HTTP request body size (2 MiB, `ADR-0113`).
pub const MAX_ZSTD_COMPRESSED_BYTES: usize = 2 * 1024 * 1024;

/// Maximum uncompressed CBOR byte budget per Jalur A ingest batch (12 MiB < 16 MiB frame cap).
pub const MAX_SYNC_BATCH_UNCOMPRESSED_BYTES: usize = 12 * 1024 * 1024;

/// Target compressed Jalur A ingest batch size (1.5 MiB < 2 MiB hard wire ceiling).
pub const TARGET_SYNC_BATCH_COMPRESSED_BYTES: usize = 1536 * 1024;

/// Maximum HTTP response body read from Jalur A endpoints (4 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Default zstd compression level matching `atago-server`.
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

/// Maximum number of peer zstd dictionary ids accepted when parsing `/v1/sync/status` (ADR-0164 §10).
pub use atago_zstd_frame::MAX_DICT_ID_LIST_LEN as MAX_PEER_DICT_IDS;

/// Jalur A endpoint routes (`atago-server::http_transport`).
pub const ROUTE_SYNC_INGEST: &str = "/v1/sync/ingest";
pub const ROUTE_SYNC_STATUS: &str = "/v1/sync/status";
pub const ROUTE_SYNC_ROSTER: &str = "/v1/sync/roster";
/// POS digital payment intent routes (`12B-4γ3`, `E-250`, `E-252`).
pub const ROUTE_DP_INTENTS_CREATE: &str = "/v1/digital-payments/intents/create";
pub const ROUTE_DP_INTENTS_STATUS: &str = "/v1/digital-payments/intents/status";
pub const ROUTE_DP_INTENTS_CANCEL: &str = "/v1/digital-payments/intents/cancel";
/// POS PPOB Non-Custodial routes (`12B-4δ2`, `E-250`, `E-267`, `E-268`).
pub const ROUTE_PPOB_INQUIRY: &str = "/v1/ppob/inquiry";
pub const ROUTE_PPOB_EXECUTE: &str = "/v1/ppob/execute";
pub const ROUTE_PPOB_STATUS: &str = "/v1/ppob/status";

/// Minimum interval between automatic store roster fetches (24 hours).
pub const ROSTER_REFRESH_MIN_INTERVAL_MICROS: i64 = MICROS_PER_DAY;

/// Required Jalur A headers.
pub const HEADER_TENANT_ID: &str = "x-tenant-id";
pub const HEADER_DEVICE_ID: &str = "x-device-id";
pub const MEDIA_TYPE_CBOR: &str = "application/cbor";
pub const CONTENT_ENCODING_ZSTD: &str = "zstd";

/// Canonical receipt thermal line width in monospace columns (58mm thermal standard).
pub const RECEIPT_WIDTH_CHARS: usize = 32;

/// Maximum distinct line items in a single cart before checkout.
pub const MAX_CART_LINES: usize = 200;

/// Default worker background idle-lock poll cadence in milliseconds.
pub const DEFAULT_WORKER_TICK_MILLIS: u64 = 250;

/// Microseconds in one 24-hour calendar day.
pub const MICROS_PER_DAY: i64 = 24 * 60 * 60 * 1_000_000;

/// Default LAN P2P TCP listener and peer port (`ADR-0144`).
pub const LAN_DEFAULT_TCP_PORT: u16 = 30771;

/// Maximum encoded LAN frame size before allocation and parsing.
pub const LAN_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Canonical CBOR frame schema for the LAN session envelope.
pub const LAN_FRAME_SCHEMA_V1: u64 = 1;

/// Maximum event envelopes in one LAN batch.
pub const LAN_MAX_BATCH_EVENTS: usize = 64;

/// Per-envelope byte ceiling for LAN delta sync (owner decision 2026-12-05; the SAD payload cap is 64 KiB).
pub const LAN_MAX_ENVELOPE_BYTES: usize = 256 * 1024;

/// Number of bytes used to encode a LAN frame length.
pub const LAN_FRAME_LENGTH_BYTES: usize = 4;

/// Maximum LAN TLS handshake duration.
pub const LAN_HANDSHAKE_TIMEOUT_SECS: u64 = 10;

/// Maximum LAN socket read duration.
pub const LAN_READ_TIMEOUT_SECS: u64 = 30;

/// Maximum LAN socket write duration.
pub const LAN_WRITE_TIMEOUT_SECS: u64 = 30;

/// Maximum LAN session idle duration.
pub const LAN_IDLE_TIMEOUT_SECS: u64 = 300;

/// Interval for scheduled LAN anti-entropy rounds (`ADR-0149`, B4.8b).
pub const LAN_SYNC_ROUND_INTERVAL_SECS: u64 = 30;

/// Idle duration after the most recent frame activity that closes a LAN session.
pub const LAN_SESSION_IDLE_TIMEOUT_SECS: u64 = 300;

/// Bounded queue between the LAN accept task and its caller-owned runtime.
pub const LAN_ACCEPT_CHANNEL_CAPACITY: usize = 16;

/// Delay before retrying an accept after a failed peer handshake.
pub const LAN_ACCEPT_RETRY_DELAY_MILLIS: u64 = 100;

/// LAN P2P wire protocol version carried by every frame (`ADR-0144` §2.7).
pub const LAN_PROTOCOL_VERSION: u32 = 1;

/// Byte length of a LAN session nonce (`ADR-0144` §2.7).
pub const LAN_SESSION_ID_LEN: usize = 16;

/// X.667 private-arc OID of the LAN device identity extension (`ADR-0144` §2.3.3).
pub const ATAGO_LAN_IDENTITY_EXT_OID: &str = "2.25.304017474454746061777341186030221089901.1";

/// Schema version of the CBOR body inside the LAN device identity extension.
pub const LAN_IDENTITY_EXT_SCHEMA: u64 = 1;

/// Required number of top-level keys in the identity extension CBOR map.
pub const LAN_IDENTITY_EXT_FIELD_COUNT: usize = 6;

/// Exact X.509 serial number bit length of a LAN device certificate.
pub const LAN_CERT_SERIAL_BITS: i32 = 128;

/// Canonical subject common name prefix of a LAN device certificate.
pub const LAN_CERT_CN_PREFIX: &str = "atago-device:";

/// Canonical SAN URI prefix of a LAN device certificate.
pub const LAN_CERT_SAN_URI_PREFIX: &str = "urn:atago:tenant:";

/// Canonical SAN URI separator between tenant and device UUID text.
pub const LAN_CERT_SAN_DEVICE_SEPARATOR: &str = ":device:";

/// Standard store roster freshness thresholds (`ADR-0143`).
pub const STANDARD_ROSTER_SOFT_WARN_STAGE1_DAYS: u64 = 14;
pub const STANDARD_ROSTER_SOFT_WARN_STAGE2_DAYS: u64 = 21;
pub const STANDARD_ROSTER_MAX_AGE_DAYS: u64 = 30;

/// High-value store roster freshness thresholds (`ADR-0143`).
pub const HIGH_VALUE_ROSTER_SOFT_WARN_DAYS: u64 = 7;
pub const HIGH_VALUE_ROSTER_MAX_AGE_DAYS: u64 = 14;

/// Canonical capability certificate action required to open a `Session<Owner>` (`SAD §4.7`, `K1`).
pub const OWNER_HPP_CAPABILITY_ACTION: &str = "owner_hpp_read";

/// Smallest `LanEnvelopeBatch` body that is dictionary-compressed on the LAN wire (ADR-0164 B-2).
pub const LAN_COMPRESS_MIN_BODY_BYTES: usize = 256;

/// Zstd level for LAN frame bodies; same level as Jalur A (K2-β2).
pub const LAN_ZSTD_LEVEL: i32 = DEFAULT_ZSTD_LEVEL;

/// Upper bound on a decompressed LAN frame body, checked before allocation (ADR-0164 §10).
pub const LAN_MAX_DECOMPRESSED_BODY_BYTES: usize = LAN_MAX_FRAME_BYTES;
