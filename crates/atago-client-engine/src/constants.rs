//! Bounded protocol, TLS 1.3, receipt layout, and worker constants for `atago-client-engine`.

use atago_core::constants::IDLE_LOCK_TIMEOUT_SECS;

/// Canonical Jalur A strict TLS 1.3 AEAD ciphersuites (`SAD §2.1`).
pub const STRICT_TLS13_CIPHERSUITES: &str = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
/// Individual TLS 1.3 cipher names allowed post-handshake.
pub const ALLOWED_TLS13_CIPHERS: [&str; 2] =
    ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"];

/// Default vault idle timeout in seconds (300s = 5 minutes).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = IDLE_LOCK_TIMEOUT_SECS;

/// Minimum and maximum leaf SPKI pins accepted per endpoint.
pub const MIN_SPKI_PIN_COUNT: usize = 2;
pub const MAX_SPKI_PIN_COUNT: usize = 16;

/// Maximum events sent or polled per Jalur A HTTP batch (`ADR-0113`).
pub const MAX_SYNC_BATCH_EVENTS: usize = 250;

/// Maximum compressed Jalur A HTTP request body size (2 MiB, `ADR-0113`).
pub const MAX_ZSTD_COMPRESSED_BYTES: usize = 2 * 1024 * 1024;

/// Maximum HTTP response body read from Jalur A endpoints (4 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Default zstd compression level matching `atago-server`.
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

/// Jalur A endpoint routes (`atago-server::http_transport`).
pub const ROUTE_SYNC_INGEST: &str = "/v1/sync/ingest";
pub const ROUTE_SYNC_STATUS: &str = "/v1/sync/status";
pub const ROUTE_SYNC_ROSTER: &str = "/v1/sync/roster";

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

/// Standard store roster freshness thresholds (`ADR-0143`).
pub const STANDARD_ROSTER_SOFT_WARN_STAGE1_DAYS: u64 = 14;
pub const STANDARD_ROSTER_SOFT_WARN_STAGE2_DAYS: u64 = 21;
pub const STANDARD_ROSTER_MAX_AGE_DAYS: u64 = 30;

/// High-value store roster freshness thresholds (`ADR-0143`).
pub const HIGH_VALUE_ROSTER_SOFT_WARN_DAYS: u64 = 7;
pub const HIGH_VALUE_ROSTER_MAX_AGE_DAYS: u64 = 14;
