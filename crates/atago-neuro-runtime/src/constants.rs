//! Hard physical and protocol bounds for `atago-neuro-runtime` (ADR-0173).

/// Total working memory budget for non-AI Luma8 image preprocessing (2 MiB hard cap).
pub const MAX_PREPROCESS_BYTES: usize = 2_097_152;

/// Minimum width or height in pixels accepted for Luma8 preprocessing.
pub const MIN_IMAGE_DIM: u32 = 8;

/// Maximum width or height in pixels accepted for Luma8 preprocessing.
pub const MAX_IMAGE_DIM: u32 = 4_096;

/// Number of rows processed between cooperative cancellation checks.
pub const PREPROCESS_CANCEL_STRIPE_ROWS: u32 = 32;

/// Maximum detected horizontal text bands returned by Luma8 preprocessing.
pub const MAX_ROW_BANDS: usize = 128;

/// Normalized integer coordinate scale (`0..=10_000`).
pub const COORD_SCALE: u16 = 10_000;

/// Maximum confidence basis points (`0..=10_000`).
pub const CONFIDENCE_BPS_MAX: u16 = 10_000;

/// Maximum OCR tokens accepted in a single sensor frame.
pub const MAX_OCR_TOKENS_PER_FRAME: usize = 512;

/// Maximum UTF-8 byte length of a single OCR or STT token.
pub const MAX_OCR_TOKEN_TEXT_BYTES: usize = 128;

/// Maximum UTF-8 byte length of an ambient voice transcript.
pub const MAX_STT_TRANSCRIPT_BYTES: usize = 1_024;

/// Maximum line segments extracted from a single ambient voice transcript.
pub const MAX_STT_SEGMENTS: usize = 64;

/// Target cooperative cancellation budget in milliseconds (`< 50 ms`).
pub const MAX_CANCEL_DEADLINE_MS: u64 = 50;

/// Maximum consecutive `:neuro` crashes/OOMs before automatic degradation to Manual / Tier-0.
pub const MAX_CONSECUTIVE_CRASHES: u8 = 2;

/// Fixed 4-byte magic prefix for `:neuro` isolated-process IPC frames.
pub const NEURO_IPC_MAGIC: [u8; 4] = *b"AGNR";

/// Current wire version for `:neuro` IPC frames.
pub const NEURO_IPC_VERSION: u8 = 1;

/// Fixed byte length of the `:neuro` IPC frame header (4+1+1+1+8+8+4+32 = 59).
pub const NEURO_IPC_HEADER_LEN: usize = 59;

/// Maximum payload length in bytes carried by a single `:neuro` IPC frame (256 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 262_144;

/// Maximum receipt rows submitted into the Structural Allowlist PII Redactor.
pub const MAX_REDACT_ROWS: usize = 64;

/// Maximum UTF-8 byte length per text field in a redacted receipt row.
pub const MAX_REDACT_FIELD_BYTES: usize = 128;

/// Maximum bounded crop images attached to a Cloud VLM escalation preview.
pub const MAX_REDACT_CROPS: usize = 8;

/// Maximum byte length of a single bounded crop payload (128 KiB).
pub const MAX_SINGLE_CROP_BYTES: usize = 131_072;

/// Maximum combined byte length across all bounded crops in one preview (512 KiB).
pub const MAX_TOTAL_CROP_BYTES: usize = 524_288;

/// Fixed 4-byte magic prefix for serialized `ConfirmedCloudVlmPayload` blobs.
pub const CONFIRMED_VLM_WIRE_MAGIC: [u8; 4] = *b"AGVP";

/// Wire version for serialized `ConfirmedCloudVlmPayload` blobs.
pub const CONFIRMED_VLM_WIRE_VERSION: u8 = 1;
