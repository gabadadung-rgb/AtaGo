//! Explicit named constants for `atago-neuro-core` (ADR-0172, zero magic numbers).

/// Fixed-point quantity scale matching `atago_core::constants::INVENTORY_QTY_SCALE`.
pub const NEURO_QTY_SCALE: u64 = 10_000;

/// Inclusive upper bound on minor rupiah values matching `atago_core::constants::MAX_AMOUNT_MINOR`.
pub const NEURO_MAX_AMOUNT_MINOR: u64 = i64::MAX.unsigned_abs();

/// Normalized 2D integer coordinate upper bound (`0..=10_000`).
pub const COORD_SCALE: u16 = 10_000;

/// Basis-point scale upper bound (`0..=10_000` for confidence and rates).
pub const BPS_SCALE: u16 = 10_000;

/// Maximum OCR layout tokens accepted from one document frame.
pub const MAX_LAYOUT_TOKENS: usize = 512;

/// Maximum line items inside one `DraftTicket`.
pub const MAX_DRAFT_LINES: usize = 128;

/// Maximum unresolved typed holes escalated in one request.
pub const MAX_TYPED_HOLES: usize = 64;

/// Maximum untrusted snippet bytes retained inside a single `TypedHole`.
pub const MAX_INPUT_TEXT_BYTES: usize = 256;

/// Maximum UTF-8 bytes allowed for a suggested new item name.
pub const MAX_SUGGESTED_NAME_BYTES: usize = 96;

/// Maximum UTF-8 bytes allowed for a SKU string inside context views.
pub const MAX_SKU_BYTES: usize = 64;

/// Maximum UTF-8 bytes allowed for an item display name inside context views.
pub const MAX_ITEM_NAME_BYTES: usize = 160;

/// Maximum UTF-8 bytes allowed for a UoM code.
pub const MAX_UOM_CODE_BYTES: usize = 16;

/// Maximum UTF-8 bytes allowed for an optional supplier label on stock-in drafts.
pub const MAX_SUPPLIER_LABEL_BYTES: usize = 128;

/// Maximum catalog items allowed in one in-memory role context snapshot.
pub const MAX_CATALOG_ITEMS_IN_CONTEXT: usize = 100_000;

/// Maximum owner cost records allowed in one in-memory owner context snapshot.
pub const MAX_OWNER_COST_ENTRIES: usize = 100_000;

/// Hard execution step limit for crystallized non-Turing DAG rules (ADR-0172).
pub const MAX_DAG_STEPS: u32 = 4_096;

/// Maximum node count for one crystallized non-Turing DAG rule.
pub const MAX_DAG_NODES: u16 = 128;

/// Maximum serialized byte size for one crystallized DAG blob.
pub const MAX_DAG_BLOB_BYTES: usize = 16_384;

/// Maximum digit/character confusion repairs permitted per invoice line.
pub const MAX_OCR_EDITS_PER_LINE: u8 = 2;

/// Active bit count of one binary HDC hypervector.
pub const HDC_BITS: usize = 10_000;

/// Number of `u64` words storing one `10_000`-bit hypervector (`157 * 64 = 10_048`).
pub const HDC_WORDS: usize = 157;

/// Bitmask clearing the top 48 unused bits of the final `HDC_WORDS` entry (`16` bits kept).
pub const HDC_LAST_WORD_MASK: u64 = 0xFFFF;

/// Default minimum confidence (basis points) for offline auto-acceptance before human confirm.
pub const CONFIDENCE_AUTO_OK_BPS: u16 = 9_200;

/// Raw UUID / ULID byte length (`SAD §4.1`).
pub const UUID_BYTES: usize = 16;

/// Raw BLAKE3 digest byte length (`SAD §4.1`).
pub const HASH_BYTES: usize = 32;
