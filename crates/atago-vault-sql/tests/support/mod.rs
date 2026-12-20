//! Shared R2 token lists, legacy Owner table ratchet, and HPP sentinel constants
//! for `atago-vault-sql` H3 tests.

/// Maximum number of legacy Owner tables allowed inside `vault.db` (H3-epsilon2 ratchet = 0).
pub const LEGACY_OWNER_TABLES_MAX: usize = 0;

/// Exact allowlist of the 4 legacy Owner tables present in `vault.db` at H3-gamma baseline.
pub const LEGACY_OWNER_TABLES: [&str; 4] = [
    "owner_audit_queue",
    "owner_margin_policies",
    "owner_review_resolutions",
    "owner_snapshot_blob",
];

/// Synthetic cost sentinel used by the in-memory R2 dump probe (4 binary encodings).
pub const COST_SENTINEL_MINOR: i64 = 7_654_321;

/// Forbidden HPP/margin/valuation column names for all non-legacy tables in `vault.db`.
pub const FORBIDDEN_HPP_COLUMNS: [&str; 10] = [
    "cost_price_minor",
    "unit_cost_minor",
    "line_cost_minor",
    "margin_minor",
    "payout_minor",
    "biller_cost_minor",
    "avg_unit_cost_minor",
    "cost_per_base_minor",
    "stock_value_minor",
    "min_margin_bps",
];

/// CBOR keys that are absolutely forbidden inside non-legacy `vault.db` payloads.
pub const ABSOLUTE_FORBIDDEN_CBOR_HPP_KEYS: [&str; 6] = [
    "cost_price_minor",
    "payout_minor",
    "biller_cost_minor",
    "margin_minor",
    "avg_unit_cost_minor",
    "cost_per_base_minor",
];

/// 7 alpha R2 tokens mirrored from `atago-core/tests/fase12b5_alpha_r2_guard.rs`.
pub const ALPHA_R2_TOKENS: [&str; 7] = [
    "mac_cost",
    "last_supplier_cost",
    "min_margin_bps",
    "cost_per_base_unit",
    "OwnerReviewInbox",
    "owner_review_inbox",
    "owner_review_resolutions",
];

/// 23 beta R2 tokens mirrored from `atago-core/tests/fase12b5_beta_r2_guard.rs`.
pub const BETA_R2_TOKENS: [&str; 23] = [
    "owner_margin_policies",
    "owner_supplier_receipts",
    "owner_supplier_price_history",
    "owner_supplier_bonus_guards",
    "receipt_blake3",
    "price_creep",
    "PriceCreep",
    "promo_dismissed",
    "owner_audit_queue",
    "cost_floor",
    "CostFloor",
    "batch_reprice",
    "BatchReprice",
    "supplier_creep",
    "SupplierCreep",
    "bonus_guard",
    "BonusGuard",
    "rolling_audit",
    "RollingAudit",
    "DualModeUnitGuidance",
    "AuditPriorityTier",
    "kulakan_darurat",
    "allow_loss_leader",
];

/// 8 H3 Owner-vault R2 tokens from `docs/rfc/owner-vault-split-v1.md` section 10.2.
pub const H3_OWNER_VAULT_R2_TOKENS: [&str; 8] = [
    "owner_vault",
    "OwnerVault",
    "OwnerGuardedDb",
    "OwnerVaultDb",
    "DEK_owner",
    "owner_snapshot_blob",
    "owner_meta",
    "owner_dek_page",
];
