//! Owner-only supplier receipt `BLAKE3` bindings, normalized price history, and bonus guard
//! state stored exclusively in `neuro_owner.db` (`RFC 12B-5 S3`, `ADR-0175`).
//!
//! `CashierMemoryStore` never creates or accesses these tables.

use std::fmt;

use atago_neuro_core::constants::{HASH_BYTES, UUID_BYTES};
use atago_neuro_core::SessionEpochToken;
use rusqlite::{params, OptionalExtension};

use crate::error::NeuroMemoryError;
use crate::sqlcipher_store::OwnerMemoryStore;

/// Rolling comparison window length in microseconds (30 days).
pub const THIRTY_DAYS_MICROS: i64 = 30_i64 * 24_i64 * 60_i64 * 60_i64 * 1_000_000_i64;

/// Upper bound on rows returned by one supplier price history listing.
pub const MAX_SUPPLIER_PRICE_HISTORY_LIST: usize = 500;

/// Retention horizon for normalized supplier price history rows (365 days in microseconds).
/// `owner_supplier_receipts` (`BLAKE3` AP dispute proofs) are never pruned by this method.
pub const SUPPLIER_PRICE_HISTORY_RETENTION_MICROS: i64 =
    365_i64 * 24_i64 * 60_i64 * 60_i64 * 1_000_000_i64;

/// Write-once `BLAKE3` receipt hash bound to a `stock_in` `event_id` for AP dispute evidence.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SupplierReceiptBinding {
    pub stock_in_event_id: [u8; UUID_BYTES],
    pub supplier_id: [u8; UUID_BYTES],
    pub receipt_blake3: [u8; HASH_BYTES],
    pub recorded_at_us: i64,
}

impl fmt::Debug for SupplierReceiptBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupplierReceiptBinding")
            .field("stock_in_event_id", &self.stock_in_event_id)
            .field("supplier_id", &self.supplier_id)
            .field("receipt_blake3", &"[REDACTED]")
            .field("recorded_at_us", &self.recorded_at_us)
            .finish()
    }
}

/// Normalized per-base-unit supplier cost observation linked to a `stock_in` line.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SupplierPriceObservation {
    pub stock_in_event_id: [u8; UUID_BYTES],
    pub item_id: [u8; UUID_BYTES],
    pub supplier_id: [u8; UUID_BYTES],
    pub cost_per_base_minor: i64,
    pub bonus_qty_scaled: i64,
    pub observed_at_us: i64,
}

impl fmt::Debug for SupplierPriceObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupplierPriceObservation")
            .field("stock_in_event_id", &self.stock_in_event_id)
            .field("item_id", &self.item_id)
            .field("supplier_id", &self.supplier_id)
            .field("cost_per_base_minor", &"[REDACTED]")
            .field("bonus_qty_scaled", &self.bonus_qty_scaled)
            .field("observed_at_us", &self.observed_at_us)
            .finish()
    }
}

/// Historical price and bonus reference snapshot for Owner-only `S3` evaluation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SupplierComparisonSnapshot {
    pub last_same_supplier_cost_minor: Option<i64>,
    pub last_same_supplier_at_us: Option<i64>,
    pub cheapest_30d_any_supplier_minor: Option<i64>,
    pub cheapest_30d_supplier_id: Option<[u8; UUID_BYTES]>,
    pub had_prior_bonus_from_supplier: bool,
    pub promo_dismissed_at_us: Option<i64>,
}

impl fmt::Debug for SupplierComparisonSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupplierComparisonSnapshot")
            .field(
                "last_same_supplier_cost_minor",
                &self.last_same_supplier_cost_minor.map(|_| "[REDACTED]"),
            )
            .field("last_same_supplier_at_us", &self.last_same_supplier_at_us)
            .field(
                "cheapest_30d_any_supplier_minor",
                &self.cheapest_30d_any_supplier_minor.map(|_| "[REDACTED]"),
            )
            .field("cheapest_30d_supplier_id", &self.cheapest_30d_supplier_id)
            .field(
                "had_prior_bonus_from_supplier",
                &self.had_prior_bonus_from_supplier,
            )
            .field("promo_dismissed_at_us", &self.promo_dismissed_at_us)
            .finish()
    }
}

fn ensure_non_zero<const N: usize>(bytes: &[u8; N]) -> Result<(), NeuroMemoryError> {
    if bytes.iter().all(|&b| b == 0) {
        return Err(NeuroMemoryError::InvalidSupplierRecord);
    }
    Ok(())
}

fn slice_to_fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], NeuroMemoryError> {
    if bytes.len() != N {
        return Err(NeuroMemoryError::DatabaseQueryFailed);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn validate_binding(binding: &SupplierReceiptBinding) -> Result<(), NeuroMemoryError> {
    ensure_non_zero(&binding.stock_in_event_id)?;
    ensure_non_zero(&binding.supplier_id)?;
    ensure_non_zero(&binding.receipt_blake3)?;
    if binding.recorded_at_us < 0 {
        return Err(NeuroMemoryError::InvalidSupplierRecord);
    }
    Ok(())
}

fn validate_observation(obs: &SupplierPriceObservation) -> Result<(), NeuroMemoryError> {
    ensure_non_zero(&obs.stock_in_event_id)?;
    ensure_non_zero(&obs.item_id)?;
    ensure_non_zero(&obs.supplier_id)?;
    if obs.cost_per_base_minor < 0 || obs.bonus_qty_scaled < 0 || obs.observed_at_us < 0 {
        return Err(NeuroMemoryError::InvalidSupplierRecord);
    }
    Ok(())
}

impl OwnerMemoryStore {
    /// Binds a `BLAKE3` receipt hash to a `stock_in` `event_id` (write-once, idempotent).
    /// Rejects conflicting supplier or hash values for an already-bound `stock_in_event_id`.
    pub fn bind_supplier_receipt(
        &self,
        token: &SessionEpochToken,
        binding: &SupplierReceiptBinding,
    ) -> Result<(), NeuroMemoryError> {
        validate_binding(binding)?;
        let conn = self.conn_for(token)?;
        let tenant = token.tenant_id();
        let existing: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT supplier_id, receipt_blake3 FROM owner_supplier_receipts
                 WHERE tenant_id = ?1 AND stock_in_event_id = ?2;",
                params![tenant.as_slice(), binding.stock_in_event_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;

        if let Some((sup_raw, hash_raw)) = existing {
            let sup = slice_to_fixed::<UUID_BYTES>(&sup_raw)?;
            let hash = slice_to_fixed::<HASH_BYTES>(&hash_raw)?;
            if sup == binding.supplier_id && hash == binding.receipt_blake3 {
                return Ok(());
            }
            return Err(NeuroMemoryError::InvalidSupplierRecord);
        }

        conn.execute(
            "INSERT INTO owner_supplier_receipts
             (tenant_id, stock_in_event_id, supplier_id, receipt_blake3, recorded_at_us)
             VALUES (?1, ?2, ?3, ?4, ?5);",
            params![
                tenant.as_slice(),
                binding.stock_in_event_id.as_slice(),
                binding.supplier_id.as_slice(),
                binding.receipt_blake3.as_slice(),
                binding.recorded_at_us,
            ],
        )
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        Ok(())
    }

    /// Reads the `BLAKE3` receipt binding for one `stock_in` `event_id` within the active tenant.
    pub fn get_supplier_receipt(
        &self,
        token: &SessionEpochToken,
        stock_in_event_id: &[u8; UUID_BYTES],
    ) -> Result<Option<SupplierReceiptBinding>, NeuroMemoryError> {
        ensure_non_zero(stock_in_event_id)?;
        let conn = self.conn_for(token)?;
        let row: Option<(Vec<u8>, Vec<u8>, i64)> = conn
            .query_row(
                "SELECT supplier_id, receipt_blake3, recorded_at_us
                 FROM owner_supplier_receipts
                 WHERE tenant_id = ?1 AND stock_in_event_id = ?2;",
                params![token.tenant_id().as_slice(), stock_in_event_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;

        let Some((sup_raw, hash_raw, recorded_at_us)) = row else {
            return Ok(None);
        };
        Ok(Some(SupplierReceiptBinding {
            stock_in_event_id: *stock_in_event_id,
            supplier_id: slice_to_fixed::<UUID_BYTES>(&sup_raw)?,
            receipt_blake3: slice_to_fixed::<HASH_BYTES>(&hash_raw)?,
            recorded_at_us,
        }))
    }

    /// Records one normalized supplier cost observation (idempotent replay per `stock_in` + item).
    /// Automatically reactivates a dismissed bonus guard when a newer bonus is observed.
    pub fn record_supplier_price_observation(
        &self,
        token: &SessionEpochToken,
        obs: &SupplierPriceObservation,
    ) -> Result<(), NeuroMemoryError> {
        validate_observation(obs)?;
        let conn = self.conn_for(token)?;
        let tenant = token.tenant_id();
        conn.execute(
            "INSERT INTO owner_supplier_price_history
             (tenant_id, stock_in_event_id, item_id, supplier_id, cost_per_base_minor,
              bonus_qty_scaled, observed_at_us)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(tenant_id, stock_in_event_id, item_id) DO NOTHING;",
            params![
                tenant.as_slice(),
                obs.stock_in_event_id.as_slice(),
                obs.item_id.as_slice(),
                obs.supplier_id.as_slice(),
                obs.cost_per_base_minor,
                obs.bonus_qty_scaled,
                obs.observed_at_us,
            ],
        )
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;

        if obs.bonus_qty_scaled > 0 {
            conn.execute(
                "UPDATE owner_supplier_bonus_guards
                 SET promo_dismissed_at_us = NULL, updated_at_us = ?4
                 WHERE tenant_id = ?1 AND supplier_id = ?2 AND item_id = ?3
                   AND promo_dismissed_at_us IS NOT NULL AND ?4 > promo_dismissed_at_us;",
                params![
                    tenant.as_slice(),
                    obs.supplier_id.as_slice(),
                    obs.item_id.as_slice(),
                    obs.observed_at_us,
                ],
            )
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        }
        Ok(())
    }

    /// Marks the missing-bonus alert as dismissed ("Promo Selesai / Abaikan") for one pair.
    pub fn dismiss_supplier_bonus_guard(
        &self,
        token: &SessionEpochToken,
        supplier_id: &[u8; UUID_BYTES],
        item_id: &[u8; UUID_BYTES],
        dismissed_at_us: i64,
    ) -> Result<(), NeuroMemoryError> {
        ensure_non_zero(supplier_id)?;
        ensure_non_zero(item_id)?;
        if dismissed_at_us < 0 {
            return Err(NeuroMemoryError::InvalidSupplierRecord);
        }
        let conn = self.conn_for(token)?;
        conn.execute(
            "INSERT INTO owner_supplier_bonus_guards
             (tenant_id, supplier_id, item_id, promo_dismissed_at_us, updated_at_us)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT(tenant_id, supplier_id, item_id) DO UPDATE SET
                 promo_dismissed_at_us = excluded.promo_dismissed_at_us,
                 updated_at_us = excluded.updated_at_us;",
            params![
                token.tenant_id().as_slice(),
                supplier_id.as_slice(),
                item_id.as_slice(),
                dismissed_at_us,
            ],
        )
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        Ok(())
    }

    /// Fetches historical supplier cost and bonus reference data for one item as of `as_of_us`.
    pub fn query_supplier_comparison(
        &self,
        token: &SessionEpochToken,
        supplier_id: &[u8; UUID_BYTES],
        item_id: &[u8; UUID_BYTES],
        as_of_us: i64,
        exclude_event_id: Option<&[u8; UUID_BYTES]>,
    ) -> Result<SupplierComparisonSnapshot, NeuroMemoryError> {
        ensure_non_zero(supplier_id)?;
        ensure_non_zero(item_id)?;
        if as_of_us < 0 {
            return Err(NeuroMemoryError::InvalidSupplierRecord);
        }
        let conn = self.conn_for(token)?;
        let tenant = token.tenant_id();
        let exclude_blob = exclude_event_id.map(|id| id.as_slice());
        let window_start = as_of_us.saturating_sub(THIRTY_DAYS_MICROS);

        let last_same: Option<(i64, i64)> = conn
            .query_row(
                "SELECT cost_per_base_minor, observed_at_us
                 FROM owner_supplier_price_history
                 WHERE tenant_id = ?1 AND supplier_id = ?2 AND item_id = ?3
                   AND observed_at_us <= ?4
                   AND (?5 IS NULL OR stock_in_event_id != ?5)
                 ORDER BY observed_at_us DESC, stock_in_event_id DESC
                 LIMIT 1;",
                params![
                    tenant.as_slice(),
                    supplier_id.as_slice(),
                    item_id.as_slice(),
                    as_of_us,
                    exclude_blob,
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;

        let cheapest_30d: Option<(i64, Vec<u8>)> = conn
            .query_row(
                "SELECT cost_per_base_minor, supplier_id
                 FROM owner_supplier_price_history
                 WHERE tenant_id = ?1 AND item_id = ?2
                   AND observed_at_us >= ?3 AND observed_at_us <= ?4
                   AND (?5 IS NULL OR stock_in_event_id != ?5)
                 ORDER BY cost_per_base_minor ASC, observed_at_us DESC, stock_in_event_id DESC
                 LIMIT 1;",
                params![
                    tenant.as_slice(),
                    item_id.as_slice(),
                    window_start,
                    as_of_us,
                    exclude_blob,
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;

        let had_bonus_i64: i64 = conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM owner_supplier_price_history
                     WHERE tenant_id = ?1 AND supplier_id = ?2 AND item_id = ?3
                       AND observed_at_us <= ?4 AND bonus_qty_scaled > 0
                       AND (?5 IS NULL OR stock_in_event_id != ?5)
                 );",
                params![
                    tenant.as_slice(),
                    supplier_id.as_slice(),
                    item_id.as_slice(),
                    as_of_us,
                    exclude_blob,
                ],
                |r| r.get(0),
            )
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;

        let promo_dismissed_at_us: Option<i64> = conn
            .query_row(
                "SELECT promo_dismissed_at_us FROM owner_supplier_bonus_guards
                 WHERE tenant_id = ?1 AND supplier_id = ?2 AND item_id = ?3;",
                params![
                    tenant.as_slice(),
                    supplier_id.as_slice(),
                    item_id.as_slice()
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?
            .flatten();

        let (cheapest_minor, cheapest_sup) = match cheapest_30d {
            Some((cost, sup_raw)) => (Some(cost), Some(slice_to_fixed::<UUID_BYTES>(&sup_raw)?)),
            None => (None, None),
        };
        Ok(SupplierComparisonSnapshot {
            last_same_supplier_cost_minor: last_same.map(|(c, _)| c),
            last_same_supplier_at_us: last_same.map(|(_, t)| t),
            cheapest_30d_any_supplier_minor: cheapest_minor,
            cheapest_30d_supplier_id: cheapest_sup,
            had_prior_bonus_from_supplier: had_bonus_i64 != 0,
            promo_dismissed_at_us,
        })
    }

    /// Lists recent normalized supplier price observations for one item, capped at
    /// `MAX_SUPPLIER_PRICE_HISTORY_LIST`.
    pub fn list_supplier_price_history(
        &self,
        token: &SessionEpochToken,
        item_id: &[u8; UUID_BYTES],
        limit: usize,
    ) -> Result<Vec<SupplierPriceObservation>, NeuroMemoryError> {
        ensure_non_zero(item_id)?;
        let capped = limit.min(MAX_SUPPLIER_PRICE_HISTORY_LIST);
        if capped == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 =
            i64::try_from(capped).map_err(|_| NeuroMemoryError::InvalidSupplierRecord)?;
        let conn = self.conn_for(token)?;
        let mut stmt = conn
            .prepare(
                "SELECT stock_in_event_id, supplier_id, cost_per_base_minor,
                        bonus_qty_scaled, observed_at_us
                 FROM owner_supplier_price_history
                 WHERE tenant_id = ?1 AND item_id = ?2
                 ORDER BY observed_at_us DESC, stock_in_event_id DESC
                 LIMIT ?3;",
            )
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        let rows = stmt
            .query_map(
                params![token.tenant_id().as_slice(), item_id.as_slice(), limit_i64],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        let mut out = Vec::new();
        for row in rows {
            let (ev_raw, sup_raw, cost, bonus, ts) =
                row.map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
            out.push(SupplierPriceObservation {
                stock_in_event_id: slice_to_fixed::<UUID_BYTES>(&ev_raw)?,
                item_id: *item_id,
                supplier_id: slice_to_fixed::<UUID_BYTES>(&sup_raw)?,
                cost_per_base_minor: cost,
                bonus_qty_scaled: bonus,
                observed_at_us: ts,
            });
        }
        Ok(out)
    }

    /// Prunes price-history observations strictly older than 365 days relative to `now_us`.
    /// Never removes `owner_supplier_receipts` AP dispute evidence or active bonus guards.
    pub fn prune_expired_supplier_price_history(
        &self,
        token: &SessionEpochToken,
        now_us: i64,
    ) -> Result<usize, NeuroMemoryError> {
        if now_us < 0 {
            return Err(NeuroMemoryError::InvalidSupplierRecord);
        }
        let cutoff = now_us.saturating_sub(SUPPLIER_PRICE_HISTORY_RETENTION_MICROS);
        let conn = self.conn_for(token)?;
        let deleted = conn
            .execute(
                "DELETE FROM owner_supplier_price_history
                 WHERE tenant_id = ?1 AND observed_at_us < ?2;",
                params![token.tenant_id().as_slice(), cutoff],
            )
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        Ok(deleted)
    }
}
