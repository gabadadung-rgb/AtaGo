//! Role-separated Episodic Alias Graph and Owner Supplier Structural Priors (ADR-0172).

use std::fmt;

use atago_neuro_core::constants::{
    BPS_SCALE, COORD_SCALE, HASH_BYTES, MAX_INPUT_TEXT_BYTES, MAX_SUPPLIER_LABEL_BYTES, UUID_BYTES,
};
use atago_neuro_core::{contains_injection_directive, AliasHint, ColumnBands, SessionEpochToken};
use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroize;

use crate::error::NeuroMemoryError;
use crate::sqlcipher_store::{CashierMemoryStore, OwnerMemoryStore};

/// Hard per-tenant cap on episodic alias edges stored in one role database.
pub const MAX_ALIAS_EDGES_PER_TENANT: i64 = 4_096;

/// Hard per-tenant cap on owner supplier structural priors.
pub const MAX_SUPPLIER_PRIORS_PER_TENANT: i64 = 512;

/// Owner-only structural prior capturing a supplier's invoice column geometry and default VAT.
#[derive(Clone, PartialEq, Eq)]
pub struct SupplierPrior {
    pub layout_signature: [u8; HASH_BYTES],
    pub supplier_label: String,
    pub column_bands: ColumnBands,
    pub default_tax_bps: u16,
    pub updated_epoch_gen: u64,
}

impl fmt::Debug for SupplierPrior {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupplierPrior")
            .field("layout_signature", &self.layout_signature)
            .field("default_tax_bps", &self.default_tax_bps)
            .finish_non_exhaustive()
    }
}

impl Zeroize for SupplierPrior {
    fn zeroize(&mut self) {
        self.layout_signature.zeroize();
        self.supplier_label.zeroize();
        self.default_tax_bps.zeroize();
        self.updated_epoch_gen.zeroize();
    }
}

impl Drop for SupplierPrior {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn normalize_alias_key(raw: &str) -> Result<String, NeuroMemoryError> {
    if raw.trim().is_empty() || raw.len() > MAX_INPUT_TEXT_BYTES {
        return Err(NeuroMemoryError::InvalidDagStructure);
    }
    if raw.chars().any(char::is_control) || contains_injection_directive(raw) {
        return Err(NeuroMemoryError::InvalidDagStructure);
    }
    let mut out = String::new();
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return Err(NeuroMemoryError::InvalidDagStructure);
    }
    Ok(trimmed.to_owned())
}

fn validate_alias_inputs(
    alias_text: &str,
    item_id: &[u8; UUID_BYTES],
    weight_bps: u16,
) -> Result<String, NeuroMemoryError> {
    if item_id.iter().all(|b| *b == 0) || weight_bps > BPS_SCALE {
        return Err(NeuroMemoryError::InvalidDagStructure);
    }
    normalize_alias_key(alias_text)
}

fn upsert_alias_in_table(
    conn: &Connection,
    table: &str,
    token: &SessionEpochToken,
    alias_text: &str,
    item_id: [u8; UUID_BYTES],
    weight_bps: u16,
) -> Result<(), NeuroMemoryError> {
    let alias_norm = validate_alias_inputs(alias_text, &item_id, weight_bps)?;
    let exists_sql = format!("SELECT 1 FROM {table} WHERE tenant_id = ?1 AND alias_norm = ?2;");
    let exists: Option<i64> = conn
        .query_row(
            &exists_sql,
            params![token.tenant_id().as_slice(), &alias_norm],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;

    if exists.is_none() {
        let count_sql = format!("SELECT count(*) FROM {table} WHERE tenant_id = ?1;");
        let count: i64 = conn
            .query_row(&count_sql, params![token.tenant_id().as_slice()], |r| {
                r.get(0)
            })
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        if count >= MAX_ALIAS_EDGES_PER_TENANT {
            return Err(NeuroMemoryError::CapacityExceeded);
        }
    }

    let epoch_i64 = i64::try_from(token.epoch_session_gen())
        .map_err(|_| NeuroMemoryError::InvalidDagStructure)?;
    let upsert_sql = format!(
        "INSERT INTO {table} (tenant_id, alias_norm, alias_display, item_id, weight_bps, updated_epoch_gen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(tenant_id, alias_norm) DO UPDATE SET
           alias_display = excluded.alias_display,
           item_id = excluded.item_id,
           weight_bps = excluded.weight_bps,
           updated_epoch_gen = excluded.updated_epoch_gen;"
    );
    conn.execute(
        &upsert_sql,
        params![
            token.tenant_id().as_slice(),
            alias_norm,
            alias_text.trim(),
            item_id.as_slice(),
            i64::from(weight_bps),
            epoch_i64,
        ],
    )
    .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    Ok(())
}

fn list_aliases_from_table(
    conn: &Connection,
    table: &str,
    token: &SessionEpochToken,
) -> Result<Vec<AliasHint>, NeuroMemoryError> {
    let sql = format!(
        "SELECT alias_display, item_id, weight_bps
         FROM {table}
         WHERE tenant_id = ?1
         ORDER BY alias_norm ASC;"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let rows = stmt
        .query_map(params![token.tenant_id().as_slice()], |row| {
            let alias_text: String = row.get(0)?;
            let id_vec: Vec<u8> = row.get(1)?;
            let weight: i64 = row.get(2)?;
            Ok((alias_text, id_vec, weight))
        })
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;

    let mut out = Vec::new();
    for item in rows {
        let (alias_text, id_vec, weight) =
            item.map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        let item_id: [u8; UUID_BYTES] = id_vec
            .try_into()
            .map_err(|_| NeuroMemoryError::BlobCorrupt)?;
        let weight_bps = u16::try_from(weight).map_err(|_| NeuroMemoryError::BlobCorrupt)?;
        out.push(AliasHint {
            alias_text,
            item_id,
            weight_bps,
        });
    }
    Ok(out)
}

fn validate_supplier_prior(prior: &SupplierPrior) -> Result<(), NeuroMemoryError> {
    if prior.supplier_label.trim().is_empty()
        || prior.supplier_label.len() > MAX_SUPPLIER_LABEL_BYTES
        || prior.supplier_label.chars().any(char::is_control)
        || contains_injection_directive(&prior.supplier_label)
    {
        return Err(NeuroMemoryError::InvalidDagStructure);
    }
    let b = prior.column_bands;
    if b.item_x_max > COORD_SCALE
        || b.qty_x_range.0 > b.qty_x_range.1
        || b.qty_x_range.1 > COORD_SCALE
        || b.price_x_range.0 > b.price_x_range.1
        || b.price_x_range.1 > COORD_SCALE
        || b.total_x_min > COORD_SCALE
        || prior.default_tax_bps > BPS_SCALE
    {
        return Err(NeuroMemoryError::InvalidDagStructure);
    }
    Ok(())
}

impl CashierMemoryStore {
    /// Stores or updates a cashier-scoped SKU alias edge inside `neuro_cashier.db`.
    pub fn upsert_alias(
        &self,
        token: &SessionEpochToken,
        alias_text: &str,
        item_id: [u8; UUID_BYTES],
        weight_bps: u16,
    ) -> Result<(), NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        upsert_alias_in_table(
            conn,
            "cashier_alias_edges",
            token,
            alias_text,
            item_id,
            weight_bps,
        )
    }

    /// Lists all cashier-scoped alias hints in deterministic order.
    pub fn list_aliases(
        &self,
        token: &SessionEpochToken,
    ) -> Result<Vec<AliasHint>, NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        list_aliases_from_table(conn, "cashier_alias_edges", token)
    }

    /// Purges all cashier alias edges and DAG rules for the active tenant.
    pub fn purge_tenant(&self, token: &SessionEpochToken) -> Result<(), NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        conn.execute(
            "DELETE FROM cashier_alias_edges WHERE tenant_id = ?1;",
            params![token.tenant_id().as_slice()],
        )
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        conn.execute(
            "DELETE FROM cashier_dag_rules WHERE tenant_id = ?1;",
            params![token.tenant_id().as_slice()],
        )
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        Ok(())
    }
}

impl OwnerMemoryStore {
    /// Stores or updates an owner-scoped SKU alias edge inside `neuro_owner.db`.
    pub fn upsert_alias(
        &self,
        token: &SessionEpochToken,
        alias_text: &str,
        item_id: [u8; UUID_BYTES],
        weight_bps: u16,
    ) -> Result<(), NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        upsert_alias_in_table(
            conn,
            "owner_alias_edges",
            token,
            alias_text,
            item_id,
            weight_bps,
        )
    }

    /// Lists all owner-scoped alias hints in deterministic order.
    pub fn list_aliases(
        &self,
        token: &SessionEpochToken,
    ) -> Result<Vec<AliasHint>, NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        list_aliases_from_table(conn, "owner_alias_edges", token)
    }

    /// Persists an owner-only supplier structural prior keyed by geometric layout signature.
    pub fn upsert_supplier_prior(
        &self,
        token: &SessionEpochToken,
        prior: &SupplierPrior,
    ) -> Result<(), NeuroMemoryError> {
        validate_supplier_prior(prior)?;
        let conn = self.conn_for(token)?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM owner_supplier_priors WHERE tenant_id = ?1 AND layout_signature = ?2;",
                params![token.tenant_id().as_slice(), prior.layout_signature.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        if exists.is_none() {
            let count: i64 = conn
                .query_row(
                    "SELECT count(*) FROM owner_supplier_priors WHERE tenant_id = ?1;",
                    params![token.tenant_id().as_slice()],
                    |r| r.get(0),
                )
                .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
            if count >= MAX_SUPPLIER_PRIORS_PER_TENANT {
                return Err(NeuroMemoryError::CapacityExceeded);
            }
        }
        let b = prior.column_bands;
        let epoch_i64 = i64::try_from(token.epoch_session_gen())
            .map_err(|_| NeuroMemoryError::InvalidDagStructure)?;
        conn.execute(
            "INSERT INTO owner_supplier_priors (
                tenant_id, layout_signature, supplier_label,
                item_x_max, qty_x_min, qty_x_max, price_x_min, price_x_max, total_x_min,
                default_tax_bps, updated_epoch_gen
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(tenant_id, layout_signature) DO UPDATE SET
               supplier_label = excluded.supplier_label,
               item_x_max = excluded.item_x_max,
               qty_x_min = excluded.qty_x_min,
               qty_x_max = excluded.qty_x_max,
               price_x_min = excluded.price_x_min,
               price_x_max = excluded.price_x_max,
               total_x_min = excluded.total_x_min,
               default_tax_bps = excluded.default_tax_bps,
               updated_epoch_gen = excluded.updated_epoch_gen;",
            params![
                token.tenant_id().as_slice(),
                prior.layout_signature.as_slice(),
                prior.supplier_label.trim(),
                i64::from(b.item_x_max),
                i64::from(b.qty_x_range.0),
                i64::from(b.qty_x_range.1),
                i64::from(b.price_x_range.0),
                i64::from(b.price_x_range.1),
                i64::from(b.total_x_min),
                i64::from(prior.default_tax_bps),
                epoch_i64,
            ],
        )
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        Ok(())
    }

    /// Looks up an owner-only supplier structural prior by layout signature.
    pub fn lookup_supplier_prior(
        &self,
        token: &SessionEpochToken,
        layout_signature: &[u8; HASH_BYTES],
    ) -> Result<Option<SupplierPrior>, NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        let row_opt = conn
            .query_row(
                "SELECT supplier_label, item_x_max, qty_x_min, qty_x_max,
                        price_x_min, price_x_max, total_x_min, default_tax_bps, updated_epoch_gen
                 FROM owner_supplier_priors
                 WHERE tenant_id = ?1 AND layout_signature = ?2;",
                params![token.tenant_id().as_slice(), layout_signature.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, i64>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;

        let Some((label, ix, q0, q1, p0, p1, tx, tax_bps, gen)) = row_opt else {
            return Ok(None);
        };
        Ok(Some(SupplierPrior {
            layout_signature: *layout_signature,
            supplier_label: label,
            column_bands: ColumnBands {
                item_x_max: u16::try_from(ix).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
                qty_x_range: (
                    u16::try_from(q0).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
                    u16::try_from(q1).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
                ),
                price_x_range: (
                    u16::try_from(p0).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
                    u16::try_from(p1).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
                ),
                total_x_min: u16::try_from(tx).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
            },
            default_tax_bps: u16::try_from(tax_bps).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
            updated_epoch_gen: u64::try_from(gen).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
        }))
    }

    /// Purges all owner alias edges, supplier priors, and DAG rules for the active tenant.
    pub fn purge_tenant(&self, token: &SessionEpochToken) -> Result<(), NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        for table in [
            "owner_alias_edges",
            "owner_supplier_priors",
            "owner_dag_rules",
            "owner_supplier_receipts",
            "owner_supplier_price_history",
            "owner_supplier_bonus_guards",
        ] {
            let sql = format!("DELETE FROM {table} WHERE tenant_id = ?1;");
            conn.execute(&sql, params![token.tenant_id().as_slice()])
                .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        }
        Ok(())
    }
}
