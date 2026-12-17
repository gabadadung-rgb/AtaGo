//! Role-scoped context views enforcing compile-time Zero-HPP separation (ADR-0172).

use std::collections::BTreeSet;
use std::fmt;

use zeroize::Zeroize;

use crate::constants::{
    HASH_BYTES, MAX_CATALOG_ITEMS_IN_CONTEXT, MAX_ITEM_NAME_BYTES, MAX_OWNER_COST_ENTRIES,
    MAX_SKU_BYTES, MAX_UOM_CODE_BYTES, UUID_BYTES,
};
use crate::error::NeuroError;
use crate::holes::{require_non_zero_id, validate_bounded_text, validate_optional_text};

/// Runtime role classification paired with compile-time typestate scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeuroRoleKind {
    Cashier,
    Owner,
}

/// Anti-TOCTOU session anchor binding tenant, actor, location, role, generation, and snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionEpochToken {
    tenant_id: [u8; UUID_BYTES],
    actor_id: [u8; UUID_BYTES],
    location_id: [u8; UUID_BYTES],
    role: NeuroRoleKind,
    epoch_session_gen: u64,
    catalog_snapshot_hash: [u8; HASH_BYTES],
}

impl SessionEpochToken {
    /// Constructs a validated epoch token (`epoch_session_gen >= 1`, non-zero IDs).
    pub fn new(
        tenant_id: [u8; UUID_BYTES],
        actor_id: [u8; UUID_BYTES],
        location_id: [u8; UUID_BYTES],
        role: NeuroRoleKind,
        epoch_session_gen: u64,
        catalog_snapshot_hash: [u8; HASH_BYTES],
    ) -> Result<Self, NeuroError> {
        require_non_zero_id(&tenant_id)?;
        require_non_zero_id(&actor_id)?;
        require_non_zero_id(&location_id)?;
        if epoch_session_gen == 0 {
            return Err(NeuroError::InvalidEpochSession);
        }
        Ok(Self {
            tenant_id,
            actor_id,
            location_id,
            role,
            epoch_session_gen,
            catalog_snapshot_hash,
        })
    }

    pub const fn tenant_id(&self) -> &[u8; UUID_BYTES] {
        &self.tenant_id
    }

    pub const fn actor_id(&self) -> &[u8; UUID_BYTES] {
        &self.actor_id
    }

    pub const fn location_id(&self) -> &[u8; UUID_BYTES] {
        &self.location_id
    }

    pub const fn role(&self) -> NeuroRoleKind {
        self.role
    }

    pub const fn epoch_session_gen(&self) -> u64 {
        self.epoch_session_gen
    }

    pub const fn catalog_snapshot_hash(&self) -> &[u8; HASH_BYTES] {
        &self.catalog_snapshot_hash
    }
}

/// Cashier-safe catalog entry (mirrors `CatalogItem` / `CatalogItemView`, zero HPP fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CashierCatalogEntry {
    pub item_id: [u8; UUID_BYTES],
    pub base_uom_code: String,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub stock_qty_scaled: i64,
    pub oversell_flag: bool,
    pub is_active: bool,
}

impl CashierCatalogEntry {
    /// Validates identifier, bounded UTF-8 strings, and non-negative selling price.
    pub fn validate(&self) -> Result<(), NeuroError> {
        require_non_zero_id(&self.item_id)?;
        validate_bounded_text(&self.base_uom_code, MAX_UOM_CODE_BYTES)?;
        validate_optional_text(self.sku.as_deref(), MAX_SKU_BYTES)?;
        validate_optional_text(self.item_name.as_deref(), MAX_ITEM_NAME_BYTES)?;
        if let Some(price) = self.selling_price_minor {
            if price < 0 {
                return Err(NeuroError::InvalidAmount);
            }
        }
        Ok(())
    }
}

/// Cashier-scoped context view strictly devoid of HPP, margin, or payout data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CashierContextView {
    token: SessionEpochToken,
    catalog: Vec<CashierCatalogEntry>,
    rounding_step_minor: i64,
}

impl CashierContextView {
    /// Builds a validated cashier context snapshot with unique catalog item IDs.
    pub fn new(
        token: SessionEpochToken,
        catalog: Vec<CashierCatalogEntry>,
        rounding_step_minor: i64,
    ) -> Result<Self, NeuroError> {
        if catalog.len() > MAX_CATALOG_ITEMS_IN_CONTEXT {
            return Err(NeuroError::CatalogContextFull);
        }
        if rounding_step_minor < 0 {
            return Err(NeuroError::InvalidAmount);
        }
        let mut seen = BTreeSet::new();
        for entry in &catalog {
            entry.validate()?;
            if !seen.insert(entry.item_id) {
                return Err(NeuroError::DuplicateItemId);
            }
        }
        Ok(Self {
            token,
            catalog,
            rounding_step_minor,
        })
    }

    pub const fn token(&self) -> &SessionEpochToken {
        &self.token
    }

    pub fn catalog(&self) -> &[CashierCatalogEntry] {
        &self.catalog
    }

    pub const fn rounding_step_minor(&self) -> i64 {
        self.rounding_step_minor
    }

    /// Finds an active or inactive catalog item strictly by exact 16-byte ID.
    pub fn find_item(&self, item_id: &[u8; UUID_BYTES]) -> Option<&CashierCatalogEntry> {
        self.catalog.iter().find(|entry| &entry.item_id == item_id)
    }

    pub(crate) fn take_catalog_for_downgrade(&mut self) -> (Vec<CashierCatalogEntry>, i64) {
        (std::mem::take(&mut self.catalog), self.rounding_step_minor)
    }
}

/// Owner-only cost row (mirrors `OwnerCostRecord` / `OwnerCostItemView`).
/// `Debug` redacts cost/margin/payout values and `Drop` zeroizes RAM.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnerCostEntry {
    item_id: [u8; UUID_BYTES],
    cost_price_minor: Option<i64>,
    selling_price_minor: Option<i64>,
    margin_minor: Option<i64>,
    payout_minor: i64,
    cost_hlc_us: i64,
}

impl OwnerCostEntry {
    /// Constructs a validated owner-only cost row.
    pub fn new(
        item_id: [u8; UUID_BYTES],
        cost_price_minor: Option<i64>,
        selling_price_minor: Option<i64>,
        margin_minor: Option<i64>,
        payout_minor: i64,
        cost_hlc_us: i64,
    ) -> Result<Self, NeuroError> {
        require_non_zero_id(&item_id)?;
        Ok(Self {
            item_id,
            cost_price_minor,
            selling_price_minor,
            margin_minor,
            payout_minor,
            cost_hlc_us,
        })
    }

    pub const fn item_id(&self) -> &[u8; UUID_BYTES] {
        &self.item_id
    }

    pub const fn cost_price_minor(&self) -> Option<i64> {
        self.cost_price_minor
    }

    pub const fn selling_price_minor(&self) -> Option<i64> {
        self.selling_price_minor
    }

    pub const fn margin_minor(&self) -> Option<i64> {
        self.margin_minor
    }

    pub const fn payout_minor(&self) -> i64 {
        self.payout_minor
    }

    pub const fn cost_hlc_us(&self) -> i64 {
        self.cost_hlc_us
    }
}

impl fmt::Debug for OwnerCostEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerCostEntry")
            .field("item_id", &self.item_id)
            .finish_non_exhaustive()
    }
}

impl Zeroize for OwnerCostEntry {
    fn zeroize(&mut self) {
        self.item_id.zeroize();
        self.cost_price_minor.zeroize();
        self.selling_price_minor.zeroize();
        self.margin_minor.zeroize();
        self.payout_minor.zeroize();
        self.cost_hlc_us.zeroize();
    }
}

impl Drop for OwnerCostEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Owner-scoped context view carrying cost entries zeroized on drop or lock.
pub struct OwnerContextView {
    cashier: CashierContextView,
    cost_entries: Vec<OwnerCostEntry>,
}

impl OwnerContextView {
    /// Builds a validated owner context view requiring `NeuroRoleKind::Owner`.
    pub fn new(
        cashier: CashierContextView,
        cost_entries: Vec<OwnerCostEntry>,
    ) -> Result<Self, NeuroError> {
        if cashier.token().role() != NeuroRoleKind::Owner {
            return Err(NeuroError::OwnerRoleRequired);
        }
        if cost_entries.len() > MAX_OWNER_COST_ENTRIES {
            return Err(NeuroError::CatalogContextFull);
        }
        let mut seen = BTreeSet::new();
        for entry in &cost_entries {
            require_non_zero_id(entry.item_id())?;
            if !seen.insert(*entry.item_id()) {
                return Err(NeuroError::DuplicateItemId);
            }
        }
        Ok(Self {
            cashier,
            cost_entries,
        })
    }

    pub const fn cashier(&self) -> &CashierContextView {
        &self.cashier
    }

    pub fn cost_entries(&self) -> &[OwnerCostEntry] {
        &self.cost_entries
    }

    pub(crate) fn zeroize_and_extract_cashier_data(
        mut self,
    ) -> ([u8; UUID_BYTES], Vec<CashierCatalogEntry>, i64) {
        self.zeroize_costs();
        let tenant_id = *self.cashier.token().tenant_id();
        let (catalog, rounding_step_minor) = self.cashier.take_catalog_for_downgrade();
        (tenant_id, catalog, rounding_step_minor)
    }

    fn zeroize_costs(&mut self) {
        for entry in &mut self.cost_entries {
            entry.zeroize();
        }
        self.cost_entries.clear();
    }
}

impl fmt::Debug for OwnerContextView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerContextView")
            .field("cashier", &self.cashier)
            .field("cost_entry_count", &self.cost_entries.len())
            .finish_non_exhaustive()
    }
}

impl Drop for OwnerContextView {
    fn drop(&mut self) {
        self.zeroize_costs();
    }
}
