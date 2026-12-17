//! Deterministic read-only cluster prior packs across the 8 AtaGO business clusters (ADR-0173).
//!
//! Zero ML weights, zero heap tables at rest, and strictly read-only from day zero.

use crate::cluster_priors_data::{
    BUILDING_PACK, FNB_PACK, LAUNDRY_PACK, PHARMACY_PACK, PPOB_PACK, RETURNABLE_PACK, SEMBAKO_PACK,
    WORKSHOP_PACK,
};

/// Maximum output byte length produced by `ClusterPriorPack::normalize_phrase_tokens`.
pub const MAX_NORMALIZED_PHRASE_BYTES: usize = 256;

/// Eight canonical AtaGO merchant business clusters (`ADR-0172`, `ADR-0173`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BusinessCluster {
    Sembako,
    BuildingMaterials,
    FoodAndBeverage,
    Pharmacy,
    WorkshopElectronics,
    ReturnableContainer,
    Ppob,
    LaundryServices,
}

/// Complete ordered list of all eight AtaGO business clusters.
pub const ALL_BUSINESS_CLUSTERS: [BusinessCluster; 8] = [
    BusinessCluster::Sembako,
    BusinessCluster::BuildingMaterials,
    BusinessCluster::FoodAndBeverage,
    BusinessCluster::Pharmacy,
    BusinessCluster::WorkshopElectronics,
    BusinessCluster::ReturnableContainer,
    BusinessCluster::Ppob,
    BusinessCluster::LaundryServices,
];

/// Structural role of a receipt/invoice column header token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColumnRoleHint {
    ItemName,
    Quantity,
    Unit,
    UnitPrice,
    LineTotal,
    Discount,
    Tax,
    GrandTotal,
}

/// Static read-only mapping from noisy/slang token to canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticLexicalMapping {
    pub token: &'static str,
    pub canonical: &'static str,
}

/// Static read-only mapping from column header keyword to structural role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticColumnHint {
    pub header_token: &'static str,
    pub role: ColumnRoleHint,
}

/// Read-only deterministic prior pack for a single AtaGO business cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterPriorPack {
    pub cluster: BusinessCluster,
    pub code: &'static str,
    pub uom_aliases: &'static [StaticLexicalMapping],
    pub slang_hints: &'static [StaticLexicalMapping],
    pub column_hints: &'static [StaticColumnHint],
}

impl BusinessCluster {
    /// Returns the stable ASCII identifier for this business cluster.
    pub const fn code(self) -> &'static str {
        cluster_prior_pack(self).code
    }
}

/// Returns the static read-only prior pack for a given business cluster.
pub const fn cluster_prior_pack(cluster: BusinessCluster) -> ClusterPriorPack {
    match cluster {
        BusinessCluster::Sembako => SEMBAKO_PACK,
        BusinessCluster::BuildingMaterials => BUILDING_PACK,
        BusinessCluster::FoodAndBeverage => FNB_PACK,
        BusinessCluster::Pharmacy => PHARMACY_PACK,
        BusinessCluster::WorkshopElectronics => WORKSHOP_PACK,
        BusinessCluster::ReturnableContainer => RETURNABLE_PACK,
        BusinessCluster::Ppob => PPOB_PACK,
        BusinessCluster::LaundryServices => LAUNDRY_PACK,
    }
}

fn lookup_mapping(table: &'static [StaticLexicalMapping], raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    for entry in table {
        if entry.token.eq_ignore_ascii_case(trimmed) {
            return Some(entry.canonical);
        }
    }
    None
}

impl ClusterPriorPack {
    /// Resolves a noisy/abbreviated unit token to its canonical UoM label.
    pub fn lookup_uom(&self, raw: &str) -> Option<&'static str> {
        lookup_mapping(self.uom_aliases, raw)
    }

    /// Resolves a local merchant slang/abbreviation token to its canonical phrase.
    pub fn lookup_slang(&self, raw: &str) -> Option<&'static str> {
        lookup_mapping(self.slang_hints, raw)
    }

    /// Resolves a column header token to its structural receipt role.
    pub fn lookup_column_hint(&self, raw: &str) -> Option<ColumnRoleHint> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        for entry in self.column_hints {
            if entry.header_token.eq_ignore_ascii_case(trimmed) {
                return Some(entry.role);
            }
        }
        None
    }

    /// Expands whitespace-separated tokens using cluster UoM and slang priors with a hard cap.
    pub fn normalize_phrase_tokens(&self, phrase: &str) -> String {
        let mut out = String::new();
        for token in phrase.split_whitespace() {
            let expanded = self
                .lookup_uom(token)
                .or_else(|| self.lookup_slang(token))
                .unwrap_or(token);
            let sep_len = usize::from(!out.is_empty());
            if out
                .len()
                .saturating_add(sep_len)
                .saturating_add(expanded.len())
                > MAX_NORMALIZED_PHRASE_BYTES
            {
                break;
            }
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(expanded);
        }
        out
    }
}
