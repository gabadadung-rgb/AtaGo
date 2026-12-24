//! AtaGO pure Rust neuro-symbolic core (`0 MB` ML, zero floats, `#![forbid(unsafe_code)]`).
//!
//! Strictly isolated from `atago-core` (`admit()`), networking, and ledger writes (ADR-0172).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

mod aho_corasick;
pub mod cluster_priors;
mod cluster_priors_data;
pub mod constants;
pub mod critic;
pub mod draft_ticket;
pub mod error;
mod fuzzy_search;
pub mod hdc;
pub mod holes;
pub mod layout_ast;
pub mod lexical_index;
pub mod math;
pub mod ocr_solver;
pub mod ports;
pub mod role_bridge;
pub mod role_context;
pub mod router;

pub use cluster_priors::{
    cluster_prior_pack, BusinessCluster, ClusterPriorPack, ColumnRoleHint, StaticColumnHint,
    StaticLexicalMapping, ALL_BUSINESS_CLUSTERS, MAX_NORMALIZED_PHRASE_BYTES,
};
pub use critic::{
    contains_injection_directive, validate_cashier_ticket, validate_owner_ticket, CriticConfig,
    CriticVerdict, CriticWarning, CriticWarningKind,
};
pub use draft_ticket::{BootstrapItemDraft, DraftLine, DraftTicket, DraftTotals, LinePricing};
pub use error::NeuroError;
pub use hdc::HyperVector;
pub use holes::{CropBbox, FieldProof, MatchedSku, SourceTier, TypedHole, TypedHoleKind};
pub use layout_ast::{build_layout_ast, ColumnBands, LayoutAst, LayoutRow, OcrToken};
pub use lexical_index::{
    AliasHint, CatalogMatcher, CompactAhoCorasick, SkuMatchCandidate, SkuMatchOutcome,
};
pub use math::{
    compute_grand_total, compute_line_total, deviation_bps, divide_half_up_u128,
    scale_amount_half_up,
};
pub use ocr_solver::{
    parse_minor_exact, parse_qty_scaled_exact, parse_signed_minor_exact, solve_document_totals,
    solve_line_algebra, LineSolveOutcome, RawLineCandidate, RawTotalsCandidate, TotalsSolveOutcome,
};
pub use ports::{
    CancelFlag, HeavyBrainLineProposal, HeavyBrainPort, HeavyBrainRequest, HeavyBrainResponse,
    NullHeavyBrain,
};
pub use role_bridge::{CashierScope, NeuroRoleScope, OwnerScope, RoleScopedNeuroBridge};
pub use role_context::{
    CashierCatalogEntry, CashierContextView, NeuroRoleKind, OwnerContextView, OwnerCostEntry,
    SessionEpochToken,
};
pub use router::{
    route_cashier_document, route_owner_document, DocumentIntent, RouteOutcome, RouteRequest,
};
