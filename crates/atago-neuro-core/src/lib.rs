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

pub mod constants;
pub mod draft_ticket;
pub mod error;
pub mod holes;
pub mod ports;
pub mod role_bridge;
pub mod role_context;

pub use draft_ticket::{BootstrapItemDraft, DraftLine, DraftTicket, DraftTotals, LinePricing};
pub use error::NeuroError;
pub use holes::{CropBbox, FieldProof, MatchedSku, SourceTier, TypedHole, TypedHoleKind};
pub use ports::{
    CancelFlag, HeavyBrainLineProposal, HeavyBrainPort, HeavyBrainRequest, HeavyBrainResponse,
    NullHeavyBrain,
};
pub use role_bridge::{CashierScope, NeuroRoleScope, OwnerScope, RoleScopedNeuroBridge};
pub use role_context::{
    CashierCatalogEntry, CashierContextView, NeuroRoleKind, OwnerContextView, OwnerCostEntry,
    SessionEpochToken,
};
