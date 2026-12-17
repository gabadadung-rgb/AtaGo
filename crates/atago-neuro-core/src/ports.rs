//! Boundary trait `HeavyBrainPort` and cooperative cancellation flag (ADR-0172).
//!
//! No networking or ML runtime exists in `atago-neuro-core`; concrete adapters
//! live in `13B` (OS sensors / Cloud VLM) and `13C` (`RWKV-7` / `LAN Tensor-Swarm`).

use std::sync::atomic::{AtomicBool, Ordering};

use crate::constants::{HASH_BYTES, MAX_TYPED_HOLES};
use crate::error::NeuroError;
use crate::holes::TypedHole;
use crate::role_context::NeuroRoleKind;

/// Lock-free cancellation flag guaranteeing rapid fail-open to manual cashier input.
#[derive(Debug, Default)]
pub struct CancelFlag(AtomicBool);

impl CancelFlag {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Bounded escalation request carrying only typed ambiguity holes (never full HPP/catalog).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeavyBrainRequest {
    epoch_session_gen: u64,
    catalog_snapshot_hash: [u8; HASH_BYTES],
    role: NeuroRoleKind,
    holes: Vec<TypedHole>,
    hard_deadline_ms: u32,
}

impl HeavyBrainRequest {
    /// Builds a validated escalation request bound to the caller's session generation.
    pub fn new(
        epoch_session_gen: u64,
        catalog_snapshot_hash: [u8; HASH_BYTES],
        role: NeuroRoleKind,
        holes: Vec<TypedHole>,
        hard_deadline_ms: u32,
    ) -> Result<Self, NeuroError> {
        if epoch_session_gen == 0 {
            return Err(NeuroError::InvalidEpochSession);
        }
        if holes.is_empty() || holes.len() > MAX_TYPED_HOLES {
            return Err(NeuroError::CardinalityExceeded);
        }
        if hard_deadline_ms == 0 {
            return Err(NeuroError::InvalidDraftTicket);
        }
        Ok(Self {
            epoch_session_gen,
            catalog_snapshot_hash,
            role,
            holes,
            hard_deadline_ms,
        })
    }

    pub const fn epoch_session_gen(&self) -> u64 {
        self.epoch_session_gen
    }

    pub const fn catalog_snapshot_hash(&self) -> &[u8; HASH_BYTES] {
        &self.catalog_snapshot_hash
    }

    pub const fn role(&self) -> NeuroRoleKind {
        self.role
    }

    pub fn holes(&self) -> &[TypedHole] {
        &self.holes
    }

    pub const fn hard_deadline_ms(&self) -> u32 {
        self.hard_deadline_ms
    }
}

/// Raw untrusted extraction returned by a `HeavyBrainPort` adapter (SKU matched locally).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeavyBrainLineProposal {
    pub hole_id: u32,
    pub untrusted_item_text: String,
    pub qty_scaled: u64,
    pub uom_code: String,
    pub unit_price_minor: i64,
    pub confidence_bps: u16,
}

/// Epoch-bound response containing raw proposals awaiting local `SymbolicCritic` verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeavyBrainResponse {
    pub epoch_session_gen: u64,
    pub proposals: Vec<HeavyBrainLineProposal>,
}

/// Swappable backend boundary separating `13A`/`13B` MVP from `13C` sovereign local engines.
pub trait HeavyBrainPort {
    fn resolve_holes(
        &self,
        request: &HeavyBrainRequest,
        cancel: &CancelFlag,
    ) -> Result<HeavyBrainResponse, NeuroError>;
}

/// Offline no-op adapter enforcing fail-open fallback when no heavy model is active.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullHeavyBrain;

impl HeavyBrainPort for NullHeavyBrain {
    fn resolve_holes(
        &self,
        _request: &HeavyBrainRequest,
        cancel: &CancelFlag,
    ) -> Result<HeavyBrainResponse, NeuroError> {
        if cancel.is_cancelled() {
            return Err(NeuroError::OperationCancelled);
        }
        Err(NeuroError::HeavyBrainUnavailable)
    }
}
