//! Proof-carrying coordinates, source tiers, and typed ambiguity holes (ADR-0172).

use crate::constants::{
    BPS_SCALE, COORD_SCALE, HASH_BYTES, MAX_INPUT_TEXT_BYTES, MAX_SUGGESTED_NAME_BYTES, UUID_BYTES,
};
use crate::error::NeuroError;

/// Validates non-empty UTF-8 text within byte limit and free of control characters.
pub(crate) fn validate_bounded_text(value: &str, max_bytes: usize) -> Result<(), NeuroError> {
    if value.trim().is_empty() || value.len() > max_bytes {
        return Err(NeuroError::InvalidTextField);
    }
    if value.chars().any(char::is_control) {
        return Err(NeuroError::InvalidTextField);
    }
    Ok(())
}

/// Validates optional bounded text (`None` passes; `Some` must pass `validate_bounded_text`).
pub(crate) fn validate_optional_text(
    value: Option<&str>,
    max_bytes: usize,
) -> Result<(), NeuroError> {
    match value {
        Some(text) => validate_bounded_text(text, max_bytes),
        None => Ok(()),
    }
}

/// Rejects an all-zero 16-byte identifier.
pub(crate) fn require_non_zero_id(id: &[u8; UUID_BYTES]) -> Result<(), NeuroError> {
    if id.iter().all(|b| *b == 0) {
        return Err(NeuroError::ZeroItemId);
    }
    Ok(())
}

/// Integer bounding box normalized to `0..=10_000` (zero floats).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CropBbox {
    x: u16,
    y: u16,
    w: u16,
    h: u16,
}

impl CropBbox {
    /// Constructs a validated bounding box with `x + w <= 10_000` and `y + h <= 10_000`.
    pub fn new(x: u16, y: u16, w: u16, h: u16) -> Result<Self, NeuroError> {
        let scale = u32::from(COORD_SCALE);
        let right = u32::from(x)
            .checked_add(u32::from(w))
            .ok_or(NeuroError::InvalidCoordinate)?;
        let bottom = u32::from(y)
            .checked_add(u32::from(h))
            .ok_or(NeuroError::InvalidCoordinate)?;
        if right > scale || bottom > scale {
            return Err(NeuroError::InvalidCoordinate);
        }
        Ok(Self { x, y, w, h })
    }

    pub const fn x(&self) -> u16 {
        self.x
    }

    pub const fn y(&self) -> u16 {
        self.y
    }

    pub const fn w(&self) -> u16 {
        self.w
    }

    pub const fn h(&self) -> u16 {
        self.h
    }
}

/// Origin stage that produced a draft field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTier {
    Tier0Exact,
    Tier0Alias,
    AlgebraicRepair,
    CrystallizedDag,
    HeavyBrainEscalation,
    HumanManual,
}

/// Provenance proof attached to every draft field and ticket (anti-TOCTOU).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldProof {
    bbox: CropBbox,
    source_tier: SourceTier,
    confidence_bps: u16,
    epoch_session_gen: u64,
    catalog_snapshot_hash: [u8; HASH_BYTES],
}

impl FieldProof {
    /// Constructs a validated field proof bound to a non-zero session generation.
    pub fn new(
        bbox: CropBbox,
        source_tier: SourceTier,
        confidence_bps: u16,
        epoch_session_gen: u64,
        catalog_snapshot_hash: [u8; HASH_BYTES],
    ) -> Result<Self, NeuroError> {
        if confidence_bps > BPS_SCALE {
            return Err(NeuroError::InvalidConfidence);
        }
        if epoch_session_gen == 0 {
            return Err(NeuroError::InvalidEpochSession);
        }
        Ok(Self {
            bbox,
            source_tier,
            confidence_bps,
            epoch_session_gen,
            catalog_snapshot_hash,
        })
    }

    pub const fn bbox(&self) -> CropBbox {
        self.bbox
    }

    pub const fn source_tier(&self) -> SourceTier {
        self.source_tier
    }

    pub const fn confidence_bps(&self) -> u16 {
        self.confidence_bps
    }

    pub const fn epoch_session_gen(&self) -> u64 {
        self.epoch_session_gen
    }

    pub const fn catalog_snapshot_hash(&self) -> &[u8; HASH_BYTES] {
        &self.catalog_snapshot_hash
    }

    /// Returns `Ok(())` only if epoch generation and catalog snapshot match the anchor proof.
    pub fn ensure_bound_to(&self, anchor: &Self) -> Result<(), NeuroError> {
        if self.epoch_session_gen != anchor.epoch_session_gen {
            return Err(NeuroError::StaleEpochSession);
        }
        if self.catalog_snapshot_hash != anchor.catalog_snapshot_hash {
            return Err(NeuroError::StaleEpochSession);
        }
        Ok(())
    }
}

/// SKU match state enforcing Zero Hallucinated SKU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchedSku {
    CatalogItem([u8; UUID_BYTES]),
    UnmappedNewItem { suggested_name: String },
}

impl MatchedSku {
    /// Wraps an existing non-zero catalog item ID.
    pub fn catalog_item(item_id: [u8; UUID_BYTES]) -> Result<Self, NeuroError> {
        require_non_zero_id(&item_id)?;
        Ok(Self::CatalogItem(item_id))
    }

    /// Marks an item as explicitly unmapped for owner review/onboarding.
    pub fn unmapped(suggested_name: String) -> Result<Self, NeuroError> {
        validate_bounded_text(&suggested_name, MAX_SUGGESTED_NAME_BYTES)?;
        Ok(Self::UnmappedNewItem { suggested_name })
    }

    /// Re-validates invariants on an already constructed value.
    pub fn validate(&self) -> Result<(), NeuroError> {
        match self {
            Self::CatalogItem(id) => require_non_zero_id(id),
            Self::UnmappedNewItem { suggested_name } => {
                validate_bounded_text(suggested_name, MAX_SUGGESTED_NAME_BYTES)
            }
        }
    }
}

/// Classification of an unresolved ambiguity escalated to `HeavyBrainPort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypedHoleKind {
    AmbiguousTextLine,
    UnresolvedSku,
    MissingUnitOrQty,
    LowConfidenceTotal,
}

/// Untrusted data-plane snippet representing a single typed hole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedHole {
    hole_id: u32,
    kind: TypedHoleKind,
    bbox: CropBbox,
    untrusted_snippet: String,
    proof: FieldProof,
}

impl TypedHole {
    /// Constructs a bounded typed hole without mixing untrusted text into instructions.
    pub fn new(
        hole_id: u32,
        kind: TypedHoleKind,
        bbox: CropBbox,
        untrusted_snippet: String,
        proof: FieldProof,
    ) -> Result<Self, NeuroError> {
        validate_bounded_text(&untrusted_snippet, MAX_INPUT_TEXT_BYTES)?;
        Ok(Self {
            hole_id,
            kind,
            bbox,
            untrusted_snippet,
            proof,
        })
    }

    pub const fn hole_id(&self) -> u32 {
        self.hole_id
    }

    pub const fn kind(&self) -> TypedHoleKind {
        self.kind
    }

    pub const fn bbox(&self) -> CropBbox {
        self.bbox
    }

    pub fn untrusted_snippet(&self) -> &str {
        &self.untrusted_snippet
    }

    pub const fn proof(&self) -> &FieldProof {
        &self.proof
    }
}
