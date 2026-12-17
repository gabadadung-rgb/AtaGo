//! Cross-architecture `rkyv` codec for bounded DAG rules (`0` `usize` fields, `0` `unsafe`).
//!
//! Framing layout (`42`-byte header + little-endian `rkyv` payload):
//! `MAGIC ("AGND", 4) || FORMAT_VERSION (u16_le, 2) || PAYLOAD_LEN (u32_le, 4) || BLAKE3 (32) || PAYLOAD`

use atago_neuro_core::constants::{HASH_BYTES, MAX_DAG_BLOB_BYTES, UUID_BYTES};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Serialize};

use crate::dag::{BoundedDagRule, DagNode, DagOp};
use crate::error::NeuroMemoryError;

/// Magic header identifying an AtaGO Neuro DAG blob.
pub const DAG_BLOB_MAGIC: [u8; 4] = *b"AGND";

/// Current binary format version for crystallized DAG blobs.
pub const DAG_BLOB_FORMAT_VERSION: u16 = 1;

/// Fixed byte length of the framing header (`4 + 2 + 4 + 32 = 42`).
pub const DAG_BLOB_HEADER_LEN: usize = 42;

const DAG_ALIGN: usize = 16;
const DAG_HASH_DOMAIN: &[u8] = b"ATAGO_NEURO_DAG_BLOB_V1:";

/// Fixed-width little-endian `rkyv` representation of a DAG operation (zero `usize` fields).
#[derive(Debug, Clone, PartialEq, Eq, Archive, Serialize)]
pub enum DagOpWire {
    MatchLayoutSig {
        expected: [u8; HASH_BYTES],
    },
    MatchColumnBand {
        x_min: u16,
        x_max: u16,
    },
    RewriteToken {
        find: String,
        replace: String,
    },
    MapAlias {
        pattern: String,
        item_id: [u8; UUID_BYTES],
        weight_bps: u16,
    },
    EmitDefaultUom {
        uom_code: String,
    },
    RequireAlgebraExact,
}

/// Fixed-width little-endian `rkyv` representation of one DAG node (zero `usize` fields).
#[derive(Debug, Clone, PartialEq, Eq, Archive, Serialize)]
pub struct DagNodeWire {
    pub op: DagOpWire,
    pub next_on_match: u16,
    pub next_on_miss: u16,
}

/// Fixed-width little-endian `rkyv` representation of a bounded DAG rule (zero `usize` fields).
#[derive(Debug, Clone, PartialEq, Eq, Archive, Serialize)]
pub struct DagRuleWire {
    pub schema_version: u16,
    pub rule_id: [u8; UUID_BYTES],
    pub layout_signature: [u8; HASH_BYTES],
    pub max_steps: u32,
    pub nodes: Vec<DagNodeWire>,
}

/// Aligned, integrity-verified `rkyv` DAG payload backing zero-copy `rkyv::access` reads.
pub struct ValidatedDagBlob {
    aligned: AlignedVec<DAG_ALIGN>,
}

impl ValidatedDagBlob {
    /// Returns a validated zero-copy view into the archived little-endian DAG (`0 unsafe`).
    pub fn view(&self) -> Result<&ArchivedDagRuleWire, NeuroMemoryError> {
        rkyv::access::<ArchivedDagRuleWire, RkyvError>(&self.aligned)
            .map_err(|_| NeuroMemoryError::BlobCorrupt)
    }

    /// Materializes a validated `BoundedDagRule` from the verified archived view.
    pub fn to_rule(&self) -> Result<BoundedDagRule, NeuroMemoryError> {
        let archived = self.view()?;
        let version: u16 = archived.schema_version.into();
        if version != DAG_BLOB_FORMAT_VERSION {
            return Err(NeuroMemoryError::UnsupportedBlobVersion);
        }
        let mut nodes = Vec::with_capacity(archived.nodes.len());
        for node in archived.nodes.iter() {
            let op = match &node.op {
                ArchivedDagOpWire::MatchLayoutSig { expected } => DagOp::MatchLayoutSig {
                    expected: *expected,
                },
                ArchivedDagOpWire::MatchColumnBand { x_min, x_max } => DagOp::MatchColumnBand {
                    x_min: (*x_min).into(),
                    x_max: (*x_max).into(),
                },
                ArchivedDagOpWire::RewriteToken { find, replace } => DagOp::RewriteToken {
                    find: find.as_str().to_owned(),
                    replace: replace.as_str().to_owned(),
                },
                ArchivedDagOpWire::MapAlias {
                    pattern,
                    item_id,
                    weight_bps,
                } => DagOp::MapAlias {
                    pattern: pattern.as_str().to_owned(),
                    item_id: *item_id,
                    weight_bps: (*weight_bps).into(),
                },
                ArchivedDagOpWire::EmitDefaultUom { uom_code } => DagOp::EmitDefaultUom {
                    uom_code: uom_code.as_str().to_owned(),
                },
                ArchivedDagOpWire::RequireAlgebraExact => DagOp::RequireAlgebraExact,
            };
            nodes.push(DagNode {
                op,
                next_on_match: node.next_on_match.into(),
                next_on_miss: node.next_on_miss.into(),
            });
        }
        let rule = BoundedDagRule {
            rule_id: archived.rule_id,
            layout_signature: archived.layout_signature,
            max_steps: archived.max_steps.into(),
            nodes,
        };
        rule.validate()?;
        Ok(rule)
    }

    pub fn payload_bytes(&self) -> &[u8] {
        self.aligned.as_slice()
    }
}

fn to_wire(rule: &BoundedDagRule) -> DagRuleWire {
    let nodes = rule
        .nodes
        .iter()
        .map(|node| DagNodeWire {
            op: match &node.op {
                DagOp::MatchLayoutSig { expected } => DagOpWire::MatchLayoutSig {
                    expected: *expected,
                },
                DagOp::MatchColumnBand { x_min, x_max } => DagOpWire::MatchColumnBand {
                    x_min: *x_min,
                    x_max: *x_max,
                },
                DagOp::RewriteToken { find, replace } => DagOpWire::RewriteToken {
                    find: find.clone(),
                    replace: replace.clone(),
                },
                DagOp::MapAlias {
                    pattern,
                    item_id,
                    weight_bps,
                } => DagOpWire::MapAlias {
                    pattern: pattern.clone(),
                    item_id: *item_id,
                    weight_bps: *weight_bps,
                },
                DagOp::EmitDefaultUom { uom_code } => DagOpWire::EmitDefaultUom {
                    uom_code: uom_code.clone(),
                },
                DagOp::RequireAlgebraExact => DagOpWire::RequireAlgebraExact,
            },
            next_on_match: node.next_on_match,
            next_on_miss: node.next_on_miss,
        })
        .collect();
    DagRuleWire {
        schema_version: DAG_BLOB_FORMAT_VERSION,
        rule_id: rule.rule_id,
        layout_signature: rule.layout_signature,
        max_steps: rule.max_steps,
        nodes,
    }
}

fn compute_blob_digest(version: u16, payload_len: u32, payload: &[u8]) -> [u8; HASH_BYTES] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DAG_HASH_DOMAIN);
    hasher.update(&DAG_BLOB_MAGIC);
    hasher.update(&version.to_le_bytes());
    hasher.update(&payload_len.to_le_bytes());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Serializes a validated `BoundedDagRule` into a framed, BLAKE3-protected `rkyv` blob.
pub fn encode_dag_blob(rule: &BoundedDagRule) -> Result<Vec<u8>, NeuroMemoryError> {
    rule.validate()?;
    let wire = to_wire(rule);
    let payload = rkyv::to_bytes::<RkyvError>(&wire).map_err(|_| NeuroMemoryError::BlobCorrupt)?;
    if payload.len() > MAX_DAG_BLOB_BYTES {
        return Err(NeuroMemoryError::BlobTooLarge);
    }
    let payload_len_u32 =
        u32::try_from(payload.len()).map_err(|_| NeuroMemoryError::BlobTooLarge)?;
    let digest = compute_blob_digest(DAG_BLOB_FORMAT_VERSION, payload_len_u32, payload.as_slice());

    let total_len = DAG_BLOB_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(NeuroMemoryError::BlobTooLarge)?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&DAG_BLOB_MAGIC);
    out.extend_from_slice(&DAG_BLOB_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&payload_len_u32.to_le_bytes());
    out.extend_from_slice(&digest);
    out.extend_from_slice(payload.as_slice());
    Ok(out)
}

/// Copies the payload into an aligned `AlignedVec<16>`, verifies header/BLAKE3, and validates `rkyv::access`.
pub fn decode_and_verify_dag_blob(raw: &[u8]) -> Result<ValidatedDagBlob, NeuroMemoryError> {
    if raw.len() < DAG_BLOB_HEADER_LEN {
        return Err(NeuroMemoryError::BlobCorrupt);
    }
    let magic = raw.get(0..4).ok_or(NeuroMemoryError::BlobCorrupt)?;
    if magic != DAG_BLOB_MAGIC {
        return Err(NeuroMemoryError::BlobCorrupt);
    }
    let ver_bytes: [u8; 2] = raw
        .get(4..6)
        .and_then(|s| s.try_into().ok())
        .ok_or(NeuroMemoryError::BlobCorrupt)?;
    let version = u16::from_le_bytes(ver_bytes);
    if version != DAG_BLOB_FORMAT_VERSION {
        return Err(NeuroMemoryError::UnsupportedBlobVersion);
    }
    let len_bytes: [u8; 4] = raw
        .get(6..10)
        .and_then(|s| s.try_into().ok())
        .ok_or(NeuroMemoryError::BlobCorrupt)?;
    let payload_len_u32 = u32::from_le_bytes(len_bytes);
    let payload_len =
        usize::try_from(payload_len_u32).map_err(|_| NeuroMemoryError::BlobTooLarge)?;
    if payload_len == 0 || payload_len > MAX_DAG_BLOB_BYTES {
        return Err(NeuroMemoryError::BlobTooLarge);
    }
    let expected_total = DAG_BLOB_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(NeuroMemoryError::BlobTooLarge)?;
    if raw.len() != expected_total {
        return Err(NeuroMemoryError::BlobCorrupt);
    }
    let stored_digest: [u8; HASH_BYTES] = raw
        .get(10..42)
        .and_then(|s| s.try_into().ok())
        .ok_or(NeuroMemoryError::BlobCorrupt)?;
    let payload_slice = raw
        .get(DAG_BLOB_HEADER_LEN..)
        .ok_or(NeuroMemoryError::BlobCorrupt)?;
    let computed = compute_blob_digest(version, payload_len_u32, payload_slice);
    if blake3::Hash::from_bytes(stored_digest) != blake3::Hash::from_bytes(computed) {
        return Err(NeuroMemoryError::BlobCorrupt);
    }

    // Copy out of the 42-byte-offset SQLite BLOB slice into 16-byte-aligned memory.
    let mut aligned: AlignedVec<DAG_ALIGN> = AlignedVec::with_capacity(payload_len);
    aligned.extend_from_slice(payload_slice);
    let blob = ValidatedDagBlob { aligned };
    let _ = blob.to_rule()?;
    Ok(blob)
}
