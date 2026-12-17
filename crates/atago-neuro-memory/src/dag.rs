//! Non-Turing Bounded DAG rules with strict forward-only edges and hard gas limit (ADR-0172).

use atago_neuro_core::constants::{
    BPS_SCALE, COORD_SCALE, HASH_BYTES, MAX_DAG_NODES, MAX_DAG_STEPS, MAX_INPUT_TEXT_BYTES,
    MAX_UOM_CODE_BYTES, UUID_BYTES,
};
use atago_neuro_core::{contains_injection_directive, AliasHint};

use crate::error::NeuroMemoryError;

/// Sentinel jump target terminating execution of a row cleanly.
pub const DAG_HALT: u16 = u16::MAX;

/// Maximum UTF-8 byte length permitted after any `RewriteToken` substitution (anti-OOM).
pub const MAX_DAG_REWRITE_BYTES: usize = MAX_INPUT_TEXT_BYTES;

/// Maximum UTF-8 byte length for a pattern or replacement operand inside a DAG node.
pub const MAX_DAG_PATTERN_BYTES: usize = 64;

/// Lifecycle status of a crystallized DAG rule in SQLCipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DagRuleStatus {
    Active,
    Suspect,
}

impl DagRuleStatus {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Suspect => "SUSPECT",
        }
    }

    pub fn from_db_str(raw: &str) -> Result<Self, NeuroMemoryError> {
        match raw {
            "ACTIVE" => Ok(Self::Active),
            "SUSPECT" => Ok(Self::Suspect),
            _ => Err(NeuroMemoryError::BlobCorrupt),
        }
    }
}

/// Bounded non-Turing operation executed by one DAG node (no loops, no recursion, no regex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagOp {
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

/// One node in a strictly forward-only DAG (`next > node_index` or `DAG_HALT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNode {
    pub op: DagOp,
    pub next_on_match: u16,
    pub next_on_miss: u16,
}

/// Validated non-Turing bounded DAG rule compiled by the Vanishing AI crystallizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedDagRule {
    pub rule_id: [u8; UUID_BYTES],
    pub layout_signature: [u8; HASH_BYTES],
    pub max_steps: u32,
    pub nodes: Vec<DagNode>,
}

/// Per-row input evaluated by a bounded DAG rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRowInput {
    pub x_center: u16,
    pub item_text: String,
    pub uom_text: Option<String>,
}

/// Document-level input fed into `execute_bounded_dag` (gas counted across all rows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagEvalInput {
    pub layout_signature: [u8; HASH_BYTES],
    pub rows: Vec<DagRowInput>,
}

/// Transformed row emitted by `execute_bounded_dag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRowOutput {
    pub item_text: String,
    pub uom_text: Option<String>,
}

/// Deterministic output and exact gas accounting of a bounded DAG run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagEvalOutput {
    pub rows: Vec<DagRowOutput>,
    pub alias_hints: Vec<AliasHint>,
    pub require_algebra_exact: bool,
    pub steps_used: u32,
}

fn validate_dag_text(
    text: &str,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<(), NeuroMemoryError> {
    if (!allow_empty && text.is_empty()) || text.len() > max_bytes {
        return Err(NeuroMemoryError::InvalidDagStructure);
    }
    if text.chars().any(char::is_control) || contains_injection_directive(text) {
        return Err(NeuroMemoryError::InvalidDagStructure);
    }
    Ok(())
}

fn validate_dag_op(op: &DagOp) -> Result<(), NeuroMemoryError> {
    match op {
        DagOp::MatchLayoutSig { .. } | DagOp::RequireAlgebraExact => Ok(()),
        DagOp::MatchColumnBand { x_min, x_max } => {
            if *x_min > *x_max || *x_max > COORD_SCALE {
                return Err(NeuroMemoryError::InvalidDagStructure);
            }
            Ok(())
        }
        DagOp::RewriteToken { find, replace } => {
            validate_dag_text(find, MAX_DAG_PATTERN_BYTES, false)?;
            validate_dag_text(replace, MAX_DAG_PATTERN_BYTES, true)
        }
        DagOp::MapAlias {
            pattern,
            item_id,
            weight_bps,
        } => {
            validate_dag_text(pattern, MAX_DAG_PATTERN_BYTES, false)?;
            if item_id.iter().all(|b| *b == 0) || *weight_bps > BPS_SCALE {
                return Err(NeuroMemoryError::InvalidDagStructure);
            }
            Ok(())
        }
        DagOp::EmitDefaultUom { uom_code } => {
            if uom_code.trim().is_empty() {
                return Err(NeuroMemoryError::InvalidDagStructure);
            }
            validate_dag_text(uom_code, MAX_UOM_CODE_BYTES, false)
        }
    }
}

fn validate_forward_target(
    target: u16,
    current_idx: usize,
    node_count: usize,
) -> Result<(), NeuroMemoryError> {
    if target == DAG_HALT {
        return Ok(());
    }
    let tgt = usize::from(target);
    if tgt <= current_idx {
        return Err(NeuroMemoryError::DagCycleOrBackwardJump);
    }
    if tgt >= node_count {
        return Err(NeuroMemoryError::InvalidDagStructure);
    }
    Ok(())
}

impl BoundedDagRule {
    /// Validates non-zero ID, step cap, node cap, op safety, and strict forward-only edges.
    pub fn validate(&self) -> Result<(), NeuroMemoryError> {
        if self.rule_id.iter().all(|b| *b == 0) {
            return Err(NeuroMemoryError::InvalidDagStructure);
        }
        if self.max_steps == 0 || self.max_steps > MAX_DAG_STEPS {
            return Err(NeuroMemoryError::GasLimitExceeded);
        }
        if self.nodes.is_empty() || self.nodes.len() > usize::from(MAX_DAG_NODES) {
            return Err(NeuroMemoryError::InvalidDagStructure);
        }
        for (idx, node) in self.nodes.iter().enumerate() {
            validate_dag_op(&node.op)?;
            validate_forward_target(node.next_on_match, idx, self.nodes.len())?;
            validate_forward_target(node.next_on_miss, idx, self.nodes.len())?;
        }
        Ok(())
    }
}

fn bounded_replace_all(
    source: &str,
    find: &str,
    replace: &str,
) -> Result<(String, bool), NeuroMemoryError> {
    if find.is_empty() {
        return Err(NeuroMemoryError::InvalidDagStructure);
    }
    let mut out = String::with_capacity(source.len().min(MAX_DAG_REWRITE_BYTES));
    let mut rest = source;
    let mut matched = false;
    while let Some(pos) = rest.find(find) {
        matched = true;
        let prefix = rest
            .get(..pos)
            .ok_or(NeuroMemoryError::RewriteOutputExceeded)?;
        if out
            .len()
            .saturating_add(prefix.len())
            .saturating_add(replace.len())
            > MAX_DAG_REWRITE_BYTES
        {
            return Err(NeuroMemoryError::RewriteOutputExceeded);
        }
        out.push_str(prefix);
        out.push_str(replace);
        let next_start = pos.saturating_add(find.len());
        rest = rest
            .get(next_start..)
            .ok_or(NeuroMemoryError::RewriteOutputExceeded)?;
    }
    if out.len().saturating_add(rest.len()) > MAX_DAG_REWRITE_BYTES {
        return Err(NeuroMemoryError::RewriteOutputExceeded);
    }
    out.push_str(rest);
    Ok((out, matched))
}

fn apply_node_op(
    op: &DagOp,
    layout_sig: &[u8; HASH_BYTES],
    x_center: u16,
    item_text: &mut String,
    uom_text: &mut Option<String>,
    alias_hints: &mut Vec<AliasHint>,
    require_algebra_exact: &mut bool,
) -> Result<bool, NeuroMemoryError> {
    match op {
        DagOp::MatchLayoutSig { expected } => Ok(expected == layout_sig),
        DagOp::MatchColumnBand { x_min, x_max } => Ok(x_center >= *x_min && x_center <= *x_max),
        DagOp::RewriteToken { find, replace } => {
            let (updated, matched) = bounded_replace_all(item_text, find, replace)?;
            if contains_injection_directive(&updated) {
                return Err(NeuroMemoryError::InvalidDagStructure);
            }
            *item_text = updated;
            Ok(matched)
        }
        DagOp::MapAlias {
            pattern,
            item_id,
            weight_bps,
        } => {
            let lower_item = item_text.to_ascii_lowercase();
            let lower_pat = pattern.to_ascii_lowercase();
            if lower_item.contains(&lower_pat) {
                let hint = AliasHint {
                    alias_text: pattern.clone(),
                    item_id: *item_id,
                    weight_bps: *weight_bps,
                };
                if !alias_hints.contains(&hint) {
                    alias_hints.push(hint);
                }
                Ok(true)
            } else {
                Ok(false)
            }
        }
        DagOp::EmitDefaultUom { uom_code } => {
            if uom_text.as_deref().is_none_or(|s| s.trim().is_empty()) {
                *uom_text = Some(uom_code.clone());
                Ok(true)
            } else {
                Ok(false)
            }
        }
        DagOp::RequireAlgebraExact => {
            *require_algebra_exact = true;
            Ok(true)
        }
    }
}

/// Executes a bounded DAG rule across all document rows with cumulative hard gas metering.
pub fn execute_bounded_dag(
    rule: &BoundedDagRule,
    input: &DagEvalInput,
) -> Result<DagEvalOutput, NeuroMemoryError> {
    rule.validate()?;
    let gas_limit = rule.max_steps.min(MAX_DAG_STEPS);
    let mut steps_used: u32 = 0;
    let mut out_rows = Vec::with_capacity(input.rows.len());
    let mut alias_hints = Vec::new();
    let mut require_algebra_exact = false;

    for row in &input.rows {
        if row.item_text.len() > MAX_DAG_REWRITE_BYTES {
            return Err(NeuroMemoryError::RewriteOutputExceeded);
        }
        let mut item_text = row.item_text.clone();
        let mut uom_text = row.uom_text.clone();
        let mut pc: u16 = 0;
        while pc != DAG_HALT {
            steps_used = steps_used
                .checked_add(1)
                .ok_or(NeuroMemoryError::GasLimitExceeded)?;
            if steps_used > gas_limit {
                return Err(NeuroMemoryError::GasLimitExceeded);
            }
            let node = rule
                .nodes
                .get(usize::from(pc))
                .ok_or(NeuroMemoryError::InvalidDagStructure)?;
            let matched = apply_node_op(
                &node.op,
                &input.layout_signature,
                row.x_center,
                &mut item_text,
                &mut uom_text,
                &mut alias_hints,
                &mut require_algebra_exact,
            )?;
            pc = if matched {
                node.next_on_match
            } else {
                node.next_on_miss
            };
        }
        out_rows.push(DagRowOutput {
            item_text,
            uom_text,
        });
    }

    Ok(DagEvalOutput {
        rows: out_rows,
        alias_hints,
        require_algebra_exact,
        steps_used,
    })
}
