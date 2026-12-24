//! Compact pure-Rust Aho-Corasick automaton using sorted edge vectors.

use std::collections::VecDeque;

use crate::constants::{MAX_AC_NODES, MAX_AC_PATTERNS};
use crate::error::NeuroError;

#[derive(Default)]
struct AcNode {
    transitions: Vec<(u8, u32)>,
    fail: u32,
    outputs: Vec<u32>,
}

impl AcNode {
    fn find_transition(&self, byte: u8) -> Option<u32> {
        self.transitions
            .binary_search_by_key(&byte, |(b, _)| *b)
            .ok()
            .and_then(|idx| self.transitions.get(idx).map(|(_, next)| *next))
    }
}

/// Compact Aho-Corasick automaton using sorted edge vectors (no `[u32; 256]` per node).
pub struct CompactAhoCorasick {
    nodes: Vec<AcNode>,
    pattern_count: usize,
}

impl CompactAhoCorasick {
    /// Builds a bounded Aho-Corasick automaton over normalized lowercase byte patterns.
    pub fn build(patterns: &[String]) -> Result<Self, NeuroError> {
        if patterns.len() > MAX_AC_PATTERNS {
            return Err(NeuroError::CardinalityExceeded);
        }
        let mut nodes = vec![AcNode::default()];
        for (pat_idx, pat) in patterns.iter().enumerate() {
            if pat.is_empty() {
                continue;
            }
            let mut state = 0usize;
            for &byte in pat.as_bytes() {
                let existing = nodes.get(state).and_then(|n| n.find_transition(byte));
                if let Some(next_id) = existing {
                    state = usize::try_from(next_id).unwrap_or(0);
                    continue;
                }
                if nodes.len() >= MAX_AC_NODES {
                    return Err(NeuroError::CardinalityExceeded);
                }
                let next_id =
                    u32::try_from(nodes.len()).map_err(|_| NeuroError::CardinalityExceeded)?;
                nodes.push(AcNode::default());
                if let Some(curr) = nodes.get_mut(state) {
                    let pos = curr
                        .transitions
                        .binary_search_by_key(&byte, |(b, _)| *b)
                        .unwrap_or_else(|i| i);
                    curr.transitions.insert(pos, (byte, next_id));
                }
                state = usize::try_from(next_id).unwrap_or(0);
            }
            if let Some(end_node) = nodes.get_mut(state) {
                let pid = u32::try_from(pat_idx).unwrap_or(u32::MAX);
                if !end_node.outputs.contains(&pid) {
                    end_node.outputs.push(pid);
                }
            }
        }
        let mut ac = Self {
            nodes,
            pattern_count: patterns.len(),
        };
        ac.build_failure_links();
        Ok(ac)
    }

    fn build_failure_links(&mut self) {
        let mut queue = VecDeque::new();
        if let Some(root) = self.nodes.first() {
            for &(_, child) in &root.transitions {
                queue.push_back(child);
            }
        }
        while let Some(curr_id) = queue.pop_front() {
            let curr_idx = usize::try_from(curr_id).unwrap_or(0);
            let edges: Vec<(u8, u32)> = self
                .nodes
                .get(curr_idx)
                .map(|n| n.transitions.clone())
                .unwrap_or_default();
            let curr_fail = self.nodes.get(curr_idx).map_or(0, |n| n.fail);
            for (byte, child_id) in edges {
                let mut f = curr_fail;
                while f != 0 {
                    let f_idx = usize::try_from(f).unwrap_or(0);
                    if self
                        .nodes
                        .get(f_idx)
                        .and_then(|n| n.find_transition(byte))
                        .is_some()
                    {
                        break;
                    }
                    f = self.nodes.get(f_idx).map_or(0, |n| n.fail);
                }
                let target = self
                    .nodes
                    .get(usize::try_from(f).unwrap_or(0))
                    .and_then(|n| n.find_transition(byte))
                    .unwrap_or(0);
                let inherited: Vec<u32> = self
                    .nodes
                    .get(usize::try_from(target).unwrap_or(0))
                    .map(|n| n.outputs.clone())
                    .unwrap_or_default();
                let child_idx = usize::try_from(child_id).unwrap_or(0);
                if let Some(child_node) = self.nodes.get_mut(child_idx) {
                    child_node.fail = target;
                    for pid in inherited {
                        if !child_node.outputs.contains(&pid) {
                            child_node.outputs.push(pid);
                        }
                    }
                }
                queue.push_back(child_id);
            }
        }
    }

    /// Scans `haystack` in linear time and returns matched pattern indices.
    pub fn find_all(&self, haystack: &str) -> Vec<u32> {
        let mut hits = Vec::new();
        let mut state = 0u32;
        for &byte in haystack.as_bytes() {
            loop {
                let idx = usize::try_from(state).unwrap_or(0);
                if let Some(next) = self.nodes.get(idx).and_then(|n| n.find_transition(byte)) {
                    state = next;
                    break;
                }
                if state == 0 {
                    break;
                }
                state = self.nodes.get(idx).map_or(0, |n| n.fail);
            }
            if let Some(node) = self.nodes.get(usize::try_from(state).unwrap_or(0)) {
                for &pid in &node.outputs {
                    if !hits.contains(&pid) {
                        hits.push(pid);
                    }
                }
            }
        }
        hits
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub const fn pattern_count(&self) -> usize {
        self.pattern_count
    }
}
