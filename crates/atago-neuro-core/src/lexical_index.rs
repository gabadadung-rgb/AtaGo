//! RAM-efficient pure-Rust Aho-Corasick + integer BM25 + 10,000-bit HDC catalog matcher.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::constants::{
    BPS_SCALE, MAX_AC_NODES, MAX_AC_PATTERNS, MAX_INPUT_TEXT_BYTES, MAX_LEXICAL_TOKENS,
    MAX_MATCH_CANDIDATES, SKU_MATCH_MIN_BPS, SKU_MATCH_MIN_MARGIN_BPS, UUID_BYTES,
};
use crate::error::NeuroError;
use crate::hdc::HyperVector;
use crate::holes::{require_non_zero_id, validate_bounded_text, SourceTier};
use crate::role_context::CashierCatalogEntry;

const WEIGHT_AC_BPS: u32 = 4_500;
const WEIGHT_BM25_BPS: u32 = 3_000;
const WEIGHT_HDC_BPS: u32 = 2_500;
const EXACT_MATCH_SCORE_BPS: u16 = 10_000;

/// Role-scoped alias hint learned from episodic memory (`13A-gamma`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasHint {
    pub alias_text: String,
    pub item_id: [u8; UUID_BYTES],
    pub weight_bps: u16,
}

/// Ranked catalog match candidate returned by `CatalogMatcher`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkuMatchCandidate {
    pub item_id: [u8; UUID_BYTES],
    pub score_bps: u16,
    pub source_tier: SourceTier,
}

/// Resolution result enforcing zero hallucinated SKUs and ambiguity detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkuMatchOutcome {
    Resolved(SkuMatchCandidate),
    Ambiguous {
        top_candidates: Vec<SkuMatchCandidate>,
    },
    Unmapped,
}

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

fn normalize_phrase(raw: &str) -> String {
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
    out.trim().to_owned()
}

fn tokenize_normalized(norm: &str) -> Vec<String> {
    norm.split_whitespace()
        .take(MAX_LEXICAL_TOKENS)
        .map(str::to_owned)
        .collect()
}

fn integer_idf_scaled(doc_count: u32, df: u32) -> u32 {
    let num = doc_count.saturating_add(1).saturating_mul(100);
    let den = df.saturating_add(1);
    let ratio = (num / den).max(1);
    let bits = 32u32.saturating_sub(ratio.leading_zeros());
    bits.saturating_mul(100)
}

struct IndexedDoc {
    item_id: [u8; UUID_BYTES],
    exact_keys: Vec<String>,
    term_freqs: BTreeMap<String, u16>,
    doc_len: u32,
    hv: HyperVector,
}

struct PatternMeta {
    doc_idx: usize,
    weight_bps: u16,
    is_alias: bool,
}

/// Offline catalog matcher fusing compact Aho-Corasick, integer BM25, and 10,000-bit HDC.
pub struct CatalogMatcher {
    docs: Vec<IndexedDoc>,
    doc_freq: BTreeMap<String, u32>,
    avg_doc_len: u32,
    ac: CompactAhoCorasick,
    pattern_meta: Vec<PatternMeta>,
}

impl CatalogMatcher {
    /// Builds a matcher over active cashier catalog entries and optional role-scoped aliases.
    pub fn build(
        entries: &[CashierCatalogEntry],
        aliases: &[AliasHint],
    ) -> Result<Self, NeuroError> {
        let mut docs = Vec::new();
        let mut id_to_doc: BTreeMap<[u8; UUID_BYTES], usize> = BTreeMap::new();
        let mut doc_freq: BTreeMap<String, u32> = BTreeMap::new();
        let mut patterns: Vec<String> = Vec::new();
        let mut pattern_meta: Vec<PatternMeta> = Vec::new();
        let mut total_len: u32 = 0;

        for entry in entries {
            if !entry.is_active {
                continue;
            }
            let doc_idx = docs.len();
            let mut exact_keys = Vec::new();
            let mut combined = String::new();
            if let Some(sku) = entry.sku.as_deref() {
                let norm = normalize_phrase(sku);
                if !norm.is_empty() {
                    exact_keys.push(norm.clone());
                    combined.push_str(&norm);
                    combined.push(' ');
                    patterns.push(norm);
                    pattern_meta.push(PatternMeta {
                        doc_idx,
                        weight_bps: BPS_SCALE,
                        is_alias: false,
                    });
                }
            }
            if let Some(name) = entry.item_name.as_deref() {
                let norm = normalize_phrase(name);
                if !norm.is_empty() {
                    exact_keys.push(norm.clone());
                    combined.push_str(&norm);
                    patterns.push(norm);
                    pattern_meta.push(PatternMeta {
                        doc_idx,
                        weight_bps: 9_500,
                        is_alias: false,
                    });
                }
            }
            let tokens = tokenize_normalized(&combined);
            let mut tf = BTreeMap::new();
            let mut unique_terms = BTreeSet::new();
            for tok in &tokens {
                *tf.entry(tok.clone()).or_insert(0u16) += 1;
                unique_terms.insert(tok.clone());
            }
            for term in unique_terms {
                *doc_freq.entry(term).or_insert(0u32) += 1;
            }
            let doc_len = u32::try_from(tokens.len()).unwrap_or(1).max(1);
            total_len = total_len.saturating_add(doc_len);
            let hv = HyperVector::encode_text_ngrams(&combined);
            id_to_doc.insert(entry.item_id, doc_idx);
            docs.push(IndexedDoc {
                item_id: entry.item_id,
                exact_keys,
                term_freqs: tf,
                doc_len,
                hv,
            });
        }

        for hint in aliases {
            require_non_zero_id(&hint.item_id)?;
            validate_bounded_text(&hint.alias_text, MAX_INPUT_TEXT_BYTES)?;
            if hint.weight_bps > BPS_SCALE {
                return Err(NeuroError::InvalidConfidence);
            }
            if let Some(&doc_idx) = id_to_doc.get(&hint.item_id) {
                let norm = normalize_phrase(&hint.alias_text);
                if !norm.is_empty() {
                    patterns.push(norm);
                    pattern_meta.push(PatternMeta {
                        doc_idx,
                        weight_bps: hint.weight_bps,
                        is_alias: true,
                    });
                }
            }
        }

        let ac = CompactAhoCorasick::build(&patterns)?;
        let avg_doc_len = if docs.is_empty() {
            1
        } else {
            (total_len / u32::try_from(docs.len()).unwrap_or(1)).max(1)
        };
        Ok(Self {
            docs,
            doc_freq,
            avg_doc_len,
            ac,
            pattern_meta,
        })
    }

    fn bm25_score_bps(&self, doc: &IndexedDoc, query_terms: &[String]) -> u16 {
        if query_terms.is_empty() || self.docs.is_empty() {
            return 0;
        }
        let doc_count = u32::try_from(self.docs.len()).unwrap_or(1);
        let mut raw_score = 0u64;
        let mut max_possible = 0u64;
        for term in query_terms {
            let df = self.doc_freq.get(term).copied().unwrap_or(0);
            let idf = u64::from(integer_idf_scaled(doc_count, df));
            max_possible = max_possible.saturating_add(idf.saturating_mul(100));
            let tf = u64::from(doc.term_freqs.get(term).copied().unwrap_or(0));
            if tf == 0 {
                continue;
            }
            let num = tf.saturating_mul(220);
            let len_norm = 25u64.saturating_add(
                75u64.saturating_mul(u64::from(doc.doc_len)) / u64::from(self.avg_doc_len),
            );
            let den = tf
                .saturating_mul(100)
                .saturating_add(120u64.saturating_mul(len_norm) / 100)
                .max(1);
            raw_score = raw_score.saturating_add(idf.saturating_mul(num) / den);
        }
        if max_possible == 0 {
            return 0;
        }
        let scaled = raw_score.saturating_mul(u64::from(BPS_SCALE)) / max_possible;
        u16::try_from(scaled.min(u64::from(BPS_SCALE))).unwrap_or(BPS_SCALE)
    }

    /// Resolves a noisy item query against active catalog items without hallucinating SKUs.
    pub fn match_query(&self, raw_query: &str) -> SkuMatchOutcome {
        let norm = normalize_phrase(raw_query);
        if norm.is_empty() || self.docs.is_empty() {
            return SkuMatchOutcome::Unmapped;
        }
        for doc in &self.docs {
            if doc.exact_keys.iter().any(|k| k == &norm) {
                return SkuMatchOutcome::Resolved(SkuMatchCandidate {
                    item_id: doc.item_id,
                    score_bps: EXACT_MATCH_SCORE_BPS,
                    source_tier: SourceTier::Tier0Exact,
                });
            }
        }
        let mut ac_boost: BTreeMap<usize, (u16, bool)> = BTreeMap::new();
        for pid in self.ac.find_all(&norm) {
            if let Some(meta) = self
                .pattern_meta
                .get(usize::try_from(pid).unwrap_or(usize::MAX))
            {
                let entry = ac_boost.entry(meta.doc_idx).or_insert((0, meta.is_alias));
                if meta.weight_bps > entry.0 {
                    *entry = (meta.weight_bps, meta.is_alias);
                }
            }
        }
        let q_terms = tokenize_normalized(&norm);
        let q_hv = HyperVector::encode_text_ngrams(&norm);
        let mut scored: Vec<SkuMatchCandidate> = Vec::new();
        for (doc_idx, doc) in self.docs.iter().enumerate() {
            let (ac_bps, is_alias) = ac_boost.get(&doc_idx).copied().unwrap_or((0, false));
            let bm25_bps = self.bm25_score_bps(doc, &q_terms);
            let hdc_bps = q_hv.similarity_bps(&doc.hv);
            let fused = (u32::from(ac_bps).saturating_mul(WEIGHT_AC_BPS)
                + u32::from(bm25_bps).saturating_mul(WEIGHT_BM25_BPS)
                + u32::from(hdc_bps).saturating_mul(WEIGHT_HDC_BPS))
                / u32::from(BPS_SCALE);
            let boosted = if is_alias && ac_bps >= SKU_MATCH_MIN_BPS {
                fused.max(u32::from(ac_bps))
            } else {
                fused
            };
            let score_bps = u16::try_from(boosted.min(u32::from(BPS_SCALE))).unwrap_or(BPS_SCALE);
            if score_bps >= SKU_MATCH_MIN_BPS {
                scored.push(SkuMatchCandidate {
                    item_id: doc.item_id,
                    score_bps,
                    source_tier: SourceTier::Tier0Alias,
                });
            }
        }
        scored.sort_by(|a, b| {
            b.score_bps
                .cmp(&a.score_bps)
                .then_with(|| a.item_id.cmp(&b.item_id))
        });
        scored.truncate(MAX_MATCH_CANDIDATES);
        let Some(best) = scored.first().cloned() else {
            return SkuMatchOutcome::Unmapped;
        };
        if let Some(second) = scored.get(1) {
            if best.score_bps.saturating_sub(second.score_bps) < SKU_MATCH_MIN_MARGIN_BPS {
                return SkuMatchOutcome::Ambiguous {
                    top_candidates: scored,
                };
            }
        }
        SkuMatchOutcome::Resolved(best)
    }

    pub fn automaton_node_count(&self) -> usize {
        self.ac.node_count()
    }
}
