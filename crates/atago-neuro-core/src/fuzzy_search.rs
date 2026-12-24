//! Level-1 offline fuzzy & Indonesian phonetic catalog search (`atago-neuro-core`).
//!
//! Pure integer math, zero floats, `#![forbid(unsafe_code)]`, zero indexing panics.
//! Handles voice-to-text spacing splits (`"sana flu"` <-> `"Sanaflu"`), Indonesian phonetic
//! confusions (`f`/`v`/`p`, `c`/`k`/`q`, `j`/`z`, `sy`/`s`, `kh`/`k`, doubled vowels),
//! multi-word prefix abbreviations (`"min gor"` -> `"Minyak Goreng"`), and bounded typos.

use crate::constants::BPS_SCALE;

const MAX_FUZZY_BYTES: usize = 48;
const SCORE_SPACELESS_EXACT_BPS: u16 = 9_600;
const SCORE_PHONETIC_EXACT_BPS: u16 = 9_200;
const SCORE_SPACELESS_CONTAINS_BPS: u16 = 8_600;
const SCORE_PREFIX_ALL_TOKENS_BPS: u16 = 8_400;
const SCORE_PHONETIC_CONTAINS_BPS: u16 = 8_000;
const SCORE_EDIT_BASE_BPS: u16 = 8_800;

/// Strips spaces from an already-normalized ASCII alphanumeric phrase.
pub(crate) fn compact_alnum(norm: &str) -> String {
    let mut out = String::with_capacity(norm.len());
    for b in norm.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(b.to_ascii_lowercase()));
        }
    }
    out
}

/// Maps normalized ASCII text to a compact Indonesian phonetic key.
///
/// Unifies common Indonesian speech/typing confusions (`f`/`v` -> `p`, `c`/`q` -> `k`,
/// `z` -> `j`, `sy` -> `s`, `kh` -> `k`, `x` -> `k`) and collapses repeated characters.
pub(crate) fn phonetic_id_key(norm: &str) -> String {
    let compact = compact_alnum(norm);
    let bytes = compact.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut last_pushed: u8 = 0;

    while let Some(&b) = bytes.get(i) {
        let next = bytes.get(i.saturating_add(1)).copied();
        let (mapped, step) = match (b, next) {
            (b's', Some(b'y')) => (b's', 2usize),
            (b'k', Some(b'h')) => (b'k', 2usize),
            (b'f' | b'v', _) => (b'p', 1usize),
            (b'c' | b'q' | b'x', _) => (b'k', 1usize),
            (b'z', _) => (b'j', 1usize),
            _ => (b, 1usize),
        };
        if mapped != last_pushed {
            out.push(char::from(mapped));
            last_pushed = mapped;
        }
        i = i.saturating_add(step);
    }
    out
}

/// Computes bounded Damerau-Levenshtein distance (insert, delete, substitute, adjacent transpose).
/// Returns `None` if distance exceeds `max_dist`.
pub(crate) fn damerau_levenshtein_bounded(a: &[u8], b: &[u8], max_dist: usize) -> Option<usize> {
    let m = a.len().min(MAX_FUZZY_BYTES);
    let n = b.len().min(MAX_FUZZY_BYTES);
    if m.abs_diff(n) > max_dist {
        return None;
    }
    if m == 0 {
        return Some(n);
    }
    if n == 0 {
        return Some(m);
    }

    let inf = max_dist.saturating_add(1);
    let mut prev2 = vec![inf; n.saturating_add(1)];
    let mut prev1: Vec<usize> = (0..=n).collect();
    let mut curr = vec![inf; n.saturating_add(1)];

    for i in 1..=m {
        if let Some(slot) = curr.get_mut(0) {
            *slot = i;
        }
        let mut row_min = i;
        let a_curr = a.get(i.saturating_sub(1)).copied().unwrap_or(0);
        let a_prev = if i > 1 {
            a.get(i.saturating_sub(2)).copied().unwrap_or(0)
        } else {
            0
        };

        for j in 1..=n {
            let b_curr = b.get(j.saturating_sub(1)).copied().unwrap_or(0);
            let cost = usize::from(a_curr != b_curr);

            let del = prev1.get(j).copied().unwrap_or(inf).saturating_add(1);
            let ins = curr
                .get(j.saturating_sub(1))
                .copied()
                .unwrap_or(inf)
                .saturating_add(1);
            let sub = prev1
                .get(j.saturating_sub(1))
                .copied()
                .unwrap_or(inf)
                .saturating_add(cost);
            let mut best = del.min(ins).min(sub);

            if i > 1 && j > 1 {
                let b_prev = b.get(j.saturating_sub(2)).copied().unwrap_or(0);
                if a_curr == b_prev && a_prev == b_curr {
                    let trans = prev2
                        .get(j.saturating_sub(2))
                        .copied()
                        .unwrap_or(inf)
                        .saturating_add(1);
                    best = best.min(trans);
                }
            }

            if let Some(slot) = curr.get_mut(j) {
                *slot = best;
            }
            if best < row_min {
                row_min = best;
            }
        }
        if row_min > max_dist {
            return None;
        }
        core::mem::swap(&mut prev2, &mut prev1);
        core::mem::swap(&mut prev1, &mut curr);
    }

    let dist = prev1.get(n).copied().unwrap_or(inf);
    (dist <= max_dist).then_some(dist)
}

fn max_allowed_edits(len: usize) -> usize {
    if len <= 3 {
        0
    } else if len <= 6 {
        1
    } else {
        2
    }
}

fn edit_similarity_bps(a: &str, b: &str) -> u16 {
    let max_len = a.len().max(b.len());
    let max_edits = max_allowed_edits(max_len);
    if max_edits == 0 {
        return 0;
    }
    let Some(dist) = damerau_levenshtein_bounded(a.as_bytes(), b.as_bytes(), max_edits) else {
        return 0;
    };
    if dist == 0 {
        return SCORE_EDIT_BASE_BPS;
    }
    let penalty = u32::try_from(dist)
        .unwrap_or(u32::MAX)
        .saturating_mul(u32::from(SCORE_EDIT_BASE_BPS))
        / u32::try_from(max_len.max(1)).unwrap_or(1);
    let score = u32::from(SCORE_EDIT_BASE_BPS).saturating_sub(penalty);
    u16::try_from(score.min(u32::from(BPS_SCALE))).unwrap_or(0)
}

fn prefix_all_tokens_match(q_terms: &[String], doc_tokens: &[String]) -> bool {
    if q_terms.is_empty() || doc_tokens.is_empty() {
        return false;
    }
    q_terms.iter().all(|qt| {
        !qt.is_empty()
            && doc_tokens.iter().any(|dt| {
                dt.starts_with(qt.as_str()) || (qt.len() >= 3 && dt.contains(qt.as_str()))
            })
    })
}

/// Scores one catalog document against a normalized interactive query using Level-1 heuristics.
pub(crate) fn score_fuzzy_bps(
    q_compact: &str,
    q_phonetic: &str,
    q_terms: &[String],
    doc_compact: &str,
    doc_phonetic: &str,
    doc_tokens: &[String],
) -> u16 {
    if q_compact.is_empty() || doc_compact.is_empty() {
        return 0;
    }
    let mut best: u16 = 0;

    // 1. Two-way spaceless exact & substring match ("sana flu" <-> "Sanaflu", "tolakangin" <-> "Tolak Angin").
    if q_compact == doc_compact {
        best = best.max(SCORE_SPACELESS_EXACT_BPS);
    } else if q_compact.len() >= 3
        && (doc_compact.contains(q_compact)
            || (doc_compact.len() >= 3 && q_compact.contains(doc_compact)))
    {
        best = best.max(SCORE_SPACELESS_CONTAINS_BPS);
    }

    // 2. Indonesian phonetic exact & substring match ("sanaplu" -> "Sanaflu", "paramek" -> "Paramex").
    if !q_phonetic.is_empty() && !doc_phonetic.is_empty() {
        if q_phonetic == doc_phonetic {
            best = best.max(SCORE_PHONETIC_EXACT_BPS);
        } else if q_phonetic.len() >= 4
            && (doc_phonetic.contains(q_phonetic)
                || (doc_phonetic.len() >= 4 && q_phonetic.contains(doc_phonetic)))
        {
            best = best.max(SCORE_PHONETIC_CONTAINS_BPS);
        }
    }

    // 3. Multi-word prefix abbreviations ("min gor" -> "Minyak Goreng 1L").
    if prefix_all_tokens_match(q_terms, doc_tokens) {
        best = best.max(SCORE_PREFIX_ALL_TOKENS_BPS);
    }

    // 4. Bounded Damerau-Levenshtein on compact, phonetic, and individual doc tokens.
    best = best.max(edit_similarity_bps(q_compact, doc_compact));
    best = best.max(edit_similarity_bps(q_phonetic, doc_phonetic));
    if q_terms.len() == 1 || q_compact.len() >= 4 {
        for dt in doc_tokens {
            best = best.max(edit_similarity_bps(q_compact, dt));
            let dt_phon = phonetic_id_key(dt);
            best = best.max(edit_similarity_bps(q_phonetic, &dt_phon));
        }
    }

    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_spacing_and_indonesian_phonetics_match_strongly() {
        let doc_tokens = vec!["sanaflu".to_owned(), "kaplet".to_owned()];
        let s_space = score_fuzzy_bps(
            &compact_alnum("sana flu"),
            &phonetic_id_key("sana flu"),
            &["sana".to_owned(), "flu".to_owned()],
            &compact_alnum("sanaflu"),
            &phonetic_id_key("sanaflu"),
            &doc_tokens,
        );
        assert!(s_space >= 9_000, "sana flu -> sanaflu: {s_space}");

        let s_phon = score_fuzzy_bps(
            &compact_alnum("sana plu"),
            &phonetic_id_key("sana plu"),
            &["sana".to_owned(), "plu".to_owned()],
            &compact_alnum("sanaflu"),
            &phonetic_id_key("sanaflu"),
            &doc_tokens,
        );
        assert!(s_phon >= 9_000, "sana plu -> sanaflu: {s_phon}");

        let s_glued = score_fuzzy_bps(
            &compact_alnum("tolakangin"),
            &phonetic_id_key("tolakangin"),
            &["tolakangin".to_owned()],
            &compact_alnum("tolak angin cair"),
            &phonetic_id_key("tolak angin cair"),
            &["tolak".to_owned(), "angin".to_owned(), "cair".to_owned()],
        );
        assert!(
            s_glued >= 8_000,
            "tolakangin -> tolak angin cair: {s_glued}"
        );

        let s_prefix = score_fuzzy_bps(
            &compact_alnum("min gor"),
            &phonetic_id_key("min gor"),
            &["min".to_owned(), "gor".to_owned()],
            &compact_alnum("minyak goreng 1l"),
            &phonetic_id_key("minyak goreng 1l"),
            &["minyak".to_owned(), "goreng".to_owned(), "1l".to_owned()],
        );
        assert!(s_prefix >= 8_000, "min gor -> minyak goreng 1l: {s_prefix}");

        let s_typo = score_fuzzy_bps(
            &compact_alnum("sanaful"),
            &phonetic_id_key("sanaful"),
            &["sanaful".to_owned()],
            &compact_alnum("sanaflu"),
            &phonetic_id_key("sanaflu"),
            &doc_tokens,
        );
        assert!(s_typo >= 6_000, "sanaful -> sanaflu: {s_typo}");
    }

    #[test]
    fn bidirectional_spacing_and_prefix_cases_match() {
        let rev_sanaflu = score_fuzzy_bps(
            &compact_alnum("sanaflu"),
            &phonetic_id_key("sanaflu"),
            &["sanaflu".to_owned()],
            &compact_alnum("Sana Flu"),
            &phonetic_id_key("Sana Flu"),
            &["sana".to_owned(), "flu".to_owned()],
        );
        assert!(rev_sanaflu >= 9_000, "sanaflu -> Sana Flu: {rev_sanaflu}");

        let rev_tolak = score_fuzzy_bps(
            &compact_alnum("tolak angin"),
            &phonetic_id_key("tolak angin"),
            &["tolak".to_owned(), "angin".to_owned()],
            &compact_alnum("TolakAngin"),
            &phonetic_id_key("TolakAngin"),
            &["tolakangin".to_owned()],
        );
        assert!(rev_tolak >= 9_000, "tolak angin -> TolakAngin: {rev_tolak}");

        let min_gor = score_fuzzy_bps(
            &compact_alnum("min gor"),
            &phonetic_id_key("min gor"),
            &["min".to_owned(), "gor".to_owned()],
            &compact_alnum("Minyak Goreng"),
            &phonetic_id_key("Minyak Goreng"),
            &["minyak".to_owned(), "goreng".to_owned()],
        );
        assert!(min_gor >= 8_000, "min gor -> Minyak Goreng: {min_gor}");
    }
}
