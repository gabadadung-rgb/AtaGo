//! Algebraic Self-Healing OCR Solver (bounded 2-edit confusion graph, zero floats, ADR-0172).

use std::collections::BTreeSet;

use crate::constants::{
    MAX_NUMERIC_TOKEN_LEN, MAX_OCR_CANDIDATES_1EDIT, MAX_OCR_CANDIDATES_2EDIT,
    MAX_OCR_EDITS_PER_LINE, NEURO_MAX_AMOUNT_MINOR, NEURO_QTY_SCALE,
};
use crate::draft_ticket::{DraftTotals, LinePricing};
use crate::error::NeuroError;
use crate::holes::CropBbox;
use crate::math::{compute_grand_total, compute_line_total};

const QTY_FRAC_MAX_DIGITS: usize = 4;
const AMOUNT_FRAC_MAX_DIGITS: usize = 2;

/// Untrusted OCR text fields for one invoice line before algebraic verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawLineCandidate {
    pub item_text: String,
    pub qty_text: String,
    pub uom_text: Option<String>,
    pub unit_price_text: String,
    pub line_discount_text: Option<String>,
    pub line_total_text: String,
    pub bbox: CropBbox,
    pub confidence_bps: u16,
}

/// Untrusted OCR text fields for document-level totals (including `tax_minor` & signed rounding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTotalsCandidate {
    pub subtotal_text: Option<String>,
    pub bill_discount_text: Option<String>,
    pub tax_text: Option<String>,
    pub fee_text: Option<String>,
    pub rounding_text: Option<String>,
    pub grand_total_text: String,
    pub bbox: CropBbox,
}

/// Fail-closed algebraic outcome for a single invoice line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineSolveOutcome {
    Exact {
        qty_scaled: u64,
        pricing: LinePricing,
        repaired: bool,
        edits_used: u8,
    },
    Ambiguous {
        candidate_count: u8,
    },
    Unsolved,
}

/// Fail-closed algebraic outcome for document totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotalsSolveOutcome {
    Exact {
        totals: DraftTotals,
        repaired: bool,
        edits_used: u8,
    },
    Ambiguous {
        candidate_count: u8,
    },
    Unsolved,
}

fn check_token_len(raw: &str) -> Result<&str, NeuroError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_NUMERIC_TOKEN_LEN {
        return Err(NeuroError::InvalidTextField);
    }
    Ok(trimmed)
}

fn strip_currency_prefix(raw: &str) -> &str {
    let s = raw.trim();
    let lower = s.to_ascii_lowercase();
    for prefix in ["rp.", "rp", "idr"] {
        if lower.starts_with(prefix) {
            return s.get(prefix.len()..).unwrap_or("").trim();
        }
    }
    s
}

fn parse_grouped_integer_minor(part: &str) -> Result<i64, NeuroError> {
    if part.is_empty() {
        return Err(NeuroError::InvalidAmount);
    }
    let groups: Vec<&str> = part.split('.').collect();
    let digits = if groups.len() == 1 {
        part.to_owned()
    } else if groups.len() == 2 && groups.get(1).copied() == Some("00") {
        groups.first().copied().unwrap_or("").to_owned()
    } else {
        let first_len = groups.first().map_or(0, |g| g.len());
        let valid_groups =
            (1..=3).contains(&first_len) && groups.iter().skip(1).all(|g| g.len() == 3);
        if !valid_groups {
            return Err(NeuroError::InvalidAmount);
        }
        groups.concat()
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NeuroError::InvalidAmount);
    }
    digits.parse::<i64>().map_err(|_| NeuroError::InvalidAmount)
}

/// Parses a non-negative Indonesian rupiah amount (`15.000`, `Rp 15.000,00`, `15000`).
pub fn parse_minor_exact(raw: &str) -> Result<i64, NeuroError> {
    let cleaned = strip_currency_prefix(check_token_len(raw)?);
    if cleaned.is_empty() || cleaned.starts_with('-') {
        return Err(NeuroError::InvalidAmount);
    }
    if let Some((int_part, frac_part)) = cleaned.split_once(',') {
        if frac_part.is_empty()
            || frac_part.len() > AMOUNT_FRAC_MAX_DIGITS
            || !frac_part.bytes().all(|b| b == b'0')
        {
            return Err(NeuroError::InvalidAmount);
        }
        parse_grouped_integer_minor(int_part)
    } else {
        parse_grouped_integer_minor(cleaned)
    }
}

/// Parses a signed rounding adjustment supporting `-50`, `- 50`, `(50)`, `(Rp 50)`, `+50`.
pub fn parse_signed_minor_exact(raw: &str) -> Result<i64, NeuroError> {
    let trimmed = check_token_len(raw)?;
    let (negative, inner) =
        if let Some(rest) = trimmed.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            (true, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix('-') {
            (true, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix('+') {
            (false, rest.trim())
        } else {
            (false, trimmed)
        };
    let magnitude = parse_minor_exact(inner)?;
    if negative {
        magnitude.checked_neg().ok_or(NeuroError::InvalidAmount)
    } else {
        Ok(magnitude)
    }
}

/// Parses a positive fixed-point quantity (`QTY_SCALE = 10_000`, supports `,` or `.` up to 4 decimals).
pub fn parse_qty_scaled_exact(raw: &str) -> Result<u64, NeuroError> {
    let trimmed = check_token_len(raw)?;
    let cleaned = trimmed
        .strip_suffix('x')
        .or_else(|| trimmed.strip_suffix('X'))
        .unwrap_or(trimmed)
        .trim();
    if cleaned.is_empty() || (cleaned.contains(',') && cleaned.contains('.')) {
        return Err(NeuroError::InvalidQuantity);
    }
    let sep = if cleaned.contains(',') {
        Some(',')
    } else if cleaned.contains('.') {
        Some('.')
    } else {
        None
    };
    let scaled = if let Some(ch) = sep {
        let (int_s, frac_s) = cleaned.split_once(ch).ok_or(NeuroError::InvalidQuantity)?;
        if int_s.is_empty()
            || frac_s.is_empty()
            || frac_s.len() > QTY_FRAC_MAX_DIGITS
            || !int_s.bytes().all(|b| b.is_ascii_digit())
            || !frac_s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(NeuroError::InvalidQuantity);
        }
        let whole = int_s
            .parse::<u64>()
            .map_err(|_| NeuroError::InvalidQuantity)?;
        let frac_raw = frac_s
            .parse::<u64>()
            .map_err(|_| NeuroError::InvalidQuantity)?;
        let mult = 10u64.pow(u32::try_from(QTY_FRAC_MAX_DIGITS - frac_s.len()).unwrap_or(0));
        whole
            .checked_mul(NEURO_QTY_SCALE)
            .and_then(|w| w.checked_add(frac_raw.saturating_mul(mult)))
            .ok_or(NeuroError::InvalidQuantity)?
    } else {
        if !cleaned.bytes().all(|b| b.is_ascii_digit()) {
            return Err(NeuroError::InvalidQuantity);
        }
        cleaned
            .parse::<u64>()
            .map_err(|_| NeuroError::InvalidQuantity)?
            .checked_mul(NEURO_QTY_SCALE)
            .ok_or(NeuroError::InvalidQuantity)?
    };
    if scaled == 0 || scaled > NEURO_MAX_AMOUNT_MINOR {
        return Err(NeuroError::InvalidQuantity);
    }
    Ok(scaled)
}

fn confusion_replacements(byte: u8) -> &'static [u8] {
    match byte {
        b'O' | b'o' | b'D' | b'Q' => b"0",
        b'I' | b'i' | b'l' | b'|' | b'!' => b"1",
        b'S' | b's' => b"5",
        b'B' => b"83",
        b'G' | b'b' => b"6",
        b'Z' | b'z' => b"2",
        b'g' => b"9",
        b'A' => b"4",
        b'0' => b"869",
        b'1' => b"74",
        b'2' => b"7",
        b'3' => b"85",
        b'5' => b"683",
        b'6' => b"805",
        b'7' => b"12",
        b'8' => b"3069",
        b'9' => b"08",
        b',' => b".",
        b'.' => b",",
        _ => b"",
    }
}

fn push_one_edit_variants(base: &str, max_cap: usize, out: &mut Vec<String>) {
    let bytes = base.as_bytes();
    let mut positions: Vec<usize> = (0..bytes.len()).collect();
    // Prioritize non-digit OCR noise before digit-to-digit substitutions.
    positions.sort_by_key(|&i| bytes.get(i).copied().is_none_or(|b| b.is_ascii_digit()));
    for pos in positions {
        let Some(&orig) = bytes.get(pos) else {
            continue;
        };
        for &rep in confusion_replacements(orig) {
            if out.len() >= max_cap {
                return;
            }
            let mut next = bytes.to_vec();
            if let Some(slot) = next.get_mut(pos) {
                *slot = rep;
            }
            if let Ok(s) = String::from_utf8(next) {
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
}

fn expand_parsed<T: Copy + Ord, F: Fn(&str) -> Result<T, NeuroError>>(
    raw: &str,
    parser: F,
) -> Result<Vec<(T, u8)>, NeuroError> {
    let base = check_token_len(raw)?;
    let mut found: Vec<(T, u8)> = Vec::new();
    let mut seen: BTreeSet<T> = BTreeSet::new();
    if let Ok(v) = parser(base) {
        seen.insert(v);
        found.push((v, 0));
    }
    let mut edit1 = Vec::new();
    push_one_edit_variants(base, MAX_OCR_CANDIDATES_1EDIT, &mut edit1);
    for cand in &edit1 {
        if let Ok(v) = parser(cand) {
            if seen.insert(v) {
                found.push((v, 1));
            }
        }
    }
    let mut edit2 = Vec::new();
    for cand1 in &edit1 {
        if edit2.len() >= MAX_OCR_CANDIDATES_2EDIT {
            break;
        }
        push_one_edit_variants(cand1, MAX_OCR_CANDIDATES_2EDIT, &mut edit2);
    }
    for cand in &edit2 {
        if let Ok(v) = parser(cand) {
            if seen.insert(v) {
                found.push((v, 2));
            }
        }
    }
    Ok(found)
}

fn parse_optional_minor(raw: Option<&str>) -> Result<i64, NeuroError> {
    match raw {
        Some(text) if !text.trim().is_empty() => parse_minor_exact(text),
        _ => Ok(0),
    }
}

fn parse_optional_signed_minor(raw: Option<&str>) -> Result<i64, NeuroError> {
    match raw {
        Some(text) if !text.trim().is_empty() => parse_signed_minor_exact(text),
        _ => Ok(0),
    }
}

/// Solves and repairs one invoice line algebraically (`<= 2` edits, unique solution only).
pub fn solve_line_algebra(candidate: &RawLineCandidate) -> Result<LineSolveOutcome, NeuroError> {
    let disc = parse_optional_minor(candidate.line_discount_text.as_deref())?;
    let qtys = expand_parsed(&candidate.qty_text, parse_qty_scaled_exact)?;
    let prices = expand_parsed(&candidate.unit_price_text, parse_minor_exact)?;
    let totals = expand_parsed(&candidate.line_total_text, parse_minor_exact)?;

    for target_edits in 0..=MAX_OCR_EDITS_PER_LINE {
        let mut solutions: BTreeSet<(u64, i64, i64)> = BTreeSet::new();
        for &(q, eq) in &qtys {
            if eq > target_edits {
                continue;
            }
            for &(p, ep) in &prices {
                let used = eq.saturating_add(ep);
                if used > target_edits {
                    continue;
                }
                let Ok(expected) = compute_line_total(q, p, disc) else {
                    continue;
                };
                for &(t, et) in &totals {
                    if used.saturating_add(et) == target_edits && t == expected {
                        solutions.insert((q, p, t));
                    }
                }
            }
        }
        if solutions.len() == 1 {
            if let Some(&(qty_scaled, unit_price_minor, line_total_minor)) = solutions.iter().next()
            {
                return Ok(LineSolveOutcome::Exact {
                    qty_scaled,
                    pricing: LinePricing {
                        unit_price_minor,
                        line_discount_minor: disc,
                        line_total_minor,
                    },
                    repaired: target_edits > 0,
                    edits_used: target_edits,
                });
            }
        } else if solutions.len() > 1 {
            return Ok(LineSolveOutcome::Ambiguous {
                candidate_count: u8::try_from(solutions.len()).unwrap_or(u8::MAX),
            });
        }
    }
    Ok(LineSolveOutcome::Unsolved)
}

/// Solves document totals including `tax_minor` and signed `rounding_minor` (`<= 2` edits).
pub fn solve_document_totals(
    lines: &[LinePricing],
    raw: &RawTotalsCandidate,
) -> Result<TotalsSolveOutcome, NeuroError> {
    if lines.is_empty() {
        return Err(NeuroError::InvalidDraftTicket);
    }
    let line_totals: Vec<i64> = lines.iter().map(|l| l.line_total_minor).collect();
    let subtotal_exact = compute_grand_total(&line_totals, 0, 0, 0, 0)?;
    let bill_disc = parse_optional_minor(raw.bill_discount_text.as_deref())?;
    let tax_minor = parse_optional_minor(raw.tax_text.as_deref())?;
    let fee_minor = parse_optional_minor(raw.fee_text.as_deref())?;
    let rounding_minor = parse_optional_signed_minor(raw.rounding_text.as_deref())?;
    let expected_grand = compute_grand_total(
        &line_totals,
        bill_disc,
        tax_minor,
        fee_minor,
        rounding_minor,
    )?;

    let grand_cands = expand_parsed(&raw.grand_total_text, parse_minor_exact)?;
    for target_edits in 0..=MAX_OCR_EDITS_PER_LINE {
        let matches: Vec<i64> = grand_cands
            .iter()
            .filter(|&&(v, e)| e == target_edits && v == expected_grand)
            .map(|&(v, _)| v)
            .collect();
        if matches.len() == 1 {
            let totals = DraftTotals::new(
                subtotal_exact,
                bill_disc,
                tax_minor,
                fee_minor,
                rounding_minor,
                expected_grand,
            )?;
            return Ok(TotalsSolveOutcome::Exact {
                totals,
                repaired: target_edits > 0,
                edits_used: target_edits,
            });
        }
    }
    Ok(TotalsSolveOutcome::Unsolved)
}
