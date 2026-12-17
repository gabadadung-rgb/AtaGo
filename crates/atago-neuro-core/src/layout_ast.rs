//! 2D Geometric Layout AST (`0..=10_000` fixed-point integer coordinates, zero floats).

use crate::constants::{
    BPS_SCALE, COORD_SCALE, HASH_BYTES, MAX_INPUT_TEXT_BYTES, MAX_LAYOUT_ROWS, MAX_LAYOUT_TOKENS,
    ROW_OVERLAP_MIN_BPS,
};
use crate::error::NeuroError;
use crate::holes::{validate_bounded_text, CropBbox};

const COORD_MID: i64 = 5_000;
const MIN_PAIR_DX: i64 = 200;
const MAX_SKEW_BPS: i64 = 2_500;
const HIST_BINS: usize = 20;
const HIST_BIN_WIDTH: u16 = 500;
const LAYOUT_SIG_DOMAIN: &[u8] = b"ATAGO_NEURO_LAYOUT_SIG_V1:";

/// One untrusted OCR token with integer bounding box (`0..=10_000`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcrToken {
    bbox: CropBbox,
    text: String,
    confidence_bps: u16,
}

impl OcrToken {
    /// Constructs a validated untrusted OCR token.
    pub fn new(bbox: CropBbox, text: String, confidence_bps: u16) -> Result<Self, NeuroError> {
        if confidence_bps > BPS_SCALE {
            return Err(NeuroError::InvalidConfidence);
        }
        validate_bounded_text(&text, MAX_INPUT_TEXT_BYTES)?;
        Ok(Self {
            bbox,
            text,
            confidence_bps,
        })
    }

    pub const fn bbox(&self) -> CropBbox {
        self.bbox
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub const fn confidence_bps(&self) -> u16 {
        self.confidence_bps
    }

    fn center_x(&self) -> i64 {
        i64::from(self.bbox.x()) + i64::from(self.bbox.w()) / 2
    }

    fn center_y(&self) -> i64 {
        i64::from(self.bbox.y()) + i64::from(self.bbox.h()) / 2
    }
}

/// Horizontal column bands discovered via integer x-histogram projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnBands {
    pub item_x_max: u16,
    pub qty_x_range: (u16, u16),
    pub price_x_range: (u16, u16),
    pub total_x_min: u16,
}

/// One sweep-line grouped horizontal row in reading order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutRow {
    pub row_index: u16,
    pub bbox: CropBbox,
    pub tokens: Vec<OcrToken>,
    pub item_text: String,
    pub numeric_tokens: Vec<OcrToken>,
    pub is_summary_row: bool,
}

/// Complete 2D geometric AST with skew estimate, rows, column bands, and BLAKE3 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutAst {
    pub skew_slope_bps: i32,
    pub rows: Vec<LayoutRow>,
    pub column_bands: ColumnBands,
    pub geometric_signature: [u8; HASH_BYTES],
}

fn is_numeric_like(text: &str) -> bool {
    let mut digits = 0usize;
    let mut total = 0usize;
    for ch in text.chars() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        total = total.saturating_add(1);
        if ch.is_ascii_digit()
            || matches!(
                ch,
                'O' | 'o' | 'I' | 'l' | 'S' | 'B' | '.' | ',' | '-' | '(' | ')'
            )
        {
            digits = digits.saturating_add(1);
        }
    }
    total > 0 && digits.saturating_mul(10) >= total.saturating_mul(6)
}

fn is_summary_keyword(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const KEYWORDS: [&str; 9] = [
        "total", "subtotal", "ppn", "pajak", "tax", "diskon", "disc", "bulat", "ongkir",
    ];
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn estimate_median_slope_bps(tokens: &[OcrToken]) -> i32 {
    let mut slopes: Vec<i64> = Vec::new();
    for (idx_a, tok_a) in tokens.iter().enumerate() {
        let mut best_dx = i64::MAX;
        let mut best_slope: Option<i64> = None;
        for (idx_b, tok_b) in tokens.iter().enumerate() {
            if idx_a == idx_b {
                continue;
            }
            let dx = tok_b.center_x() - tok_a.center_x();
            if dx < MIN_PAIR_DX || dx >= best_dx {
                continue;
            }
            let dy = tok_b.center_y() - tok_a.center_y();
            let max_h = i64::from(tok_a.bbox().h().max(tok_b.bbox().h())).max(1);
            if dy.abs() <= max_h {
                best_dx = dx;
                best_slope = Some((dy * i64::from(BPS_SCALE)) / dx);
            }
        }
        if let Some(slope) = best_slope {
            slopes.push(slope.clamp(-MAX_SKEW_BPS, MAX_SKEW_BPS));
        }
    }
    if slopes.is_empty() {
        return 0;
    }
    slopes.sort_unstable();
    let mid = slopes.len() / 2;
    let median = slopes.get(mid).copied().unwrap_or(0);
    i32::try_from(median).unwrap_or(0)
}

fn deskewed_y(tok: &OcrToken, slope_bps: i32) -> i64 {
    let dx = tok.center_x() - COORD_MID;
    let corr = (dx * i64::from(slope_bps)) / i64::from(BPS_SCALE);
    tok.center_y() - corr
}

fn vertical_overlap_ok(row_top: i64, row_bot: i64, tok_top: i64, tok_bot: i64) -> bool {
    let overlap = (row_bot.min(tok_bot) - row_top.max(tok_top)).max(0);
    let min_h = (row_bot - row_top).min(tok_bot - tok_top).max(1);
    overlap.saturating_mul(i64::from(BPS_SCALE))
        >= min_h.saturating_mul(i64::from(ROW_OVERLAP_MIN_BPS))
}

fn union_bbox(tokens: &[OcrToken]) -> Result<CropBbox, NeuroError> {
    let mut min_x = COORD_SCALE;
    let mut min_y = COORD_SCALE;
    let mut max_r = 0u16;
    let mut max_b = 0u16;
    for tok in tokens {
        let b = tok.bbox();
        min_x = min_x.min(b.x());
        min_y = min_y.min(b.y());
        max_r = max_r.max(b.x().saturating_add(b.w()));
        max_b = max_b.max(b.y().saturating_add(b.h()));
    }
    CropBbox::new(
        min_x,
        min_y,
        max_r.saturating_sub(min_x),
        max_b.saturating_sub(min_y),
    )
}

fn group_rows_sweep_line(
    tokens: &[OcrToken],
    slope_bps: i32,
) -> Result<Vec<Vec<OcrToken>>, NeuroError> {
    let mut keyed: Vec<(i64, u16, usize)> = tokens
        .iter()
        .enumerate()
        .map(|(i, tok)| (deskewed_y(tok, slope_bps), tok.bbox().x(), i))
        .collect();
    keyed.sort_unstable();

    let mut groups: Vec<(i64, i64, Vec<OcrToken>)> = Vec::new();
    for (adj_y, _, idx) in keyed {
        let Some(tok) = tokens.get(idx) else {
            continue;
        };
        let half_h = (i64::from(tok.bbox().h()) / 2).max(1);
        let tok_top = adj_y - half_h;
        let tok_bot = adj_y + half_h;
        if let Some((row_top, row_bot, row_tokens)) = groups.last_mut() {
            if vertical_overlap_ok(*row_top, *row_bot, tok_top, tok_bot) {
                *row_top = (*row_top).min(tok_top);
                *row_bot = (*row_bot).max(tok_bot);
                row_tokens.push(tok.clone());
                continue;
            }
        }
        if groups.len() >= MAX_LAYOUT_ROWS {
            return Err(NeuroError::CardinalityExceeded);
        }
        groups.push((tok_top, tok_bot, vec![tok.clone()]));
    }
    Ok(groups
        .into_iter()
        .map(|(_, _, mut row)| {
            row.sort_unstable_by_key(|t| t.bbox().x());
            row
        })
        .collect())
}

fn project_column_bands(rows: &[Vec<OcrToken>]) -> ColumnBands {
    let mut num_hist = [0u16; HIST_BINS];
    let mut first_num_x = COORD_SCALE;
    let mut last_num_x = 0u16;
    for row in rows {
        for tok in row {
            if is_numeric_like(tok.text()) {
                let cx = tok.bbox().x().saturating_add(tok.bbox().w() / 2);
                let bin = usize::from(cx / HIST_BIN_WIDTH).min(HIST_BINS - 1);
                if let Some(slot) = num_hist.get_mut(bin) {
                    *slot = slot.saturating_add(1);
                }
                first_num_x = first_num_x.min(tok.bbox().x());
                last_num_x = last_num_x.max(tok.bbox().x());
            }
        }
    }
    if first_num_x >= COORD_SCALE {
        return ColumnBands {
            item_x_max: 4_500,
            qty_x_range: (4_500, 6_000),
            price_x_range: (6_000, 8_000),
            total_x_min: 8_000,
        };
    }
    let span = last_num_x.saturating_sub(first_num_x);
    let qty_end = first_num_x.saturating_add(span / 3);
    let price_end = first_num_x.saturating_add((span.saturating_mul(2)) / 3);
    ColumnBands {
        item_x_max: first_num_x,
        qty_x_range: (first_num_x, qty_end),
        price_x_range: (qty_end, price_end),
        total_x_min: price_end,
    }
}

fn compute_geometric_signature(bands: &ColumnBands, rows: &[LayoutRow]) -> [u8; HASH_BYTES] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LAYOUT_SIG_DOMAIN);
    hasher.update(&(bands.item_x_max / HIST_BIN_WIDTH).to_le_bytes());
    hasher.update(&(bands.qty_x_range.0 / HIST_BIN_WIDTH).to_le_bytes());
    hasher.update(&(bands.qty_x_range.1 / HIST_BIN_WIDTH).to_le_bytes());
    hasher.update(&(bands.total_x_min / HIST_BIN_WIDTH).to_le_bytes());
    for row in rows {
        let num_cnt = u8::try_from(row.numeric_tokens.len()).unwrap_or(u8::MAX);
        hasher.update(&[num_cnt, u8::from(row.is_summary_row)]);
    }
    *hasher.finalize().as_bytes()
}

/// Builds a deterministic 2D Geometric Layout AST from bounded OCR tokens.
pub fn build_layout_ast(tokens: &[OcrToken]) -> Result<LayoutAst, NeuroError> {
    if tokens.is_empty() {
        return Err(NeuroError::InvalidDraftTicket);
    }
    if tokens.len() > MAX_LAYOUT_TOKENS {
        return Err(NeuroError::CardinalityExceeded);
    }
    let skew_slope_bps = estimate_median_slope_bps(tokens);
    let grouped = group_rows_sweep_line(tokens, skew_slope_bps)?;
    let column_bands = project_column_bands(&grouped);

    let mut rows = Vec::with_capacity(grouped.len());
    for (idx, row_tokens) in grouped.into_iter().enumerate() {
        let bbox = union_bbox(&row_tokens)?;
        let mut item_parts = Vec::new();
        let mut numeric_tokens = Vec::new();
        let mut summary = false;
        for tok in &row_tokens {
            if is_summary_keyword(tok.text()) {
                summary = true;
            }
            if is_numeric_like(tok.text()) && tok.bbox().x() >= column_bands.item_x_max {
                numeric_tokens.push(tok.clone());
            } else {
                item_parts.push(tok.text());
            }
        }
        rows.push(LayoutRow {
            row_index: u16::try_from(idx).unwrap_or(u16::MAX),
            bbox,
            item_text: item_parts.join(" "),
            numeric_tokens,
            is_summary_row: summary,
            tokens: row_tokens,
        });
    }
    let geometric_signature = compute_geometric_signature(&column_bands, &rows);
    Ok(LayoutAst {
        skew_slope_bps,
        rows,
        column_bands,
        geometric_signature,
    })
}
