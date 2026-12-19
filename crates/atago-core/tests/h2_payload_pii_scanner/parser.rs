//! Strict backtick-aware Markdown parser for Annex A Tables A.1 and A.2.

use std::collections::BTreeSet;

/// Allowed Annex A Table A.1 field classes (`UNKNOWN` is rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldClass {
    Code,
    Hash32,
    Id16,
    Num,
    Struct,
    TextAccount,
    TextFree,
    TextItem,
    TextRef,
}

impl FieldClass {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "CODE" => Ok(Self::Code),
            "HASH32" => Ok(Self::Hash32),
            "ID16" => Ok(Self::Id16),
            "NUM" => Ok(Self::Num),
            "STRUCT" => Ok(Self::Struct),
            "TEXT_ACCOUNT" => Ok(Self::TextAccount),
            "TEXT_FREE" => Ok(Self::TextFree),
            "TEXT_ITEM" => Ok(Self::TextItem),
            "TEXT_REF" => Ok(Self::TextRef),
            other => Err(format!("invalid or forbidden Annex A class: `{other}`")),
        }
    }

    pub(crate) fn requires_baseline(self) -> bool {
        matches!(self, Self::TextFree | Self::TextAccount)
    }
}

/// One row from Annex A Table A.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct A1Entry {
    pub(crate) file: String,
    pub(crate) constant: String,
    pub(crate) wire_key: String,
    pub(crate) class: FieldClass,
    pub(crate) evidence: String,
}

/// One row from Annex A Table A.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct A2Entry {
    pub(crate) keys: Vec<String>,
    pub(crate) event_type: String,
    pub(crate) class: FieldClass,
    pub(crate) reason: String,
    pub(crate) date: String,
    pub(crate) proposed_slice: String,
}

/// Parsed Annex A inventory containing Tables A.1 and A.2.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct AnnexInventory {
    pub(crate) a1_entries: Vec<A1Entry>,
    pub(crate) a2_entries: Vec<A2Entry>,
}

pub(crate) fn parse_annex_a(markdown: &str) -> Result<AnnexInventory, String> {
    let a1_entries = parse_a1_table(markdown)?;
    let a2_entries = parse_a2_table(markdown)?;
    Ok(AnnexInventory {
        a1_entries,
        a2_entries,
    })
}

pub(crate) fn parse_a1_table(markdown: &str) -> Result<Vec<A1Entry>, String> {
    let section = extract_section(markdown, "## A.1", "## A.2")?;
    let mut entries = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut header_seen = false;
    for line in section.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            continue;
        }
        let cells = split_markdown_row(trimmed)?;
        if is_separator_row(&cells) {
            continue;
        }
        if !header_seen {
            validate_cell_count(&cells, 5, "A.1 header")?;
            header_seen = true;
            continue;
        }
        let entry = parse_a1_row(&cells)?;
        let key = (entry.file.clone(), entry.constant.clone());
        if !seen.insert(key) {
            return Err(format!(
                "duplicate A.1 entry for ({}, {})",
                entry.file, entry.constant
            ));
        }
        entries.push(entry);
    }
    if entries.is_empty() {
        return Err("Annex A Table A.1 parsed zero entries".to_string());
    }
    Ok(entries)
}

pub(crate) fn parse_a2_table(markdown: &str) -> Result<Vec<A2Entry>, String> {
    let section = extract_section(markdown, "## A.2", "## A.3")?;
    let mut entries = Vec::new();
    let mut header_seen = false;
    for line in section.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            continue;
        }
        let cells = split_markdown_row(trimmed)?;
        if is_separator_row(&cells) {
            continue;
        }
        if !header_seen {
            validate_cell_count(&cells, 6, "A.2 header")?;
            header_seen = true;
            continue;
        }
        entries.push(parse_a2_row(&cells)?);
    }
    if entries.is_empty() {
        return Err("Annex A Table A.2 parsed zero entries".to_string());
    }
    Ok(entries)
}

fn parse_a1_row(cells: &[String]) -> Result<A1Entry, String> {
    validate_cell_count(cells, 5, "A.1 row")?;
    let file = require_non_empty(strip_backticks(cell_at(cells, 0)?), "A.1 file")?;
    let constant = require_non_empty(strip_backticks(cell_at(cells, 1)?), "A.1 constant")?;
    let wire_key = require_non_empty(strip_backticks(cell_at(cells, 2)?), "A.1 wire_key")?;
    let class = FieldClass::parse(cell_at(cells, 3)?)?;
    let evidence = require_non_empty(cell_at(cells, 4)?, "A.1 evidence")?;
    Ok(A1Entry {
        file,
        constant,
        wire_key,
        class,
        evidence,
    })
}

fn parse_a2_row(cells: &[String]) -> Result<A2Entry, String> {
    validate_cell_count(cells, 6, "A.2 row")?;
    let keys = parse_a2_keys(cell_at(cells, 0)?)?;
    let event_type = require_non_empty(cell_at(cells, 1)?, "A.2 event_type")?;
    let class = FieldClass::parse(cell_at(cells, 2)?)?;
    let reason = require_non_empty(cell_at(cells, 3)?, "A.2 reason")?;
    let date = require_non_empty(cell_at(cells, 4)?, "A.2 date")?;
    validate_iso_date(&date)?;
    let proposed_slice = require_non_empty(cell_at(cells, 5)?, "A.2 proposed_slice")?;
    Ok(A2Entry {
        keys,
        event_type,
        class,
        reason,
        date,
        proposed_slice,
    })
}

fn parse_a2_keys(raw: &str) -> Result<Vec<String>, String> {
    let mut keys = Vec::new();
    for part in raw.split('/') {
        let cleaned = strip_backticks(part);
        if !cleaned.is_empty() {
            keys.push(cleaned.to_string());
        }
    }
    if keys.is_empty() {
        return Err(format!("empty A.2 key column: `{raw}`"));
    }
    Ok(keys)
}

fn extract_section<'a>(
    markdown: &'a str,
    start_hdr: &str,
    end_hdr: &str,
) -> Result<&'a str, String> {
    let after_start = markdown
        .split_once(start_hdr)
        .map(|(_, rest)| rest)
        .ok_or_else(|| format!("missing section header `{start_hdr}`"))?;
    let section = after_start
        .split_once(end_hdr)
        .map(|(body, _)| body)
        .ok_or_else(|| format!("missing closing section header `{end_hdr}`"))?;
    Ok(section)
}

/// Splits a Markdown table row on `|` while ignoring pipes inside backtick spans or escaped `\|`.
fn split_markdown_row(line: &str) -> Result<Vec<String>, String> {
    let inner = line
        .strip_prefix('|')
        .and_then(|s| s.strip_suffix('|'))
        .ok_or_else(|| format!("malformed Markdown table row: `{line}`"))?;
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut in_tick = false;
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'|') {
            current.push('|');
            let _ = chars.next();
            continue;
        }
        if ch == '`' {
            in_tick = !in_tick;
            current.push(ch);
            continue;
        }
        if ch == '|' && !in_tick {
            cells.push(current.trim().to_string());
            current.clear();
            continue;
        }
        current.push(ch);
    }
    if in_tick {
        return Err(format!("unclosed backtick in Markdown row: `{line}`"));
    }
    cells.push(current.trim().to_string());
    Ok(cells)
}

fn is_separator_row(cells: &[String]) -> bool {
    !cells.is_empty()
        && cells
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '))
}

fn validate_cell_count(cells: &[String], expected: usize, ctx: &str) -> Result<(), String> {
    if cells.len() != expected {
        return Err(format!(
            "{ctx}: expected {expected} columns, found {} ({cells:?})",
            cells.len()
        ));
    }
    Ok(())
}

fn cell_at(cells: &[String], idx: usize) -> Result<&str, String> {
    cells
        .get(idx)
        .map(String::as_str)
        .ok_or_else(|| format!("column index {idx} out of bounds"))
}

fn strip_backticks(raw: &str) -> &str {
    raw.trim().trim_matches('`').trim()
}

fn require_non_empty(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    Ok(trimmed.to_string())
}

fn validate_iso_date(date: &str) -> Result<(), String> {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err(format!("invalid YYYY-MM-DD date: `{date}`"));
    }
    let year: u32 = parse_digits(date.get(0..4), "year", date)?;
    let month: u32 = parse_digits(date.get(5..7), "month", date)?;
    let day: u32 = parse_digits(date.get(8..10), "day", date)?;
    if !(2020..=2100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(format!("out-of-range YYYY-MM-DD date: `{date}`"));
    }
    Ok(())
}

fn parse_digits(slice: Option<&str>, field: &str, full: &str) -> Result<u32, String> {
    let text = slice.ok_or_else(|| format!("missing {field} in date `{full}`"))?;
    if !text.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("non-digit {field} in date `{full}`"));
    }
    text.parse::<u32>()
        .map_err(|_| format!("invalid {field} in date `{full}`"))
}
