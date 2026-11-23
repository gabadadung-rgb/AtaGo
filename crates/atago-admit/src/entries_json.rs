//! Journal rows as the JSON text that `atago.apply_admitted()` takes as `p_entries`
//! (SAD 5.3 and 7.3; ADR-0019, ADR-0075).
//!
//! The SQL reads the keys `entry_id` (UUID text), `account_code`, `side` (`DEBIT` or `CREDIT`)
//! and `amount_minor`. The payload CBOR says `direction`, the SQL says `side`: this is the one
//! place that renames it. No JSON library is used, so no dependency is added. The caller passes
//! the text as `$n::text::jsonb`.

use atago_core::journal_rows::JournalRow;

/// A UUID text has a hyphen before the bytes at these positions (8-4-4-4-12 hex digits).
const UUID_HYPHEN_BEFORE_BYTE: [usize; 4] = [4, 6, 8, 10];
/// Characters below this code point must be escaped in a JSON string (RFC 8259 section 7).
const FIRST_UNESCAPED_CODE_POINT: u32 = 0x20;

/// Lowercase hyphenated UUID text of 16 raw bytes, as PostgreSQL prints it.
pub fn uuid_text(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if UUID_HYPHEN_BEFORE_BYTE.contains(&index) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn push_json_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            control if u32::from(control) < FIRST_UNESCAPED_CODE_POINT => {
                out.push_str(&format!("\\u{:04x}", u32::from(control)));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

fn push_row(out: &mut String, row: &JournalRow) {
    out.push_str("{\"entry_id\":");
    push_json_string(out, &uuid_text(&row.entry_id));
    out.push_str(",\"account_code\":");
    push_json_string(out, &row.account_code);
    out.push_str(",\"side\":");
    push_json_string(out, row.side.label());
    out.push_str(&format!(",\"amount_minor\":{}}}", row.amount_minor));
}

/// JSON array text of the rows, in order. An empty slice gives `[]`, which
/// `apply_admitted()` refuses for `ADMIT_LEDGER` (it needs at least two rows).
pub fn entries_to_json(rows: &[JournalRow]) -> String {
    let mut out = String::from("[");
    for (index, row) in rows.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        push_row(&mut out, row);
    }
    out.push(']');
    out
}
