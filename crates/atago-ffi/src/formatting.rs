/// Pure integer display formatting for IDR minor units & `QTY_SCALE = 10_000`.
///
/// Strictly zero floats (`#![deny(clippy::float_arithmetic)]`).
pub const QTY_SCALE: u64 = 10_000;

pub fn format_idr_minor(amount_minor: i64) -> String {
    let negative = amount_minor < 0;
    let abs_val: u128 = amount_minor.unsigned_abs() as u128;
    let raw = abs_val.to_string();
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut grouped = String::with_capacity(len + len / 3 + 5);
    if negative {
        grouped.push_str("-Rp ");
    } else {
        grouped.push_str("Rp ");
    }
    for (idx, b) in bytes.iter().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            grouped.push('.');
        }
        grouped.push(*b as char);
    }
    grouped
}

pub fn format_qty_scaled(qty_scaled: u64) -> String {
    let whole = qty_scaled / QTY_SCALE;
    let frac = qty_scaled % QTY_SCALE;
    if frac == 0 {
        return whole.to_string();
    }
    let frac_padded = format!("{frac:04}");
    let trimmed = frac_padded.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

pub fn format_signed_qty_scaled(qty_scaled: i64) -> String {
    let sign = if qty_scaled < 0 { "-" } else { "" };
    let formatted = format_qty_scaled(qty_scaled.unsigned_abs());
    format!("{sign}{formatted}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_idr_and_qty_without_floats() {
        assert_eq!(format_idr_minor(0), "Rp 0");
        assert_eq!(format_idr_minor(15_500), "Rp 15.500");
        assert_eq!(format_idr_minor(-250_000), "-Rp 250.000");
        assert_eq!(format_qty_scaled(10_000), "1");
        assert_eq!(format_qty_scaled(2_500), "0.25");
        assert_eq!(format_qty_scaled(15_000), "1.5");
        assert_eq!(format_signed_qty_scaled(-10_000), "-1");
    }
}
