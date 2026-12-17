//! Minimal deterministic CBOR encoder (RFC 8949 section 4.2.1).
//!
//! Supported subset only: unsigned integer, byte string, text string, and map with
//! text keys. No float, no indefinite length, no tags (SAD 4.1). Integers use the
//! shortest form. Map keys are sorted by the bytewise order of their encodings.

use crate::constants::{MAX_CBOR_COLLECTION_ELEMENTS, MAX_CBOR_NESTING_DEPTH};
use crate::error::DomainError;

const MAJOR_UINT: u8 = 0;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_SHIFT: u8 = 5;
const INLINE_MAX: u8 = 23;
const AI_UINT8: u8 = 24;
const AI_UINT16: u8 = 25;
const AI_UINT32: u8 = 26;
const AI_UINT64: u8 = 27;
/// Encoder recursion ceiling kept just above `MAX_CBOR_NESTING_DEPTH` so
/// tests can synthesize over-nested payloads while keeping recursion bounded.
const MAX_CBOR_ENCODE_DEPTH: usize = MAX_CBOR_NESTING_DEPTH + 4;
/// Maximum encoded CBOR head size (1 initial byte + 8-byte u64 argument).
const MAX_CBOR_HEAD_BYTES: usize = 9;

/// Value kinds accepted by the encoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue<'a> {
    Uint(u64),
    Text(&'a str),
    Bytes(&'a [u8]),
    /// Definite-length array of text strings. Order is kept as given.
    TextList(Vec<&'a str>),
    /// Definite-length array whose elements are all maps (ADR-0020). Order is kept as given.
    MapList(Vec<Vec<(&'a str, CborValue<'a>)>>),
    Map(Vec<(&'a str, CborValue<'a>)>),
}

/// Encode a value into deterministic CBOR bytes.
pub fn encode(value: &CborValue<'_>) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    write_value(value, &mut out, 0)?;
    Ok(out)
}

fn write_head(major: u8, value: u64, out: &mut Vec<u8>) {
    let base = major << MAJOR_SHIFT;
    if let Ok(small) = u8::try_from(value) {
        if small <= INLINE_MAX {
            out.push(base | small);
        } else {
            out.push(base | AI_UINT8);
            out.push(small);
        }
    } else if let Ok(medium) = u16::try_from(value) {
        out.push(base | AI_UINT16);
        out.extend_from_slice(&medium.to_be_bytes());
    } else if let Ok(large) = u32::try_from(value) {
        out.push(base | AI_UINT32);
        out.extend_from_slice(&large.to_be_bytes());
    } else {
        out.push(base | AI_UINT64);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn len_to_u64(len: usize) -> Result<u64, DomainError> {
    u64::try_from(len).map_err(|_| DomainError::CborLengthOverflow)
}

fn write_text(text: &str, out: &mut Vec<u8>) -> Result<(), DomainError> {
    write_head(MAJOR_TEXT, len_to_u64(text.len())?, out);
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn write_bytes(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), DomainError> {
    write_head(MAJOR_BYTES, len_to_u64(bytes.len())?, out);
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_text_list(items: &[&str], out: &mut Vec<u8>) -> Result<(), DomainError> {
    write_head(MAJOR_ARRAY, len_to_u64(items.len())?, out);
    for item in items {
        write_text(item, out)?;
    }
    Ok(())
}

fn write_map(
    entries: &[(&str, CborValue<'_>)],
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), DomainError> {
    let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
    let child_depth = depth.saturating_add(1);
    for (key, value) in entries {
        let mut key_bytes = Vec::with_capacity(key.len().saturating_add(MAX_CBOR_HEAD_BYTES));
        write_text(key, &mut key_bytes)?;
        let mut value_bytes = Vec::new();
        write_value(value, &mut value_bytes, child_depth)?;
        encoded.push((key_bytes, value_bytes));
    }
    if encoded.len() > 1 {
        sort_encoded_entries(&mut encoded);
        if encoded
            .windows(2)
            .any(|pair| matches!(pair, [a, b] if a.0 == b.0))
        {
            return Err(DomainError::DuplicateMapKey);
        }
    }
    write_head(MAJOR_MAP, len_to_u64(encoded.len())?, out);
    for (key_bytes, value_bytes) in &encoded {
        out.extend_from_slice(key_bytes);
        out.extend_from_slice(value_bytes);
    }
    Ok(())
}

fn sort_encoded_entries(encoded: &mut [(Vec<u8>, Vec<u8>)]) {
    let len = encoded.len();
    let mut i = 1usize;
    while i < len {
        let mut j = i;
        while j > 0 {
            let prev = j.saturating_sub(1);
            let should_swap = match (encoded.get(prev), encoded.get(j)) {
                (Some(left), Some(right)) => left.0 > right.0,
                _ => false,
            };
            if !should_swap {
                break;
            }
            encoded.swap(prev, j);
            j = prev;
        }
        i = i.saturating_add(1);
    }
}

fn write_map_list(
    rows: &[Vec<(&str, CborValue<'_>)>],
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), DomainError> {
    write_head(MAJOR_ARRAY, len_to_u64(rows.len())?, out);
    let row_depth = depth.saturating_add(1);
    for row in rows {
        if row_depth > MAX_CBOR_ENCODE_DEPTH {
            return Err(DomainError::MalformedCbor);
        }
        write_map(row, out, row_depth)?;
    }
    Ok(())
}

pub(crate) fn encode_uint(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    write_head(MAJOR_UINT, value, &mut out);
    out
}

pub(crate) fn encode_bytes_slice(bytes: &[u8]) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    write_bytes(bytes, &mut out)?;
    Ok(out)
}

pub(crate) fn encode_bytes_list(items: &[&[u8]]) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    write_head(MAJOR_ARRAY, len_to_u64(items.len())?, &mut out);
    for item in items {
        write_bytes(item, &mut out)?;
    }
    Ok(out)
}

pub(crate) fn encode_preencoded_map(entries: Vec<(&str, Vec<u8>)>) -> Result<Vec<u8>, DomainError> {
    let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
    for (key, value_bytes) in entries {
        let mut key_bytes = Vec::new();
        write_text(key, &mut key_bytes)?;
        encoded.push((key_bytes, value_bytes));
    }
    encoded.sort_by(|left, right| left.0.cmp(&right.0));
    if encoded
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.0 == b.0))
    {
        return Err(DomainError::DuplicateMapKey);
    }
    let mut out = Vec::new();
    write_head(MAJOR_MAP, len_to_u64(encoded.len())?, &mut out);
    for (key_bytes, value_bytes) in &encoded {
        out.extend_from_slice(key_bytes);
        out.extend_from_slice(value_bytes);
    }
    Ok(out)
}

fn write_value(value: &CborValue<'_>, out: &mut Vec<u8>, depth: usize) -> Result<(), DomainError> {
    if depth > MAX_CBOR_ENCODE_DEPTH {
        return Err(DomainError::MalformedCbor);
    }
    match value {
        CborValue::Uint(number) => {
            write_head(MAJOR_UINT, *number, out);
            Ok(())
        }
        CborValue::Text(text) => write_text(text, out),
        CborValue::Bytes(bytes) => write_bytes(bytes, out),
        CborValue::TextList(items) => write_text_list(items, out),
        CborValue::MapList(rows) => write_map_list(rows, out, depth),
        CborValue::Map(entries) => write_map(entries, out, depth),
    }
}

const INFO_MASK: u8 = 0x1f;
const WIDTH_UINT8: usize = 1;
const WIDTH_UINT16: usize = 2;
const WIDTH_UINT32: usize = 4;
const WIDTH_UINT64: usize = 8;
const BITS_PER_BYTE: u32 = 8;

/// Decode bytes that must already be deterministic CBOR within the encoder's subset.
///
/// The bytes are read loosely, re-encoded with [`encode`], and compared with the
/// input. Any difference (non-shortest head, unsorted keys, ...) is `MalformedCbor`.
pub fn decode_deterministic(bytes: &[u8]) -> Result<CborValue<'_>, DomainError> {
    let mut reader = Reader {
        input: bytes,
        pos: 0,
    };
    let value = reader.read_value(0)?;
    if reader.pos != bytes.len() {
        return Err(DomainError::MalformedCbor);
    }
    let canonical = encode(&value).map_err(|_| DomainError::MalformedCbor)?;
    if canonical != bytes {
        return Err(DomainError::MalformedCbor);
    }
    Ok(value)
}

struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], DomainError> {
        let input: &'a [u8] = self.input;
        let end = self
            .pos
            .checked_add(len)
            .ok_or(DomainError::MalformedCbor)?;
        let slice = input.get(self.pos..end).ok_or(DomainError::MalformedCbor)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_byte(&mut self) -> Result<u8, DomainError> {
        let slice = self.take(1)?;
        slice.first().copied().ok_or(DomainError::MalformedCbor)
    }

    fn read_be(&mut self, width: usize) -> Result<u64, DomainError> {
        let slice = self.take(width)?;
        Ok(slice
            .iter()
            .fold(0u64, |acc, byte| (acc << BITS_PER_BYTE) | u64::from(*byte)))
    }

    /// Returns (major type, argument). Reserved and indefinite forms are malformed.
    fn read_head(&mut self) -> Result<(u8, u64), DomainError> {
        let first = self.read_byte()?;
        let major = first >> MAJOR_SHIFT;
        let info = first & INFO_MASK;
        let argument = match info {
            0..=INLINE_MAX => u64::from(info),
            AI_UINT8 => self.read_be(WIDTH_UINT8)?,
            AI_UINT16 => self.read_be(WIDTH_UINT16)?,
            AI_UINT32 => self.read_be(WIDTH_UINT32)?,
            AI_UINT64 => self.read_be(WIDTH_UINT64)?,
            _ => return Err(DomainError::MalformedCbor),
        };
        Ok((major, argument))
    }

    fn read_sized(&mut self, len: u64) -> Result<&'a [u8], DomainError> {
        let len = usize::try_from(len).map_err(|_| DomainError::MalformedCbor)?;
        self.take(len)
    }

    fn read_text_body(&mut self, len: u64) -> Result<&'a str, DomainError> {
        let bytes = self.read_sized(len)?;
        std::str::from_utf8(bytes).map_err(|_| DomainError::MalformedCbor)
    }

    fn read_text(&mut self) -> Result<&'a str, DomainError> {
        let (major, len) = self.read_head()?;
        if major != MAJOR_TEXT {
            return Err(DomainError::MalformedCbor);
        }
        self.read_text_body(len)
    }

    fn read_value(&mut self, depth: usize) -> Result<CborValue<'a>, DomainError> {
        if depth > MAX_CBOR_NESTING_DEPTH {
            return Err(DomainError::MalformedCbor);
        }
        let (major, argument) = self.read_head()?;
        match major {
            MAJOR_UINT => Ok(CborValue::Uint(argument)),
            MAJOR_BYTES => Ok(CborValue::Bytes(self.read_sized(argument)?)),
            MAJOR_TEXT => Ok(CborValue::Text(self.read_text_body(argument)?)),
            MAJOR_ARRAY => self.read_array(argument, depth),
            MAJOR_MAP => self.read_map(argument, depth),
            _ => Err(DomainError::MalformedCbor),
        }
    }

    /// Major type of the next byte, without consuming it.
    fn peek_major(&self) -> Result<u8, DomainError> {
        self.input
            .get(self.pos)
            .map(|byte| byte >> MAJOR_SHIFT)
            .ok_or(DomainError::MalformedCbor)
    }

    fn check_collection_len(count: u64) -> Result<usize, DomainError> {
        let count = usize::try_from(count).map_err(|_| DomainError::MalformedCbor)?;
        if count > MAX_CBOR_COLLECTION_ELEMENTS {
            return Err(DomainError::MalformedCbor);
        }
        Ok(count)
    }

    /// An empty array is a `TextList` (same byte as an empty `MapList`, ADR-0020).
    /// Otherwise the first element decides: text gives `TextList`, map gives `MapList`.
    fn read_array(&mut self, count: u64, depth: usize) -> Result<CborValue<'a>, DomainError> {
        let count = Self::check_collection_len(count)?;
        if count == 0 {
            return Ok(CborValue::TextList(Vec::new()));
        }
        match self.peek_major()? {
            MAJOR_TEXT => self.read_text_list(count),
            MAJOR_MAP => self.read_map_list(count, depth),
            _ => Err(DomainError::MalformedCbor),
        }
    }

    /// Every element must be a map. Rows are one level deeper than their array.
    fn read_map_list(&mut self, count: usize, depth: usize) -> Result<CborValue<'a>, DomainError> {
        let mut rows = Vec::with_capacity(count);
        for _ in 0..count {
            match self.read_value(depth + 1)? {
                CborValue::Map(entries) => rows.push(entries),
                _ => return Err(DomainError::MalformedCbor),
            }
        }
        Ok(CborValue::MapList(rows))
    }

    fn read_text_list(&mut self, count: usize) -> Result<CborValue<'a>, DomainError> {
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(self.read_text()?);
        }
        Ok(CborValue::TextList(items))
    }

    fn read_map(&mut self, count: u64, depth: usize) -> Result<CborValue<'a>, DomainError> {
        let count = Self::check_collection_len(count)?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let key = self.read_text()?;
            let value = self.read_value(depth + 1)?;
            entries.push((key, value));
        }
        Ok(CborValue::Map(entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uint_bytes(n: u64) -> Result<Vec<u8>, DomainError> {
        encode(&CborValue::Uint(n))
    }

    #[test]
    fn uint_uses_shortest_form() -> Result<(), DomainError> {
        assert_eq!(uint_bytes(1)?, vec![0x01]);
        assert_eq!(uint_bytes(23)?, vec![0x17]);
        assert_eq!(uint_bytes(24)?, vec![0x18, 0x18]);
        assert_eq!(uint_bytes(255)?, vec![0x18, 0xff]);
        assert_eq!(uint_bytes(256)?, vec![0x19, 0x01, 0x00]);
        assert_eq!(uint_bytes(65_536)?, vec![0x1a, 0x00, 0x01, 0x00, 0x00]);
        assert_eq!(
            uint_bytes(4_294_967_296)?,
            vec![0x1b, 0, 0, 0, 1, 0, 0, 0, 0]
        );
        Ok(())
    }

    #[test]
    fn text_and_bytes_have_definite_length_heads() -> Result<(), DomainError> {
        assert_eq!(encode(&CborValue::Text("sale"))?, b"\x64sale".to_vec());
        let sixteen = [0xAAu8; 16];
        let encoded = encode(&CborValue::Bytes(&sixteen))?;
        assert_eq!(encoded.first(), Some(&0x50));
        assert_eq!(encoded.len(), 17);
        Ok(())
    }

    #[test]
    fn map_keys_sorted_by_encoded_bytes_not_insertion_order() -> Result<(), DomainError> {
        let forward = CborValue::Map(vec![
            ("body", CborValue::Uint(0)),
            ("type", CborValue::Uint(0)),
            ("schema", CborValue::Uint(0)),
        ]);
        let reversed = CborValue::Map(vec![
            ("schema", CborValue::Uint(0)),
            ("type", CborValue::Uint(0)),
            ("body", CborValue::Uint(0)),
        ]);
        assert_eq!(encode(&forward)?, encode(&reversed)?);
        let expected = b"\xa3\x64body\x00\x64type\x00\x66schema\x00".to_vec();
        assert_eq!(encode(&forward)?, expected);
        Ok(())
    }

    #[test]
    fn duplicate_map_key_is_rejected() {
        let map = CborValue::Map(vec![("a", CborValue::Uint(1)), ("a", CborValue::Uint(2))]);
        assert_eq!(encode(&map), Err(DomainError::DuplicateMapKey));
    }

    fn list_bytes(items: &[&str]) -> Result<Vec<u8>, DomainError> {
        encode(&CborValue::TextList(items.to_vec()))
    }

    #[test]
    fn empty_text_list_is_single_head_byte() -> Result<(), DomainError> {
        assert_eq!(list_bytes(&[])?, vec![0x80]);
        Ok(())
    }

    #[test]
    fn text_list_keeps_order_and_encodes_each_item() -> Result<(), DomainError> {
        assert_eq!(
            list_bytes(&["a", "bc"])?,
            vec![0x82, 0x61, 0x61, 0x62, 0x62, 0x63]
        );
        Ok(())
    }

    #[test]
    fn text_list_does_not_sort_or_deduplicate() -> Result<(), DomainError> {
        assert_eq!(list_bytes(&["b", "a"])?, vec![0x82, 0x61, 0x62, 0x61, 0x61]);
        assert_eq!(list_bytes(&["a", "a"])?, vec![0x82, 0x61, 0x61, 0x61, 0x61]);
        Ok(())
    }

    #[test]
    fn text_list_item_length_is_counted_in_bytes() -> Result<(), DomainError> {
        assert_eq!(list_bytes(&["\u{e9}"])?, vec![0x81, 0x62, 0xc3, 0xa9]);
        Ok(())
    }

    #[test]
    fn text_list_head_uses_shortest_form_at_boundary() -> Result<(), DomainError> {
        let mut expected_23 = vec![0x97];
        for _ in 0..23 {
            expected_23.extend_from_slice(&[0x61, 0x61]);
        }
        assert_eq!(list_bytes(&["a"; 23])?, expected_23);

        let mut expected_24 = vec![0x98, 0x18];
        for _ in 0..24 {
            expected_24.extend_from_slice(&[0x61, 0x61]);
        }
        assert_eq!(list_bytes(&["a"; 24])?, expected_24);
        Ok(())
    }

    #[test]
    fn text_list_inside_map_follows_key_order() -> Result<(), DomainError> {
        let map = CborValue::Map(vec![("actions", CborValue::TextList(vec!["a"]))]);
        let expected = b"\xa1\x67actions\x81\x61a".to_vec();
        assert_eq!(encode(&map)?, expected);
        Ok(())
    }

    #[test]
    fn collection_elements_boundary_256_ok_257_rejected() -> Result<(), DomainError> {
        let items_256 = vec!["a"; MAX_CBOR_COLLECTION_ELEMENTS];
        let bytes_256 = encode(&CborValue::TextList(items_256))?;
        assert!(decode_deterministic(&bytes_256).is_ok());

        let items_257 = vec!["a"; MAX_CBOR_COLLECTION_ELEMENTS + 1];
        let bytes_257 = encode(&CborValue::TextList(items_257))?;
        assert_eq!(
            decode_deterministic(&bytes_257),
            Err(DomainError::MalformedCbor)
        );

        let keys_257: Vec<String> = (0..=MAX_CBOR_COLLECTION_ELEMENTS)
            .map(|idx| format!("k{idx:03}"))
            .collect();
        let map_257 = CborValue::Map(
            keys_257
                .iter()
                .map(|key| (key.as_str(), CborValue::Uint(1)))
                .collect(),
        );
        let map_bytes_257 = encode(&map_257)?;
        assert_eq!(
            decode_deterministic(&map_bytes_257),
            Err(DomainError::MalformedCbor)
        );
        Ok(())
    }

    #[test]
    fn forged_huge_collection_header_rejected_without_allocation() {
        let huge_array = [0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let huge_map = [0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            decode_deterministic(&huge_array),
            Err(DomainError::MalformedCbor)
        );
        assert_eq!(
            decode_deterministic(&huge_map),
            Err(DomainError::MalformedCbor)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_cbor_collection_limit_and_forged_headers() {
        let count: u64 = kani::any();
        let res = Reader::check_collection_len(count);
        if count <= MAX_CBOR_COLLECTION_ELEMENTS as u64 {
            kani::assert(res.is_ok(), "up to 256 elements allowed");
        } else {
            kani::assert(
                res == Err(DomainError::MalformedCbor),
                "over 256 elements rejected",
            );
        }

        let huge_array = [0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let huge_map = [0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        kani::assert(
            decode_deterministic(&huge_array) == Err(DomainError::MalformedCbor),
            "forged huge array rejected",
        );
        kani::assert(
            decode_deterministic(&huge_map) == Err(DomainError::MalformedCbor),
            "forged huge map rejected",
        );
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_cbor_decode_bounded_no_panic() {
        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let slice = buf.get(..len).unwrap_or(&[]);
        let _ = decode_deterministic(slice);
    }

    #[kani::proof]
    #[kani::unwind(20)]
    fn kani_cbor_nesting_depth_16_ok_17_rejected() {
        // Build clean valid 16-level nesting using 1-entry maps of key "" (0x60) -> leaf 0x00.
        let mut ok_bytes = [0u8; 33];
        let mut i = 0usize;
        while i < 16 {
            if let Some(s) = ok_bytes.get_mut(i * 2) {
                *s = 0xa1;
            }
            if let Some(s) = ok_bytes.get_mut(i * 2 + 1) {
                *s = 0x60;
            }
            i += 1;
        }
        if let Some(last) = ok_bytes.get_mut(32) {
            *last = 0x00;
        }
        kani::assert(decode_deterministic(&ok_bytes).is_ok(), "depth 16 accepted");

        let mut bad_bytes = [0u8; 35];
        let mut j = 0usize;
        while j < 17 {
            if let Some(s) = bad_bytes.get_mut(j * 2) {
                *s = 0xa1;
            }
            if let Some(s) = bad_bytes.get_mut(j * 2 + 1) {
                *s = 0x60;
            }
            j += 1;
        }
        if let Some(last) = bad_bytes.get_mut(34) {
            *last = 0x00;
        }
        kani::assert(
            decode_deterministic(&bad_bytes) == Err(DomainError::MalformedCbor),
            "depth 17 rejected",
        );
    }
}
