//! Strict reading of the OpenBao Transit sign response (Step 6H-2).
//!
//! Accepted shape: one JSON object whose `data` member is an object holding exactly one
//! `signature` string `vault:v<N>:<canonical base64 of 64 bytes>`. Every other member is checked
//! as valid JSON and skipped. Duplicate `data` or `signature` keys, an `errors` member, escaped
//! keys at the two inspected levels, and any text after the object are refused.

/// Length in bytes of an Ed25519 signature.
pub const SIGNATURE_BYTE_LEN: usize = 64;

const KEY_DATA: &str = "data";
const KEY_ERRORS: &str = "errors";
const KEY_SIGNATURE: &str = "signature";
const SIGNATURE_PREFIX: &str = "vault:v";
const ROOT_DEPTH: usize = 1;
const DATA_DEPTH: usize = 2;
const MAX_JSON_DEPTH: usize = 16;
const UNICODE_ESCAPE_HEX_DIGITS: usize = 4;
const TAIL_BITS_ONE_BYTE: u8 = 0x0F;
const TAIL_BITS_TWO_BYTES: u8 = 0x03;
const B64_PAD: u8 = b'=';

/// Extracts `data.signature` and decodes the exact 64-byte Ed25519 signature, or returns `None`.
pub fn parse_transit_signature_response(json_body: &str) -> Option<[u8; SIGNATURE_BYTE_LEN]> {
    let signature = Reader::new(json_body).read_response()?;
    decode_signature(signature)
}

fn decode_signature(signature: &str) -> Option<[u8; SIGNATURE_BYTE_LEN]> {
    let after_prefix = signature.strip_prefix(SIGNATURE_PREFIX)?;
    let (version, b64) = after_prefix.split_once(':')?;
    if !is_key_version(version) {
        return None;
    }
    let decoded = decode_base64_canonical(b64)?;
    <[u8; SIGNATURE_BYTE_LEN]>::try_from(decoded.as_slice()).ok()
}

/// Key versions start at 1 and carry no leading zero.
fn is_key_version(text: &str) -> bool {
    let bytes = text.as_bytes();
    matches!(bytes.first(), Some(b'1'..=b'9')) && bytes.iter().all(u8::is_ascii_digit)
}

struct RawString<'a> {
    raw: &'a str,
    escaped: bool,
}

struct Reader<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(text: &'a str) -> Self {
        Self { text, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn at_end(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.bump();
        }
    }

    fn eat(&mut self, expected: u8) -> Option<()> {
        if self.peek() == Some(expected) {
            self.bump();
            Some(())
        } else {
            None
        }
    }

    fn eat_literal(&mut self, literal: &str) -> Option<()> {
        let rest = self.text.get(self.pos..)?;
        rest.strip_prefix(literal)?;
        self.pos = self.pos.saturating_add(literal.len());
        Some(())
    }

    fn read_response(&mut self) -> Option<&'a str> {
        self.skip_ws();
        let mut signature: Option<&'a str> = None;
        self.read_members(|reader, key| {
            if key.escaped {
                return None;
            }
            match key.raw {
                KEY_DATA => {
                    if signature.is_some() {
                        return None;
                    }
                    signature = Some(reader.read_data()?);
                    Some(())
                }
                KEY_ERRORS => None,
                _ => reader.skip_value(ROOT_DEPTH),
            }
        })?;
        self.skip_ws();
        if !self.at_end() {
            return None;
        }
        signature
    }

    fn read_data(&mut self) -> Option<&'a str> {
        let mut signature: Option<&'a str> = None;
        self.read_members(|reader, key| {
            if key.escaped {
                return None;
            }
            if key.raw != KEY_SIGNATURE {
                return reader.skip_value(DATA_DEPTH);
            }
            if signature.is_some() {
                return None;
            }
            let value = reader.parse_string()?;
            if value.escaped {
                return None;
            }
            signature = Some(value.raw);
            Some(())
        })?;
        signature
    }

    /// Reads `{ "key": value, ... }`. `on_member` must consume the value after each key.
    fn read_members<F>(&mut self, mut on_member: F) -> Option<()>
    where
        F: FnMut(&mut Self, RawString<'a>) -> Option<()>,
    {
        self.eat(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Some(());
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.eat(b':')?;
            self.skip_ws();
            on_member(self, key)?;
            self.skip_ws();
            match self.peek()? {
                b',' => self.bump(),
                b'}' => {
                    self.bump();
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn skip_value(&mut self, parent_depth: usize) -> Option<()> {
        self.skip_ws();
        let child_depth = parent_depth.saturating_add(1);
        match self.peek()? {
            b'"' => self.parse_string().map(|_| ()),
            b'{' => self.skip_object(child_depth),
            b'[' => self.skip_array(child_depth),
            b't' => self.eat_literal("true"),
            b'f' => self.eat_literal("false"),
            b'n' => self.eat_literal("null"),
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => None,
        }
    }

    fn skip_object(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.read_members(|reader, _key| reader.skip_value(depth))
    }

    fn skip_array(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.eat(b'[')?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Some(());
        }
        loop {
            self.skip_value(depth)?;
            self.skip_ws();
            match self.peek()? {
                b',' => self.bump(),
                b']' => {
                    self.bump();
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<RawString<'a>> {
        self.eat(b'"')?;
        let text = self.text;
        let start = self.pos;
        let mut escaped = false;
        loop {
            match self.peek()? {
                b'"' => {
                    let raw = text.get(start..self.pos)?;
                    self.bump();
                    return Some(RawString { raw, escaped });
                }
                b'\\' => {
                    escaped = true;
                    self.bump();
                    self.skip_escape()?;
                }
                0x00..=0x1F => return None,
                _ => self.bump(),
            }
        }
    }

    fn skip_escape(&mut self) -> Option<()> {
        match self.peek()? {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                self.bump();
                Some(())
            }
            b'u' => {
                self.bump();
                for _ in 0..UNICODE_ESCAPE_HEX_DIGITS {
                    if !self.peek()?.is_ascii_hexdigit() {
                        return None;
                    }
                    self.bump();
                }
                Some(())
            }
            _ => None,
        }
    }

    /// Checks the JSON number grammar only; the value is never converted.
    fn skip_number(&mut self) -> Option<()> {
        if self.peek() == Some(b'-') {
            self.bump();
        }
        match self.peek()? {
            b'0' => self.bump(),
            b'1'..=b'9' => {
                self.bump();
                self.skip_digits();
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.bump();
            self.require_digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            self.require_digits()?;
        }
        Some(())
    }

    fn skip_digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.bump();
        }
    }

    fn require_digits(&mut self) -> Option<()> {
        if !matches!(self.peek(), Some(b'0'..=b'9')) {
            return None;
        }
        self.skip_digits();
        Some(())
    }
}

/// Standard base64 with padding. Unused bits in the last quad must be zero (canonical form).
fn decode_base64_canonical(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let (quads, _) = bytes.as_chunks::<4>();
    let mut out = Vec::with_capacity(quads.len().saturating_mul(3));
    let last = quads.len().saturating_sub(1);
    for (idx, &quad) in quads.iter().enumerate() {
        decode_quad(quad, idx == last, &mut out)?;
    }
    Some(out)
}

fn decode_quad([c0, c1, c2, c3]: [u8; 4], is_last: bool, out: &mut Vec<u8>) -> Option<()> {
    let v0 = decode_sextet(c0)?;
    let v1 = decode_sextet(c1)?;
    match (c2, c3) {
        (B64_PAD, B64_PAD) if is_last => {
            if v1 & TAIL_BITS_ONE_BYTE != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        (_, B64_PAD) if is_last => {
            let v2 = decode_sextet(c2)?;
            if v2 & TAIL_BITS_TWO_BYTES != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => {
            let v2 = decode_sextet(c2)?;
            let v3 = decode_sextet(c3)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Some(())
}

fn decode_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly extracts a top-level unescaped string member `target_key` from a JSON object,
/// rejecting any member named in `reject_keys`, duplicate `target_key`, or trailing data.
pub(crate) fn extract_json_top_string(
    json_body: &str,
    target_key: &str,
    reject_keys: &[&str],
) -> Option<String> {
    let mut reader = Reader::new(json_body);
    reader.skip_ws();
    let mut found: Option<&str> = None;
    reader.read_members(|inner, key| {
        if key.escaped {
            return None;
        }
        if reject_keys.contains(&key.raw) {
            return None;
        }
        if key.raw == target_key {
            if found.is_some() {
                return None;
            }
            let value = inner.parse_string()?;
            if value.escaped {
                return None;
            }
            found = Some(value.raw);
            Some(())
        } else {
            inner.skip_value(ROOT_DEPTH)
        }
    })?;
    reader.skip_ws();
    if !reader.at_end() {
        return None;
    }
    found.map(str::to_owned)
}

/// Decodes canonical base64 into an exact 64-byte non-zero Ed25519 signature.
pub(crate) fn decode_non_zero_ed25519_sig(b64: &str) -> Option<[u8; SIGNATURE_BYTE_LEN]> {
    let decoded = decode_base64_canonical(b64)?;
    let sig = <[u8; SIGNATURE_BYTE_LEN]>::try_from(decoded.as_slice()).ok()?;
    if sig.iter().all(|&b| b == 0) {
        return None;
    }
    Some(sig)
}
