//! HTTP/1.1 response reading and parsing for the OpenBao Transit transport (Step 6G-5b-2).
//!
//! TLS can report a cut connection as a clean end of stream, so completeness is enforced at the
//! HTTP level: a body must match `Content-Length` exactly or end with the terminating chunk.

use std::io::Read;

use crate::openbao_seal_signer::TransitTransportError;

/// Upper bound for a whole response (head and body) read from OpenBao.
pub const MAX_RESPONSE_BYTES: usize = 65_536;

const READ_CHUNK_BYTES: usize = 4096;
const HEAD_BODY_SEPARATOR: &str = "\r\n\r\n";
const LINE_END: &str = "\r\n";
const HTTP_OK: u16 = 200;
const HEX_RADIX: u32 = 16;
const MALFORMED: TransitTransportError = TransitTransportError::MalformedHttpResponse;

enum Framing {
    Length(usize),
    Chunked,
}

/// Reads until end of stream, refusing more than `MAX_RESPONSE_BYTES`.
pub fn read_bounded_response<R: Read>(reader: &mut R) -> Result<Vec<u8>, TransitTransportError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|_| TransitTransportError::NetworkOrTimeout)?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len().saturating_add(n) > MAX_RESPONSE_BYTES {
            return Err(TransitTransportError::ResponseTooLarge);
        }
        let slice = chunk.get(..n).ok_or(MALFORMED)?;
        buf.extend_from_slice(slice);
    }
}

/// Returns the body of a complete `200` response; anything cut, ambiguous, or not `200` is refused.
pub fn parse_http_ok_body(raw: &[u8]) -> Result<String, TransitTransportError> {
    let text = std::str::from_utf8(raw).map_err(|_| MALFORMED)?;
    let (head, body) = text.split_once(HEAD_BODY_SEPARATOR).ok_or(MALFORMED)?;
    let mut lines = head.split(LINE_END);
    check_status_line(lines.next().ok_or(MALFORMED)?)?;
    match parse_framing(lines)? {
        Framing::Length(expected) if body.len() == expected => Ok(body.to_owned()),
        Framing::Length(_) => Err(MALFORMED),
        Framing::Chunked => decode_chunked_body(body),
    }
}

fn check_status_line(line: &str) -> Result<(), TransitTransportError> {
    let mut parts = line.split_whitespace();
    let version = parts.next().ok_or(MALFORMED)?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(MALFORMED);
    }
    let status: u16 = parts
        .next()
        .ok_or(MALFORMED)?
        .parse()
        .map_err(|_| MALFORMED)?;
    if status != HTTP_OK {
        return Err(TransitTransportError::HttpStatus { status });
    }
    Ok(())
}

/// Exactly one of `Content-Length` or `Transfer-Encoding: chunked` must be present.
fn parse_framing<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<Framing, TransitTransportError> {
    let mut length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(MALFORMED)?;
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(MALFORMED);
            }
            length = Some(parse_length(value)?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(MALFORMED);
            }
            chunked = true;
        }
    }
    match (length, chunked) {
        (Some(n), false) => Ok(Framing::Length(n)),
        (None, true) => Ok(Framing::Chunked),
        _ => Err(MALFORMED),
    }
}

fn parse_length(value: &str) -> Result<usize, TransitTransportError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MALFORMED);
    }
    value.parse().map_err(|_| MALFORMED)
}

/// Decodes a chunked body that ends with `0\r\n\r\n` and nothing after it (no trailers).
fn decode_chunked_body(mut rest: &str) -> Result<String, TransitTransportError> {
    let mut out = String::new();
    loop {
        let (size_line, after_size) = rest.split_once(LINE_END).ok_or(MALFORMED)?;
        let chunk_len = parse_chunk_size(size_line)?;
        if chunk_len == 0 {
            return if after_size == LINE_END {
                Ok(out)
            } else {
                Err(MALFORMED)
            };
        }
        out.push_str(after_size.get(..chunk_len).ok_or(MALFORMED)?);
        rest = after_size
            .get(chunk_len..)
            .and_then(|tail| tail.strip_prefix(LINE_END))
            .ok_or(MALFORMED)?;
    }
}

fn parse_chunk_size(line: &str) -> Result<usize, TransitTransportError> {
    let hex = line.split(';').next().ok_or(MALFORMED)?.trim();
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MALFORMED);
    }
    usize::from_str_radix(hex, HEX_RADIX).map_err(|_| MALFORMED)
}
