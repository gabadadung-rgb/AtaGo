//! Pure tests for HTTP response reading and parsing used by the OpenBao transport
//! (Step 6G-5b-2). TLS may report a cut connection as a clean end of stream, so completeness
//! is enforced here, at the HTTP level.

use std::io::{Cursor, Read};

use atago_admit::http_response::{parse_http_ok_body, read_bounded_response, MAX_RESPONSE_BYTES};
use atago_admit::openbao_seal_signer::TransitTransportError;

const MALFORMED: TransitTransportError = TransitTransportError::MalformedHttpResponse;

fn with_length(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn parse(raw: &str) -> Result<String, TransitTransportError> {
    parse_http_ok_body(raw.as_bytes())
}

#[test]
fn content_length_matching_body_is_accepted() {
    assert_eq!(
        parse(&with_length("{\"ok\":true}")),
        Ok("{\"ok\":true}".to_owned())
    );
    assert_eq!(parse(&with_length("")), Ok(String::new()));
}

#[test]
fn body_shorter_than_content_length_is_refused() {
    let cut = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":tr";
    assert_eq!(parse(cut), Err(MALFORMED));
}

#[test]
fn body_longer_than_content_length_is_refused() {
    let extra = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabcd";
    assert_eq!(parse(extra), Err(MALFORMED));
}

#[test]
fn missing_content_length_without_chunking_is_refused() {
    assert_eq!(
        parse("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}"),
        Err(MALFORMED)
    );
}

#[test]
fn bad_or_duplicate_content_length_is_refused() {
    let bad = ["abc", "-1", "+2", "2, 2", "", "0x2"];
    for value in bad {
        let raw = format!("HTTP/1.1 200 OK\r\nContent-Length: {value}\r\n\r\nab");
        assert_eq!(
            parse(&raw),
            Err(MALFORMED),
            "nilai seharusnya ditolak: {value:?}"
        );
    }
    let twice = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab";
    assert_eq!(parse(twice), Err(MALFORMED));
}

#[test]
fn content_length_together_with_chunked_is_refused() {
    let both = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    assert_eq!(parse(both), Err(MALFORMED));
}

#[test]
fn complete_chunked_body_is_accepted() {
    let one = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    assert_eq!(parse(one), Ok("hello".to_owned()));
    let many = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
    assert_eq!(parse(many), Ok("abcde".to_owned()));
}

#[test]
fn truncated_chunked_body_is_refused() {
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let cuts = [
        "5\r\nhello\r\n",
        "5\r\nhel",
        "5\r\nhello\r\n0",
        "5\r\nhello\r\n0\r\n",
        "5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n",
        "zz\r\nhello\r\n0\r\n\r\n",
        "ffffffffffffffff\r\nx\r\n0\r\n\r\n",
        "",
    ];
    for cut in cuts {
        assert_eq!(
            parse(&format!("{head}{cut}")),
            Err(MALFORMED),
            "isi seharusnya ditolak: {cut:?}"
        );
    }
}

#[test]
fn non_200_and_bad_status_line_are_refused() {
    assert_eq!(
        parse("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"),
        Err(TransitTransportError::HttpStatus { status: 403 })
    );
    assert_eq!(
        parse("HTTP/2 200 OK\r\nContent-Length: 0\r\n\r\n"),
        Err(MALFORMED)
    );
    assert_eq!(parse("garbage"), Err(MALFORMED));
}

struct FailingReader;

impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("simulated read failure"))
    }
}

#[test]
fn bounded_reader_accepts_up_to_the_limit_and_refuses_beyond() {
    let at_limit = vec![b'a'; MAX_RESPONSE_BYTES];
    assert_eq!(
        read_bounded_response(&mut Cursor::new(at_limit.clone())),
        Ok(at_limit)
    );
    let over = vec![b'a'; MAX_RESPONSE_BYTES + 1];
    assert_eq!(
        read_bounded_response(&mut Cursor::new(over)),
        Err(TransitTransportError::ResponseTooLarge)
    );
}

#[test]
fn bounded_reader_maps_read_failure_to_network_error() {
    assert_eq!(
        read_bounded_response(&mut FailingReader),
        Err(TransitTransportError::NetworkOrTimeout)
    );
}
