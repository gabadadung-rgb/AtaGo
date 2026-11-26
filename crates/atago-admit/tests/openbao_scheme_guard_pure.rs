//! The plain TCP transport must never carry the token to an `https://` endpoint
//! (Step 6G-5b-2, ADR-0103 item 4). A local listener shows whether any connection was made.

use std::io::ErrorKind;
use std::net::TcpListener;

use atago_admit::openbao_seal_signer::{
    parse_openbao_url, TcpTransitTransport, TransitHttpTransport, TransitTransportError,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SIGN_PATH: &str = "/v1/transit/sign/seal-prod-v1";
const TOKEN: &str = "secret-token-that-must-not-leave";
const BODY: &str = "{}";

#[test]
fn plain_tcp_transport_refuses_https_without_connecting() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let endpoint =
        parse_openbao_url(&format!("https://127.0.0.1:{port}")).map_err(|err| format!("{err}"))?;

    let outcome = TcpTransitTransport.post_sign(&endpoint, SIGN_PATH, TOKEN, BODY);

    assert_eq!(outcome, Err(TransitTransportError::NetworkOrTimeout));
    match listener.accept() {
        Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(()),
        Ok(_) => Err("a connection reached the listener although https must be refused".into()),
        Err(err) => Err(format!("unexpected accept error: {err}").into()),
    }
}

#[test]
fn control_plain_tcp_transport_does_connect_for_http() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let endpoint =
        parse_openbao_url(&format!("http://127.0.0.1:{port}")).map_err(|err| format!("{err}"))?;
    let handle = std::thread::spawn(move || listener.accept().map(|_| ()));

    let _ = TcpTransitTransport.post_sign(&endpoint, SIGN_PATH, TOKEN, BODY);

    let accepted = handle.join().map_err(|_| "the listener thread panicked")?;
    accepted?;
    Ok(())
}
