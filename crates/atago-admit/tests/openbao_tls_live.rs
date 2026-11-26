//! Live TLS tests against a temporary OpenBao server with a real certificate chain
//! (Step 6G-5b-2, ADR-0103 item 4). They call `TlsTransitTransport` directly.
//! Run through `scripts/test_openbao_tls.sh`, which prepares the server, the certificates and
//! checks the audit log (the token must not be sent when a certificate is refused).

use std::error::Error;
use std::path::PathBuf;

use atago_admit::openbao_seal_signer::{
    parse_openbao_url, parse_transit_signature_response, TlsTransitTransport, TransitHttpTransport,
    TransitTransportError,
};

type TestResult = Result<(), Box<dyn Error>>;

const SIGN_PATH: &str = "/v1/transit/sign/seal-prod-v1";
const SIGN_BODY: &str = r#"{"input":"aGFsbw==","prehashed":false}"#;

const VAR_URL_NAME_IN_CERT: &str = "ATAGO_TLS_OB_URL_NAME";
const VAR_URL_IP_NOT_IN_CERT: &str = "ATAGO_TLS_OB_URL_IP";
const VAR_CA_GOOD: &str = "ATAGO_TLS_OB_CA_GOOD";
const VAR_CA_WRONG: &str = "ATAGO_TLS_OB_CA_WRONG";
const VAR_TOKEN_FILE: &str = "ATAGO_TLS_OB_TOKEN_FILE";

fn env(name: &str) -> Result<String, Box<dyn Error>> {
    Ok(std::env::var(name)?)
}

/// One signing attempt. The outer `Result` is a harness failure; the inner one is the
/// transport outcome under test.
fn attempt(
    url_var: &str,
    ca_var: &str,
) -> Result<Result<String, TransitTransportError>, Box<dyn Error>> {
    let url = env(url_var)?;
    let ca = PathBuf::from(env(ca_var)?);
    let token = std::fs::read_to_string(env(VAR_TOKEN_FILE)?)?;
    let endpoint = parse_openbao_url(&url).map_err(|err| format!("{err}"))?;
    let transport = TlsTransitTransport::new(&ca).map_err(|err| format!("{err}"))?;
    Ok(transport.post_sign(&endpoint, SIGN_PATH, token.trim(), SIGN_BODY))
}

#[test]
#[ignore = "requires temporary OpenBao with TLS; run scripts/test_openbao_tls.sh"]
fn a_valid_certificate_and_matching_name_is_accepted() -> TestResult {
    let body = attempt(VAR_URL_NAME_IN_CERT, VAR_CA_GOOD)?
        .map_err(|err| format!("penandatanganan lewat TLS gagal: {err:?}"))?;
    assert!(parse_transit_signature_response(&body).is_some());
    Ok(())
}

#[test]
#[ignore = "requires temporary OpenBao with TLS; run scripts/test_openbao_tls.sh"]
fn a_wrong_ca_is_refused() -> TestResult {
    let outcome = attempt(VAR_URL_NAME_IN_CERT, VAR_CA_WRONG)?;
    assert_eq!(outcome, Err(TransitTransportError::TlsHandshakeFailed));
    Ok(())
}

#[test]
#[ignore = "requires temporary OpenBao with TLS; run scripts/test_openbao_tls.sh"]
fn an_address_not_in_the_certificate_is_refused() -> TestResult {
    let outcome = attempt(VAR_URL_IP_NOT_IN_CERT, VAR_CA_GOOD)?;
    assert_eq!(outcome, Err(TransitTransportError::TlsHandshakeFailed));
    Ok(())
}

#[test]
#[ignore = "requires temporary OpenBao with TLS; run scripts/test_openbao_tls.sh"]
fn an_expired_server_certificate_is_refused() -> TestResult {
    let outcome = attempt(VAR_URL_NAME_IN_CERT, VAR_CA_GOOD)?;
    assert_eq!(outcome, Err(TransitTransportError::TlsHandshakeFailed));
    Ok(())
}
