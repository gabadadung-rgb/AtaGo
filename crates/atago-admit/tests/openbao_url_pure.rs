//! Pure tests for OpenBao endpoint parsing and TLS flag rules (Step 6G-5b-2, ADR-0103 item 4).

use std::path::Path;

use atago_admit::openbao_seal_signer::{
    load_openbao_config, parse_openbao_url, EndpointScheme, OpenBaoInitError,
};
use atago_admit::tls_config::TlsConfigError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn https_endpoint_carries_scheme_and_tls_server_name() -> TestResult {
    let ep = parse_openbao_url("https://vault.example.com:8200")?;
    assert_eq!(ep.scheme, EndpointScheme::Https);
    assert_eq!(ep.connect_target, "vault.example.com:8200");
    assert_eq!(ep.host_header, "vault.example.com:8200");
    assert_eq!(ep.tls_server_name, "vault.example.com");

    let trailing = parse_openbao_url("https://vault.example.com:8200/")?;
    assert_eq!(trailing.connect_target, "vault.example.com:8200");
    Ok(())
}

#[test]
fn https_without_port_defaults_to_443() -> TestResult {
    let ep = parse_openbao_url("https://vault.example.com")?;
    assert_eq!(ep.connect_target, "vault.example.com:443");
    assert_eq!(ep.host_header, "vault.example.com:443");
    Ok(())
}

#[test]
fn https_ipv6_server_name_has_no_brackets() -> TestResult {
    let ep = parse_openbao_url("https://[::1]:8200")?;
    assert_eq!(ep.scheme, EndpointScheme::Https);
    assert_eq!(ep.connect_target, "[::1]:8200");
    assert_eq!(ep.tls_server_name, "::1");
    Ok(())
}

#[test]
fn https_loopback_ip_is_accepted_with_its_own_name() -> TestResult {
    let ep = parse_openbao_url("https://127.0.0.1:8200")?;
    assert_eq!(ep.scheme, EndpointScheme::Https);
    assert_eq!(ep.tls_server_name, "127.0.0.1");
    Ok(())
}

#[test]
fn http_loopback_keeps_http_scheme() -> TestResult {
    let ep = parse_openbao_url("http://localhost:8200")?;
    assert_eq!(ep.scheme, EndpointScheme::Http);
    assert_eq!(ep.connect_target, "localhost:8200");
    assert_eq!(ep.tls_server_name, "localhost");
    Ok(())
}

#[test]
fn http_to_non_loopback_host_is_still_refused() {
    assert_eq!(
        parse_openbao_url("http://10.0.0.5:8200").err(),
        Some(OpenBaoInitError::InsecureRemoteOrHttpsNotYetEnabled)
    );
    assert_eq!(
        parse_openbao_url("http://vault.example.com").err(),
        Some(OpenBaoInitError::InsecureRemoteOrHttpsNotYetEnabled)
    );
}

#[test]
fn malformed_urls_are_refused() {
    let bad = [
        "https://user@vault.example.com:8200",
        "https://vault.example.com:8200?x=1",
        "https://vault.example.com:8200/v1",
        "https://:8200",
        "https://vault.example.com:0",
        "https://vault.example.com:99999",
        "https://vault.example.com:abc",
        "HTTPS://vault.example.com:8200",
        "ftp://vault.example.com",
        "vault.example.com:8200",
    ];
    for url in bad {
        assert_eq!(
            parse_openbao_url(url).err(),
            Some(OpenBaoInitError::InvalidEndpointUrl),
            "URL seharusnya ditolak sebagai bentuk tidak valid: {url}"
        );
    }
}

fn write_token_file(tag: &str) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("atago-bao-url-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("token.txt");
    std::fs::write(&path, "hvs.test-token\n")?;
    Ok(path)
}

#[test]
fn https_requires_a_ca_file_and_http_forbids_one() -> TestResult {
    let token = write_token_file("rules")?;
    let ca = Path::new("/etc/atago/openbao-ca.pem");

    assert_eq!(
        load_openbao_config(
            "https://vault.example.com:8200",
            None,
            "seal-v1",
            &token,
            None
        )
        .err(),
        Some(OpenBaoInitError::Tls(
            TlsConfigError::MissingOpenBaoCaCertForHttps
        ))
    );
    assert_eq!(
        load_openbao_config("http://127.0.0.1:8200", None, "seal-v1", &token, Some(ca)).err(),
        Some(OpenBaoInitError::Tls(
            TlsConfigError::UnexpectedOpenBaoCaCertForHttp
        ))
    );

    let https = load_openbao_config(
        "https://vault.example.com:8200",
        None,
        "seal-v1",
        &token,
        Some(ca),
    )?;
    assert_eq!(https.endpoint.scheme, EndpointScheme::Https);

    let http = load_openbao_config("http://127.0.0.1:8200", None, "seal-v1", &token, None)?;
    assert_eq!(http.endpoint.scheme, EndpointScheme::Http);

    if let Some(dir) = token.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}
