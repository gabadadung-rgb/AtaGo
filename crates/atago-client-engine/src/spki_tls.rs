//! Strict TLS 1.3 + minimum-2-pin SPKI certificate pinning (`SAD §2.1, §12, §13; ADR-0137`).
//!
//! No HTTP bytes are ever written before verifying both:
//! 1. Negotiated protocol is strictly `TLS 1.3` (`<= TLS 1.2` rejected) with allowed AEAD cipher.
//! 2. Leaf certificate's SubjectPublicKeyInfo SHA-256 digest matches one of `>= 2` unique pins.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use openssl::memcmp;
use openssl::sha::sha256;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::X509;
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

use crate::constants::{
    ALLOWED_TLS13_CIPHERS, FALLBACK_TLS13_GROUPS, MAX_SPKI_PIN_COUNT, MIN_SPKI_PIN_COUNT,
    OPPORTUNISTIC_TLS13_GROUPS, STRICT_TLS13_CIPHERSUITES,
};
use crate::error::ClientEngineError;

const HTTPS_SCHEME: &str = "https://";
const HTTP_SCHEME: &str = "http://";
const DEFAULT_HTTPS_PORT: u16 = 443;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Validated set of leaf SPKI SHA-256 pins (`2..=16` unique non-zero digests: primary + backup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpkiPinSet {
    pins: Vec<[u8; 32]>,
}

impl SpkiPinSet {
    /// Builds a validated `SpkiPinSet`, enforcing `>= 2` unique non-zero pins.
    pub fn new(pins: Vec<[u8; 32]>) -> Result<Self, ClientEngineError> {
        if pins.len() < MIN_SPKI_PIN_COUNT || pins.len() > MAX_SPKI_PIN_COUNT {
            return Err(ClientEngineError::InsufficientSpkiPins);
        }
        let mut seen = BTreeSet::new();
        for pin in &pins {
            if *pin == [0u8; 32] || !seen.insert(*pin) {
                return Err(ClientEngineError::DuplicateOrZeroSpkiPin);
            }
        }
        Ok(Self { pins })
    }

    pub fn pins(&self) -> &[[u8; 32]] {
        &self.pins
    }

    /// Constant-time comparison against all pinned SHA-256 digests.
    pub fn matches(&self, candidate_sha256: &[u8; 32]) -> bool {
        self.pins
            .iter()
            .any(|p| memcmp::eq(p.as_slice(), candidate_sha256.as_slice()))
    }
}

/// Parsed HTTPS endpoint without plaintext HTTP, query strings, or embedded credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpsEndpoint {
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub base_path: String,
}

impl ParsedHttpsEndpoint {
    pub fn route_path(&self, route: &str) -> String {
        if self.base_path.is_empty() || self.base_path == "/" {
            route.to_owned()
        } else {
            format!("{}{route}", self.base_path.trim_end_matches('/'))
        }
    }
}

/// Enforces `https://` strictly, rejecting `http://`, embedded credentials, and malformed hosts.
pub fn validate_https_endpoint(raw_url: &str) -> Result<ParsedHttpsEndpoint, ClientEngineError> {
    let trimmed = raw_url.trim();
    if trimmed.to_ascii_lowercase().starts_with(HTTP_SCHEME) {
        return Err(ClientEngineError::PlaintextHttpForbidden);
    }
    let Some(rest) = strip_https_prefix(trimmed) else {
        return Err(ClientEngineError::InvalidEndpointUrl);
    };
    if rest.is_empty() || rest.contains(['?', '#', '\\', ' ']) || rest.chars().any(char::is_control)
    {
        return Err(ClientEngineError::InvalidEndpointUrl);
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => {
            let auth = rest
                .get(..idx)
                .ok_or(ClientEngineError::InvalidEndpointUrl)?;
            let p = rest
                .get(idx..)
                .ok_or(ClientEngineError::InvalidEndpointUrl)?;
            (auth, p.to_owned())
        }
        None => (rest, String::new()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(ClientEngineError::InvalidEndpointUrl);
    }
    let (host, port) = parse_authority(authority)?;
    let host_header = if port == DEFAULT_HTTPS_PORT {
        format_host_for_header(&host)
    } else {
        format!("{}:{port}", format_host_for_header(&host))
    };
    Ok(ParsedHttpsEndpoint {
        host,
        port,
        host_header,
        base_path: path,
    })
}

fn strip_https_prefix(raw: &str) -> Option<&str> {
    let prefix = raw.get(..HTTPS_SCHEME.len())?;
    if prefix.eq_ignore_ascii_case(HTTPS_SCHEME) {
        raw.get(HTTPS_SCHEME.len()..)
    } else {
        None
    }
}

fn format_host_for_header(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn parse_authority(authority: &str) -> Result<(String, u16), ClientEngineError> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let end_idx = after_bracket
            .find(']')
            .ok_or(ClientEngineError::InvalidEndpointUrl)?;
        let host = after_bracket
            .get(..end_idx)
            .ok_or(ClientEngineError::InvalidEndpointUrl)?;
        if host.parse::<IpAddr>().is_err() {
            return Err(ClientEngineError::InvalidEndpointUrl);
        }
        let tail = after_bracket
            .get(end_idx.saturating_add(1)..)
            .ok_or(ClientEngineError::InvalidEndpointUrl)?;
        let port = if tail.is_empty() {
            DEFAULT_HTTPS_PORT
        } else {
            let port_str = tail
                .strip_prefix(':')
                .ok_or(ClientEngineError::InvalidEndpointUrl)?;
            parse_nonzero_port(port_str)?
        };
        return Ok((host.to_owned(), port));
    }

    match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.is_empty() || host.contains(':') {
                return Err(ClientEngineError::InvalidEndpointUrl);
            }
            Ok((host.to_owned(), parse_nonzero_port(port_str)?))
        }
        None => Ok((authority.to_owned(), DEFAULT_HTTPS_PORT)),
    }
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, ClientEngineError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| ClientEngineError::InvalidEndpointUrl)?;
    if port == 0 {
        return Err(ClientEngineError::InvalidEndpointUrl);
    }
    Ok(port)
}

/// Extracts leaf certificate SPKI SHA-256 digest from PEM bytes.
pub fn compute_leaf_spki_sha256_from_cert_pem(pem: &[u8]) -> Result<[u8; 32], ClientEngineError> {
    let chain = X509::stack_from_pem(pem).map_err(|_| ClientEngineError::TlsSetupFailed)?;
    let leaf = chain.first().ok_or(ClientEngineError::TlsSetupFailed)?;
    let pubkey = leaf
        .public_key()
        .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    let spki_der = pubkey
        .public_key_to_der()
        .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    Ok(sha256(&spki_der))
}

/// Validates that `pem` parses as a non-empty stack of X.509 certificates.
/// Separated from [`build_strict_tls13_connector`] so callers can distinguish
/// invalid CA PEM input from TLS 1.3 connector setup failures.
pub fn validate_ca_pem_bundle(pem: &[u8]) -> Result<usize, ClientEngineError> {
    if pem.is_empty() {
        return Err(ClientEngineError::InvalidConfig(
            "Bundle CA PEM tidak boleh kosong.".to_owned(),
        ));
    }
    let certs = X509::stack_from_pem(pem).map_err(|_| {
        ClientEngineError::InvalidConfig("Bundle CA PEM X.509 tidak valid.".to_owned())
    })?;
    if certs.is_empty() {
        return Err(ClientEngineError::InvalidConfig(
            "Bundle CA PEM X.509 tidak valid.".to_owned(),
        ));
    }
    Ok(certs.len())
}

/// Configures opportunistic TLS 1.3 key-exchange groups, falling back cleanly
/// to `fallback_groups` when the linked OpenSSL build rejects `preferred_groups`
/// (e.g., OpenSSL 3.0.15 on Android without `X25519MLKEM768`).
pub fn configure_opportunistic_tls13_groups(
    builder: &mut openssl::ssl::SslConnectorBuilder,
    preferred_groups: &str,
    fallback_groups: &str,
) -> Result<&'static str, ClientEngineError> {
    if builder.set_groups_list(preferred_groups).is_ok() {
        return Ok("preferred");
    }
    builder
        .set_groups_list(fallback_groups)
        .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    Ok("fallback")
}

/// Builds a strict TLS 1.3-only OpenSSL connector with peer verification enabled.
pub fn build_strict_tls13_connector(
    ca_pem_path: Option<&Path>,
    ca_pem_bytes: Option<&[u8]>,
) -> Result<SslConnector, ClientEngineError> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    builder
        .set_ciphersuites(STRICT_TLS13_CIPHERSUITES)
        .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    configure_opportunistic_tls13_groups(
        &mut builder,
        OPPORTUNISTIC_TLS13_GROUPS,
        FALLBACK_TLS13_GROUPS,
    )?;
    builder.set_verify(SslVerifyMode::PEER);

    let mut loaded_custom_ca = false;
    if let Some(path) = ca_pem_path {
        builder
            .set_ca_file(path)
            .map_err(|_| ClientEngineError::TlsSetupFailed)?;
        loaded_custom_ca = true;
    }
    if let Some(pem) = ca_pem_bytes {
        let certs = X509::stack_from_pem(pem).map_err(|_| ClientEngineError::TlsSetupFailed)?;
        if certs.is_empty() {
            return Err(ClientEngineError::TlsSetupFailed);
        }
        let store = builder.cert_store_mut();
        for cert in certs {
            store
                .add_cert(cert)
                .map_err(|_| ClientEngineError::TlsSetupFailed)?;
        }
        loaded_custom_ca = true;
    }
    if !loaded_custom_ca {
        builder
            .set_default_verify_paths()
            .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    }

    Ok(builder.build())
}

/// Performs TCP + TLS 1.3 handshake and verifies the leaf SPKI pin BEFORE sending any HTTP byte.
pub async fn connect_pinned_tls13(
    connector: &SslConnector,
    endpoint: &ParsedHttpsEndpoint,
    spki_pins: &SpkiPinSet,
) -> Result<SslStream<TcpStream>, ClientEngineError> {
    let addr = format_connect_addr(&endpoint.host, endpoint.port);
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| ClientEngineError::TlsHandshakeFailed)?
        .map_err(|_| ClientEngineError::TlsHandshakeFailed)?;

    let mut ssl_cfg = connector
        .configure()
        .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    if let Ok(ip) = endpoint.host.parse::<IpAddr>() {
        ssl_cfg.set_use_server_name_indication(false);
        ssl_cfg.set_verify_hostname(false);
        ssl_cfg
            .param_mut()
            .set_ip(ip)
            .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    } else {
        ssl_cfg.set_use_server_name_indication(true);
        ssl_cfg.set_verify_hostname(true);
    }

    let ssl = ssl_cfg
        .into_ssl(&endpoint.host)
        .map_err(|_| ClientEngineError::TlsSetupFailed)?;
    let mut tls_stream = SslStream::new(ssl, tcp).map_err(|_| ClientEngineError::TlsSetupFailed)?;

    tokio::time::timeout(CONNECT_TIMEOUT, Pin::new(&mut tls_stream).connect())
        .await
        .map_err(|_| ClientEngineError::TlsHandshakeFailed)?
        .map_err(|_| ClientEngineError::TlsHandshakeFailed)?;

    verify_post_handshake_tls_and_pin(&tls_stream, spki_pins)?;
    Ok(tls_stream)
}

fn format_connect_addr(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn verify_post_handshake_tls_and_pin(
    tls_stream: &SslStream<TcpStream>,
    spki_pins: &SpkiPinSet,
) -> Result<(), ClientEngineError> {
    let ssl_ref = tls_stream.ssl();
    if ssl_ref.version2() != Some(SslVersion::TLS1_3) {
        return Err(ClientEngineError::TlsVersionRejected);
    }
    let cipher_name = ssl_ref
        .current_cipher()
        .map(|c| c.name())
        .ok_or(ClientEngineError::TlsVersionRejected)?;
    if !ALLOWED_TLS13_CIPHERS.contains(&cipher_name) {
        return Err(ClientEngineError::TlsVersionRejected);
    }
    let leaf = ssl_ref
        .peer_certificate()
        .ok_or(ClientEngineError::SpkiPinMismatch)?;
    let pubkey = leaf
        .public_key()
        .map_err(|_| ClientEngineError::SpkiPinMismatch)?;
    let spki_der = pubkey
        .public_key_to_der()
        .map_err(|_| ClientEngineError::SpkiPinMismatch)?;
    let digest = sha256(&spki_der);
    if !spki_pins.matches(&digest) {
        return Err(ClientEngineError::SpkiPinMismatch);
    }
    Ok(())
}
