//! Production `SealSigner` adapter for local OpenBao Transit (Step 6G-5a, ADR-0098, ADR-0102).

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use openssl::ssl::SslConnector;
use zeroize::Zeroizing;

use crate::error::WorkerError;
use crate::http_response::{parse_http_ok_body, read_bounded_response};
use crate::signer::SealSigner;
use crate::tls_config::{
    build_openbao_https_connector, build_strict_tls13_client_connector, ClientIdentityParams,
    TlsConfigError,
};
pub use crate::transit_response::parse_transit_signature_response;
use crate::transit_response::SIGNATURE_BYTE_LEN;

const DEFAULT_TRANSIT_MOUNT: &str = "transit";
const DEFAULT_HTTP_PORT: u16 = 80;
const DEFAULT_HTTPS_PORT: u16 = 443;
/// Hosts accepted for plain `http://` (ADR-0103 item 4).
const LOOPBACK_HTTP_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "::1"];
const MIN_TCP_PORT: u16 = 1;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// URL scheme of the OpenBao endpoint (ADR-0103 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointScheme {
    Http,
    Https,
}

impl EndpointScheme {
    const fn default_port(self) -> u16 {
        match self {
            Self::Http => DEFAULT_HTTP_PORT,
            Self::Https => DEFAULT_HTTPS_PORT,
        }
    }
}

/// Validated OpenBao Transit endpoint. `tls_server_name` is the host without port and without
/// IPv6 brackets, as required for certificate host name verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenBaoEndpoint {
    pub scheme: EndpointScheme,
    pub connect_target: String,
    pub host_header: String,
    pub tls_server_name: String,
}

/// Configuration validated at startup for `OpenBaoSealSigner`.
#[derive(Clone)]
pub struct OpenBaoConfig {
    pub endpoint: OpenBaoEndpoint,
    pub mount: String,
    pub key_id: String,
    pub token: Zeroizing<String>,
}

impl fmt::Debug for OpenBaoConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoConfig")
            .field("endpoint", &self.endpoint)
            .field("mount", &self.mount)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// Startup validation errors for OpenBao Transit configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenBaoInitError {
    EmptyBaseUrl,
    InsecureRemoteOrHttpsNotYetEnabled,
    InvalidEndpointUrl,
    InvalidMountName,
    EmptyKeyId,
    TokenReadFailed { io_kind: ErrorKind },
    InvalidTokenFile,
    Tls(TlsConfigError),
}

impl fmt::Display for OpenBaoInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBaseUrl => write!(
                f,
                "Alamat --openbao-url tidak boleh kosong. Proses belum dimulai."
            ),
            Self::InsecureRemoteOrHttpsNotYetEnabled => write!(
                f,
                "Alamat --openbao-url dengan http:// hanya diterima untuk host lokal (127.0.0.1, [::1], localhost). Untuk host lain gunakan https:// bersama --openbao-ca-cert. Proses belum dimulai."
            ),
            Self::InvalidEndpointUrl => write!(
                f,
                "Format alamat --openbao-url tidak valid. Proses belum dimulai."
            ),
            Self::InvalidMountName => write!(
                f,
                "Nama mount OpenBao Transit tidak valid. Proses belum dimulai."
            ),
            Self::EmptyKeyId => write!(
                f,
                "Pengaturan seal_key_id tidak boleh kosong. Proses belum dimulai."
            ),
            Self::TokenReadFailed { io_kind } => write!(
                f,
                "Berkas token OpenBao gagal dibaca ({io_kind:?}). Proses belum dimulai."
            ),
            Self::InvalidTokenFile => write!(
                f,
                "Berkas token OpenBao kosong atau memuat lebih dari satu baris. Proses belum dimulai."
            ),
            Self::Tls(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for OpenBaoInitError {}

/// Abstraction over HTTP POST to OpenBao Transit for deterministic unit testing.
pub trait TransitHttpTransport: Send + Sync {
    fn post_sign(
        &self,
        endpoint: &OpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, TransitTransportError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitTransportError {
    NetworkOrTimeout,
    HttpStatus { status: u16 },
    ResponseTooLarge,
    MalformedHttpResponse,
    TlsHandshakeFailed,
}

/// Plain TCP transport. It accepts only `http://` endpoints (ADR-0102).
#[derive(Debug, Default, Clone, Copy)]
pub struct TcpTransitTransport;

impl TransitHttpTransport for TcpTransitTransport {
    fn post_sign(
        &self,
        endpoint: &OpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, TransitTransportError> {
        if endpoint.scheme != EndpointScheme::Http {
            // Plain TCP must never carry the token to an https endpoint.
            return Err(TransitTransportError::NetworkOrTimeout);
        }
        let mut stream = connect_tcp(&endpoint.connect_target)?;
        exchange(&mut stream, endpoint, request_path, token, body_json)
    }
}

/// TLS transport. The connector verifies the certificate chain against the configured CA and
/// the host name against `tls_server_name`; the token is written only after the handshake
/// succeeded (ADR-0103 item 4).
pub struct TlsTransitTransport {
    connector: SslConnector,
}

impl TlsTransitTransport {
    /// Loads the CA file once, at startup. Fails closed when it cannot be used.
    pub fn new(ca_cert: &Path) -> Result<Self, TlsConfigError> {
        Ok(Self {
            connector: build_openbao_https_connector(ca_cert)?,
        })
    }

    /// Loads CA, optional CRL, and optional mTLS client identity for OpenBao `https://`.
    pub fn new_with_mtls(
        ca_cert: &Path,
        crl_path: Option<&Path>,
        client_identity: Option<&ClientIdentityParams>,
    ) -> Result<Self, TlsConfigError> {
        Ok(Self {
            connector: build_strict_tls13_client_connector(
                Some(ca_cert),
                crl_path,
                client_identity,
            )?,
        })
    }
}

impl TransitHttpTransport for TlsTransitTransport {
    fn post_sign(
        &self,
        endpoint: &OpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, TransitTransportError> {
        if endpoint.scheme != EndpointScheme::Https {
            return Err(TransitTransportError::NetworkOrTimeout);
        }
        let tcp = connect_tcp(&endpoint.connect_target)?;
        let mut stream = self
            .connector
            .connect(&endpoint.tls_server_name, tcp)
            .map_err(|_| TransitTransportError::TlsHandshakeFailed)?;
        exchange(&mut stream, endpoint, request_path, token, body_json)
    }
}

/// Transport chosen at startup from the endpoint scheme (see `OpenBaoSealSigner::from_paths`).
pub enum SelectedTransport {
    Tcp(TcpTransitTransport),
    Tls(TlsTransitTransport),
}

impl TransitHttpTransport for SelectedTransport {
    fn post_sign(
        &self,
        endpoint: &OpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, TransitTransportError> {
        match self {
            Self::Tcp(transport) => transport.post_sign(endpoint, request_path, token, body_json),
            Self::Tls(transport) => transport.post_sign(endpoint, request_path, token, body_json),
        }
    }
}

/// Writes one `POST` request and reads the complete response over an established stream.
fn exchange<S: Read + Write>(
    stream: &mut S,
    endpoint: &OpenBaoEndpoint,
    request_path: &str,
    token: &str,
    body_json: &str,
) -> Result<String, TransitTransportError> {
    let request = format!(
        "POST {request_path} HTTP/1.1\r\n\
         Host: {}\r\n\
         X-Vault-Token: {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body_json}",
        endpoint.host_header,
        body_json.len(),
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|_| TransitTransportError::NetworkOrTimeout)?;
    stream
        .flush()
        .map_err(|_| TransitTransportError::NetworkOrTimeout)?;
    let raw = read_bounded_response(stream)?;
    parse_http_ok_body(&raw)
}

/// Connects and sets read and write timeouts before any bytes (or TLS handshake) are exchanged.
pub(crate) fn connect_tcp(target: &str) -> Result<TcpStream, TransitTransportError> {
    let addrs = target
        .to_socket_addrs()
        .map_err(|_| TransitTransportError::NetworkOrTimeout)?;
    for addr in addrs {
        if let Ok(stream) = TcpStream::connect_timeout(&addr, HTTP_CONNECT_TIMEOUT) {
            stream
                .set_read_timeout(Some(HTTP_IO_TIMEOUT))
                .map_err(|_| TransitTransportError::NetworkOrTimeout)?;
            stream
                .set_write_timeout(Some(HTTP_IO_TIMEOUT))
                .map_err(|_| TransitTransportError::NetworkOrTimeout)?;
            return Ok(stream);
        }
    }
    Err(TransitTransportError::NetworkOrTimeout)
}

/// Production `SealSigner` backed by local OpenBao Transit Ed25519.
pub struct OpenBaoSealSigner<T: TransitHttpTransport = SelectedTransport> {
    config: OpenBaoConfig,
    request_path: String,
    transport: T,
}

impl OpenBaoSealSigner<SelectedTransport> {
    pub fn from_paths(
        base_url: &str,
        mount: Option<&str>,
        key_id: &str,
        token_path: &Path,
        ca_cert: Option<&Path>,
    ) -> Result<Self, OpenBaoInitError> {
        Self::from_paths_with_mtls(base_url, mount, key_id, token_path, ca_cert, None, None)
    }

    pub fn from_paths_with_mtls(
        base_url: &str,
        mount: Option<&str>,
        key_id: &str,
        token_path: &Path,
        ca_cert: Option<&Path>,
        crl_path: Option<&Path>,
        client_identity: Option<&ClientIdentityParams>,
    ) -> Result<Self, OpenBaoInitError> {
        let cfg = load_openbao_config(base_url, mount, key_id, token_path, ca_cert)?;
        let transport = match ca_cert {
            Some(ca) => SelectedTransport::Tls(
                TlsTransitTransport::new_with_mtls(ca, crl_path, client_identity)
                    .map_err(OpenBaoInitError::Tls)?,
            ),
            None => SelectedTransport::Tcp(TcpTransitTransport),
        };
        Ok(Self::with_transport(cfg, transport))
    }
}

impl<T: TransitHttpTransport> OpenBaoSealSigner<T> {
    pub fn with_transport(config: OpenBaoConfig, transport: T) -> Self {
        let request_path = format!("/v1/{}/sign/{}", config.mount, config.key_id);
        Self {
            config,
            request_path,
            transport,
        }
    }
}

impl<T: TransitHttpTransport> SealSigner for OpenBaoSealSigner<T> {
    fn key_id(&self) -> &str {
        &self.config.key_id
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; SIGNATURE_BYTE_LEN], WorkerError> {
        let encoded_input = encode_base64_standard(preimage);
        let payload = format!(r#"{{"input":"{encoded_input}","prehashed":false}}"#);

        let raw_resp = self
            .transport
            .post_sign(
                &self.config.endpoint,
                &self.request_path,
                &self.config.token,
                &payload,
            )
            .map_err(|_| WorkerError::SealSignerUnavailable)?;

        parse_transit_signature_response(&raw_resp).ok_or(WorkerError::SealSignerUnavailable)
    }
}

/// Validates local OpenBao endpoint URL and reads the single-line token secret.
pub fn load_openbao_config(
    base_url: &str,
    mount: Option<&str>,
    key_id: &str,
    token_path: &Path,
    ca_cert: Option<&Path>,
) -> Result<OpenBaoConfig, OpenBaoInitError> {
    let url = base_url.trim();
    if url.is_empty() {
        return Err(OpenBaoInitError::EmptyBaseUrl);
    }
    let endpoint = parse_openbao_url(url)?;
    check_ca_cert_rule(endpoint.scheme, ca_cert)?;

    if !is_valid_identifier(key_id) {
        return Err(OpenBaoInitError::EmptyKeyId);
    }

    let mount_name = mount.unwrap_or(DEFAULT_TRANSIT_MOUNT);
    if !is_valid_identifier(mount_name) {
        return Err(OpenBaoInitError::InvalidMountName);
    }

    let token = read_token_line(token_path)?;

    Ok(OpenBaoConfig {
        endpoint,
        mount: mount_name.to_owned(),
        key_id: key_id.to_owned(),
        token,
    })
}

/// Non-empty and only ASCII letters, digits, `-` and `_` (used for key id and mount name).
pub(crate) fn is_valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Reads the single-line token file. The whole file buffer is zeroized when dropped.
pub(crate) fn read_token_line(token_path: &Path) -> Result<Zeroizing<String>, OpenBaoInitError> {
    let raw_token =
        std::fs::read_to_string(token_path).map_err(|err| OpenBaoInitError::TokenReadFailed {
            io_kind: err.kind(),
        })?;
    let wrapped = Zeroizing::new(raw_token);
    let mut lines = wrapped.lines();
    let first = lines.next().ok_or(OpenBaoInitError::InvalidTokenFile)?;
    if first.trim().is_empty()
        || first.bytes().any(|b| b.is_ascii_control())
        || lines.next().is_some()
    {
        return Err(OpenBaoInitError::InvalidTokenFile);
    }
    Ok(Zeroizing::new(first.to_owned()))
}

/// `https://` needs a CA file and `http://` forbids one (ADR-0103 item 4). The file itself is
/// read later, when the TLS connector is built.
fn check_ca_cert_rule(
    scheme: EndpointScheme,
    ca_cert: Option<&Path>,
) -> Result<(), OpenBaoInitError> {
    match (scheme, ca_cert) {
        (EndpointScheme::Https, None) => Err(OpenBaoInitError::Tls(
            TlsConfigError::MissingOpenBaoCaCertForHttps,
        )),
        (EndpointScheme::Http, Some(_)) => Err(OpenBaoInitError::Tls(
            TlsConfigError::UnexpectedOpenBaoCaCertForHttp,
        )),
        (EndpointScheme::Https, Some(_)) | (EndpointScheme::Http, None) => Ok(()),
    }
}

/// Parses `https://host[:port]` (any valid host) or `http://host[:port]` (loopback only).
pub fn parse_openbao_url(url: &str) -> Result<OpenBaoEndpoint, OpenBaoInitError> {
    let (scheme, rest) = split_scheme(url)?;
    let authority = authority_of(rest)?;
    let (host, port) = split_host_port(authority, scheme.default_port())?;
    if scheme == EndpointScheme::Http && !LOOPBACK_HTTP_HOSTS.contains(&host) {
        return Err(OpenBaoInitError::InsecureRemoteOrHttpsNotYetEnabled);
    }
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let addr = format!("{bracketed}:{port}");
    Ok(OpenBaoEndpoint {
        scheme,
        connect_target: addr.clone(),
        host_header: addr,
        tls_server_name: host.to_owned(),
    })
}

fn split_scheme(url: &str) -> Result<(EndpointScheme, &str), OpenBaoInitError> {
    if let Some(rest) = url.strip_prefix("https://") {
        Ok((EndpointScheme::Https, rest))
    } else if let Some(rest) = url.strip_prefix("http://") {
        Ok((EndpointScheme::Http, rest))
    } else {
        Err(OpenBaoInitError::InvalidEndpointUrl)
    }
}

fn authority_of(rest: &str) -> Result<&str, OpenBaoInitError> {
    let authority = match rest.split_once('/') {
        Some((auth, "")) => auth,
        Some(_) => return Err(OpenBaoInitError::InvalidEndpointUrl),
        None => rest,
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
    {
        return Err(OpenBaoInitError::InvalidEndpointUrl);
    }
    Ok(authority)
}

/// Splits host and port. Only the literal `[::1]` is accepted as an IPv6 host; other host
/// characters are limited to letters, digits, `.` and `-` (nothing that could alter the Host header).
fn split_host_port(authority: &str, default_port: u16) -> Result<(&str, u16), OpenBaoInitError> {
    if let Some(after_ipv6) = authority.strip_prefix("[::1]") {
        return Ok(("::1", parse_optional_port(after_ipv6, default_port)?));
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, port_raw)) => (h, parse_explicit_port(port_raw)?),
        None => (authority, default_port),
    };
    let valid_host = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !valid_host {
        return Err(OpenBaoInitError::InvalidEndpointUrl);
    }
    Ok((host, port))
}

fn parse_optional_port(suffix: &str, default_port: u16) -> Result<u16, OpenBaoInitError> {
    if suffix.is_empty() {
        return Ok(default_port);
    }
    let port_raw = suffix
        .strip_prefix(':')
        .ok_or(OpenBaoInitError::InvalidEndpointUrl)?;
    parse_explicit_port(port_raw)
}

fn parse_explicit_port(raw: &str) -> Result<u16, OpenBaoInitError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OpenBaoInitError::InvalidEndpointUrl);
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| OpenBaoInitError::InvalidEndpointUrl)?;
    if port < MIN_TCP_PORT {
        return Err(OpenBaoInitError::InvalidEndpointUrl);
    }
    Ok(port)
}

pub(crate) fn encode_base64_standard(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        push_b64_char(&mut out, ((n >> 18) & 0x3F) as usize);
        push_b64_char(&mut out, ((n >> 12) & 0x3F) as usize);
        push_b64_char(&mut out, ((n >> 6) & 0x3F) as usize);
        push_b64_char(&mut out, (n & 0x3F) as usize);
    }
    match *remainder {
        [b0] => {
            let n = u32::from(b0) << 16;
            push_b64_char(&mut out, ((n >> 18) & 0x3F) as usize);
            push_b64_char(&mut out, ((n >> 12) & 0x3F) as usize);
            out.push_str("==");
        }
        [b0, b1] => {
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8);
            push_b64_char(&mut out, ((n >> 18) & 0x3F) as usize);
            push_b64_char(&mut out, ((n >> 12) & 0x3F) as usize);
            push_b64_char(&mut out, ((n >> 6) & 0x3F) as usize);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn push_b64_char(out: &mut String, idx: usize) {
    if let Some(&ch) = B64_ALPHABET.get(idx) {
        out.push(char::from(ch));
    }
}

/// Maximum preimage bytes accepted by KMS seal signers (SAD 4.4 max is 147 bytes).
pub(crate) const MAX_SEAL_PREIMAGE_BYTES: usize = 256;

/// Parsed HTTP/HTTPS endpoint for vendor-agnostic Remote KMS and Cloud KMS adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmsEndpoint {
    pub scheme: EndpointScheme,
    pub connect_target: String,
    pub host_header: String,
    pub tls_server_name: String,
    pub base_path: String,
}

impl KmsEndpoint {
    pub fn is_loopback(&self) -> bool {
        LOOPBACK_HTTP_HOSTS.contains(&self.tls_server_name.as_str())
    }
}

/// Parses `https://host[:port][/path]` (or `http://` loopback only) without query or fragment.
pub fn parse_kms_endpoint_url(url: &str) -> Result<KmsEndpoint, OpenBaoInitError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(OpenBaoInitError::EmptyBaseUrl);
    }
    let (scheme, rest) = split_scheme(trimmed)?;
    let (authority, path_raw) = match rest.split_once('/') {
        Some((auth, p)) => (auth, format!("/{}", p.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
        || path_raw.contains('?')
        || path_raw.contains('#')
    {
        return Err(OpenBaoInitError::InvalidEndpointUrl);
    }
    let (host, port) = split_host_port(authority, scheme.default_port())?;
    if scheme == EndpointScheme::Http && !LOOPBACK_HTTP_HOSTS.contains(&host) {
        return Err(OpenBaoInitError::InsecureRemoteOrHttpsNotYetEnabled);
    }
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let addr = format!("{bracketed}:{port}");
    let base_path = if path_raw == "/" {
        String::new()
    } else {
        path_raw
    };
    Ok(KmsEndpoint {
        scheme,
        connect_target: addr.clone(),
        host_header: addr,
        tls_server_name: host.to_owned(),
        base_path,
    })
}

/// Sends a single HTTP/1.1 POST request over plaintext loopback TCP or strict TLS 1.3.
pub(crate) fn send_kms_http_post(
    endpoint: &KmsEndpoint,
    connector: Option<&SslConnector>,
    request_path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<String, TransitTransportError> {
    let mut wire = format!(
        "POST {request_path} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        endpoint.host_header,
        body.len(),
    );
    for (name, val) in headers {
        wire.push_str(name);
        wire.push_str(": ");
        wire.push_str(val);
        wire.push_str("\r\n");
    }
    wire.push_str("\r\n");
    let mut req_bytes = wire.into_bytes();
    req_bytes.extend_from_slice(body);

    match (endpoint.scheme, connector) {
        (EndpointScheme::Https, Some(conn)) => {
            let tcp = connect_tcp(&endpoint.connect_target)?;
            let mut stream = conn
                .connect(&endpoint.tls_server_name, tcp)
                .map_err(|_| TransitTransportError::TlsHandshakeFailed)?;
            stream
                .write_all(&req_bytes)
                .map_err(|_| TransitTransportError::NetworkOrTimeout)?;
            stream
                .flush()
                .map_err(|_| TransitTransportError::NetworkOrTimeout)?;
            let raw = read_bounded_response(&mut stream)?;
            parse_http_ok_body(&raw)
        }
        (EndpointScheme::Http, None) if endpoint.is_loopback() => {
            let mut stream = connect_tcp(&endpoint.connect_target)?;
            stream
                .write_all(&req_bytes)
                .map_err(|_| TransitTransportError::NetworkOrTimeout)?;
            stream
                .flush()
                .map_err(|_| TransitTransportError::NetworkOrTimeout)?;
            let raw = read_bounded_response(&mut stream)?;
            parse_http_ok_body(&raw)
        }
        _ => Err(TransitTransportError::TlsHandshakeFailed),
    }
}
