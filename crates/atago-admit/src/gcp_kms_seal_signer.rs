//! Optional Google Cloud KMS `SealSigner` using `asymmetricSign` (`EC_SIGN_ED25519` raw
//! `data`) authenticated via Bearer OAuth2 token over TLS 1.3 (ADR-0098, ADR-0131).

use std::fmt;
use std::path::{Path, PathBuf};

use openssl::ssl::SslConnector;
use zeroize::Zeroizing;

use crate::error::WorkerError;
use crate::openbao_seal_signer::{
    encode_base64_standard, parse_kms_endpoint_url, read_token_line, send_kms_http_post,
    EndpointScheme, KmsEndpoint, OpenBaoInitError, TransitTransportError, MAX_SEAL_PREIMAGE_BYTES,
};
use crate::signer::SealSigner;
use crate::tls_config::{
    build_strict_tls13_client_connector, ClientIdentityParams, TlsConfigError,
};
use crate::transit_response::{
    decode_non_zero_ed25519_sig, extract_json_top_string, SIGNATURE_BYTE_LEN,
};

/// Validated configuration for `GcpKmsSealSigner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcpKmsConfig {
    pub endpoint: KmsEndpoint,
    pub resource_name: String,
    pub key_id: String,
    pub token_file: PathBuf,
}

/// Startup errors for Google Cloud KMS configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcpKmsInitError {
    Endpoint(OpenBaoInitError),
    InvalidResourceName,
    EmptyKeyId,
    Tls(TlsConfigError),
}

impl fmt::Display for GcpKmsInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Endpoint(err) => write!(f, "{err}"),
            Self::InvalidResourceName => write!(
                f,
                "Nama resource Google Cloud KMS (--gcp-kms-resource-name) tidak valid. Proses belum dimulai."
            ),
            Self::EmptyKeyId => write!(
                f,
                "Pengaturan seal_key_id untuk GCP KMS tidak boleh kosong. Proses belum dimulai."
            ),
            Self::Tls(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for GcpKmsInitError {}

/// Transport port for GCP Cloud KMS `asymmetricSign`.
pub trait GcpKmsTransport: Send + Sync {
    fn post_asymmetric_sign(
        &self,
        endpoint: &KmsEndpoint,
        request_path: &str,
        bearer_token: &str,
        body_json: &str,
    ) -> Result<String, TransitTransportError>;
}

pub enum SelectedGcpKmsTransport {
    TcpLoopback,
    Tls(SslConnector),
}

impl GcpKmsTransport for SelectedGcpKmsTransport {
    fn post_asymmetric_sign(
        &self,
        endpoint: &KmsEndpoint,
        request_path: &str,
        bearer_token: &str,
        body_json: &str,
    ) -> Result<String, TransitTransportError> {
        let auth_header = Zeroizing::new(format!("Bearer {bearer_token}"));
        let headers = [
            ("Content-Type", "application/json"),
            ("Authorization", auth_header.as_str()),
        ];
        match self {
            Self::TcpLoopback => {
                send_kms_http_post(endpoint, None, request_path, &headers, body_json.as_bytes())
            }
            Self::Tls(conn) => send_kms_http_post(
                endpoint,
                Some(conn),
                request_path,
                &headers,
                body_json.as_bytes(),
            ),
        }
    }
}

/// Parses `{"signature":"<base64 of 64 bytes>"}` strictly, rejecting `error` envelopes.
pub fn parse_gcp_kms_signature_response(json_body: &str) -> Option<[u8; SIGNATURE_BYTE_LEN]> {
    let b64 = extract_json_top_string(json_body, "signature", &["error", "errors"])?;
    decode_non_zero_ed25519_sig(&b64)
}

/// Optional GCP Cloud KMS `SealSigner` (`EC_SIGN_ED25519` over raw `data`).
pub struct GcpKmsSealSigner<T: GcpKmsTransport = SelectedGcpKmsTransport> {
    config: GcpKmsConfig,
    request_path: String,
    transport: T,
}

impl GcpKmsSealSigner<SelectedGcpKmsTransport> {
    pub fn from_paths(
        endpoint_url: &str,
        resource_name: &str,
        key_id: &str,
        token_file: &Path,
        ca_cert: Option<&Path>,
        crl_path: Option<&Path>,
        client_identity: Option<&ClientIdentityParams>,
    ) -> Result<Self, GcpKmsInitError> {
        let endpoint = parse_kms_endpoint_url(endpoint_url).map_err(GcpKmsInitError::Endpoint)?;
        let res = resource_name.trim().trim_start_matches('/');
        if !is_valid_resource_name(res) {
            return Err(GcpKmsInitError::InvalidResourceName);
        }
        if key_id.trim().is_empty() {
            return Err(GcpKmsInitError::EmptyKeyId);
        }
        // Fail closed at startup if token file cannot be read or is malformed.
        let _initial_tok = read_token_line(token_file).map_err(GcpKmsInitError::Endpoint)?;
        let transport = match endpoint.scheme {
            EndpointScheme::Http => SelectedGcpKmsTransport::TcpLoopback,
            EndpointScheme::Https => {
                let conn = build_strict_tls13_client_connector(ca_cert, crl_path, client_identity)
                    .map_err(GcpKmsInitError::Tls)?;
                SelectedGcpKmsTransport::Tls(conn)
            }
        };
        Ok(Self::with_transport(
            GcpKmsConfig {
                endpoint,
                resource_name: res.to_owned(),
                key_id: key_id.trim().to_owned(),
                token_file: token_file.to_path_buf(),
            },
            transport,
        ))
    }
}

impl<T: GcpKmsTransport> GcpKmsSealSigner<T> {
    pub fn with_transport(config: GcpKmsConfig, transport: T) -> Self {
        let prefix = config.endpoint.base_path.trim_end_matches('/');
        let request_path = format!("{prefix}/v1/{}:asymmetricSign", config.resource_name);
        Self {
            config,
            request_path,
            transport,
        }
    }
}

impl<T: GcpKmsTransport> SealSigner for GcpKmsSealSigner<T> {
    fn key_id(&self) -> &str {
        &self.config.key_id
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; SIGNATURE_BYTE_LEN], WorkerError> {
        if preimage.is_empty() || preimage.len() > MAX_SEAL_PREIMAGE_BYTES {
            return Err(WorkerError::SealSignerUnavailable);
        }
        // Reload token file per call so external workload-identity agents can rotate short-lived tokens.
        let token = read_token_line(&self.config.token_file)
            .map_err(|_| WorkerError::SealSignerUnavailable)?;
        let data_b64 = encode_base64_standard(preimage);
        let body = format!(r#"{{"data":"{data_b64}"}}"#);
        let raw_resp = self
            .transport
            .post_asymmetric_sign(&self.config.endpoint, &self.request_path, &token, &body)
            .map_err(|_| WorkerError::SealSignerUnavailable)?;
        parse_gcp_kms_signature_response(&raw_resp).ok_or(WorkerError::SealSignerUnavailable)
    }
}

fn is_valid_resource_name(res: &str) -> bool {
    !res.is_empty()
        && !res.contains("..")
        && res
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_'))
}
