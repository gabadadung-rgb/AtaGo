//! Vendor-agnostic Remote KMS `SealSigner` using open protocol `ATAGO_KMS_SIGN_V1`
//! over TLS 1.3 + mandatory mTLS for non-loopback hosts (ADR-0098, ADR-0131).
//!
//! Works with any backend behind a lightweight sidecar or gateway (OCI Vault, SoftHSM2/YubiHSM2
//! PKCS#11, HashiCorp Vault, Azure Key Vault, or custom HSM).

use std::fmt;
use std::path::Path;

use openssl::ssl::SslConnector;
use zeroize::Zeroizing;

use crate::error::WorkerError;
use crate::openbao_seal_signer::{
    encode_base64_standard, is_valid_identifier, parse_kms_endpoint_url, read_token_line,
    send_kms_http_post, EndpointScheme, KmsEndpoint, OpenBaoInitError, TransitTransportError,
    MAX_SEAL_PREIMAGE_BYTES,
};
use crate::signer::SealSigner;
use crate::tls_config::{
    build_strict_tls13_client_connector, ClientIdentityParams, TlsConfigError,
};
use crate::transit_response::{
    decode_non_zero_ed25519_sig, extract_json_top_string, SIGNATURE_BYTE_LEN,
};

const PROTOCOL_VERSION: &str = "ATAGO_KMS_SIGN_V1";
const ALGORITHM_ED25519: &str = "Ed25519";
const DEFAULT_SIGN_PATH: &str = "/v1/sign";

/// Validated configuration for `RemoteKmsSealSigner`.
#[derive(Clone)]
pub struct RemoteKmsConfig {
    pub endpoint: KmsEndpoint,
    pub key_id: String,
    pub bearer_token: Option<Zeroizing<String>>,
}

impl fmt::Debug for RemoteKmsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteKmsConfig")
            .field("endpoint", &self.endpoint)
            .field("key_id", &self.key_id)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .finish_non_exhaustive()
    }
}

/// Startup validation errors for vendor-agnostic Remote KMS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteKmsInitError {
    Endpoint(OpenBaoInitError),
    EmptyKeyId,
    MtlsRequiredForRemoteHttps,
    Tls(TlsConfigError),
}

impl fmt::Display for RemoteKmsInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Endpoint(err) => write!(f, "{err}"),
            Self::EmptyKeyId => write!(
                f,
                "Pengaturan seal_key_id untuk Remote KMS tidak boleh kosong. Proses belum dimulai."
            ),
            Self::MtlsRequiredForRemoteHttps => write!(
                f,
                "Remote KMS non-loopback wajib menyertakan sertifikat dan kunci klien mTLS (--remote-kms-client-cert & --remote-kms-client-key). Proses belum dimulai."
            ),
            Self::Tls(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for RemoteKmsInitError {}

/// HTTP POST port for `RemoteKmsSealSigner` (enables pure unit tests).
pub trait RemoteKmsTransport: Send + Sync {
    fn post_sign(
        &self,
        endpoint: &KmsEndpoint,
        request_path: &str,
        bearer_token: Option<&str>,
        body_json: &str,
    ) -> Result<String, TransitTransportError>;
}

/// Selected transport: plaintext TCP (loopback only) or strict TLS 1.3 (+ optional mTLS/CRL).
pub enum SelectedRemoteKmsTransport {
    TcpLoopback,
    Tls(SslConnector),
}

impl RemoteKmsTransport for SelectedRemoteKmsTransport {
    fn post_sign(
        &self,
        endpoint: &KmsEndpoint,
        request_path: &str,
        bearer_token: Option<&str>,
        body_json: &str,
    ) -> Result<String, TransitTransportError> {
        let mut headers: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
        let auth_val;
        if let Some(tok) = bearer_token {
            auth_val = format!("Bearer {tok}");
            headers.push(("Authorization", &auth_val));
        }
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

/// Parses `{"signature_b64":"<base64 of 64 bytes>"}` strictly.
pub fn parse_remote_kms_signature_response(json_body: &str) -> Option<[u8; SIGNATURE_BYTE_LEN]> {
    let b64 = extract_json_top_string(json_body, "signature_b64", &["error", "errors"])?;
    decode_non_zero_ed25519_sig(&b64)
}

/// Vendor-agnostic `SealSigner` speaking `ATAGO_KMS_SIGN_V1` over TLS 1.3 + mTLS.
pub struct RemoteKmsSealSigner<T: RemoteKmsTransport = SelectedRemoteKmsTransport> {
    config: RemoteKmsConfig,
    request_path: String,
    transport: T,
}

impl RemoteKmsSealSigner<SelectedRemoteKmsTransport> {
    pub fn from_paths(
        endpoint_url: &str,
        key_id: &str,
        token_file: Option<&Path>,
        ca_cert: Option<&Path>,
        crl_path: Option<&Path>,
        client_identity: Option<&ClientIdentityParams>,
    ) -> Result<Self, RemoteKmsInitError> {
        let endpoint =
            parse_kms_endpoint_url(endpoint_url).map_err(RemoteKmsInitError::Endpoint)?;
        if !is_valid_identifier(key_id) {
            return Err(RemoteKmsInitError::EmptyKeyId);
        }
        if endpoint.scheme == EndpointScheme::Https
            && !endpoint.is_loopback()
            && client_identity.is_none()
        {
            return Err(RemoteKmsInitError::MtlsRequiredForRemoteHttps);
        }
        let bearer_token = match token_file {
            Some(path) => Some(read_token_line(path).map_err(RemoteKmsInitError::Endpoint)?),
            None => None,
        };
        let transport = match endpoint.scheme {
            EndpointScheme::Http => SelectedRemoteKmsTransport::TcpLoopback,
            EndpointScheme::Https => {
                let conn = build_strict_tls13_client_connector(ca_cert, crl_path, client_identity)
                    .map_err(RemoteKmsInitError::Tls)?;
                SelectedRemoteKmsTransport::Tls(conn)
            }
        };
        Ok(Self::with_transport(
            RemoteKmsConfig {
                endpoint,
                key_id: key_id.to_owned(),
                bearer_token,
            },
            transport,
        ))
    }
}

impl<T: RemoteKmsTransport> RemoteKmsSealSigner<T> {
    pub fn with_transport(config: RemoteKmsConfig, transport: T) -> Self {
        let request_path = if config.endpoint.base_path.is_empty() {
            DEFAULT_SIGN_PATH.to_owned()
        } else {
            config.endpoint.base_path.clone()
        };
        Self {
            config,
            request_path,
            transport,
        }
    }
}

impl<T: RemoteKmsTransport> SealSigner for RemoteKmsSealSigner<T> {
    fn key_id(&self) -> &str {
        &self.config.key_id
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; SIGNATURE_BYTE_LEN], WorkerError> {
        if preimage.is_empty() || preimage.len() > MAX_SEAL_PREIMAGE_BYTES {
            return Err(WorkerError::SealSignerUnavailable);
        }
        let preimage_b64 = encode_base64_standard(preimage);
        let payload = format!(
            r#"{{"protocol":"{PROTOCOL_VERSION}","key_id":"{}","algorithm":"{ALGORITHM_ED25519}","preimage_b64":"{preimage_b64}"}}"#,
            self.config.key_id
        );
        let raw_resp = self
            .transport
            .post_sign(
                &self.config.endpoint,
                &self.request_path,
                self.config.bearer_token.as_deref().map(String::as_str),
                &payload,
            )
            .map_err(|_| WorkerError::SealSignerUnavailable)?;
        parse_remote_kms_signature_response(&raw_resp).ok_or(WorkerError::SealSignerUnavailable)
    }
}
