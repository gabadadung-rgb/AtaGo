//! Optional AWS KMS `SealSigner` using `TrentService.Sign` (`ED25519_SHA_512`, `RAW`)
//! authenticated with AWS SigV4 over TLS 1.3 (ADR-0098, ADR-0131).

use std::fmt;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sha::sha256;
use openssl::sign::Signer;
use openssl::ssl::SslConnector;
use zeroize::Zeroizing;

use crate::error::WorkerError;
use crate::openbao_seal_signer::{
    encode_base64_standard, parse_kms_endpoint_url, send_kms_http_post, EndpointScheme,
    KmsEndpoint, OpenBaoInitError, TransitTransportError, MAX_SEAL_PREIMAGE_BYTES,
};
use crate::signer::SealSigner;
use crate::tls_config::{
    build_strict_tls13_client_connector, ClientIdentityParams, TlsConfigError,
};
use crate::transit_response::{
    decode_non_zero_ed25519_sig, extract_json_top_string, SIGNATURE_BYTE_LEN,
};

const AWS_TARGET_SIGN: &str = "TrentService.Sign";
const AWS_CONTENT_TYPE: &str = "application/x-amz-json-1.1";
const AWS_SIGNING_ALGO: &str = "ED25519_SHA_512";
const AWS_SERVICE: &str = "kms";
const SECS_PER_DAY: u64 = 86_400;
const HASH_LEN: usize = 32;

/// Validated configuration for `AwsKmsSealSigner`.
#[derive(Clone)]
pub struct AwsCredentialPaths<'a> {
    pub access_key_file: &'a Path,
    pub secret_key_file: &'a Path,
    pub session_token_file: Option<&'a Path>,
}

pub struct AwsTlsPaths<'a> {
    pub ca_cert: Option<&'a Path>,
    pub crl_path: Option<&'a Path>,
    pub client_identity: Option<&'a ClientIdentityParams>,
}

pub struct AwsKmsConfig {
    pub endpoint: KmsEndpoint,
    pub region: String,
    pub key_id: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

impl fmt::Debug for AwsKmsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsConfig")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("key_id", &self.key_id)
            .field("has_session_token", &self.session_token.is_some())
            .finish_non_exhaustive()
    }
}

/// Startup errors for AWS KMS configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AwsKmsInitError {
    Endpoint(OpenBaoInitError),
    EmptyRegion,
    InvalidKeyId,
    CredentialReadFailed { io_kind: ErrorKind },
    InvalidCredentialFile,
    Tls(TlsConfigError),
}

impl fmt::Display for AwsKmsInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Endpoint(err) => write!(f, "{err}"),
            Self::EmptyRegion => write!(
                f,
                "Region AWS KMS (--aws-kms-region) tidak boleh kosong. Proses belum dimulai."
            ),
            Self::InvalidKeyId => write!(
                f,
                "Pengaturan seal_key_id untuk AWS KMS tidak valid. Proses belum dimulai."
            ),
            Self::CredentialReadFailed { io_kind } => write!(
                f,
                "Berkas kredensial AWS KMS gagal dibaca ({io_kind:?}). Proses belum dimulai."
            ),
            Self::InvalidCredentialFile => write!(
                f,
                "Berkas kredensial AWS KMS kosong atau memuat baris tambahan. Proses belum dimulai."
            ),
            Self::Tls(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for AwsKmsInitError {}

/// Transport port for AWS KMS SigV4 POST calls.
pub trait AwsKmsTransport: Send + Sync {
    fn post_signed(
        &self,
        endpoint: &KmsEndpoint,
        request_path: &str,
        headers: &[(&str, &str)],
        body_json: &str,
    ) -> Result<String, TransitTransportError>;
}

pub enum SelectedAwsKmsTransport {
    TcpLoopback,
    Tls(SslConnector),
}

impl AwsKmsTransport for SelectedAwsKmsTransport {
    fn post_signed(
        &self,
        endpoint: &KmsEndpoint,
        request_path: &str,
        headers: &[(&str, &str)],
        body_json: &str,
    ) -> Result<String, TransitTransportError> {
        match self {
            Self::TcpLoopback => {
                send_kms_http_post(endpoint, None, request_path, headers, body_json.as_bytes())
            }
            Self::Tls(conn) => send_kms_http_post(
                endpoint,
                Some(conn),
                request_path,
                headers,
                body_json.as_bytes(),
            ),
        }
    }
}

/// Parses `{"Signature":"<base64 of 64 bytes>"}` strictly, rejecting AWS error envelopes.
pub fn parse_aws_kms_signature_response(json_body: &str) -> Option<[u8; SIGNATURE_BYTE_LEN]> {
    let b64 = extract_json_top_string(
        json_body,
        "Signature",
        &["__type", "message", "Message", "error", "errors"],
    )?;
    decode_non_zero_ed25519_sig(&b64)
}

/// Optional AWS KMS `SealSigner` implementation.
pub struct AwsKmsSealSigner<T: AwsKmsTransport = SelectedAwsKmsTransport> {
    config: AwsKmsConfig,
    request_path: String,
    transport: T,
}

impl AwsKmsSealSigner<SelectedAwsKmsTransport> {
    pub fn from_params(
        endpoint_url: &str,
        region: &str,
        key_id: &str,
        credentials: AwsCredentialPaths<'_>,
        tls: AwsTlsPaths<'_>,
    ) -> Result<Self, AwsKmsInitError> {
        let access_key_file = credentials.access_key_file;
        let secret_key_file = credentials.secret_key_file;
        let session_token_file = credentials.session_token_file;
        let ca_cert = tls.ca_cert;
        let crl_path = tls.crl_path;
        let client_identity = tls.client_identity;
        let endpoint = parse_kms_endpoint_url(endpoint_url).map_err(AwsKmsInitError::Endpoint)?;
        let region_trimmed = region.trim();
        if region_trimmed.is_empty()
            || !region_trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(AwsKmsInitError::EmptyRegion);
        }
        let key_trimmed = key_id.trim();
        if key_trimmed.is_empty()
            || key_trimmed
                .bytes()
                .any(|b| b == b'"' || b == b'\\' || b.is_ascii_control())
        {
            return Err(AwsKmsInitError::InvalidKeyId);
        }
        let access_key_id = read_single_secret_line(access_key_file)?;
        let secret_access_key = read_single_secret_line(secret_key_file)?;
        let session_token = match session_token_file {
            Some(path) => Some(read_single_secret_line(path)?),
            None => None,
        };
        let transport = match endpoint.scheme {
            EndpointScheme::Http => SelectedAwsKmsTransport::TcpLoopback,
            EndpointScheme::Https => {
                let conn = build_strict_tls13_client_connector(ca_cert, crl_path, client_identity)
                    .map_err(AwsKmsInitError::Tls)?;
                SelectedAwsKmsTransport::Tls(conn)
            }
        };
        Ok(Self::with_transport(
            AwsKmsConfig {
                endpoint,
                region: region_trimmed.to_owned(),
                key_id: key_trimmed.to_owned(),
                access_key_id: access_key_id.as_str().to_owned(),
                secret_access_key,
                session_token,
            },
            transport,
        ))
    }
}

impl<T: AwsKmsTransport> AwsKmsSealSigner<T> {
    pub fn with_transport(config: AwsKmsConfig, transport: T) -> Self {
        let request_path = if config.endpoint.base_path.is_empty() {
            "/".to_owned()
        } else {
            config.endpoint.base_path.clone()
        };
        Self {
            config,
            request_path,
            transport,
        }
    }

    pub fn sign_seal_at_unix(
        &self,
        preimage: &[u8],
        unix_secs: u64,
    ) -> Result<[u8; SIGNATURE_BYTE_LEN], WorkerError> {
        if preimage.is_empty() || preimage.len() > MAX_SEAL_PREIMAGE_BYTES {
            return Err(WorkerError::SealSignerUnavailable);
        }
        let msg_b64 = encode_base64_standard(preimage);
        let body = format!(
            r#"{{"KeyId":"{}","Message":"{msg_b64}","MessageType":"RAW","SigningAlgorithm":"{AWS_SIGNING_ALGO}"}}"#,
            self.config.key_id
        );
        let sig_headers =
            build_sigv4_headers(&self.config, &self.request_path, body.as_bytes(), unix_secs)?;
        let mut header_refs: Vec<(&str, &str)> = Vec::with_capacity(sig_headers.len());
        for (k, v) in &sig_headers {
            header_refs.push((k.as_str(), v.as_str()));
        }
        let raw_resp = self
            .transport
            .post_signed(
                &self.config.endpoint,
                &self.request_path,
                &header_refs,
                &body,
            )
            .map_err(|_| WorkerError::SealSignerUnavailable)?;
        parse_aws_kms_signature_response(&raw_resp).ok_or(WorkerError::SealSignerUnavailable)
    }
}

impl<T: AwsKmsTransport> SealSigner for AwsKmsSealSigner<T> {
    fn key_id(&self) -> &str {
        &self.config.key_id
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; SIGNATURE_BYTE_LEN], WorkerError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| WorkerError::SealSignerUnavailable)?
            .as_secs();
        self.sign_seal_at_unix(preimage, now_secs)
    }
}

fn read_single_secret_line(path: &Path) -> Result<Zeroizing<String>, AwsKmsInitError> {
    let raw =
        std::fs::read_to_string(path).map_err(|err| AwsKmsInitError::CredentialReadFailed {
            io_kind: err.kind(),
        })?;
    let wrapped = Zeroizing::new(raw);
    let mut lines = wrapped.lines();
    let first = lines.next().ok_or(AwsKmsInitError::InvalidCredentialFile)?;
    if first.trim().is_empty()
        || first.bytes().any(|b| b.is_ascii_control())
        || lines.next().is_some()
    {
        return Err(AwsKmsInitError::InvalidCredentialFile);
    }
    Ok(Zeroizing::new(first.to_owned()))
}

fn build_sigv4_headers(
    config: &AwsKmsConfig,
    canonical_uri: &str,
    payload: &[u8],
    unix_secs: u64,
) -> Result<Vec<(String, String)>, WorkerError> {
    let payload_sha = hex_lower(&sha256(payload));
    let amz_date = format_amz_date(unix_secs);
    let date_stamp = amz_date.get(..8).unwrap_or("");

    let mut canonical_pairs = vec![
        ("content-type", AWS_CONTENT_TYPE.to_owned()),
        ("host", config.endpoint.host_header.clone()),
        ("x-amz-content-sha256", payload_sha.clone()),
        ("x-amz-date", amz_date.clone()),
        ("x-amz-target", AWS_TARGET_SIGN.to_owned()),
    ];
    if let Some(ref tok) = config.session_token {
        canonical_pairs.push(("x-amz-security-token", tok.trim().to_owned()));
    }
    canonical_pairs.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(canonical_pairs.len());
    for (k, v) in &canonical_pairs {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_names.push(*k);
    }
    let signed_headers = signed_names.join(";");
    let canonical_request =
        format!("POST\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha}");
    let cr_hash = hex_lower(&sha256(canonical_request.as_bytes()));
    let scope = format!("{date_stamp}/{}/{AWS_SERVICE}/aws4_request", config.region);
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{cr_hash}");
    let sig_hex = compute_sigv4_signature(
        config.secret_access_key.as_str(),
        date_stamp,
        &config.region,
        &string_to_sign,
    )?;
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig_hex}",
        config.access_key_id
    );

    let mut out = Vec::new();
    for (k, v) in canonical_pairs {
        if k != "host" {
            out.push((k.to_owned(), v));
        }
    }
    out.push(("Authorization".to_owned(), authorization));
    Ok(out)
}

fn compute_sigv4_signature(
    secret: &str,
    date_stamp: &str,
    region: &str,
    string_to_sign: &str,
) -> Result<String, WorkerError> {
    let k_secret = Zeroizing::new(format!("AWS4{secret}"));
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, AWS_SERVICE.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let sig = hmac_sha256(&k_signing, string_to_sign.as_bytes())?;
    Ok(hex_lower(&sig))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; HASH_LEN], WorkerError> {
    let pkey = PKey::hmac(key).map_err(|_| WorkerError::SealSignerUnavailable)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)
        .map_err(|_| WorkerError::SealSignerUnavailable)?;
    signer
        .update(data)
        .map_err(|_| WorkerError::SealSignerUnavailable)?;
    let mac = signer
        .sign_to_vec()
        .map_err(|_| WorkerError::SealSignerUnavailable)?;
    <[u8; HASH_LEN]>::try_from(mac).map_err(|_| WorkerError::SealSignerUnavailable)
}

fn format_amz_date(unix_secs: u64) -> String {
    let days = (unix_secs / SECS_PER_DAY) as i64;
    let rem = unix_secs % SECS_PER_DAY;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}{m:02}{d:02}T{hour:02}{minute:02}{second:02}Z")
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(char::from(lo));
        }
    }
    out
}
