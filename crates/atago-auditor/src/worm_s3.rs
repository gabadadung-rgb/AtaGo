//! Vendor-agnostic WORM S3 anchor client with AWS SigV4, HTTP/TLS 1.3 transport,
//! exact 48-byte `tenant_id (16) || head_event_hash (32)` payload, strict default SSE-KMS +
//! Object Lock headers, and anti-rewrite anchor history verification
//! (SAD v0.4.7 sections 2.1, 8.3; ADR-0098, ADR-0130).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atago_core::constants::{HASH_LEN, UUID_LEN};
use openssl::hash::{hash, MessageDigest};
use openssl::pkey::PKey;
use openssl::sha::sha256;
use openssl::sign::Signer;
use zeroize::Zeroizing;

use crate::error::AuditorError;
use crate::tls_config::{build_verified_tls13_connector_with_mtls, MtlsCrlParams, TlsConfigError};

/// Exact WORM anchor payload size: `tenant_id (16) || head_event_hash (32)`.
pub const WORM_ANCHOR_PAYLOAD_LEN: usize = UUID_LEN + HASH_LEN;

/// Minimum recommended S3 Object Lock retention in days (5 years per SAD 8.3 / ADR-0098).
pub const DEFAULT_WORM_RETAIN_DAYS: u32 = 1_827;

const MAX_S3_RESPONSE_BYTES: usize = 1_048_576;
const READ_CHUNK_BYTES: usize = 4_096;
const SECS_PER_DAY: u64 = 86_400;
const S3_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Object Lock mode enforced on uploaded WORM anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectLockMode {
    Compliance,
    Governance,
}

impl ObjectLockMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compliance => "COMPLIANCE",
            Self::Governance => "GOVERNANCE",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AuditorError> {
        match raw {
            "COMPLIANCE" => Ok(Self::Compliance),
            "GOVERNANCE" => Ok(Self::Governance),
            _ => Err(AuditorError::InvalidArgument {
                detail: format!("mode Object Lock S3 tidak didukung: {raw}"),
            }),
        }
    }
}

/// Security header profile for S3 `PutObject`. Production defaults to strict SSE-KMS + Object Lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WormSecurityProfile {
    StrictAwsKmsObjectLock {
        kms_key_id: Option<String>,
        lock_mode: ObjectLockMode,
        retain_days: u32,
    },
    S3Compatible {
        sse_aes256: bool,
        object_lock: Option<(ObjectLockMode, u32)>,
    },
}

impl Default for WormSecurityProfile {
    fn default() -> Self {
        Self::StrictAwsKmsObjectLock {
            kms_key_id: None,
            lock_mode: ObjectLockMode::Compliance,
            retain_days: DEFAULT_WORM_RETAIN_DAYS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum S3UrlStyle {
    #[default]
    PathStyle,
    VirtualHosted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormAnchorReceipt {
    pub key: String,
    pub payload_sha256_hex: String,
    pub etag: Option<String>,
    pub version_id: Option<String>,
}

/// Encodes the exact 48-byte WORM anchor payload (`tenant_id || head_event_hash`).
pub fn encode_worm_anchor_payload(
    tenant_id: &[u8; UUID_LEN],
    head_event_hash: &[u8; HASH_LEN],
) -> [u8; WORM_ANCHOR_PAYLOAD_LEN] {
    let mut out = [0u8; WORM_ANCHOR_PAYLOAD_LEN];
    if let Some(left) = out.get_mut(..UUID_LEN) {
        left.copy_from_slice(tenant_id);
    }
    if let Some(right) = out.get_mut(UUID_LEN..) {
        right.copy_from_slice(head_event_hash);
    }
    out
}

/// Validates exact 48-byte length and `tenant_id` prefix, returning `head_event_hash`.
pub fn decode_worm_anchor_payload(
    bytes: &[u8],
    expected_tenant_id: &[u8; UUID_LEN],
) -> Result<[u8; HASH_LEN], AuditorError> {
    if bytes.len() != WORM_ANCHOR_PAYLOAD_LEN {
        return Err(AuditorError::WormContinuityViolation {
            detail: format!(
                "ukuran payload jangkar WORM harus {WORM_ANCHOR_PAYLOAD_LEN} byte, didapat {}",
                bytes.len()
            ),
        });
    }
    let tenant_slice =
        bytes
            .get(..UUID_LEN)
            .ok_or_else(|| AuditorError::WormContinuityViolation {
                detail: "payload WORM terpotong pada tenant_id".to_owned(),
            })?;
    if tenant_slice != expected_tenant_id {
        return Err(AuditorError::WormContinuityViolation {
            detail: "tenant_id pada payload WORM tidak cocok dengan tenant target".to_owned(),
        });
    }
    let hash_slice =
        bytes
            .get(UUID_LEN..)
            .ok_or_else(|| AuditorError::WormContinuityViolation {
                detail: "payload WORM terpotong pada head_event_hash".to_owned(),
            })?;
    <[u8; HASH_LEN]>::try_from(hash_slice).map_err(|_| AuditorError::WormContinuityViolation {
        detail: "panjang head_event_hash WORM tidak 32 byte".to_owned(),
    })
}

/// Formats a tenant-scoped, lexicographically sortable, non-overwriting WORM object key.
pub fn format_worm_object_key(
    prefix: &str,
    tenant_id: &[u8; UUID_LEN],
    ledger_seq: i64,
    timestamp_us: u64,
    head_event_hash: &[u8; HASH_LEN],
) -> Result<String, AuditorError> {
    if ledger_seq < 0 {
        return Err(AuditorError::InvalidArgument {
            detail: "ledger_seq untuk key WORM tidak boleh negatif".to_owned(),
        });
    }
    let trimmed_prefix = prefix.trim_matches('/');
    let tenant_uuid = format_uuid_hyphenated(tenant_id);
    let short_hash = hex_lower(head_event_hash.get(..8).unwrap_or(head_event_hash));
    if trimmed_prefix.is_empty() {
        Ok(format!(
            "{tenant_uuid}/{ledger_seq:020}-{timestamp_us:020}-{short_hash}.bin"
        ))
    } else {
        Ok(format!(
            "{trimmed_prefix}/{tenant_uuid}/{ledger_seq:020}-{timestamp_us:020}-{short_hash}.bin"
        ))
    }
}

/// Prefix used to list all historical WORM anchor objects for a single tenant.
pub fn tenant_worm_key_prefix(prefix: &str, tenant_id: &[u8; UUID_LEN]) -> String {
    let trimmed = prefix.trim_matches('/');
    let tenant_uuid = format_uuid_hyphenated(tenant_id);
    if trimmed.is_empty() {
        format!("{tenant_uuid}/")
    } else {
        format!("{trimmed}/{tenant_uuid}/")
    }
}

/// Vendor-agnostic WORM anchor persistence port.
pub trait WormAnchorStore {
    fn put_anchor(
        &self,
        key: &str,
        payload: &[u8; WORM_ANCHOR_PAYLOAD_LEN],
    ) -> Result<WormAnchorReceipt, AuditorError>;

    fn list_anchor_keys(&self, prefix: &str) -> Result<Vec<String>, AuditorError>;

    fn get_anchor(&self, key: &str) -> Result<Vec<u8>, AuditorError>;
}

#[derive(Debug, Clone)]
pub struct S3EndpointConfig {
    pub endpoint_url: String,
    pub region: String,
    pub bucket: String,
    pub key_prefix: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
    pub ca_cert_path: Option<PathBuf>,
    pub url_style: S3UrlStyle,
    pub security_profile: WormSecurityProfile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedEndpoint {
    is_https: bool,
    host: String,
    port: u16,
    base_path: String,
}

struct S3SignRequestParams<'a> {
    method: &'a str,
    object_key: Option<&'a str>,
    query_params: &'a [(&'a str, &'a str)],
    payload: &'a [u8],
    extra_headers: &'a [(&'a str, String)],
    unix_secs: u64,
}

/// S3-compatible WORM anchor store using AWS SigV4 (`AWS4-HMAC-SHA256`) over TLS 1.3 (or
/// loopback HTTP for local development/tests).
pub struct S3SigV4WormAnchorStore {
    config: S3EndpointConfig,
    endpoint: ParsedEndpoint,
    mtls_crl: MtlsCrlParams,
}

impl S3SigV4WormAnchorStore {
    pub fn new(config: S3EndpointConfig) -> Result<Self, AuditorError> {
        Self::new_with_mtls(config, MtlsCrlParams::default())
    }

    pub fn new_with_mtls(
        config: S3EndpointConfig,
        mtls_crl: MtlsCrlParams,
    ) -> Result<Self, AuditorError> {
        let endpoint = parse_and_validate_endpoint(&config.endpoint_url)?;
        if !endpoint.is_https && (mtls_crl.crl_path.is_some() || mtls_crl.client_identity.is_some())
        {
            return Err(AuditorError::TlsConfig(
                TlsConfigError::UnexpectedCrlOrClientIdentityWhenDisabled,
            ));
        }
        if config.region.trim().is_empty()
            || config.bucket.trim().is_empty()
            || config.access_key_id.trim().is_empty()
            || config.secret_access_key.trim().is_empty()
        {
            return Err(AuditorError::InvalidArgument {
                detail: "region, bucket, access_key_id, dan secret_access_key S3 wajib diisi"
                    .to_owned(),
            });
        }
        if let WormSecurityProfile::StrictAwsKmsObjectLock { retain_days, .. } =
            &config.security_profile
        {
            if *retain_days == 0 {
                return Err(AuditorError::InvalidArgument {
                    detail: "retain_days WORM Object Lock harus >= 1".to_owned(),
                });
            }
        }
        Ok(Self {
            config,
            endpoint,
            mtls_crl,
        })
    }

    /// Returns the active WORM security profile configured for this store.
    pub const fn security_profile(&self) -> &WormSecurityProfile {
        &self.config.security_profile
    }

    /// Uploads an arbitrary object payload with the configured WORM/Object Lock headers.
    pub fn put_raw_object(
        &self,
        key: &str,
        content_type: &str,
        payload: &[u8],
    ) -> Result<WormAnchorReceipt, AuditorError> {
        if key.trim().is_empty() {
            return Err(AuditorError::InvalidArgument {
                detail: "object key WORM tidak boleh kosong".to_owned(),
            });
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuditorError::WormAnchorError {
                detail: "jam sistem sebelum UNIX_EPOCH".to_owned(),
            })?
            .as_secs();
        let extra = build_put_object_extra_headers(
            &self.config.security_profile,
            content_type,
            payload,
            now_secs,
        )?;
        let resp = self.execute_signed("PUT", Some(key), &[], payload, &extra)?;
        if resp.status != 200 && resp.status != 201 {
            return Err(AuditorError::WormAnchorError {
                detail: format!("S3 PutObject ditolak dengan status HTTP {}", resp.status),
            });
        }
        let payload_sha256_hex = hex_lower(&sha256(payload));
        Ok(WormAnchorReceipt {
            key: key.to_owned(),
            payload_sha256_hex,
            etag: find_header(&resp.headers, "etag"),
            version_id: find_header(&resp.headers, "x-amz-version-id"),
        })
    }

    /// Lists object keys under `prefix` using paginated S3 `ListObjectsV2`.
    pub fn list_object_keys(&self, prefix: &str) -> Result<Vec<String>, AuditorError> {
        self.list_anchor_keys(prefix)
    }

    /// Downloads raw object bytes for `key` via S3 `GetObject`.
    pub fn get_object(&self, key: &str) -> Result<Vec<u8>, AuditorError> {
        self.get_anchor(key)
    }

    fn execute_signed(
        &self,
        method: &str,
        object_key: Option<&str>,
        query_params: &[(&str, &str)],
        payload: &[u8],
        extra_headers: &[(&str, String)],
    ) -> Result<S3HttpResponse, AuditorError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuditorError::WormAnchorError {
                detail: "jam sistem sebelum UNIX_EPOCH".to_owned(),
            })?
            .as_secs();
        let params = S3SignRequestParams {
            method,
            object_key,
            query_params,
            payload,
            extra_headers,
            unix_secs: now_secs,
        };
        let raw_req = build_signed_s3_http_request(&self.config, &self.endpoint, &params)?;
        let raw_resp = send_s3_request(
            &self.endpoint,
            self.config.ca_cert_path.as_deref(),
            &self.mtls_crl,
            &raw_req,
        )?;
        parse_s3_http_response(&raw_resp)
    }
}

fn build_put_object_extra_headers(
    profile: &WormSecurityProfile,
    content_type: &str,
    payload: &[u8],
    now_secs: u64,
) -> Result<Vec<(&'static str, String)>, AuditorError> {
    let mut extra = Vec::new();
    extra.push(("content-type", content_type.to_owned()));

    match profile {
        WormSecurityProfile::StrictAwsKmsObjectLock {
            kms_key_id,
            lock_mode,
            retain_days,
        } => {
            let md5_digest =
                hash(MessageDigest::md5(), payload).map_err(|_| AuditorError::WormAnchorError {
                    detail: "gagal menghitung Content-MD5".to_owned(),
                })?;
            extra.push(("content-md5", base64_std_encode(&md5_digest)));
            extra.push(("x-amz-server-side-encryption", "aws:kms".to_owned()));
            extra.push(("x-amz-bucket-key-enabled", "true".to_owned()));
            if let Some(kid) = kms_key_id {
                if !kid.trim().is_empty() {
                    extra.push((
                        "x-amz-server-side-encryption-aws-kms-key-id",
                        kid.trim().to_owned(),
                    ));
                }
            }
            let retain_secs = now_secs.saturating_add(u64::from(*retain_days) * SECS_PER_DAY);
            extra.push(("x-amz-object-lock-mode", lock_mode.as_str().to_owned()));
            extra.push((
                "x-amz-object-lock-retain-until-date",
                format_iso8601_utc(retain_secs),
            ));
        }
        WormSecurityProfile::S3Compatible {
            sse_aes256,
            object_lock,
        } => {
            if *sse_aes256 {
                extra.push(("x-amz-server-side-encryption", "AES256".to_owned()));
            }
            if let Some((lock_mode, retain_days)) = object_lock {
                if *retain_days == 0 {
                    return Err(AuditorError::InvalidArgument {
                        detail: "retain_days Object Lock harus >= 1".to_owned(),
                    });
                }
                let md5_digest = hash(MessageDigest::md5(), payload).map_err(|_| {
                    AuditorError::WormAnchorError {
                        detail: "gagal menghitung Content-MD5".to_owned(),
                    }
                })?;
                extra.push(("content-md5", base64_std_encode(&md5_digest)));
                let retain_secs = now_secs.saturating_add(u64::from(*retain_days) * SECS_PER_DAY);
                extra.push(("x-amz-object-lock-mode", lock_mode.as_str().to_owned()));
                extra.push((
                    "x-amz-object-lock-retain-until-date",
                    format_iso8601_utc(retain_secs),
                ));
            }
        }
    }
    Ok(extra)
}

impl WormAnchorStore for S3SigV4WormAnchorStore {
    fn put_anchor(
        &self,
        key: &str,
        payload: &[u8; WORM_ANCHOR_PAYLOAD_LEN],
    ) -> Result<WormAnchorReceipt, AuditorError> {
        self.put_raw_object(key, "application/octet-stream", payload)
    }

    fn list_anchor_keys(&self, prefix: &str) -> Result<Vec<String>, AuditorError> {
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut params = vec![("list-type", "2"), ("prefix", prefix)];
            let tok_owned;
            if let Some(ref tok) = token {
                tok_owned = tok.clone();
                params.push(("continuation-token", tok_owned.as_str()));
            }
            let resp = self.execute_signed("GET", None, &params, b"", &[])?;
            if resp.status != 200 {
                return Err(AuditorError::WormAnchorError {
                    detail: format!(
                        "S3 ListObjectsV2 ditolak dengan status HTTP {}",
                        resp.status
                    ),
                });
            }
            let xml =
                std::str::from_utf8(&resp.body).map_err(|_| AuditorError::WormAnchorError {
                    detail: "respons XML S3 ListObjectsV2 bukan UTF-8".to_owned(),
                })?;
            let page = parse_list_objects_v2_xml(xml)?;
            keys.extend(page.keys);
            if !page.is_truncated {
                break;
            }
            token = Some(page.next_continuation_token.ok_or_else(|| {
                AuditorError::WormAnchorError {
                    detail: "S3 ListObjectsV2 IsTruncated=true tanpa NextContinuationToken"
                        .to_owned(),
                }
            })?);
        }
        keys.sort();
        Ok(keys)
    }

    fn get_anchor(&self, key: &str) -> Result<Vec<u8>, AuditorError> {
        let resp = self.execute_signed("GET", Some(key), &[], b"", &[])?;
        if resp.status != 200 {
            return Err(AuditorError::WormAnchorError {
                detail: format!("S3 GetObject ditolak dengan status HTTP {}", resp.status),
            });
        }
        Ok(resp.body)
    }
}

fn parse_and_validate_endpoint(raw_url: &str) -> Result<ParsedEndpoint, AuditorError> {
    let trimmed = raw_url.trim();
    let (is_https, rest, default_port) = if let Some(after) = trimmed.strip_prefix("https://") {
        (true, after, 443u16)
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        (false, after, 80u16)
    } else {
        return Err(AuditorError::InvalidArgument {
            detail: "endpoint S3 WORM wajib memakai skema https:// (atau http:// khusus loopback)"
                .to_owned(),
        });
    };

    let (authority, path_raw) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(AuditorError::InvalidArgument {
            detail: "authority URL S3 tidak valid".to_owned(),
        });
    }
    let (host, port) = split_host_port(authority, default_port)?;
    if !is_https && !is_loopback_host(&host) {
        return Err(AuditorError::InvalidArgument {
            detail: format!(
                "skema http:// pada endpoint WORM '{host}' ditolak; hanya https:// atau loopback lokal yang diizinkan"
            ),
        });
    }
    let base_path = if path_raw == "/" {
        String::new()
    } else {
        path_raw
    };
    Ok(ParsedEndpoint {
        is_https,
        host,
        port,
        base_path,
    })
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), AuditorError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6, tail) =
            after_open
                .split_once(']')
                .ok_or_else(|| AuditorError::InvalidArgument {
                    detail: "alamat IPv6 S3 tidak valid".to_owned(),
                })?;
        let port = if let Some(port_str) = tail.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| AuditorError::InvalidArgument {
                    detail: "port S3 tidak valid".to_owned(),
                })?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(AuditorError::InvalidArgument {
                detail: "ekor authority IPv6 S3 tidak valid".to_owned(),
            });
        };
        return Ok((format!("[{ipv6}]"), port));
    }
    match authority.split_once(':') {
        Some((h, port_str)) if !h.is_empty() => {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| AuditorError::InvalidArgument {
                    detail: "port S3 tidak valid".to_owned(),
                })?;
            Ok((h.to_owned(), port))
        }
        None if !authority.is_empty() => Ok((authority.to_owned(), default_port)),
        _ => Err(AuditorError::InvalidArgument {
            detail: "host S3 kosong".to_owned(),
        }),
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

fn build_signed_s3_http_request(
    config: &S3EndpointConfig,
    endpoint: &ParsedEndpoint,
    params: &S3SignRequestParams<'_>,
) -> Result<Vec<u8>, AuditorError> {
    let (host_header, canonical_uri) = build_host_and_uri(config, endpoint, params.object_key);
    let canonical_query = build_canonical_query(params.query_params);
    let payload_sha256 = hex_lower(&sha256(params.payload));
    let amz_date = format_amz_date(params.unix_secs);
    let date_stamp = amz_date.get(..8).unwrap_or("");

    let mut headers: Vec<(String, String)> = Vec::new();
    headers.push(("host".to_owned(), host_header.clone()));
    headers.push(("x-amz-content-sha256".to_owned(), payload_sha256.clone()));
    headers.push(("x-amz-date".to_owned(), amz_date.clone()));
    if let Some(ref tok) = config.session_token {
        headers.push(("x-amz-security-token".to_owned(), tok.trim().to_owned()));
    }
    for (name, val) in params.extra_headers {
        headers.push((name.to_ascii_lowercase(), val.trim().to_owned()));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(headers.len());
    for (k, v) in &headers {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_header_names.push(k.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}",
        params.method
    );
    let canonical_request_hash = hex_lower(&sha256(canonical_request.as_bytes()));
    let scope = format!("{date_stamp}/{}/s3/aws4_request", config.region.trim());
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_request_hash}");

    let sig_hex = compute_sigv4_signature(
        config.secret_access_key.as_str(),
        date_stamp,
        config.region.trim(),
        &string_to_sign,
    )?;
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig_hex}",
        config.access_key_id.trim()
    );

    let request_target = if canonical_query.is_empty() {
        canonical_uri
    } else {
        format!("{canonical_uri}?{canonical_query}")
    };

    let mut wire = String::new();
    wire.push_str(&format!("{} {request_target} HTTP/1.1\r\n", params.method));
    wire.push_str(&format!("Host: {host_header}\r\n"));
    wire.push_str(&format!("Content-Length: {}\r\n", params.payload.len()));
    wire.push_str("Connection: close\r\n");
    for (k, v) in &headers {
        if k != "host" {
            wire.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    wire.push_str(&format!("Authorization: {authorization}\r\n\r\n"));

    let mut out = wire.into_bytes();
    out.extend_from_slice(params.payload);
    Ok(out)
}

fn build_host_and_uri(
    config: &S3EndpointConfig,
    endpoint: &ParsedEndpoint,
    object_key: Option<&str>,
) -> (String, String) {
    let default_port = if endpoint.is_https { 443 } else { 80 };
    let port_suffix = if endpoint.port == default_port {
        String::new()
    } else {
        format!(":{}", endpoint.port)
    };
    let bucket_trimmed = config.bucket.trim_matches('/');
    let encoded_key = object_key
        .map(|k| encode_s3_path(k.trim_start_matches('/')))
        .unwrap_or_default();

    match config.url_style {
        S3UrlStyle::PathStyle => {
            let host_header = format!("{}{}", endpoint.host, port_suffix);
            let uri = if encoded_key.is_empty() {
                format!(
                    "{}/{}",
                    endpoint.base_path,
                    encode_s3_segment(bucket_trimmed)
                )
            } else {
                format!(
                    "{}/{}/{}",
                    endpoint.base_path,
                    encode_s3_segment(bucket_trimmed),
                    encoded_key
                )
            };
            (host_header, ensure_leading_slash(&uri))
        }
        S3UrlStyle::VirtualHosted => {
            let host_header = format!("{bucket_trimmed}.{}{}", endpoint.host, port_suffix);
            let uri = if encoded_key.is_empty() {
                if endpoint.base_path.is_empty() {
                    "/".to_owned()
                } else {
                    endpoint.base_path.clone()
                }
            } else {
                format!("{}/{}", endpoint.base_path, encoded_key)
            };
            (host_header, ensure_leading_slash(&uri))
        }
    }
}

fn ensure_leading_slash(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn build_canonical_query(params: &[(&str, &str)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn encode_s3_path(key: &str) -> String {
    key.split('/')
        .map(encode_s3_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn encode_s3_segment(seg: &str) -> String {
    uri_encode(seg, true)
}

fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if keep {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(hex_upper_nibble(b >> 4));
            out.push(hex_upper_nibble(b & 0x0f));
        }
    }
    out
}

fn hex_upper_nibble(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        10..=15 => char::from(b'A' + (nibble - 10)),
        _ => '0',
    }
}

fn compute_sigv4_signature(
    secret: &str,
    date_stamp: &str,
    region: &str,
    string_to_sign: &str,
) -> Result<String, AuditorError> {
    let k_secret = Zeroizing::new(format!("AWS4{secret}"));
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let sig = hmac_sha256(&k_signing, string_to_sign.as_bytes())?;
    Ok(hex_lower(&sig))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; HASH_LEN], AuditorError> {
    let pkey = PKey::hmac(key).map_err(|_| AuditorError::WormAnchorError {
        detail: "gagal membuat kunci HMAC SigV4".to_owned(),
    })?;
    let mut signer =
        Signer::new(MessageDigest::sha256(), &pkey).map_err(|_| AuditorError::WormAnchorError {
            detail: "gagal membuat penandatangan HMAC-SHA256".to_owned(),
        })?;
    signer
        .update(data)
        .map_err(|_| AuditorError::WormAnchorError {
            detail: "gagal update HMAC-SHA256".to_owned(),
        })?;
    let mac = signer
        .sign_to_vec()
        .map_err(|_| AuditorError::WormAnchorError {
            detail: "gagal finalisasi HMAC-SHA256".to_owned(),
        })?;
    <[u8; HASH_LEN]>::try_from(mac).map_err(|_| AuditorError::WormAnchorError {
        detail: "panjang HMAC-SHA256 tidak 32 byte".to_owned(),
    })
}

fn send_s3_request(
    endpoint: &ParsedEndpoint,
    ca_cert_path: Option<&std::path::Path>,
    mtls_crl: &MtlsCrlParams,
    raw_req: &[u8],
) -> Result<Vec<u8>, AuditorError> {
    let connect_host = endpoint.host.trim_start_matches('[').trim_end_matches(']');
    let addr = format!("{connect_host}:{}", endpoint.port);
    let tcp = TcpStream::connect(&addr).map_err(|e| AuditorError::WormAnchorError {
        detail: format!("gagal tersambung ke endpoint WORM S3 '{addr}': {e}"),
    })?;
    let _ = tcp.set_read_timeout(Some(S3_IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(S3_IO_TIMEOUT));

    if endpoint.is_https {
        let connector = build_verified_tls13_connector_with_mtls(ca_cert_path, mtls_crl)
            .map_err(AuditorError::TlsConfig)?;
        let mut tls_stream =
            connector
                .connect(connect_host, tcp)
                .map_err(|e| AuditorError::WormAnchorError {
                    detail: format!("handshake TLS 1.3 ke WORM S3 '{connect_host}' gagal: {e}"),
                })?;
        tls_stream
            .write_all(raw_req)
            .map_err(|e| AuditorError::WormAnchorError {
                detail: format!("gagal mengirim request ke WORM S3: {e}"),
            })?;
        tls_stream
            .flush()
            .map_err(|e| AuditorError::WormAnchorError {
                detail: format!("gagal flush stream WORM S3: {e}"),
            })?;
        read_bounded(&mut tls_stream)
    } else {
        let mut plain = tcp;
        plain
            .write_all(raw_req)
            .map_err(|e| AuditorError::WormAnchorError {
                detail: format!("gagal mengirim request HTTP loopback WORM: {e}"),
            })?;
        plain.flush().map_err(|e| AuditorError::WormAnchorError {
            detail: format!("gagal flush HTTP loopback WORM: {e}"),
        })?;
        read_bounded(&mut plain)
    }
}

fn read_bounded<R: Read>(reader: &mut R) -> Result<Vec<u8>, AuditorError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| AuditorError::WormAnchorError {
                detail: format!("gagal membaca respons S3 WORM: {e}"),
            })?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len().saturating_add(n) > MAX_S3_RESPONSE_BYTES {
            return Err(AuditorError::WormAnchorError {
                detail: "respons S3 WORM melebihi batas ukuran maksimum".to_owned(),
            });
        }
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
    }
}

struct S3HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_s3_http_response(raw: &[u8]) -> Result<S3HttpResponse, AuditorError> {
    let sep = b"\r\n\r\n";
    let split_pos = raw
        .windows(sep.len())
        .position(|w| w == sep)
        .ok_or_else(|| AuditorError::WormAnchorError {
            detail: "respons HTTP S3 tidak memiliki pemisah header-body".to_owned(),
        })?;
    let head_bytes = raw
        .get(..split_pos)
        .ok_or_else(|| AuditorError::WormAnchorError {
            detail: "header HTTP S3 terpotong".to_owned(),
        })?;
    let body_raw = raw
        .get(split_pos.saturating_add(sep.len())..)
        .ok_or_else(|| AuditorError::WormAnchorError {
            detail: "body HTTP S3 terpotong".to_owned(),
        })?;

    let head_str = std::str::from_utf8(head_bytes).map_err(|_| AuditorError::WormAnchorError {
        detail: "header HTTP S3 bukan UTF-8".to_owned(),
    })?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| AuditorError::WormAnchorError {
        detail: "status line HTTP S3 kosong".to_owned(),
    })?;
    let mut status_parts = status_line.split_whitespace();
    let ver = status_parts.next().unwrap_or("");
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return Err(AuditorError::WormAnchorError {
            detail: "versi HTTP S3 tidak valid".to_owned(),
        });
    }
    let status = status_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| AuditorError::WormAnchorError {
            detail: "kode status HTTP S3 tidak valid".to_owned(),
        })?;

    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let (name, val) = line
            .split_once(':')
            .ok_or_else(|| AuditorError::WormAnchorError {
                detail: "baris header HTTP S3 invalid".to_owned(),
            })?;
        let lname = name.trim().to_ascii_lowercase();
        let tval = val.trim().to_owned();
        if lname == "content-length" {
            let parsed = tval
                .parse::<usize>()
                .map_err(|_| AuditorError::WormAnchorError {
                    detail: "Content-Length HTTP S3 tidak valid".to_owned(),
                })?;
            content_len = Some(parsed);
        } else if lname == "transfer-encoding" && tval.eq_ignore_ascii_case("chunked") {
            chunked = true;
        }
        headers.push((lname, tval));
    }

    let body = if chunked {
        decode_chunked_bytes(body_raw)?
    } else if let Some(expected) = content_len {
        if body_raw.len() != expected {
            return Err(AuditorError::WormAnchorError {
                detail: format!(
                    "panjang body S3 ({}) tidak cocok dengan Content-Length ({expected})",
                    body_raw.len()
                ),
            });
        }
        body_raw.to_vec()
    } else {
        body_raw.to_vec()
    };

    Ok(S3HttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_bytes(mut rest: &[u8]) -> Result<Vec<u8>, AuditorError> {
    let mut out = Vec::new();
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n").ok_or_else(|| {
            AuditorError::WormAnchorError {
                detail: "chunk HTTP S3 terpotong".to_owned(),
            }
        })?;
        let size_bytes = rest
            .get(..line_end)
            .ok_or_else(|| AuditorError::WormAnchorError {
                detail: "ukuran chunk S3 terpotong".to_owned(),
            })?;
        let size_str =
            std::str::from_utf8(size_bytes).map_err(|_| AuditorError::WormAnchorError {
                detail: "ukuran chunk S3 bukan UTF-8".to_owned(),
            })?;
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let chunk_len =
            usize::from_str_radix(hex_part, 16).map_err(|_| AuditorError::WormAnchorError {
                detail: "hex ukuran chunk S3 tidak valid".to_owned(),
            })?;
        let after_size = rest.get(line_end.saturating_add(2)..).ok_or_else(|| {
            AuditorError::WormAnchorError {
                detail: "data chunk S3 terpotong".to_owned(),
            }
        })?;
        if chunk_len == 0 {
            return if after_size == b"\r\n" {
                Ok(out)
            } else {
                Err(AuditorError::WormAnchorError {
                    detail: "penutup chunk S3 tidak valid".to_owned(),
                })
            };
        }
        let chunk_data =
            after_size
                .get(..chunk_len)
                .ok_or_else(|| AuditorError::WormAnchorError {
                    detail: "isi chunk S3 kurang dari panjangnya".to_owned(),
                })?;
        out.extend_from_slice(chunk_data);
        let tail = after_size
            .get(chunk_len..)
            .ok_or_else(|| AuditorError::WormAnchorError {
                detail: "ekor chunk S3 terpotong".to_owned(),
            })?;
        rest = tail
            .strip_prefix(b"\r\n")
            .ok_or_else(|| AuditorError::WormAnchorError {
                detail: "CRLF sesudah chunk S3 hilang".to_owned(),
            })?;
    }
}

struct ListObjectsPage {
    keys: Vec<String>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

fn parse_list_objects_v2_xml(xml: &str) -> Result<ListObjectsPage, AuditorError> {
    let mut keys = Vec::new();
    let mut scan = xml;
    while let Some(start_idx) = scan.find("<Key>") {
        let after_tag = scan.get(start_idx.saturating_add(5)..).unwrap_or("");
        let end_idx = after_tag
            .find("</Key>")
            .ok_or_else(|| AuditorError::WormAnchorError {
                detail: "tag </Key> XML S3 tidak ditemukan".to_owned(),
            })?;
        let raw_key = after_tag.get(..end_idx).unwrap_or("");
        keys.push(unescape_xml(raw_key));
        scan = after_tag.get(end_idx.saturating_add(6)..).unwrap_or("");
    }
    let is_truncated = extract_xml_tag(xml, "IsTruncated")
        .map(|s| s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let next_continuation_token = extract_xml_tag(xml, "NextContinuationToken").map(unescape_xml);
    Ok(ListObjectsPage {
        keys,
        is_truncated,
        next_continuation_token,
    })
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let rest = xml.get(start.saturating_add(open.len())..)?;
    let end = rest.find(&close)?;
    rest.get(..end)
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn find_header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}

fn format_amz_date(unix_secs: u64) -> String {
    let (year, month, day, hour, minute, second) = unix_secs_to_utc_parts(unix_secs);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

fn format_iso8601_utc(unix_secs: u64) -> String {
    let (year, month, day, hour, minute, second) = unix_secs_to_utc_parts(unix_secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's integer civil-from-days algorithm (zero floating point).
fn unix_secs_to_utc_parts(unix_secs: u64) -> (i64, u32, u32, u64, u64, u64) {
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
    (year, m as u32, d as u32, hour, minute, second)
}

fn format_uuid_hyphenated(bytes: &[u8; UUID_LEN]) -> String {
    let h = hex_lower(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        h.get(..8).unwrap_or(""),
        h.get(8..12).unwrap_or(""),
        h.get(12..16).unwrap_or(""),
        h.get(16..20).unwrap_or(""),
        h.get(20..32).unwrap_or(""),
    )
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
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

fn base64_std_encode(bytes: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let i0 = usize::from(b0 >> 2);
        let i1 = usize::from(((b0 & 0x03) << 4) | (b1 >> 4));
        let i2 = usize::from(((b1 & 0x0f) << 2) | (b2 >> 6));
        let i3 = usize::from(b2 & 0x3f);
        if let Some(&c) = B64.get(i0) {
            out.push(char::from(c));
        }
        if let Some(&c) = B64.get(i1) {
            out.push(char::from(c));
        }
        out.push(if chunk.len() >= 2 {
            char::from(*B64.get(i2).unwrap_or(&b'='))
        } else {
            '='
        });
        out.push(if chunk.len() == 3 {
            char::from(*B64.get(i3).unwrap_or(&b'='))
        } else {
            '='
        });
    }
    out
}
