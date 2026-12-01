//! 5-year WORM archival and integrity verification for `WriterRejectLog`
//! (SAD v0.4.7 section 8.3; ADR-0085, ADR-0088, ADR-0098, ADR-0131).

use atago_core::constants::UUID_LEN;
use atago_core::decision::RejectCode;
use openssl::sha::{sha256, Sha256};

use crate::error::AuditorError;
use crate::worm_s3::{
    hex_lower, tenant_worm_key_prefix, S3SigV4WormAnchorStore, WormAnchorReceipt,
    WormSecurityProfile, DEFAULT_WORM_RETAIN_DAYS,
};

/// Minimum WORM retention period for financial/operational reject logs (5 years).
pub const MIN_REJECT_LOG_RETAIN_DAYS: u32 = DEFAULT_WORM_RETAIN_DAYS;

/// Default S3 key prefix for archived reject logs.
pub const DEFAULT_REJECT_LOG_PREFIX: &str = "reject-logs";

/// Maximum reject log payload accepted per archive upload (16 MiB).
pub const MAX_REJECT_LOG_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRejectLogLine {
    pub tenant_id: [u8; UUID_LEN],
    pub event_id: [u8; UUID_LEN],
    pub code: RejectCode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectLogArchiveReceipt {
    pub key: String,
    pub tenant_id: [u8; UUID_LEN],
    pub archive_date: String,
    pub line_count: usize,
    pub payload_sha256_hex: String,
    pub etag: Option<String>,
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectLogVerifySummary {
    pub checked_objects: usize,
    pub verified_lines: usize,
    pub manifest_sha256_hex: Option<String>,
}

/// Abstract S3/WORM object port for reject-log archival so verification is mock-testable.
pub trait RejectLogObjectStore {
    fn security_profile(&self) -> &WormSecurityProfile;
    fn put_raw_object(
        &self,
        key: &str,
        content_type: &str,
        payload: &[u8],
    ) -> Result<WormAnchorReceipt, AuditorError>;
    fn list_object_keys(&self, prefix: &str) -> Result<Vec<String>, AuditorError>;
    fn get_object(&self, key: &str) -> Result<Vec<u8>, AuditorError>;
}

impl RejectLogObjectStore for S3SigV4WormAnchorStore {
    fn security_profile(&self) -> &WormSecurityProfile {
        S3SigV4WormAnchorStore::security_profile(self)
    }

    fn put_raw_object(
        &self,
        key: &str,
        content_type: &str,
        payload: &[u8],
    ) -> Result<WormAnchorReceipt, AuditorError> {
        S3SigV4WormAnchorStore::put_raw_object(self, key, content_type, payload)
    }

    fn list_object_keys(&self, prefix: &str) -> Result<Vec<String>, AuditorError> {
        S3SigV4WormAnchorStore::list_object_keys(self, prefix)
    }

    fn get_object(&self, key: &str) -> Result<Vec<u8>, AuditorError> {
        S3SigV4WormAnchorStore::get_object(self, key)
    }
}

/// Validates `YYYY-MM-DD` archive date strictly without floating-point or chrono dependency.
pub fn validate_archive_date(raw: &str) -> Result<String, AuditorError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 10 {
        return Err(AuditorError::InvalidArgument {
            detail: format!("--archive-date '{raw}' harus berformat YYYY-MM-DD"),
        });
    }
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err(AuditorError::InvalidArgument {
            detail: format!("--archive-date '{raw}' harus berformat YYYY-MM-DD"),
        });
    }
    let year_s = raw.get(0..4).unwrap_or("");
    let month_s = raw.get(5..7).unwrap_or("");
    let day_s = raw.get(8..10).unwrap_or("");
    let year: u16 = year_s.parse().map_err(|_| AuditorError::InvalidArgument {
        detail: format!("tahun --archive-date '{raw}' tidak valid"),
    })?;
    let month: u8 = month_s.parse().map_err(|_| AuditorError::InvalidArgument {
        detail: format!("bulan --archive-date '{raw}' tidak valid"),
    })?;
    let day: u8 = day_s.parse().map_err(|_| AuditorError::InvalidArgument {
        detail: format!("tanggal --archive-date '{raw}' tidak valid"),
    })?;
    if !(2020..=2999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(AuditorError::InvalidArgument {
            detail: format!("--archive-date '{raw}' di luar jangkauan kalender valid"),
        });
    }
    Ok(raw.to_owned())
}

/// Enforces that `WriterRejectLog` archives always use Object Lock with >= 5-year retention
/// (`1827` days per SAD 8.3 / ADR-0098).
pub fn enforce_five_year_worm_profile(profile: &WormSecurityProfile) -> Result<(), AuditorError> {
    let retain_days = match profile {
        WormSecurityProfile::StrictAwsKmsObjectLock { retain_days, .. } => Some(*retain_days),
        WormSecurityProfile::S3Compatible {
            object_lock: Some((_, retain_days)),
            ..
        } => Some(*retain_days),
        WormSecurityProfile::S3Compatible {
            object_lock: None, ..
        } => None,
    };
    match retain_days {
        Some(days) if days >= MIN_REJECT_LOG_RETAIN_DAYS => Ok(()),
        Some(days) => Err(AuditorError::InvalidArgument {
            detail: format!(
                "arsip WriterRejectLog wajib retensi Object Lock minimal {MIN_REJECT_LOG_RETAIN_DAYS} hari (5 tahun), didapat {days}"
            ),
        }),
        None => Err(AuditorError::InvalidArgument {
            detail: format!(
                "arsip WriterRejectLog wajib mengaktifkan Object Lock dengan retensi >= {MIN_REJECT_LOG_RETAIN_DAYS} hari"
            ),
        }),
    }
}

/// Strictly parses one `WriterRejectLog` line:
/// `REJECT tenant_id=<32 lowercase hex> event_id=<32 lowercase hex> code=<RejectCode>`.
/// Rejects any extra fields, uppercase hex, trailing payload, or PII.
pub fn parse_reject_log_line(line: &str) -> Result<ParsedRejectLogLine, AuditorError> {
    let mut parts = line.split(' ');
    let tag = parts.next();
    let tenant_part = parts.next();
    let event_part = parts.next();
    let code_part = parts.next();
    if parts.next().is_some() {
        return Err(AuditorError::WormContinuityViolation {
            detail: "baris WriterRejectLog memuat field berlebih yang ditolak (anti-PII)"
                .to_owned(),
        });
    }
    if tag != Some("REJECT") {
        return Err(AuditorError::WormContinuityViolation {
            detail: "baris WriterRejectLog harus diawali token REJECT".to_owned(),
        });
    }
    let tenant_hex = tenant_part
        .and_then(|s| s.strip_prefix("tenant_id="))
        .ok_or_else(|| AuditorError::WormContinuityViolation {
            detail: "baris WriterRejectLog kehilangan tenant_id=".to_owned(),
        })?;
    let event_hex = event_part
        .and_then(|s| s.strip_prefix("event_id="))
        .ok_or_else(|| AuditorError::WormContinuityViolation {
            detail: "baris WriterRejectLog kehilangan event_id=".to_owned(),
        })?;
    let code_name = code_part
        .and_then(|s| s.strip_prefix("code="))
        .ok_or_else(|| AuditorError::WormContinuityViolation {
            detail: "baris WriterRejectLog kehilangan code=".to_owned(),
        })?;

    let tenant_id = decode_lower_hex16(tenant_hex, "tenant_id")?;
    let event_id = decode_lower_hex16(event_hex, "event_id")?;
    let code =
        RejectCode::from_name(code_name).ok_or_else(|| AuditorError::WormContinuityViolation {
            detail: format!("kode REJECT tidak dikenal pada arsip log: '{code_name}'"),
        })?;
    Ok(ParsedRejectLogLine {
        tenant_id,
        event_id,
        code,
    })
}

/// Validates all lines of a `WriterRejectLog` file/object, guaranteeing zero PII/extra tokens
/// and optional single-tenant scoping.
pub fn validate_reject_log_lines(
    content: &[u8],
    expected_tenant_id: Option<&[u8; UUID_LEN]>,
) -> Result<Vec<ParsedRejectLogLine>, AuditorError> {
    if content.is_empty() || content.len() > MAX_REJECT_LOG_BYTES {
        return Err(AuditorError::WormContinuityViolation {
            detail: format!(
                "ukuran berkas WriterRejectLog harus 1..={MAX_REJECT_LOG_BYTES} byte, didapat {}",
                content.len()
            ),
        });
    }
    let text = std::str::from_utf8(content).map_err(|_| AuditorError::WormContinuityViolation {
        detail: "berkas WriterRejectLog bukan UTF-8 valid".to_owned(),
    })?;
    let trimmed_trailing_nl = text.strip_suffix('\n').unwrap_or(text);
    if trimmed_trailing_nl.is_empty() {
        return Err(AuditorError::WormContinuityViolation {
            detail: "berkas WriterRejectLog tidak berisi baris catatan apa pun".to_owned(),
        });
    }
    let mut parsed = Vec::new();
    for raw_line in trimmed_trailing_nl.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            return Err(AuditorError::WormContinuityViolation {
                detail: "baris kosong di tengah WriterRejectLog ditolak".to_owned(),
            });
        }
        let item = parse_reject_log_line(line)?;
        if let Some(expected) = expected_tenant_id {
            if &item.tenant_id != expected {
                return Err(AuditorError::WormContinuityViolation {
                    detail: "tenant_id pada baris WriterRejectLog tidak cocok dengan tenant target"
                        .to_owned(),
                });
            }
        }
        parsed.push(item);
    }
    Ok(parsed)
}

/// Formats a deterministic, non-overwriting WORM S3 object key for reject-log archives.
pub fn format_reject_log_object_key(
    prefix: &str,
    tenant_id: &[u8; UUID_LEN],
    archive_date: &str,
    timestamp_us: u64,
    payload_sha256_hex: &str,
) -> Result<String, AuditorError> {
    validate_archive_date(archive_date)?;
    if payload_sha256_hex.len() < 12 || !payload_sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AuditorError::InvalidArgument {
            detail: "digest SHA-256 reject log tidak valid".to_owned(),
        });
    }
    let tenant_prefix = tenant_worm_key_prefix(prefix, tenant_id);
    let short_hash = payload_sha256_hex.get(..12).unwrap_or(payload_sha256_hex);
    Ok(format!(
        "{tenant_prefix}{archive_date}/{timestamp_us:020}-{short_hash}.log"
    ))
}

/// Validates lines, enforces >= 5-year Object Lock retention, and archives `WriterRejectLog` to S3.
pub fn archive_reject_log<S: RejectLogObjectStore>(
    store: &S,
    key_prefix: &str,
    tenant_id: &[u8; UUID_LEN],
    archive_date: &str,
    log_bytes: &[u8],
    now_us: u64,
) -> Result<RejectLogArchiveReceipt, AuditorError> {
    enforce_five_year_worm_profile(store.security_profile())?;
    let valid_date = validate_archive_date(archive_date)?;
    let parsed_lines = validate_reject_log_lines(log_bytes, Some(tenant_id))?;
    let digest = sha256(log_bytes);
    let digest_hex = hex_lower(&digest);
    let key =
        format_reject_log_object_key(key_prefix, tenant_id, &valid_date, now_us, &digest_hex)?;
    let receipt = store.put_raw_object(&key, "text/plain; charset=utf-8", log_bytes)?;
    Ok(RejectLogArchiveReceipt {
        key: receipt.key,
        tenant_id: *tenant_id,
        archive_date: valid_date,
        line_count: parsed_lines.len(),
        payload_sha256_hex: receipt.payload_sha256_hex,
        etag: receipt.etag,
        version_id: receipt.version_id,
    })
}

/// Lists and verifies every archived `WriterRejectLog` object for `tenant_id` in WORM S3.
pub fn verify_reject_logs<S: RejectLogObjectStore>(
    store: &S,
    key_prefix: &str,
    tenant_id: &[u8; UUID_LEN],
) -> Result<RejectLogVerifySummary, AuditorError> {
    let prefix = tenant_worm_key_prefix(key_prefix, tenant_id);
    let mut keys = store.list_object_keys(&prefix)?;
    keys.sort();
    if keys.is_empty() {
        return Ok(RejectLogVerifySummary {
            checked_objects: 0,
            verified_lines: 0,
            manifest_sha256_hex: None,
        });
    }
    let mut verified_lines = 0usize;
    let mut hasher = Sha256::new();
    for key in &keys {
        if !key.ends_with(".log") {
            return Err(AuditorError::WormContinuityViolation {
                detail: format!("kunci arsip reject log tidak berakhiran .log: '{key}'"),
            });
        }
        let payload = store.get_object(key)?;
        let lines = validate_reject_log_lines(&payload, Some(tenant_id))?;
        verified_lines = verified_lines.saturating_add(lines.len());
        let obj_sha = sha256(&payload);
        hasher.update(key.as_bytes());
        hasher.update(b":");
        hasher.update(&obj_sha);
        hasher.update(b"\n");
    }
    let manifest_digest = hasher.finish();
    Ok(RejectLogVerifySummary {
        checked_objects: keys.len(),
        verified_lines,
        manifest_sha256_hex: Some(hex_lower(&manifest_digest)),
    })
}

fn decode_lower_hex16(raw: &str, field: &str) -> Result<[u8; UUID_LEN], AuditorError> {
    if raw.len() != UUID_LEN * 2 {
        return Err(AuditorError::WormContinuityViolation {
            detail: format!("panjang {field} pada WriterRejectLog harus 32 hex"),
        });
    }
    let mut out = [0u8; UUID_LEN];
    let bytes = raw.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_lower_nibble(*bytes.get(i * 2).unwrap_or(&0), field)?;
        let lo = decode_lower_nibble(*bytes.get(i * 2 + 1).unwrap_or(&0), field)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_nibble(b: u8, field: &str) -> Result<u8, AuditorError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(AuditorError::WormContinuityViolation {
            detail: format!("karakter non-hex-kecil pada {field} WriterRejectLog"),
        }),
    }
}
