//! Strict QR URI parser and manual code normalizer for `ADR-0182` (`atago://claim`, `atago://join`).
//!
//! Accepts strictly `atago://claim?v=1&c=<CODE_12>` and `atago://join?v=1&c=<CODE_12>`.
//! Never guesses or remaps ambiguous characters outside `UNAMBIGUOUS_CODE_ALPHABET`.

use std::fmt;

use zeroize::Zeroizing;

use super::{CODE_TOTAL_LEN, UNAMBIGUOUS_CODE_ALPHABET};
use crate::error::ClientEngineError;

const QR_SCHEME_PREFIX: &str = "atago://";
const QR_HOST_CLAIM: &str = "claim";
const QR_HOST_JOIN: &str = "join";
const QR_PARAM_VERSION: &str = "v";
const QR_PARAM_CODE: &str = "c";
const QR_EXPECTED_VERSION: &str = "1";
const MAX_QR_URI_BYTES: usize = 128;
const MAX_MANUAL_CODE_BYTES: usize = 64;

/// Discriminator for zero-hex onboarding QR URIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnboardingQrKind {
    Claim,
    Join,
}

/// Parsed onboarding QR payload with redacted `Debug` to prevent code leakage.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedOnboardingQr {
    pub kind: OnboardingQrKind,
    pub code_12: Zeroizing<String>,
}

impl fmt::Debug for ParsedOnboardingQr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedOnboardingQr")
            .field("kind", &self.kind)
            .field("code_12", &"<redacted>")
            .finish()
    }
}

/// Parses and validates an `atago://claim?v=1&c=<CODE_12>` or `atago://join?v=1&c=<CODE_12>` URI.
pub fn parse_onboarding_qr_uri(raw: &str) -> Result<ParsedOnboardingQr, ClientEngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_QR_URI_BYTES {
        return Err(ClientEngineError::InvalidConfig(
            "Format kode QR tidak sesuai.".to_owned(),
        ));
    }
    let after_scheme = strip_scheme(trimmed)?;
    let (host, query) = after_scheme.split_once('?').ok_or_else(|| {
        ClientEngineError::InvalidConfig("Parameter QR tidak lengkap.".to_owned())
    })?;
    if host.contains('/') || query.contains('#') {
        return Err(ClientEngineError::InvalidConfig(
            "Format tautan QR tidak sesuai.".to_owned(),
        ));
    }
    let kind = parse_host(host)?;
    let code_12 = parse_query(query)?;
    Ok(ParsedOnboardingQr { kind, code_12 })
}

/// Normalizes a manually entered `XXXX-XXXX-XXXX` code by stripping spaces/hyphens,
/// uppercasing ASCII letters, and validating strictly against `UNAMBIGUOUS_CODE_ALPHABET`.
pub fn normalize_manual_onboarding_code(raw: &str) -> Result<Zeroizing<String>, ClientEngineError> {
    if raw.len() > MAX_MANUAL_CODE_BYTES {
        return Err(invalid_code_err());
    }
    let mut normalized = Zeroizing::new(String::with_capacity(CODE_TOTAL_LEN));
    for ch in raw.chars() {
        if ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
            continue;
        }
        if !ch.is_ascii() {
            return Err(invalid_code_err());
        }
        let upper = ch.to_ascii_uppercase() as u8;
        if !UNAMBIGUOUS_CODE_ALPHABET.contains(&upper) {
            return Err(invalid_code_err());
        }
        if normalized.len() >= CODE_TOTAL_LEN {
            return Err(invalid_code_err());
        }
        normalized.push(char::from(upper));
    }
    if normalized.len() != CODE_TOTAL_LEN {
        return Err(invalid_code_err());
    }
    Ok(normalized)
}

fn strip_scheme(trimmed: &str) -> Result<&str, ClientEngineError> {
    let prefix = trimmed
        .get(..QR_SCHEME_PREFIX.len())
        .ok_or_else(|| ClientEngineError::InvalidConfig("Skema QR tidak dikenali.".to_owned()))?;
    if !prefix.eq_ignore_ascii_case(QR_SCHEME_PREFIX) {
        return Err(ClientEngineError::InvalidConfig(
            "Skema QR tidak dikenali.".to_owned(),
        ));
    }
    trimmed
        .get(QR_SCHEME_PREFIX.len()..)
        .ok_or_else(|| ClientEngineError::InvalidConfig("Skema QR tidak dikenali.".to_owned()))
}

fn parse_host(host: &str) -> Result<OnboardingQrKind, ClientEngineError> {
    match host {
        QR_HOST_CLAIM => Ok(OnboardingQrKind::Claim),
        QR_HOST_JOIN => Ok(OnboardingQrKind::Join),
        _ => Err(ClientEngineError::InvalidConfig(
            "Jenis kode QR tidak didukung.".to_owned(),
        )),
    }
}

fn parse_query(query: &str) -> Result<Zeroizing<String>, ClientEngineError> {
    let mut version: Option<&str> = None;
    let mut code: Option<Zeroizing<String>> = None;
    for pair in query.split('&') {
        let (key, val) = pair.split_once('=').ok_or_else(|| {
            ClientEngineError::InvalidConfig("Parameter QR tidak valid.".to_owned())
        })?;
        match key {
            QR_PARAM_VERSION => {
                if version.is_some() {
                    return Err(ClientEngineError::InvalidConfig(
                        "Parameter versi QR duplikat.".to_owned(),
                    ));
                }
                version = Some(val);
            }
            QR_PARAM_CODE => {
                if code.is_some() {
                    return Err(ClientEngineError::InvalidConfig(
                        "Parameter kode QR duplikat.".to_owned(),
                    ));
                }
                code = Some(validate_strict_qr_code(val)?);
            }
            _ => {
                return Err(ClientEngineError::InvalidConfig(
                    "Parameter QR tidak dikenal.".to_owned(),
                ));
            }
        }
    }
    if version != Some(QR_EXPECTED_VERSION) {
        return Err(ClientEngineError::InvalidConfig(
            "Versi kode QR tidak didukung.".to_owned(),
        ));
    }
    code.ok_or_else(invalid_code_err)
}

fn validate_strict_qr_code(raw: &str) -> Result<Zeroizing<String>, ClientEngineError> {
    if raw.len() != CODE_TOTAL_LEN {
        return Err(invalid_code_err());
    }
    if !raw.bytes().all(|b| UNAMBIGUOUS_CODE_ALPHABET.contains(&b)) {
        return Err(invalid_code_err());
    }
    Ok(Zeroizing::new(raw.to_owned()))
}

fn invalid_code_err() -> ClientEngineError {
    ClientEngineError::InvalidConfig(
        "Kode belum sesuai format 12 karakter yang valid. Periksa kembali kode Anda.".to_owned(),
    )
}
