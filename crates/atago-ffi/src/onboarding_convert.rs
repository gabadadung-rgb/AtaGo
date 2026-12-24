//! Pure validation and conversions for `ADR-0182` Android onboarding DTOs (Zero-HPP).

use std::path::PathBuf;

use atago_client_engine::onboarding::{
    ClaimCommitOutcome, ClaimPreparePreview, ClaimStatusKind, ClaimStatusOutcome,
    DirectGenesisOutcome, EnrollmentClaimOutcome, JoinPreparePreview, OnboardingQrKind,
    ParsedOnboardingQr,
};
use atago_client_engine::spki_tls::{build_strict_tls13_connector, validate_ca_pem_bundle};
use atago_client_engine::SpkiPinSet;

use crate::ios::validate_device_id_hex;
use crate::onboarding_types::{
    FfiAndroidVaultConfig, FfiClaimCommitView, FfiClaimPreviewView, FfiJoinPollStatus,
    FfiJoinPollView, FfiJoinPreviewView, FfiJoinSubmittedView, FfiOnboardingQrKind,
    FfiParsedOnboardingQr,
};
use crate::types::FfiProtectionLevel;
use crate::FfiClientError;

/// Strict validation of [`FfiAndroidVaultConfig`]:
/// - Enforces hardware-backed keystore (`FfiProtectionLevel::Hardware`).
/// - Rejects path traversal (`..`) and empty `vault_dir`.
/// - Enforces `https://` and `>= 2` unique non-zero 32-byte SPKI SHA-256 pins.
pub fn validate_android_vault_config(
    config: &FfiAndroidVaultConfig,
) -> Result<(PathBuf, SpkiPinSet), FfiClientError> {
    if config.protection_level != FfiProtectionLevel::Hardware {
        return Err(FfiClientError::HardwareSecurityRequired {
            message: "Perangkat tidak memiliki keystore perangkat keras StrongBox/TEE.".to_owned(),
        });
    }
    let vault_dir = validate_vault_dir(&config.vault_dir)?;
    validate_device_id_hex(&config.tenant_id_hex)?;
    validate_device_id_hex(&config.device_id_hex)?;
    validate_https_url(&config.server_base_url)?;
    let mut pins = Vec::with_capacity(config.spki_pins_sha256.len());
    for raw in &config.spki_pins_sha256 {
        let pin: [u8; 32] =
            raw.as_slice()
                .try_into()
                .map_err(|_| FfiClientError::InvalidInput {
                    message: "Pin SPKI SHA-256 wajib berukuran tepat 32 byte.".to_owned(),
                })?;
        pins.push(pin);
    }
    let pin_set = SpkiPinSet::new(pins).map_err(|_| FfiClientError::InvalidInput {
        message: "Konfigurasi pin SPKI tidak valid atau duplikat.".to_owned(),
    })?;
    Ok((vault_dir, pin_set))
}

/// Validates pre-tenant onboarding transport & directory config (`UNENROLLED`, no tenant/device ID).
pub fn validate_pre_tenant_config(
    vault_dir: &str,
    server_base_url: &str,
    spki_pins_sha256: &[Vec<u8>],
) -> Result<(PathBuf, SpkiPinSet), FfiClientError> {
    let dir = validate_vault_dir(vault_dir)?;
    validate_https_url(server_base_url)?;
    let mut pins = Vec::with_capacity(spki_pins_sha256.len());
    for raw in spki_pins_sha256 {
        let pin: [u8; 32] =
            raw.as_slice()
                .try_into()
                .map_err(|_| FfiClientError::InvalidInput {
                    message: "Pin SPKI SHA-256 wajib berukuran tepat 32 byte.".to_owned(),
                })?;
        pins.push(pin);
    }
    let pin_set = SpkiPinSet::new(pins).map_err(|_| FfiClientError::InvalidInput {
        message: "Konfigurasi pin SPKI tidak valid atau duplikat.".to_owned(),
    })?;
    Ok((dir, pin_set))
}

/// Validates optional CA trust bundle bytes fail-closed:
/// separates X.509 PEM parsing errors from TLS 1.3 connector setup errors so
/// error messages never misattribute TLS library issues to the CA PEM bundle.
pub fn validate_optional_ca_pem_bytes(
    ca_pem_bytes: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, FfiClientError> {
    let Some(bytes) = ca_pem_bytes else {
        return Ok(None);
    };
    if bytes.is_empty() {
        return Err(FfiClientError::InvalidInput {
            message: "Bundle CA PEM tidak boleh kosong.".to_owned(),
        });
    }
    validate_ca_pem_bundle(bytes).map_err(|_| FfiClientError::InvalidInput {
        message: "Bundle CA PEM X.509 tidak valid.".to_owned(),
    })?;
    build_strict_tls13_connector(None, Some(bytes)).map_err(|_| FfiClientError::EngineFailure {
        message: "Gagal menyiapkan konfigurasi TLS 1.3 perangkat.".to_owned(),
    })?;
    Ok(Some(bytes.to_vec()))
}

pub fn decode_hex_32(raw: &str) -> Result<[u8; 32], FfiClientError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(FfiClientError::InvalidInput {
            message: "Kunci publik heksadesimal wajib 64 karakter.".to_owned(),
        });
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for (idx, dst) in out.iter_mut().enumerate() {
        let start = idx.saturating_mul(2);
        let end = start.saturating_add(2);
        let slice = bytes
            .get(start..end)
            .ok_or_else(|| FfiClientError::InvalidInput {
                message: "Format kunci publik heksadesimal tidak valid.".to_owned(),
            })?;
        let text = core::str::from_utf8(slice).map_err(|_| FfiClientError::InvalidInput {
            message: "Format kunci publik heksadesimal tidak valid.".to_owned(),
        })?;
        *dst = u8::from_str_radix(text, 16).map_err(|_| FfiClientError::InvalidInput {
            message: "Format kunci publik heksadesimal tidak valid.".to_owned(),
        })?;
    }
    Ok(out)
}

fn validate_https_url(raw: &str) -> Result<(), FfiClientError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("https://") {
        return Err(FfiClientError::InvalidInput {
            message: "Alamat server wajib menggunakan HTTPS (TLS 1.3).".to_owned(),
        });
    }
    if trimmed.len() <= "https://".len() || trimmed.contains([' ', '?', '#']) {
        return Err(FfiClientError::InvalidInput {
            message: "Alamat server HTTPS tidak valid.".to_owned(),
        });
    }
    Ok(())
}

fn validate_vault_dir(raw: &str) -> Result<PathBuf, FfiClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0) {
        return Err(FfiClientError::InvalidInput {
            message: "Direktori penyimpanan vault tidak valid.".to_owned(),
        });
    }
    let path = PathBuf::from(trimmed);
    for component in path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(FfiClientError::InvalidInput {
                message: "Direktori penyimpanan vault tidak boleh mengandung path traversal."
                    .to_owned(),
            });
        }
    }
    Ok(path)
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

pub fn decode_hex_16(raw: &str) -> Result<[u8; 16], FfiClientError> {
    validate_device_id_hex(raw)?;
    let mut out = [0u8; 16];
    let bytes = raw.as_bytes();
    for (idx, dst) in out.iter_mut().enumerate() {
        let start = idx.saturating_mul(2);
        let end = start.saturating_add(2);
        let slice = bytes
            .get(start..end)
            .ok_or_else(|| FfiClientError::InvalidInput {
                message: "Format identifier heksadesimal tidak valid.".to_owned(),
            })?;
        let text = core::str::from_utf8(slice).map_err(|_| FfiClientError::InvalidInput {
            message: "Format identifier heksadesimal tidak valid.".to_owned(),
        })?;
        *dst = u8::from_str_radix(text, 16).map_err(|_| FfiClientError::InvalidInput {
            message: "Format identifier heksadesimal tidak valid.".to_owned(),
        })?;
    }
    Ok(out)
}

pub const fn from_onboarding_qr_kind(kind: OnboardingQrKind) -> FfiOnboardingQrKind {
    match kind {
        OnboardingQrKind::Claim => FfiOnboardingQrKind::Claim,
        OnboardingQrKind::Join => FfiOnboardingQrKind::Join,
    }
}

pub fn from_parsed_qr(parsed: &ParsedOnboardingQr) -> FfiParsedOnboardingQr {
    FfiParsedOnboardingQr {
        kind: from_onboarding_qr_kind(parsed.kind),
        code_12: parsed.code_12.as_str().to_owned(),
    }
}

pub fn from_claim_preview(preview: &ClaimPreparePreview) -> FfiClaimPreviewView {
    FfiClaimPreviewView {
        claim_id_hex: encode_hex_lower(&preview.claim_id),
        tenant_id_hex: encode_hex_lower(&preview.tenant_id),
        store_name: preview.store_name.clone(),
        industry_preset_id: preview.industry_preset_id.clone(),
        expires_at_us: preview.expires_at_us,
    }
}

pub fn from_claim_commit(
    outcome: &ClaimCommitOutcome,
    device_id: &[u8; 16],
    recovery_code_56: Option<String>,
) -> FfiClaimCommitView {
    FfiClaimCommitView {
        tenant_id_hex: encode_hex_lower(&outcome.tenant_id),
        device_id_hex: encode_hex_lower(device_id),
        store_name: outcome.store_name.clone(),
        industry_preset_id: outcome.industry_preset_id.clone(),
        recovery_code_56,
    }
}

pub fn from_direct_genesis_commit(
    outcome: &DirectGenesisOutcome,
    device_id: &[u8; 16],
    store_name: String,
    industry_preset_id: String,
    recovery_code_56: Option<String>,
) -> FfiClaimCommitView {
    FfiClaimCommitView {
        tenant_id_hex: encode_hex_lower(&outcome.tenant_id),
        device_id_hex: encode_hex_lower(device_id),
        store_name,
        industry_preset_id,
        recovery_code_56,
    }
}

pub fn from_join_preview(preview: &JoinPreparePreview) -> FfiJoinPreviewView {
    FfiJoinPreviewView {
        tenant_id_hex: encode_hex_lower(&preview.tenant_id),
        expires_at_us: preview.expires_at_us,
    }
}

pub fn from_enrollment_submitted(outcome: &EnrollmentClaimOutcome) -> FfiJoinSubmittedView {
    FfiJoinSubmittedView {
        request_id_hex: encode_hex_lower(&outcome.request_id),
        tenant_id_hex: encode_hex_lower(&outcome.tenant_id),
        status: outcome.status.clone(),
        expires_at_us: outcome.expires_at_us,
    }
}

pub const fn from_claim_status_kind(kind: ClaimStatusKind) -> FfiJoinPollStatus {
    match kind {
        ClaimStatusKind::PendingOwnerApproval => FfiJoinPollStatus::PendingOwnerApproval,
        ClaimStatusKind::Approved => FfiJoinPollStatus::Approved,
        ClaimStatusKind::Rejected => FfiJoinPollStatus::Rejected,
        ClaimStatusKind::Expired => FfiJoinPollStatus::Expired,
    }
}

pub fn from_claim_status(outcome: &ClaimStatusOutcome) -> FfiJoinPollView {
    FfiJoinPollView {
        request_id_hex: encode_hex_lower(&outcome.request_id),
        status: from_claim_status_kind(outcome.status),
        issued_cert_id_hex: outcome
            .issued_cert_id
            .as_ref()
            .map(|id| encode_hex_lower(id)),
        reject_code: outcome.reject_code.clone(),
    }
}
