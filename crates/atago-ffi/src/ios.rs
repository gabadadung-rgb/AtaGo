//! iOS platform validation, Secure Enclave fail-closed gate, and UniFFI callback bridge
//! (`SAD §2.1, §6.1, §6.2; ADR-0122`).

use std::collections::BTreeSet;

use atago_client_engine::{MAX_SPKI_PIN_COUNT, MIN_SPKI_PIN_COUNT};

use crate::formatting;
use crate::types::{
    FfiAppViewState, FfiCartViewState, FfiDevicePasscodeStatus, FfiEnabledCapabilities,
    FfiIosEngineConfig, FfiIosSecurityReport, FfiOutboxSummaryView, FfiProtectionLevel,
    FfiVaultStatus,
};
use crate::FfiClientError;

pub const IOS_PROTECTION_LABEL: &str = "Secure Enclave";
pub const MIN_PIN_BYTES: usize = 6;
pub const MAX_PIN_BYTES: usize = 64;
pub const MAX_FAILED_PIN_ATTEMPTS: u8 = 5;
const DEVICE_ID_HEX_LEN: usize = 32;
const HTTPS_URL_PREFIX: &str = "https://";
const MIN_SPKI_PIN_CHARS: usize = 32;

/// Native iOS Swift bridge for `Secure Enclave` secret wrapping and `LocalAuthentication`.
#[uniffi::export(with_foreign)]
pub trait FfiIosKeystoreBridge: Send + Sync {
    fn security_report(&self) -> FfiIosSecurityReport;

    fn seal_or_unseal_device_secret(
        &self,
        label: String,
        wrapped_blob: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, FfiClientError>;

    fn evaluate_local_auth(&self, reason: String) -> Result<bool, FfiClientError>;
}

/// Validates that iOS satisfies hardware Secure Enclave and mandatory device passcode (`SAD §6.1`).
pub fn validate_ios_security(report: &FfiIosSecurityReport) -> Result<(), FfiClientError> {
    if report.protection_level != FfiProtectionLevel::Hardware || !report.secure_enclave_supported {
        return Err(FfiClientError::HardwareSecurityRequired {
            message: "Perangkat tidak mendukung Secure Enclave perangkat keras.".to_string(),
        });
    }
    if report.passcode_status != FfiDevicePasscodeStatus::Enabled {
        return Err(FfiClientError::HardwareSecurityRequired {
            message: "Kode sandi layar perangkat wajib diaktifkan sebelum membuka vault."
                .to_string(),
        });
    }
    Ok(())
}

/// Validates TLS 1.3 HTTPS origin and SPKI pin set bounds (`SAD §2.1`).
pub fn validate_ios_transport(
    server_base_url: &str,
    spki_pins_sha256: &[String],
) -> Result<(), FfiClientError> {
    if !server_base_url.starts_with(HTTPS_URL_PREFIX)
        || server_base_url.len() <= HTTPS_URL_PREFIX.len()
    {
        return Err(FfiClientError::InvalidInput {
            message: "Alamat server produksi wajib menggunakan HTTPS TLS 1.3.".to_string(),
        });
    }
    if !(MIN_SPKI_PIN_COUNT..=MAX_SPKI_PIN_COUNT).contains(&spki_pins_sha256.len()) {
        return Err(FfiClientError::InvalidInput {
            message: "Konfigurasi SPKI pin server harus berisi minimal dua pin aktif.".to_string(),
        });
    }
    validate_spki_pin_entries(spki_pins_sha256)
}

fn validate_spki_pin_entries(spki_pins_sha256: &[String]) -> Result<(), FfiClientError> {
    let mut seen = BTreeSet::new();
    for pin in spki_pins_sha256 {
        if pin.len() < MIN_SPKI_PIN_CHARS || pin.trim() != pin || !seen.insert(pin.as_str()) {
            return Err(FfiClientError::InvalidInput {
                message: "Format pin SPKI tidak valid atau duplikat.".to_string(),
            });
        }
    }
    Ok(())
}

/// Validates canonical 16-byte device UUID/ULID hex encoding (`32` ASCII hex characters).
pub fn validate_device_id_hex(device_id_hex: &str) -> Result<(), FfiClientError> {
    if device_id_hex.len() != DEVICE_ID_HEX_LEN
        || !device_id_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(FfiClientError::InvalidInput {
            message: "Identitas perangkat harus berupa 32 karakter heksadesimal.".to_string(),
        });
    }
    Ok(())
}

/// Validates an incoming PIN byte slice length (`MIN_PIN_BYTES..=MAX_PIN_BYTES`).
pub fn validate_pin_bytes(pin: &[u8]) -> Result<(), FfiClientError> {
    if !(MIN_PIN_BYTES..=MAX_PIN_BYTES).contains(&pin.len()) {
        return Err(FfiClientError::InvalidInput {
            message: "PIN harus terdiri dari 6 sampai 64 karakter.".to_string(),
        });
    }
    Ok(())
}

/// Builds the initial locked/unprovisioned `FfiAppViewState` for iOS.
pub fn build_initial_ios_state(config: FfiIosEngineConfig) -> FfiAppViewState {
    FfiAppViewState {
        session_epoch: 1,
        capabilities: FfiEnabledCapabilities {
            uom_packaging: false,
            fractional_scale_qty: false,
            wholesale_price_tiers: false,
            split_and_credit_payments: false,
            returnable_containers: false,
        },
        vault_status: FfiVaultStatus::NotProvisioned,
        lock_reason: None,
        protection_level: Some(config.security_report.protection_level),
        protection_label: Some(IOS_PROTECTION_LABEL.to_string()),
        active_actor_id_hex: None,
        store_name: config.store_name,
        device_id_hex: config.device_id_hex,
        catalog: Vec::new(),
        cart: FfiCartViewState {
            lines: Vec::new(),
            total_minor: 0,
            total_formatted: formatting::format_idr_minor(0),
            total_lines: 0,
        },
        parked_carts: Vec::new(),
        active_tender_saga: None,
        claimable_tender_sagas: Vec::new(),
        active_ppob_intent: None,
        last_receipt: None,
        outbox: FfiOutboxSummaryView {
            pending_count: 0,
            sent_count: 0,
            acked_count: 0,
            rejected_count: 0,
            superseded_count: 0,
            needs_recovery_count: 0,
            chain_blocked: false,
        },
        operational_alerts: Vec::new(),
        last_sync_error: None,
    }
}
