//! Pre-tenant `UNENROLLED` onboarding handle (`FfiOnboardingHandle`, `AN-1b`).
//!
//! Uses real `OnboardingHttpClient` (TLS 1.3 + SPKI pinning), crash-safe staging,
//! and AEAD-sealed `pending_join.bin` without requiring `tenant_id` or `device_id` up front.

use std::path::PathBuf;
use std::sync::Arc;

use atago_client_engine::onboarding::{
    build_claim_commit_crypto, build_enrollment_claim_crypto, finalize_approved_join_local_vault,
    finalize_claim_local_vault, is_enrolled_on_disk, load_pending_join_sealed,
    normalize_manual_onboarding_code, parse_onboarding_qr_uri, save_pending_join_sealed,
    sign_claim_status_pop, ClaimCommitInput, ClaimFinalizeInput, ClaimStatusKind,
    EnrollmentClaimInput, JoinFinalizeInput, OnboardingEnrollmentState, OnboardingHttpClient,
    PendingJoinEnvelope,
};
use atago_client_engine::{ClientEngineError, SpkiPinSet, SystemTimeSource, TimeSource};
use atago_core::argon2id::KdfParams;
use atago_core::constants::VAULT_DEK_LEN;
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::vault_policy::{ProtectionLevel, VaultTierPolicy};
use zeroize::{Zeroize, Zeroizing};

use crate::device_secret::{BridgeDeviceSecretPort, FfiDeviceSecretBridge};
use crate::ios::validate_pin_bytes;
use crate::onboarding_convert::{
    from_claim_commit, from_claim_preview, from_claim_status, from_enrollment_submitted,
    from_join_preview, from_parsed_qr, validate_pre_tenant_config,
};
use crate::onboarding_types::{
    FfiClaimCommitView, FfiClaimPreviewView, FfiJoinPollView, FfiJoinPreviewView,
    FfiJoinSubmittedView, FfiParsedOnboardingQr,
};
use crate::types::wrap_zeroizing_pin;
use crate::FfiClientError;

const ENROLLMENT_LABEL_UNENROLLED: &str = "UNENROLLED";
const ENROLLMENT_LABEL_PENDING_JOIN: &str = "PENDING_JOIN";
const ENROLLMENT_LABEL_ENROLLED: &str = "ENROLLED";
const ENROLLMENT_LABEL_CORRUPT: &str = "CORRUPT";

/// Entropy adapter backed by OS CSPRNG (`/dev/urandom`).
pub(crate) struct StdEntropyPort;

impl EntropyPort for StdEntropyPort {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), atago_core::error::DomainError> {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|_| atago_core::error::DomainError::EntropyUnavailable)?;
        f.read_exact(buf)
            .map_err(|_| atago_core::error::DomainError::EntropyUnavailable)
    }
}

/// Pre-tenant onboarding handle for `UNENROLLED` devices (TLS 1.3 + SPKI pinned).
#[derive(uniffi::Object)]
pub struct FfiOnboardingHandle {
    vault_dir: PathBuf,
    server_base_url: String,
    spki_pins: SpkiPinSet,
    secret_bridge: Arc<dyn FfiDeviceSecretBridge>,
}

impl FfiOnboardingHandle {
    fn http_client(&self) -> Result<OnboardingHttpClient, FfiClientError> {
        OnboardingHttpClient::new(&self.server_base_url, self.spki_pins.clone(), None)
            .map_err(map_onboarding_error)
    }
}

#[uniffi::export]
impl FfiOnboardingHandle {
    /// Constructs a pre-tenant onboarding handle requiring only directory + HTTPS/SPKI pins.
    #[uniffi::constructor]
    pub fn new(
        vault_dir: String,
        server_base_url: String,
        spki_pins_sha256: Vec<Vec<u8>>,
        secret_bridge: Arc<dyn FfiDeviceSecretBridge>,
    ) -> Result<Arc<Self>, FfiClientError> {
        let (dir, spki_pins) =
            validate_pre_tenant_config(&vault_dir, &server_base_url, &spki_pins_sha256)?;
        std::fs::create_dir_all(&dir).map_err(|_| FfiClientError::InvalidInput {
            message: "Direktori vault onboarding tidak dapat dibuat.".to_owned(),
        })?;
        Ok(Arc::new(Self {
            vault_dir: dir,
            server_base_url,
            spki_pins,
            secret_bridge,
        }))
    }

    /// Parses and validates `atago://claim?v=1&c=...` or `atago://join?v=1&c=...`.
    pub fn parse_onboarding_qr(
        &self,
        raw_uri: String,
    ) -> Result<FfiParsedOnboardingQr, FfiClientError> {
        let parsed = parse_onboarding_qr_uri(&raw_uri).map_err(map_onboarding_error)?;
        Ok(from_parsed_qr(&parsed))
    }

    /// Normalizes a manually entered `XXXX-XXXX-XXXX` code against the 30-symbol alphabet.
    pub fn normalize_manual_code(&self, raw_code: String) -> Result<String, FfiClientError> {
        let norm = normalize_manual_onboarding_code(&raw_code).map_err(map_onboarding_error)?;
        Ok(norm.as_str().to_owned())
    }

    /// Returns the disk enrollment state (`UNENROLLED`, `PENDING_JOIN`, `ENROLLED`, `CORRUPT`).
    pub fn enrollment_state_label(&self) -> String {
        match is_enrolled_on_disk(&self.vault_dir) {
            OnboardingEnrollmentState::Unenrolled => ENROLLMENT_LABEL_UNENROLLED,
            OnboardingEnrollmentState::PendingJoin => ENROLLMENT_LABEL_PENDING_JOIN,
            OnboardingEnrollmentState::Enrolled => ENROLLMENT_LABEL_ENROLLED,
            OnboardingEnrollmentState::CorruptOrIncomplete => ENROLLMENT_LABEL_CORRUPT,
        }
        .to_owned()
    }

    /// Calls `POST /v1/genesis/claim/prepare` and returns non-PII store metadata.
    pub fn prepare_claim_genesis(
        &self,
        mut claim_code: String,
    ) -> Result<FfiClaimPreviewView, FfiClientError> {
        let code = Zeroizing::new(core::mem::take(&mut claim_code));
        claim_code.zeroize();
        let norm = normalize_manual_onboarding_code(code.as_str()).map_err(map_onboarding_error)?;
        let client = self.http_client()?;
        let preview = client
            .post_claim_prepare_blocking(norm.as_str())
            .map_err(map_onboarding_error)?;
        Ok(from_claim_preview(&preview))
    }

    /// Calls `POST /v1/genesis/claim/commit` and finalizes the local V2 vault atomically.
    pub fn commit_claim_genesis(
        &self,
        mut claim_code: String,
        mut owner_pin_bytes: Vec<u8>,
        is_high_value_tier: bool,
    ) -> Result<FfiClaimCommitView, FfiClientError> {
        let code = Zeroizing::new(core::mem::take(&mut claim_code));
        claim_code.zeroize();
        let owner_pin = wrap_zeroizing_pin(core::mem::take(&mut owner_pin_bytes));
        owner_pin_bytes.zeroize();
        validate_pin_bytes(owner_pin.as_slice())?;
        let norm = normalize_manual_onboarding_code(code.as_str()).map_err(map_onboarding_error)?;
        let client = self.http_client()?;
        let preview = client
            .post_claim_prepare_blocking(norm.as_str())
            .map_err(map_onboarding_error)?;

        let now_us = SystemTimeSource::default().now_unix_micros();
        let mut entropy = StdEntropyPort;
        let crypto = build_claim_commit_crypto(preview.tenant_id, now_us, &mut entropy)
            .map_err(map_onboarding_error)?;
        let req = ClaimCommitInput {
            claim_code: Zeroizing::new(norm.as_str().to_owned()),
            owner_key_id: crypto.owner_key_id,
            owner_ed25519_pub: crypto.owner_ed25519_pub,
            owner_actor_id: crypto.owner_actor_id,
            device_id: crypto.device_id,
            device_ed25519_pub: crypto.device_ed25519_pub,
            device_mldsa65_pub: crypto.device_mldsa65_pub.to_vec(),
            cert_id: crypto.cert_id,
            cert_cbor: crypto.cert_cbor.clone(),
            owner_sig_ed25519: crypto.owner_sig_ed25519,
            sig_owner_pop: crypto.sig_owner_pop,
            sig_device_pop: crypto.sig_device_pop,
            sig_device_mldsa65_pop: crypto.sig_device_mldsa65_pop.to_vec(),
        };
        let server_outcome = client
            .post_claim_commit_blocking(&req)
            .map_err(map_onboarding_error)?;
        let tier = if is_high_value_tier {
            VaultTierPolicy::HighValue
        } else {
            VaultTierPolicy::Standard
        };
        let secret_port = BridgeDeviceSecretPort::new(self.secret_bridge.clone());
        let local = finalize_claim_local_vault(
            ClaimFinalizeInput {
                vault_dir: &self.vault_dir,
                tenant_id: server_outcome.tenant_id,
                owner_pin,
                tier,
                protection_level: ProtectionLevel::Hardware,
                kdf_params: KdfParams::hardware_tier(),
                crypto: &crypto,
            },
            &secret_port,
            &mut entropy,
        )
        .map_err(map_onboarding_error)?;
        Ok(from_claim_commit(
            &server_outcome,
            &crypto.device_id,
            local.recovery_code_56.map(|c| c.as_str().to_owned()),
        ))
    }

    /// Calls `POST /v1/enrollment/prepare` read-only without consuming the join code (0 PII).
    pub fn prepare_join_enrollment(
        &self,
        mut join_code: String,
    ) -> Result<FfiJoinPreviewView, FfiClientError> {
        let code = Zeroizing::new(core::mem::take(&mut join_code));
        join_code.zeroize();
        let norm = normalize_manual_onboarding_code(code.as_str()).map_err(map_onboarding_error)?;
        let client = self.http_client()?;
        let preview = client
            .post_enrollment_prepare_blocking(norm.as_str())
            .map_err(map_onboarding_error)?;
        Ok(from_join_preview(&preview))
    }

    /// 100% Zero-Hex cashier enrollment: calls `POST /v1/enrollment/prepare` followed by
    /// `POST /v1/enrollment/claim` and seals `owner_ed25519_pub` inside `pending_join.bin`.
    pub fn submit_join_enrollment(
        &self,
        mut join_code: String,
        display_name: String,
    ) -> Result<FfiJoinSubmittedView, FfiClientError> {
        let code = Zeroizing::new(core::mem::take(&mut join_code));
        join_code.zeroize();
        let norm = normalize_manual_onboarding_code(code.as_str()).map_err(map_onboarding_error)?;
        let client = self.http_client()?;
        let preview = client
            .post_enrollment_prepare_blocking(norm.as_str())
            .map_err(map_onboarding_error)?;
        let now_us = SystemTimeSource::default().now_unix_micros();
        let mut entropy = StdEntropyPort;
        let crypto = build_enrollment_claim_crypto(
            norm.as_str(),
            preview.tenant_id,
            &preview.owner_ed25519_pub,
            now_us,
            &mut entropy,
        )
        .map_err(map_onboarding_error)?;
        let outcome = client
            .post_enrollment_claim_blocking(&EnrollmentClaimInput {
                join_code: Zeroizing::new(norm.as_str().to_owned()),
                request_id: crypto.request_id,
                device_id: crypto.device_id,
                device_ed25519_pub: crypto.device_ed25519_pub,
                device_mldsa65_pub: crypto.device_mldsa65_pub.to_vec(),
                actor_id: crypto.actor_id,
                actor_ed25519_pub: crypto.actor_ed25519_pub,
                display_name: display_name.clone(),
                sig_device_pop: crypto.sig_device_pop,
                sig_device_mldsa65_pop: crypto.sig_device_mldsa65_pop.to_vec(),
                sig_actor_pop: crypto.sig_actor_pop,
            })
            .map_err(map_onboarding_error)?;
        let secret = BridgeDeviceSecretPort::new(self.secret_bridge.clone())
            .device_secret()
            .map_err(|_| FfiClientError::HardwareSecurityRequired {
                message: "Kunci perangkat keras tidak tersedia.".to_owned(),
            })?;
        save_pending_join_sealed(
            &self.vault_dir,
            &secret,
            &PendingJoinEnvelope {
                request_id: outcome.request_id,
                tenant_id: outcome.tenant_id,
                device_id: crypto.device_id,
                actor_id: crypto.actor_id,
                owner_ed25519_pub: preview.owner_ed25519_pub,
                display_name,
                expires_at_us: outcome.expires_at_us,
                device_ed25519_seed: crypto.device_ed25519_seed,
                device_mldsa65_seed: crypto.device_mldsa65_seed,
                actor_ed25519_seed: crypto.actor_ed25519_seed,
            },
        )
        .map_err(map_onboarding_error)?;
        Ok(from_enrollment_submitted(&outcome))
    }

    /// Loads sealed `pending_join.bin` (including `owner_ed25519_pub`), polls
    /// `POST /v1/enrollment/claim-status`, and finalizes atomically when `APPROVED`.
    pub fn poll_join_enrollment_status(
        &self,
        mut cashier_pin_bytes: Vec<u8>,
    ) -> Result<FfiJoinPollView, FfiClientError> {
        let cashier_pin = wrap_zeroizing_pin(core::mem::take(&mut cashier_pin_bytes));
        cashier_pin_bytes.zeroize();
        let secret_port = BridgeDeviceSecretPort::new(self.secret_bridge.clone());
        let secret =
            secret_port
                .load_existing_zeroized()?
                .ok_or_else(|| FfiClientError::KeystoreReset {
                    message: "Kunci perangkat keras telah direset.".to_owned(),
                })?;
        let pending = load_pending_join_sealed(&self.vault_dir, &secret)
            .map_err(map_onboarding_error)?
            .ok_or_else(|| FfiClientError::InvalidInput {
                message: "Tidak ada pengajuan gabung kasir yang tertunda.".to_owned(),
            })?;
        let now_us = SystemTimeSource::default().now_unix_micros();
        let sig = sign_claim_status_pop(&pending.device_ed25519_seed, &pending.request_id, now_us)
            .map_err(map_onboarding_error)?;
        let client = self.http_client()?;
        let outcome = client
            .post_claim_status_blocking(&pending.request_id, now_us, &sig)
            .map_err(map_onboarding_error)?;
        if outcome.status == ClaimStatusKind::Approved {
            validate_pin_bytes(cashier_pin.as_slice())?;
            let cert_cbor =
                outcome
                    .cert_cbor
                    .as_deref()
                    .ok_or_else(|| FfiClientError::EngineFailure {
                        message: "Sertifikat persetujuan tidak lengkap.".to_owned(),
                    })?;
            let owner_sig = outcome.owner_sig_ed25519.as_ref().ok_or_else(|| {
                FfiClientError::EngineFailure {
                    message: "Tanda tangan sertifikat tidak lengkap.".to_owned(),
                }
            })?;
            let mut entropy = StdEntropyPort;
            let mut dek_main = Zeroizing::new([0u8; VAULT_DEK_LEN]);
            entropy
                .fill(dek_main.as_mut_slice())
                .map_err(|_| FfiClientError::EngineFailure {
                    message: "Entropi perangkat tidak tersedia.".to_owned(),
                })?;
            finalize_approved_join_local_vault(
                JoinFinalizeInput {
                    vault_dir: &self.vault_dir,
                    cashier_pin,
                    tier: VaultTierPolicy::Standard,
                    protection_level: ProtectionLevel::Hardware,
                    kdf_params: KdfParams::hardware_tier(),
                    owner_ed25519_pub: &pending.owner_ed25519_pub,
                    cert_cbor,
                    owner_sig_ed25519: owner_sig,
                    pending: &pending,
                    dek_main: &dek_main,
                },
                &secret_port,
                &mut entropy,
            )
            .map_err(map_onboarding_error)?;
        }
        Ok(from_claim_status(&outcome))
    }
}

pub(crate) fn map_onboarding_error(err: ClientEngineError) -> FfiClientError {
    match err {
        ClientEngineError::InvalidConfig(message) => FfiClientError::InvalidInput { message },
        ClientEngineError::ServerRejectedHttp { code, message, .. } => {
            FfiClientError::OnboardingRejected { code, message }
        }
        ClientEngineError::HttpTransportFailed
        | ClientEngineError::TlsHandshakeFailed
        | ClientEngineError::SpkiPinMismatch => FfiClientError::NetworkError {
            message: err.to_string(),
        },
        _ => FfiClientError::EngineFailure {
            message: err.to_string(),
        },
    }
}
