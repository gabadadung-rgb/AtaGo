//! Owner-only pre-tenant store registration and claim genesis handle (`ADR-0183`).

use std::path::PathBuf;
use std::sync::Arc;

use atago_client_engine::onboarding::{
    build_claim_commit_crypto, finalize_claim_local_vault, generate_uuid_v7_bytes,
    normalize_manual_onboarding_code, solve_pow_challenge, ClaimCommitInput, ClaimFinalizeInput,
    DirectGenesisInput, OnboardingHttpClient,
};
use atago_client_engine::{SpkiPinSet, SystemTimeSource, TimeSource};
use atago_core::argon2id::KdfParams;
use atago_core::vault_policy::{ProtectionLevel, VaultTierPolicy};
use atago_ffi::device_secret::{BridgeDeviceSecretPort, FfiDeviceSecretBridge};
use atago_ffi::ios::validate_pin_bytes;
use atago_ffi::live_onboarding::{map_onboarding_error, StdEntropyPort};
use atago_ffi::onboarding_convert::{
    from_claim_commit, from_claim_preview, from_direct_genesis_commit,
    validate_optional_ca_pem_bytes, validate_pre_tenant_config,
};
use atago_ffi::onboarding_types::{FfiClaimCommitView, FfiClaimPreviewView};
use atago_ffi::types::wrap_zeroizing_pin;
use atago_ffi::FfiClientError;
use zeroize::{Zeroize, Zeroizing};

use crate::owner_recovery::persist_owner_pub_anchor;

/// Bounded PoW search limit covering up to `target_bits = 26` with comfortable headroom.
const MAX_POW_ATTEMPTS: u64 = 1u64 << 28;

/// Pre-tenant onboarding handle for Owner direct genesis and claim finalization (`ADR-0183`).
#[derive(uniffi::Object)]
pub struct FfiOwnerOnboardingHandle {
    vault_dir: PathBuf,
    server_base_url: String,
    spki_pins: SpkiPinSet,
    ca_pem_bytes: Option<Vec<u8>>,
    secret_bridge: Arc<dyn FfiDeviceSecretBridge>,
}

impl FfiOwnerOnboardingHandle {
    fn http_client(&self) -> Result<OnboardingHttpClient, FfiClientError> {
        OnboardingHttpClient::new(
            &self.server_base_url,
            self.spki_pins.clone(),
            self.ca_pem_bytes.as_deref(),
        )
        .map_err(map_onboarding_error)
    }
}

#[uniffi::export]
impl FfiOwnerOnboardingHandle {
    /// Constructs an Owner onboarding handle requiring directory + HTTPS/SPKI pins.
    #[uniffi::constructor]
    pub fn new(
        vault_dir: String,
        server_base_url: String,
        spki_pins_sha256: Vec<Vec<u8>>,
        ca_pem_bytes: Option<Vec<u8>>,
        secret_bridge: Arc<dyn FfiDeviceSecretBridge>,
    ) -> Result<Arc<Self>, FfiClientError> {
        let (dir, spki_pins) =
            validate_pre_tenant_config(&vault_dir, &server_base_url, &spki_pins_sha256)?;
        let validated_ca = validate_optional_ca_pem_bytes(ca_pem_bytes.as_deref())?;
        std::fs::create_dir_all(&dir).map_err(|_| FfiClientError::InvalidInput {
            message: "Direktori vault onboarding tidak dapat dibuat.".to_owned(),
        })?;
        Ok(Arc::new(Self {
            vault_dir: dir,
            server_base_url,
            spki_pins,
            ca_pem_bytes: validated_ca,
            secret_bridge,
        }))
    }

    /// Self-service store registration (`POST /v1/genesis/challenge` -> PoW -> `POST /v1/genesis/direct`)
    /// finalizing the local V2 vault atomically with the same security pipeline as `commit_claim_genesis`.
    pub fn register_store_direct(
        &self,
        store_name: String,
        industry_preset_id: String,
        whatsapp_e164: String,
        email: Option<String>,
        mut owner_pin_bytes: Vec<u8>,
        is_high_value_tier: bool,
    ) -> Result<FfiClaimCommitView, FfiClientError> {
        let owner_pin = wrap_zeroizing_pin(core::mem::take(&mut owner_pin_bytes));
        owner_pin_bytes.zeroize();
        validate_pin_bytes(owner_pin.as_slice())?;

        let trimmed_store_name = store_name.trim().to_owned();
        if trimmed_store_name.is_empty() {
            return Err(FfiClientError::InvalidInput {
                message: "Nama toko wajib diisi.".to_owned(),
            });
        }
        let trimmed_preset = industry_preset_id.trim().to_owned();
        if trimmed_preset.is_empty() {
            return Err(FfiClientError::InvalidInput {
                message: "Jenis usaha toko wajib dipilih.".to_owned(),
            });
        }
        let trimmed_wa = whatsapp_e164.trim().to_owned();
        if !trimmed_wa.starts_with('+') || trimmed_wa.len() < 9 || trimmed_wa.len() > 16 {
            return Err(FfiClientError::InvalidInput {
                message: "Nomor WhatsApp wajib format internasional (mis. +6281234567890)."
                    .to_owned(),
            });
        }
        let normalized_email = email.and_then(|raw| {
            let t = raw.trim().to_owned();
            if t.is_empty() {
                None
            } else {
                Some(t)
            }
        });

        let client = self.http_client()?;
        let challenge = client
            .post_genesis_challenge_blocking()
            .map_err(map_onboarding_error)?;
        let pow =
            solve_pow_challenge(&challenge, MAX_POW_ATTEMPTS).map_err(map_onboarding_error)?;

        let now_us = SystemTimeSource::default().now_unix_micros();
        let now_ms = u64::try_from(now_us.max(0) / 1_000).unwrap_or(0);
        let mut entropy = StdEntropyPort;
        let registration_id =
            generate_uuid_v7_bytes(now_ms, &mut entropy).map_err(map_onboarding_error)?;
        let crypto = build_claim_commit_crypto(challenge.reserved_tenant_id, now_us, &mut entropy)
            .map_err(map_onboarding_error)?;

        let req = DirectGenesisInput {
            registration_id,
            pow,
            store_name: trimmed_store_name.clone(),
            industry_preset_id: trimmed_preset.clone(),
            whatsapp_e164: trimmed_wa,
            email: normalized_email,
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
            .post_direct_genesis_blocking(&req)
            .map_err(map_onboarding_error)?;
        let tier = if is_high_value_tier {
            VaultTierPolicy::HighValue
        } else {
            VaultTierPolicy::Standard
        };
        let secret_port = BridgeDeviceSecretPort::new(self.secret_bridge.clone());
        std::fs::create_dir_all(&self.vault_dir).map_err(|_| FfiClientError::EngineFailure {
            message: "Direktori penyimpanan vault tidak dapat dibuat.".to_owned(),
        })?;
        persist_owner_pub_anchor(&self.vault_dir, &crypto.owner_ed25519_pub)?;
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
        Ok(from_direct_genesis_commit(
            &server_outcome,
            &crypto.device_id,
            trimmed_store_name,
            trimmed_preset,
            local.recovery_code_56.map(|c| c.as_str().to_owned()),
        ))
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
        std::fs::create_dir_all(&self.vault_dir).map_err(|_| FfiClientError::EngineFailure {
            message: "Direktori penyimpanan vault tidak dapat dibuat.".to_owned(),
        })?;
        persist_owner_pub_anchor(&self.vault_dir, &crypto.owner_ed25519_pub)?;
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
}
