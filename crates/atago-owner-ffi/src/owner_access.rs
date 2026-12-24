//! Owner session unlock and recovery UniFFI handle sharing a single `FfiLiveEngineHandle` (`ADR-0183`).

use std::sync::Arc;

use atago_client_engine::{Intent, SystemTimeSource, TimeSource, UnlockOwnerVaultV2Request};
use atago_core::vault_v2::types::{ActorId as V2ActorId, RoleClass};
use atago_ffi::device_secret::BridgeDeviceSecretPort;
use atago_ffi::ios::validate_pin_bytes;
use atago_ffi::live_engine::FfiLiveEngineHandle;
use atago_ffi::live_onboarding::StdEntropyPort;
use atago_ffi::live_recovery::{actor_role_for_slot, load_owner_pub_anchor};
use atago_ffi::onboarding_convert::decode_hex_16;
use atago_ffi::onboarding_types::FfiRecoveryOutcomeView;
use atago_ffi::types::{wrap_zeroizing_pin, FfiAppViewState};
use atago_ffi::FfiClientError;
use zeroize::{Zeroize, Zeroizing};

use crate::owner_recovery::{build_owner_session_proof, execute_real_recovery, RecoveryContext};

/// UniFFI handle dedicated to Owner-authority session unlock and vault recovery (`ADR-0183`).
#[derive(uniffi::Object)]
pub struct FfiOwnerAccessHandle {
    engine: Arc<FfiLiveEngineHandle>,
}

#[uniffi::export]
impl FfiOwnerAccessHandle {
    /// Binds an Owner access handle onto the shared live engine instance.
    #[uniffi::constructor]
    pub fn new(engine: Arc<FfiLiveEngineHandle>) -> Arc<Self> {
        Arc::new(Self { engine })
    }

    /// Unlocks an Owner session via `UnlockOwnerVaultV2` + `OwnerSessionProof` (fail-closed for Cashier slots).
    pub fn unlock_owner_with_pin(
        &self,
        mut pin_bytes: Vec<u8>,
        actor_id_hex: String,
    ) -> Result<FfiAppViewState, FfiClientError> {
        let pin = wrap_zeroizing_pin(core::mem::take(&mut pin_bytes));
        pin_bytes.zeroize();
        validate_pin_bytes(pin.as_slice())?;
        let actor_id = decode_hex_16(&actor_id_hex)?;
        let ctx = self.engine.runtime_context_for_bridge()?;
        if ctx.recovery_drain_only {
            return Err(FfiClientError::SessionLocked {
                message: "Vault sedang dalam mode drain pemulihan; transaksi baru dinonaktifkan."
                    .to_owned(),
            });
        }
        let secret_port = BridgeDeviceSecretPort::new(self.engine.secret_bridge_for_bridge());
        let pin_for_signer = Zeroizing::new(pin.as_slice().to_vec());
        let role = actor_role_for_slot(&ctx.vault_dir, actor_id, &secret_port)?;
        if role != RoleClass::Owner {
            return Err(FfiClientError::InvalidInput {
                message: "Slot ini bukan milik pemilik; gunakan alur buka kunci kasir.".to_owned(),
            });
        }
        if load_owner_pub_anchor(&ctx.vault_dir)?.is_none() {
            return Err(FfiClientError::EngineFailure {
                message:
                    "Kunci publik pemilik belum tersimpan di perangkat; daftarkan ulang toko ini."
                        .to_owned(),
            });
        }
        let proof = build_owner_session_proof(
            &ctx.vault_dir,
            ctx.tenant_id,
            ctx.device_id,
            actor_id,
            pin_for_signer.as_slice(),
            &secret_port,
            SystemTimeSource::default().now_unix_micros(),
        )?;
        let unlock_intent = Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(actor_id),
            pin,
            cert_validity: FfiLiveEngineHandle::default_cert_window_for_bridge()?,
            proof,
        });
        self.engine
            .dispatch_unlock_intent_for_bridge(unlock_intent)?;
        self.engine.complete_verified_unlock_for_bridge(
            actor_id,
            pin_for_signer.as_slice(),
            ctx.now_mono_ms,
        )
    }

    /// Executes real `ADR-0180` recovery using a 56-character Crockford Base32 recovery code.
    pub fn recover_vault_with_code(
        &self,
        mut recovery_code: String,
        mut new_pin_bytes: Vec<u8>,
    ) -> Result<FfiRecoveryOutcomeView, FfiClientError> {
        let code = Zeroizing::new(core::mem::take(&mut recovery_code));
        recovery_code.zeroize();
        let new_pin = wrap_zeroizing_pin(core::mem::take(&mut new_pin_bytes));
        new_pin_bytes.zeroize();
        if code.trim().is_empty() {
            return Err(FfiClientError::InvalidInput {
                message: "Kode pemulihan tidak boleh kosong.".to_owned(),
            });
        }
        let ctx = self.engine.runtime_context_for_bridge()?;
        let secret_port = BridgeDeviceSecretPort::new(self.engine.secret_bridge_for_bridge());
        let mut entropy = StdEntropyPort;
        let result = execute_real_recovery(
            &RecoveryContext {
                vault_dir: &ctx.vault_dir,
                tier: ctx.tier,
                tenant_id: ctx.tenant_id,
                device_id: ctx.device_id,
                recovery_code: code.as_str(),
                new_pin: new_pin.as_slice(),
            },
            &secret_port,
            &mut entropy,
        )?;
        self.engine
            .apply_recovery_outcome_for_bridge(result.outcome, result.drain_status)?;
        Ok(result.outcome)
    }
}
