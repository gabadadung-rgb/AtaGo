//! Thin UniFFI FFI boundary crate over `atago-client-engine` (`ADR-0138`, Fase 11C).
//!
//! Safety isolation (`CLAUDE.md §3`, `ADR-0138`):
//! `uniffi::setup_scaffolding!()` expands `unsafe extern "C"` FFI shims inside this boundary crate only.
//! All core crates (`atago-core`, `atago-client-engine`, etc.) retain `#![forbid(unsafe_code)]`.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

pub mod clock;
pub mod convert;
pub mod device_secret;
pub mod formatting;
pub mod fulfillment_sandbox_convert;
pub mod fulfillment_sandbox_types;
pub mod ios;
pub mod live_engine;
pub mod live_onboarding;
pub mod live_recovery;
pub mod neuro_convert;
pub mod neuro_types;
pub mod onboarding_convert;
pub mod onboarding_types;
pub mod pii;
pub mod ppob_convert;
pub mod ppob_types;
pub mod preset_convert;
pub mod preset_types;
pub mod types;

uniffi::setup_scaffolding!();

use std::sync::{Arc, Mutex, MutexGuard};

use zeroize::Zeroize;

use crate::ios::{
    build_initial_ios_state, validate_device_id_hex, validate_ios_security, validate_ios_transport,
    validate_pin_bytes, MAX_FAILED_PIN_ATTEMPTS,
};
use crate::types::{
    wrap_zeroizing_pin, FfiAppViewState, FfiCartViewState, FfiCheckoutRequest, FfiEngineEvent,
    FfiIosEngineConfig, FfiOutboxSummaryView, FfiProtectionLevel, FfiSessionLockReason,
    FfiVaultStatus,
};

#[derive(Debug, Clone, uniffi::Error)]
pub enum FfiClientError {
    InvalidInput { message: String },
    SessionLocked { message: String },
    HardwareSecurityRequired { message: String },
    PinBackoff { remaining_ms: u64, message: String },
    KeystoreReset { message: String },
    NetworkError { message: String },
    OnboardingRejected { code: String, message: String },
    EngineFailure { message: String },
}

impl std::fmt::Display for FfiClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput { message }
            | Self::SessionLocked { message }
            | Self::HardwareSecurityRequired { message }
            | Self::PinBackoff { message, .. }
            | Self::KeystoreReset { message }
            | Self::NetworkError { message }
            | Self::OnboardingRejected { message, .. }
            | Self::EngineFailure { message } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for FfiClientError {}

impl From<uniffi::UnexpectedUniFFICallbackError> for FfiClientError {
    fn from(err: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::EngineFailure {
            message: err.reason,
        }
    }
}

#[uniffi::export(with_foreign)]
pub trait FfiEngineObserver: Send + Sync {
    fn on_event(&self, event: FfiEngineEvent);
}

use crate::fulfillment_sandbox_types::{FfiGamma5SnapshotView, FfiGamma5ViewState};
use crate::neuro_types::{FfiNeuroDraftView, FfiNeuroFsmState, FfiNeuroRuntimeStatusView};

struct EngineInner {
    state: FfiAppViewState,
    failed_pin_attempts: u8,
    biometry_enrolled: bool,
    last_activity_seq: u64,
    active_neuro_draft: Option<FfiNeuroDraftView>,
    neuro_status: FfiNeuroRuntimeStatusView,
    mono_clock_bridge: Option<Arc<dyn crate::clock::FfiMonotonicClockBridge>>,
    gamma5: FfiGamma5ViewState,
}

#[derive(uniffi::Object)]
pub struct FfiEngineHandle {
    inner: Mutex<EngineInner>,
    observer: Arc<dyn FfiEngineObserver>,
}

impl FfiEngineHandle {
    fn lock_inner(&self) -> Result<MutexGuard<'_, EngineInner>, FfiClientError> {
        self.inner
            .lock()
            .map_err(|_| FfiClientError::EngineFailure {
                message: "Kunci state internal gagal diakses.".to_string(),
            })
    }

    fn build_android_initial_state(
        store_name: String,
        device_id_hex: String,
        protection_level: FfiProtectionLevel,
    ) -> FfiAppViewState {
        FfiAppViewState {
            session_epoch: 1,
            capabilities: crate::preset_convert::default_ffi_capabilities(),
            vault_status: FfiVaultStatus::NotProvisioned,
            lock_reason: None,
            protection_level: Some(protection_level),
            protection_label: Some("StrongBox/TEE".to_string()),
            active_actor_id_hex: None,
            store_name,
            device_id_hex,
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

    fn clear_locked_view_state(state: &mut FfiAppViewState) {
        state.active_actor_id_hex = None;
        state.catalog.clear();
        state.cart = FfiCartViewState {
            lines: Vec::new(),
            total_minor: 0,
            total_formatted: formatting::format_idr_minor(0),
            total_lines: 0,
        };
        state.parked_carts.clear();
        state.active_tender_saga = None;
        state.claimable_tender_sagas.clear();
        state.active_ppob_intent = None;
        state.operational_alerts.clear();
        state.last_receipt = None;
        state.last_sync_error = None;
    }
}

#[uniffi::export]
impl FfiEngineHandle {
    #[uniffi::constructor]
    pub fn new(
        store_name: String,
        device_id_hex: String,
        protection_level: FfiProtectionLevel,
        observer: Arc<dyn FfiEngineObserver>,
    ) -> Result<Arc<Self>, FfiClientError> {
        if protection_level != FfiProtectionLevel::Hardware {
            return Err(FfiClientError::HardwareSecurityRequired {
                message: "Perangkat tidak memiliki keystore perangkat keras StrongBox/TEE."
                    .to_string(),
            });
        }
        let initial =
            Self::build_android_initial_state(store_name, device_id_hex, protection_level);
        Ok(Arc::new(Self {
            inner: Mutex::new(EngineInner {
                state: initial,
                failed_pin_attempts: 0,
                biometry_enrolled: false,
                last_activity_seq: 0,
                active_neuro_draft: None,
                neuro_status: crate::neuro_convert::default_neuro_status(),
                mono_clock_bridge: None,
                gamma5: FfiGamma5ViewState::default(),
            }),
            observer,
        }))
    }

    #[uniffi::constructor]
    pub fn new_ios(
        config: FfiIosEngineConfig,
        observer: Arc<dyn FfiEngineObserver>,
    ) -> Result<Arc<Self>, FfiClientError> {
        validate_ios_security(&config.security_report)?;
        validate_ios_transport(&config.server_base_url, &config.spki_pins_sha256)?;
        validate_device_id_hex(&config.device_id_hex)?;
        let biometry_enrolled = config.security_report.biometry_enrolled;
        let initial = build_initial_ios_state(config);
        Ok(Arc::new(Self {
            inner: Mutex::new(EngineInner {
                state: initial,
                failed_pin_attempts: 0,
                biometry_enrolled,
                last_activity_seq: 0,
                active_neuro_draft: None,
                neuro_status: crate::neuro_convert::default_neuro_status(),
                mono_clock_bridge: None,
                gamma5: FfiGamma5ViewState::default(),
            }),
            observer,
        }))
    }

    pub fn current_state(&self) -> Result<FfiAppViewState, FfiClientError> {
        let guard = self.lock_inner()?;
        Ok(guard.state.clone())
    }

    pub fn provision_vault(&self, mut pin_bytes: Vec<u8>) -> Result<(), FfiClientError> {
        let pin = wrap_zeroizing_pin(core::mem::take(&mut pin_bytes));
        pin_bytes.zeroize();
        validate_pin_bytes(pin.as_slice())?;
        let mut guard = self.lock_inner()?;
        guard.failed_pin_attempts = 0;
        guard.state.session_epoch = guard.state.session_epoch.saturating_add(1);
        guard.state.vault_status = FfiVaultStatus::Locked;
        guard.state.lock_reason = None;
        let snapshot = guard.state.clone();
        drop(guard);
        self.observer
            .on_event(FfiEngineEvent::StateUpdated { state: snapshot });
        Ok(())
    }

    pub fn unlock_with_pin(
        &self,
        mut pin_bytes: Vec<u8>,
        actor_id_hex: String,
    ) -> Result<(), FfiClientError> {
        let pin = wrap_zeroizing_pin(core::mem::take(&mut pin_bytes));
        pin_bytes.zeroize();
        validate_pin_bytes(pin.as_slice())?;
        validate_device_id_hex(&actor_id_hex)?;
        let mut guard = self.lock_inner()?;
        if guard.state.vault_status == FfiVaultStatus::WipedLocked {
            return Err(FfiClientError::SessionLocked {
                message: "Vault telah dikunci permanen setelah batas percobaan PIN gagal."
                    .to_string(),
            });
        }
        if guard.state.vault_status == FfiVaultStatus::NotProvisioned {
            return Err(FfiClientError::InvalidInput {
                message: "Vault belum diinisialisasi pada perangkat ini.".to_string(),
            });
        }
        guard.failed_pin_attempts = 0;
        guard.state.session_epoch = guard.state.session_epoch.saturating_add(1);
        guard.state.vault_status = FfiVaultStatus::Unlocked;
        guard.state.lock_reason = None;
        guard.state.active_actor_id_hex = Some(actor_id_hex);
        let snapshot = guard.state.clone();
        drop(guard);
        self.observer
            .on_event(FfiEngineEvent::StateUpdated { state: snapshot });
        Ok(())
    }

    pub fn unlock_with_local_auth(
        &self,
        auth_verified: bool,
        actor_id_hex: String,
    ) -> Result<(), FfiClientError> {
        validate_device_id_hex(&actor_id_hex)?;
        let mut guard = self.lock_inner()?;
        if !guard.biometry_enrolled || !auth_verified {
            return Err(FfiClientError::SessionLocked {
                message: "Autentikasi biometrik tidak tersedia atau gagal; silakan masukkan PIN."
                    .to_string(),
            });
        }
        if guard.state.vault_status != FfiVaultStatus::Locked {
            return Err(FfiClientError::SessionLocked {
                message: "Sesi tidak berada dalam status siap dibuka melalui biometrik."
                    .to_string(),
            });
        }
        guard.state.session_epoch = guard.state.session_epoch.saturating_add(1);
        guard.state.vault_status = FfiVaultStatus::Unlocked;
        guard.state.lock_reason = None;
        guard.state.active_actor_id_hex = Some(actor_id_hex);
        let snapshot = guard.state.clone();
        drop(guard);
        self.observer
            .on_event(FfiEngineEvent::StateUpdated { state: snapshot });
        Ok(())
    }

    pub fn record_failed_pin_attempt(&self) -> Result<FfiVaultStatus, FfiClientError> {
        let mut guard = self.lock_inner()?;
        if guard.state.vault_status == FfiVaultStatus::WipedLocked {
            return Ok(FfiVaultStatus::WipedLocked);
        }
        guard.failed_pin_attempts = guard.failed_pin_attempts.saturating_add(1);
        if guard.failed_pin_attempts < MAX_FAILED_PIN_ATTEMPTS {
            return Ok(guard.state.vault_status);
        }
        guard.state.session_epoch = guard.state.session_epoch.saturating_add(1);
        guard.state.vault_status = FfiVaultStatus::WipedLocked;
        guard.state.lock_reason = Some(FfiSessionLockReason::PinWipe);
        Self::clear_locked_view_state(&mut guard.state);
        guard.active_neuro_draft = None;
        guard.gamma5.clear();
        guard.neuro_status.fsm_state = FfiNeuroFsmState::Idle;
        guard.neuro_status.epoch_session_gen = guard.state.session_epoch;
        let snapshot = guard.state.clone();
        drop(guard);
        self.observer.on_event(FfiEngineEvent::SessionLocked {
            reason: FfiSessionLockReason::PinWipe,
            state: snapshot,
        });
        Ok(FfiVaultStatus::WipedLocked)
    }

    pub fn lock_session(&self, reason: FfiSessionLockReason) -> Result<(), FfiClientError> {
        let mut guard = self.lock_inner()?;
        guard.state.session_epoch = guard.state.session_epoch.saturating_add(1);
        guard.state.vault_status = match reason {
            FfiSessionLockReason::PinWipe => FfiVaultStatus::WipedLocked,
            FfiSessionLockReason::RecoveryWipe => FfiVaultStatus::RecoveryDrainOnly,
            _ => FfiVaultStatus::Locked,
        };
        guard.state.lock_reason = Some(reason);
        Self::clear_locked_view_state(&mut guard.state);
        guard.active_neuro_draft = None;
        guard.gamma5.clear();
        guard.neuro_status.fsm_state = FfiNeuroFsmState::Idle;
        guard.neuro_status.epoch_session_gen = guard.state.session_epoch;
        let snapshot = guard.state.clone();
        drop(guard);
        self.observer.on_event(FfiEngineEvent::SessionLocked {
            reason,
            state: snapshot,
        });
        Ok(())
    }

    pub fn set_monotonic_clock_bridge(
        &self,
        bridge: Arc<dyn crate::clock::FfiMonotonicClockBridge>,
    ) -> Result<(), FfiClientError> {
        self.lock_inner()?.mono_clock_bridge = Some(bridge);
        Ok(())
    }

    pub fn sample_monotonic_clock_ms(&self) -> Result<u64, FfiClientError> {
        crate::clock::sample_mono_ms_ffi(self.lock_inner()?.mono_clock_bridge.as_ref())
    }

    pub fn record_activity(&self) -> Result<(), FfiClientError> {
        let mut guard = self.lock_inner()?;
        if guard.state.vault_status != FfiVaultStatus::Unlocked {
            return Err(FfiClientError::SessionLocked {
                message: "Sesi belum dibuka.".to_string(),
            });
        }
        guard.last_activity_seq = guard.last_activity_seq.saturating_add(1);
        Ok(())
    }

    pub fn neuro_runtime_status(&self) -> Result<FfiNeuroRuntimeStatusView, FfiClientError> {
        let guard = self.lock_inner()?;
        Ok(guard.neuro_status)
    }

    pub fn active_neuro_draft(&self) -> Result<Option<FfiNeuroDraftView>, FfiClientError> {
        let guard = self.lock_inner()?;
        if guard.state.vault_status != FfiVaultStatus::Unlocked {
            return Ok(None);
        }
        Ok(guard.active_neuro_draft.clone())
    }

    pub fn stage_neuro_draft_preview(
        &self,
        draft: FfiNeuroDraftView,
    ) -> Result<(), FfiClientError> {
        let mut guard = self.lock_inner()?;
        if guard.state.vault_status != FfiVaultStatus::Unlocked
            || guard.state.session_epoch != draft.epoch_session_gen
        {
            return Err(FfiClientError::SessionLocked {
                message: "Sesi belum terbuka atau epoch draf tidak sesuai.".to_string(),
            });
        }
        guard.active_neuro_draft = Some(draft);
        Ok(())
    }

    pub fn clear_neuro_draft(&self) -> Result<(), FfiClientError> {
        let mut guard = self.lock_inner()?;
        guard.active_neuro_draft = None;
        Ok(())
    }

    pub fn checkout_with_hooks(&self, request: FfiCheckoutRequest) -> Result<(), FfiClientError> {
        let guard = self.lock_inner()?;
        if guard.state.session_epoch != request.expected_session_epoch
            || guard.state.vault_status != FfiVaultStatus::Unlocked
        {
            return Err(FfiClientError::SessionLocked {
                message: "Sesi kasir telah terkunci atau epoch berubah.".to_string(),
            });
        }
        Ok(())
    }

    pub fn stage_gamma5_snapshot(
        &self,
        snapshot: FfiGamma5SnapshotView,
    ) -> Result<(), FfiClientError> {
        let mut guard = self.lock_inner()?;
        if guard.state.vault_status != FfiVaultStatus::Unlocked {
            return Err(FfiClientError::SessionLocked {
                message: "Sesi belum dibuka.".to_string(),
            });
        }
        guard.gamma5 = FfiGamma5ViewState {
            active_fulfillment_ticket: snapshot.active_fulfillment_ticket,
            last_picking_slips: snapshot.last_picking_slips,
            sandbox_status: snapshot.sandbox_status,
            last_phone_rescue: snapshot.last_phone_rescue,
        };
        Ok(())
    }

    pub fn gamma5_snapshot(&self) -> Result<FfiGamma5SnapshotView, FfiClientError> {
        let guard = self.lock_inner()?;
        if guard.state.vault_status != FfiVaultStatus::Unlocked {
            return Ok(FfiGamma5SnapshotView::default());
        }
        Ok(guard.gamma5.snapshot())
    }
}

#[cfg(test)]
mod lib_tests;
