//! Thin UniFFI FFI boundary crate over `atago-client-engine` (`ADR-0138`).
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

pub mod formatting;
pub mod types;

uniffi::setup_scaffolding!();

use std::sync::{Arc, Mutex};

use zeroize::Zeroize;

use crate::types::{
    wrap_zeroizing_pin, FfiAppViewState, FfiCartViewState, FfiCheckoutRequest,
    FfiEnabledCapabilities, FfiEngineEvent, FfiOutboxSummaryView, FfiProtectionLevel,
    FfiVaultStatus,
};

#[derive(Debug, Clone, uniffi::Error)]
pub enum FfiClientError {
    InvalidInput { message: String },
    SessionLocked { message: String },
    HardwareSecurityRequired { message: String },
    EngineFailure { message: String },
}

impl std::fmt::Display for FfiClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput { message }
            | Self::SessionLocked { message }
            | Self::HardwareSecurityRequired { message }
            | Self::EngineFailure { message } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for FfiClientError {}

#[uniffi::export(with_foreign)]
pub trait FfiEngineObserver: Send + Sync {
    fn on_event(&self, event: FfiEngineEvent);
}

#[derive(uniffi::Object)]
pub struct FfiEngineHandle {
    state: Mutex<FfiAppViewState>,
    observer: Arc<dyn FfiEngineObserver>,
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
        let initial = FfiAppViewState {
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
            last_sync_error: None,
        };
        Ok(Arc::new(Self {
            state: Mutex::new(initial),
            observer,
        }))
    }

    pub fn current_state(&self) -> Result<FfiAppViewState, FfiClientError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FfiClientError::EngineFailure {
                message: "Kunci state internal gagal diakses.".to_string(),
            })?;
        Ok(guard.clone())
    }

    pub fn provision_vault(&self, mut pin_bytes: Vec<u8>) -> Result<(), FfiClientError> {
        let pin = wrap_zeroizing_pin(core::mem::take(&mut pin_bytes));
        pin_bytes.zeroize();
        if pin.len() < 6 {
            return Err(FfiClientError::InvalidInput {
                message: "PIN minimal 6 digit.".to_string(),
            });
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FfiClientError::EngineFailure {
                message: "Kunci state internal gagal diakses.".to_string(),
            })?;
        guard.session_epoch = guard.session_epoch.saturating_add(1);
        guard.vault_status = FfiVaultStatus::Locked;
        let snapshot = guard.clone();
        drop(guard);
        self.observer
            .on_event(FfiEngineEvent::StateUpdated { state: snapshot });
        Ok(())
    }

    pub fn checkout_with_hooks(&self, request: FfiCheckoutRequest) -> Result<(), FfiClientError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FfiClientError::EngineFailure {
                message: "Kunci state internal gagal diakses.".to_string(),
            })?;
        if guard.session_epoch != request.expected_session_epoch
            || guard.vault_status != FfiVaultStatus::Unlocked
        {
            return Err(FfiClientError::SessionLocked {
                message: "Sesi kasir telah terkunci atau epoch berubah.".to_string(),
            });
        }
        Ok(())
    }
}
