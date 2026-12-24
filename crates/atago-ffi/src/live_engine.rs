//! Real native Android/mobile Rust core engine handle (`FfiLiveEngineHandle`, `AN-1b`).
//!
//! Wraps the dedicated off-main-thread `ClientEngineHandle` backed by real SQLCipher `vault.db`,
//! `VaultKeyringV2`, `FilePinStateStoreV2`, `FileRecoveryStore`, `FileWipeStateStore`,
//! `HostMonotonicClock`, `UnlockableDeviceSigner`, and `FfiDeviceSecretBridge` (strictly Zero-HPP).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use atago_client_engine::onboarding::{
    is_enrolled_on_disk, normalize_manual_onboarding_code, parse_onboarding_qr_uri,
    OnboardingEnrollmentState, PIN_STATE_V2_FILE, VAULT_DB_FILE, VAULT_KEYRING_V2_FILE,
};
use atago_client_engine::{
    ClientEngineError, ClientEngineHandle, EngineRuntimeConfig, FileKeyringV2Store, Intent,
    OutboxDrainStatus, PaymentLegInput, SaleV2CheckoutRequest, SpkiPinSet, StepUpV2Action,
    StepUpWithPinV2Request, SystemTimeSource, TimeSource, UnlockVaultV2Request, VaultUiStatus,
    VaultV2SpawnOptions,
};
use atago_core::catalog_lww::{MAX_CATALOG_ITEM_NAME_BYTES, MAX_CATALOG_SKU_BYTES};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::MAX_AMOUNT_MINOR;
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::ports::{DeviceSecurityPort, EntropyPort};
use atago_core::sale_pricing::{RoundingDirection, TaxMode};
use atago_core::sale_v2::PriceBookCode;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::keyring_codec::decode_keyring;
use atago_core::vault_v2::ports::KeyringV2StorePort;
use atago_core::vault_v2::types::{ActorId as V2ActorId, RoleClass, SlotStatus};
use zeroize::{Zeroize, Zeroizing};

use crate::clock::{bridge_to_host_clock, FfiMonotonicClockBridge};
use crate::convert::{from_engine_app_view_state, to_engine_payment_method};
use crate::device_secret::{BridgeDeviceSecretPort, FfiDeviceSecretBridge};
use crate::fulfillment_sandbox_types::{FfiGamma5SnapshotView, FfiSandboxStatusView};
use crate::ios::validate_pin_bytes;
use crate::live_onboarding::StdEntropyPort;
use crate::live_recovery::{
    actor_role_for_slot, load_owner_pub_anchor, to_ffi_outbox_drain,
    unlock_device_signer_from_keyring, UnlockableDeviceSigner,
};
use crate::onboarding_convert::{
    decode_hex_16, encode_hex_lower, from_parsed_qr, validate_android_vault_config,
    validate_optional_ca_pem_bytes,
};
use crate::onboarding_types::{
    FfiActiveShiftView, FfiActorSlotSummary, FfiAndroidVaultConfig, FfiParsedOnboardingQr,
    FfiRecoveryOutcomeView,
};
use crate::types::{
    wrap_zeroizing_pin, FfiAppViewState, FfiCatalogItemView, FfiCheckoutRequest, FfiEngineEvent,
    FfiOutboxDrainStatus, FfiSessionLockReason, FfiVaultStatus,
};
use crate::{FfiClientError, FfiEngineObserver};

const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
const MS_PER_SEC: u64 = 1_000;
const DEFAULT_CERT_WINDOW_FUTURE_US: i64 = 30 * 86_400 * 1_000_000;
const ENROLLMENT_LABEL_UNENROLLED: &str = "UNENROLLED";
const ENROLLMENT_LABEL_PENDING_JOIN: &str = "PENDING_JOIN";
const ENROLLMENT_LABEL_ENROLLED: &str = "ENROLLED";
const ENROLLMENT_LABEL_CORRUPT: &str = "CORRUPT";
const ACTIVE_SHIFT_CACHE_FILE: &str = "active_shift_state.v1";

fn load_persisted_active_shift(vault_dir: &std::path::Path) -> Option<FfiActiveShiftView> {
    let text = std::fs::read_to_string(vault_dir.join(ACTIVE_SHIFT_CACHE_FILE)).ok()?;
    let mut lines = text.lines();
    let shift_id_hex = lines.next()?.trim().to_owned();
    let location_id_hex = lines.next()?.trim().to_owned();
    let opening_cash_minor = lines.next()?.trim().parse::<u64>().ok()?;
    let opened_at_micros = lines.next()?.trim().parse::<i64>().ok()?;
    if opening_cash_minor == 0 || shift_id_hex.is_empty() || location_id_hex.is_empty() {
        return None;
    }
    let cash_i64 = i64::try_from(opening_cash_minor).unwrap_or(i64::MAX);
    Some(FfiActiveShiftView {
        shift_id_hex,
        location_id_hex,
        opening_cash_minor,
        opening_cash_formatted: crate::formatting::format_idr_minor(cash_i64),
        opened_at_micros,
    })
}

fn persist_active_shift(
    vault_dir: &std::path::Path,
    shift: &FfiActiveShiftView,
) -> Result<(), FfiClientError> {
    let body = format!(
        "{}\n{}\n{}\n{}\n",
        shift.shift_id_hex, shift.location_id_hex, shift.opening_cash_minor, shift.opened_at_micros
    );
    std::fs::write(vault_dir.join(ACTIVE_SHIFT_CACHE_FILE), body).map_err(|_| {
        FfiClientError::EngineFailure {
            message: "Gagal menulis status shift aktif ke penyimpanan lokal.".to_owned(),
        }
    })
}

/// Hardware security descriptor used by `FfiLiveEngineHandle` after strict validation.
struct AndroidHardwareSecurityPort;

impl DeviceSecurityPort for AndroidHardwareSecurityPort {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Android
    }

    fn protection_level(&self) -> ProtectionLevel {
        ProtectionLevel::Hardware
    }

    fn passcode_status(&self) -> DevicePasscodeStatus {
        DevicePasscodeStatus::Enabled
    }

    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        None
    }
}

/// Host-bridge monotonic clock adapter implementing `TimeSource`.
struct BridgeTimeSource {
    mono_clock: Arc<dyn FfiMonotonicClockBridge>,
    wall: SystemTimeSource,
}

impl TimeSource for BridgeTimeSource {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_clock
            .now_mono_ms()
            .unwrap_or(0)
            .saturating_mul(1_000)
    }

    fn now_unix_micros(&self) -> i64 {
        self.wall.now_unix_micros()
    }
}

struct LiveEngineInner {
    vault_dir: PathBuf,
    tenant_id: [u8; 16],
    device_id: [u8; 16],
    server_base_url: String,
    spki_pins: SpkiPinSet,
    ca_pem_bytes: Option<Vec<u8>>,
    tier: VaultTierPolicy,
    idle_timeout_ms: u64,
    last_activity_mono_ms: Option<u64>,
    recovery_drain_only: bool,
    last_drain_status: Option<OutboxDrainStatus>,
    active_shift: Option<FfiActiveShiftView>,
}

/// Neutral runtime snapshot shared with sibling FFI boundary crates (`ADR-0183`).
#[doc(hidden)]
pub struct LiveEngineRuntimeContext {
    pub vault_dir: PathBuf,
    pub tenant_id: [u8; 16],
    pub device_id: [u8; 16],
    pub tier: VaultTierPolicy,
    pub recovery_drain_only: bool,
    pub now_mono_ms: u64,
}

/// Production UniFFI handle backed by real SQLCipher, `VaultKeyringV2`, and `HostMonotonicClock`.
#[derive(uniffi::Object)]
pub struct FfiLiveEngineHandle {
    handle: ClientEngineHandle,
    inner: Mutex<LiveEngineInner>,
    device_signer: UnlockableDeviceSigner,
    secret_bridge: Arc<dyn FfiDeviceSecretBridge>,
    mono_clock: Arc<dyn FfiMonotonicClockBridge>,
    observer: Arc<dyn FfiEngineObserver>,
}

impl FfiLiveEngineHandle {
    fn lock_inner(&self) -> Result<MutexGuard<'_, LiveEngineInner>, FfiClientError> {
        self.inner
            .lock()
            .map_err(|_| FfiClientError::EngineFailure {
                message: "Kunci state engine internal gagal diakses.".to_owned(),
            })
    }

    fn read_mono_ms(&self) -> Result<u64, FfiClientError> {
        self.mono_clock
            .now_mono_ms()
            .map_err(|_| FfiClientError::EngineFailure {
                message: "Jam monotonik perangkat belum tersedia.".to_owned(),
            })
    }

    fn snapshot_state(&self, inner: &LiveEngineInner) -> FfiAppViewState {
        let mut view = from_engine_app_view_state(&self.handle.current_state());
        if inner.recovery_drain_only {
            view.vault_status = FfiVaultStatus::RecoveryDrainOnly;
        }
        view
    }

    fn emit_state(&self, view: FfiAppViewState) {
        self.observer
            .on_event(FfiEngineEvent::StateUpdated { state: view });
    }

    fn default_cert_window() -> Result<CertValidityWindow, FfiClientError> {
        let now_us = SystemTimeSource::default().now_unix_micros();
        CertValidityWindow::new(0, now_us.saturating_add(DEFAULT_CERT_WINDOW_FUTURE_US)).map_err(
            |_| FfiClientError::EngineFailure {
                message: "Rentang masa berlaku sertifikat tidak valid.".to_owned(),
            },
        )
    }

    #[doc(hidden)]
    pub fn default_cert_window_for_bridge() -> Result<CertValidityWindow, FfiClientError> {
        Self::default_cert_window()
    }

    #[doc(hidden)]
    pub fn runtime_context_for_bridge(&self) -> Result<LiveEngineRuntimeContext, FfiClientError> {
        let now_mono_ms = self.read_mono_ms()?;
        let guard = self.lock_inner()?;
        Ok(LiveEngineRuntimeContext {
            vault_dir: guard.vault_dir.clone(),
            tenant_id: guard.tenant_id,
            device_id: guard.device_id,
            tier: guard.tier,
            recovery_drain_only: guard.recovery_drain_only,
            now_mono_ms,
        })
    }

    #[doc(hidden)]
    pub fn secret_bridge_for_bridge(&self) -> Arc<dyn FfiDeviceSecretBridge> {
        self.secret_bridge.clone()
    }

    #[doc(hidden)]
    pub fn dispatch_unlock_intent_for_bridge(&self, intent: Intent) -> Result<(), FfiClientError> {
        if let Err(err) = self.handle.dispatch_blocking(intent) {
            self.device_signer.clear();
            return Err(map_unlock_error(err));
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn complete_verified_unlock_for_bridge(
        &self,
        actor_id: [u8; 16],
        pin_for_signer: &[u8],
        now_mono_ms: u64,
    ) -> Result<FfiAppViewState, FfiClientError> {
        let mut guard = self.lock_inner()?;
        if guard.recovery_drain_only {
            let _ = self.handle.dispatch_blocking(Intent::LockShiftChange);
            self.device_signer.clear();
            return Err(FfiClientError::SessionLocked {
                message: "Vault sedang dalam mode drain pemulihan; transaksi baru dinonaktifkan."
                    .to_owned(),
            });
        }
        let secret_port = BridgeDeviceSecretPort::new(self.secret_bridge.clone());
        if let Err(err) = unlock_device_signer_from_keyring(
            &self.device_signer,
            &guard.vault_dir,
            guard.tenant_id,
            guard.device_id,
            actor_id,
            pin_for_signer,
            &secret_port,
        ) {
            let _ = self.handle.dispatch_blocking(Intent::LockShiftChange);
            self.device_signer.clear();
            return Err(err);
        }
        if guard.active_shift.is_none() {
            guard.active_shift = load_persisted_active_shift(&guard.vault_dir);
        }
        guard.last_activity_mono_ms = Some(now_mono_ms);
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.emit_state(view.clone());
        Ok(view)
    }

    #[doc(hidden)]
    pub fn apply_recovery_outcome_for_bridge(
        &self,
        outcome: FfiRecoveryOutcomeView,
        drain_status: Option<OutboxDrainStatus>,
    ) -> Result<(), FfiClientError> {
        let mut guard = self.lock_inner()?;
        match outcome {
            FfiRecoveryOutcomeView::RecoveryDrainOnly => {
                guard.recovery_drain_only = true;
                guard.last_drain_status = drain_status;
                self.device_signer.clear();
                let _ = self.handle.dispatch_blocking(Intent::LockShiftChange);
                let view = self.snapshot_state(&guard);
                drop(guard);
                self.emit_state(view);
            }
            FfiRecoveryOutcomeView::ResetPinAndContinue => {
                guard.recovery_drain_only = false;
                guard.last_drain_status = None;
            }
        }
        Ok(())
    }

    fn build_sale_v2_request(
        request: FfiCheckoutRequest,
    ) -> Result<SaleV2CheckoutRequest, FfiClientError> {
        let client_intent_id: [u8; 16] =
            request
                .client_intent_id
                .as_slice()
                .try_into()
                .map_err(|_| FfiClientError::InvalidInput {
                    message: "ID intent checkout wajib berukuran 16 byte.".to_owned(),
                })?;
        let customer_id = match request.customer_id_hex.as_deref() {
            Some(h) if !h.trim().is_empty() => Some(decode_hex_16(h)?),
            _ => None,
        };
        let payment_legs = request
            .payment_legs
            .into_iter()
            .map(|leg| PaymentLegInput {
                method: to_engine_payment_method(leg.method),
                amount_minor: leg.amount_minor,
            })
            .collect();
        if request.step_up.is_some() {
            return Err(FfiClientError::InvalidInput {
                message: "Transaksi yang memerlukan persetujuan supervisor wajib menyertakan kredensial step-up.".to_owned(),
            });
        }
        Ok(SaleV2CheckoutRequest {
            client_intent_id,
            order_label: String::new(),
            price_book_code: PriceBookCode::WalkIn,
            customer_id,
            tax_mode: TaxMode::None,
            service_charge_bps: 0,
            tax_bps: 0,
            manual_discount_minor: u64::try_from(request.manual_discount_minor).unwrap_or(0),
            rounding_direction: RoundingDirection::None,
            rounding_minor: u64::try_from(request.rounding_minor).unwrap_or(0),
            cash_received_minor: request.cash_received_minor,
            payment_legs,
            containers: Vec::new(),
            container_sales_minor: 0,
            container_deposit_minor: 0,
            step_up: None,
        })
    }
}

#[uniffi::export]
impl FfiLiveEngineHandle {
    /// Creates a real Android/mobile live engine handle after strict hardware & SPKI validation.
    #[uniffi::constructor]
    pub fn new_android_live(
        config: FfiAndroidVaultConfig,
        secret_bridge: Arc<dyn FfiDeviceSecretBridge>,
        mono_clock: Arc<dyn FfiMonotonicClockBridge>,
        observer: Arc<dyn FfiEngineObserver>,
    ) -> Result<Arc<Self>, FfiClientError> {
        let (vault_dir, spki_pins) = validate_android_vault_config(&config)?;
        let ca_pem_bytes = validate_optional_ca_pem_bytes(config.ca_pem_bytes.as_deref())?;
        let tenant_id = decode_hex_16(&config.tenant_id_hex)?;
        let device_id_bytes = decode_hex_16(&config.device_id_hex)?;
        let device_id = DeviceId::from_bytes(device_id_bytes);
        let tier = if config.is_high_value_tier {
            VaultTierPolicy::HighValue
        } else {
            VaultTierPolicy::Standard
        };
        let idle_timeout_secs = if config.idle_timeout_secs == 0 {
            DEFAULT_IDLE_TIMEOUT_SECS
        } else {
            config.idle_timeout_secs
        };
        let idle_timeout_ms = idle_timeout_secs.saturating_mul(MS_PER_SEC);
        std::fs::create_dir_all(&vault_dir).map_err(|_| FfiClientError::InvalidInput {
            message: "Direktori penyimpanan vault tidak dapat dibuat.".to_owned(),
        })?;

        let mut runtime_cfg = EngineRuntimeConfig::new(
            config.store_name,
            device_id,
            tenant_id,
            vault_dir.join(PIN_STATE_V2_FILE),
            vault_dir.join(VAULT_KEYRING_V2_FILE),
            vault_dir.join(VAULT_DB_FILE),
        );
        if let Some(owner_pub) = load_owner_pub_anchor(&vault_dir)? {
            runtime_cfg = runtime_cfg.with_trusted_owner_pub(owner_pub);
        }
        let host_clock = Arc::new(bridge_to_host_clock(mono_clock.clone()));
        let time_source = BridgeTimeSource {
            mono_clock: mono_clock.clone(),
            wall: SystemTimeSource::default(),
        };
        let device_signer = UnlockableDeviceSigner::new(device_id);
        let handle = ClientEngineHandle::spawn_with_v2_options(
            runtime_cfg,
            BridgeDeviceSecretPort::new(secret_bridge.clone()),
            AndroidHardwareSecurityPort,
            device_signer.clone(),
            StdEntropyPort,
            time_source,
            VaultV2SpawnOptions {
                monotonic_clock: Some(host_clock),
                ..VaultV2SpawnOptions::default()
            },
        )
        .map_err(map_engine_error)?;

        let persisted_shift = load_persisted_active_shift(&vault_dir);
        Ok(Arc::new(Self {
            handle,
            inner: Mutex::new(LiveEngineInner {
                vault_dir,
                tenant_id,
                device_id: device_id_bytes,
                server_base_url: config.server_base_url,
                spki_pins,
                ca_pem_bytes,
                tier,
                idle_timeout_ms,
                last_activity_mono_ms: None,
                recovery_drain_only: false,
                last_drain_status: None,
                active_shift: persisted_shift,
            }),
            device_signer,
            secret_bridge,
            mono_clock,
            observer,
        }))
    }

    pub fn parse_onboarding_qr(
        &self,
        raw_uri: String,
    ) -> Result<FfiParsedOnboardingQr, FfiClientError> {
        let parsed = parse_onboarding_qr_uri(&raw_uri).map_err(map_engine_error)?;
        Ok(from_parsed_qr(&parsed))
    }

    pub fn normalize_manual_code(&self, raw_code: String) -> Result<String, FfiClientError> {
        let normalized = normalize_manual_onboarding_code(&raw_code).map_err(map_engine_error)?;
        Ok(normalized.as_str().to_owned())
    }

    pub fn enrollment_state_label(&self) -> Result<String, FfiClientError> {
        let guard = self.lock_inner()?;
        let label = match is_enrolled_on_disk(&guard.vault_dir) {
            OnboardingEnrollmentState::Unenrolled => ENROLLMENT_LABEL_UNENROLLED,
            OnboardingEnrollmentState::PendingJoin => ENROLLMENT_LABEL_PENDING_JOIN,
            OnboardingEnrollmentState::Enrolled => ENROLLMENT_LABEL_ENROLLED,
            OnboardingEnrollmentState::CorruptOrIncomplete => ENROLLMENT_LABEL_CORRUPT,
        };
        Ok(label.to_owned())
    }

    pub fn list_actor_slots(&self) -> Result<Vec<FfiActorSlotSummary>, FfiClientError> {
        let guard = self.lock_inner()?;
        let enrollment = is_enrolled_on_disk(&guard.vault_dir);
        let requires_keyring = matches!(
            enrollment,
            OnboardingEnrollmentState::Enrolled | OnboardingEnrollmentState::CorruptOrIncomplete
        );
        let secret_port = BridgeDeviceSecretPort::new(self.secret_bridge.clone());
        let Some(secret) = secret_port.load_existing_zeroized()? else {
            if requires_keyring {
                return Err(FfiClientError::EngineFailure {
                    message: "Kunci perangkat tidak ditemukan untuk brankas yang sudah aktif."
                        .to_owned(),
                });
            }
            return Ok(Vec::new());
        };
        let store = FileKeyringV2Store::new(&guard.vault_dir);
        let Some(raw) = store
            .load_bytes()
            .map_err(|_| FfiClientError::EngineFailure {
                message: "Daftar akun perangkat gagal dibaca.".to_owned(),
            })?
        else {
            if requires_keyring {
                return Err(FfiClientError::EngineFailure {
                    message:
                        "Berkas daftar akun perangkat tidak ditemukan untuk brankas yang sudah aktif."
                            .to_owned(),
                });
            }
            return Ok(Vec::new());
        };
        let keyring = decode_keyring(&raw, &secret).map_err(|_| FfiClientError::EngineFailure {
            message: "Daftar akun perangkat tidak dapat diverifikasi.".to_owned(),
        })?;
        Ok(keyring
            .slots
            .iter()
            .map(|slot| FfiActorSlotSummary {
                actor_id_hex: encode_hex_lower(&slot.actor_id.0),
                role_label: match slot.role {
                    RoleClass::Owner => "PEMILIK".to_owned(),
                    RoleClass::Cashier => "KASIR".to_owned(),
                },
                is_active: slot.status == SlotStatus::Active,
            })
            .collect())
    }

    pub fn unlock_with_pin(
        &self,
        mut pin_bytes: Vec<u8>,
        actor_id_hex: String,
    ) -> Result<FfiAppViewState, FfiClientError> {
        let pin = wrap_zeroizing_pin(core::mem::take(&mut pin_bytes));
        pin_bytes.zeroize();
        validate_pin_bytes(pin.as_slice())?;
        let actor_id = decode_hex_16(&actor_id_hex)?;
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        if guard.recovery_drain_only {
            return Err(FfiClientError::SessionLocked {
                message: "Vault sedang dalam mode drain pemulihan; transaksi baru dinonaktifkan."
                    .to_owned(),
            });
        }
        let secret_port = BridgeDeviceSecretPort::new(self.secret_bridge.clone());
        let pin_for_signer = Zeroizing::new(pin.as_slice().to_vec());
        let role = actor_role_for_slot(&guard.vault_dir, actor_id, &secret_port)?;
        let unlock_intent = match role {
            RoleClass::Cashier => Intent::UnlockVaultV2(UnlockVaultV2Request {
                actor_id: V2ActorId(actor_id),
                pin,
                cert_validity: Self::default_cert_window()?,
            }),
            RoleClass::Owner => {
                return Err(FfiClientError::InvalidInput {
                    message: "Slot pemilik harus dibuka melalui modul akses pemilik.".to_owned(),
                });
            }
        };
        if let Err(err) = self.handle.dispatch_blocking(unlock_intent) {
            self.device_signer.clear();
            return Err(map_unlock_error(err));
        }
        if let Err(err) = unlock_device_signer_from_keyring(
            &self.device_signer,
            &guard.vault_dir,
            guard.tenant_id,
            guard.device_id,
            actor_id,
            pin_for_signer.as_slice(),
            &secret_port,
        ) {
            let _ = self.handle.dispatch_blocking(Intent::LockShiftChange);
            self.device_signer.clear();
            return Err(err);
        }
        if guard.active_shift.is_none() {
            guard.active_shift = load_persisted_active_shift(&guard.vault_dir);
        }
        guard.last_activity_mono_ms = Some(now_mono_ms);
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.emit_state(view.clone());
        Ok(view)
    }

    pub fn lock_session(
        &self,
        reason: FfiSessionLockReason,
    ) -> Result<FfiAppViewState, FfiClientError> {
        let mut guard = self.lock_inner()?;
        let lock_intent = match reason {
            FfiSessionLockReason::ShiftChange => Intent::LockShiftChange,
            _ => Intent::LockIdle,
        };
        let _ = self.handle.dispatch_blocking(lock_intent);
        self.device_signer.clear();
        guard.last_activity_mono_ms = None;
        // Preserve `guard.active_shift` across screen locks so unlocking with PIN
        // returns directly to the active shift instead of forcing a duplicate `open_shift`.
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.observer.on_event(FfiEngineEvent::SessionLocked {
            reason,
            state: view.clone(),
        });
        Ok(view)
    }

    pub fn check_idle_timeout(&self) -> Result<bool, FfiClientError> {
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        let Some(last) = guard.last_activity_mono_ms else {
            return Ok(false);
        };
        if now_mono_ms < last {
            let _ = self.handle.dispatch_blocking(Intent::LockIdle);
            self.device_signer.clear();
            guard.last_activity_mono_ms = None;
            let view = self.snapshot_state(&guard);
            drop(guard);
            self.observer.on_event(FfiEngineEvent::SessionLocked {
                reason: FfiSessionLockReason::ClockRollback,
                state: view,
            });
            return Ok(true);
        }
        if now_mono_ms.saturating_sub(last) < guard.idle_timeout_ms {
            return Ok(false);
        }
        let _ = self.handle.dispatch_blocking(Intent::LockIdle);
        self.device_signer.clear();
        guard.last_activity_mono_ms = None;
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.observer.on_event(FfiEngineEvent::SessionLocked {
            reason: FfiSessionLockReason::IdleTimeout,
            state: view,
        });
        Ok(true)
    }

    pub fn current_state(&self) -> Result<FfiAppViewState, FfiClientError> {
        let guard = self.lock_inner()?;
        Ok(self.snapshot_state(&guard))
    }

    pub fn search_catalog(&self, query: String) -> Result<Vec<FfiCatalogItemView>, FfiClientError> {
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        guard.last_activity_mono_ms = Some(now_mono_ms);
        let trimmed = query.trim();
        let state = from_engine_app_view_state(&self.handle.current_state());
        if trimmed.is_empty() {
            return Ok(state.catalog);
        }
        let neuro_ids: Vec<String> = self
            .handle
            .suggest_duplicate_skus_blocking(trimmed.to_owned())
            .map(|rows| {
                rows.into_iter()
                    .map(|r| encode_hex_lower(r.item_id.as_bytes()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(merge_catalog_search_results(
            state.catalog,
            trimmed,
            &neuro_ids,
        ))
    }

    pub fn upsert_catalog_item(
        &self,
        item_name: String,
        selling_price_minor: i64,
        sku: Option<String>,
    ) -> Result<FfiCatalogItemView, FfiClientError> {
        let trimmed_name = item_name.trim();
        if trimmed_name.is_empty() {
            return Err(FfiClientError::InvalidInput {
                message: "Nama produk wajib diisi.".to_owned(),
            });
        }
        if trimmed_name.len() > MAX_CATALOG_ITEM_NAME_BYTES
            || trimmed_name.chars().any(char::is_control)
        {
            return Err(FfiClientError::InvalidInput {
                message: "Nama produk terlalu panjang atau mengandung karakter tidak valid."
                    .to_owned(),
            });
        }
        if selling_price_minor <= 0 {
            return Err(FfiClientError::InvalidInput {
                message: "Harga jual harus lebih dari Rp 0.".to_owned(),
            });
        }
        let price_u64 =
            u64::try_from(selling_price_minor).map_err(|_| FfiClientError::InvalidInput {
                message: "Harga jual tidak valid.".to_owned(),
            })?;
        if price_u64 > MAX_AMOUNT_MINOR {
            return Err(FfiClientError::InvalidInput {
                message: "Harga jual melebihi batas maksimum.".to_owned(),
            });
        }
        let normalized_sku = match sku.as_deref().map(str::trim) {
            Some("") | None => None,
            Some(s) => {
                if s.len() > MAX_CATALOG_SKU_BYTES || s.chars().any(char::is_control) {
                    return Err(FfiClientError::InvalidInput {
                        message:
                            "Kode / barcode terlalu panjang atau mengandung karakter tidak valid."
                                .to_owned(),
                    });
                }
                Some(s.to_owned())
            }
        };

        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        if guard.recovery_drain_only {
            return Err(FfiClientError::SessionLocked {
                message: "Vault sedang dalam mode pemulihan; tambah produk dinonaktifkan."
                    .to_owned(),
            });
        }
        if self.handle.current_state().vault_status != VaultUiStatus::Unlocked {
            return Err(FfiClientError::SessionLocked {
                message:
                    "Sesi kasir sedang terkunci. Buka sesi terlebih dahulu untuk menambah produk."
                        .to_owned(),
            });
        }
        let mut raw_item_id = [0u8; 16];
        StdEntropyPort
            .fill(&mut raw_item_id)
            .map_err(|_| FfiClientError::EngineFailure {
                message: "Gagal membuat identitas produk baru.".to_owned(),
            })?;
        let item_id = ItemId::from_bytes(raw_item_id);
        let item_id_hex = encode_hex_lower(&raw_item_id);

        guard.last_activity_mono_ms = Some(now_mono_ms);
        self.handle
            .dispatch_blocking(Intent::UpsertCatalogItem {
                item_id,
                sku: normalized_sku,
                item_name: Some(trimmed_name.to_owned()),
                selling_price_minor: Some(selling_price_minor),
                is_active: Some(true),
            })
            .map_err(map_engine_error)?;

        let view = self.snapshot_state(&guard);
        let created = view
            .catalog
            .iter()
            .find(|item| item.item_id_hex == item_id_hex)
            .cloned()
            .ok_or_else(|| FfiClientError::EngineFailure {
                message: "Produk berhasil disimpan tetapi gagal dimuat ulang.".to_owned(),
            })?;
        drop(guard);
        self.emit_state(view);
        Ok(created)
    }

    pub fn update_catalog_item(
        &self,
        item_id_hex: String,
        item_name: String,
        selling_price_minor: i64,
        sku: Option<String>,
    ) -> Result<FfiCatalogItemView, FfiClientError> {
        let raw_item_id = decode_hex_16(&item_id_hex)?;
        let normalized_hex = encode_hex_lower(&raw_item_id);
        let trimmed_name = Self::validate_catalog_name(&item_name)?;
        Self::validate_catalog_price(selling_price_minor)?;
        let normalized_sku = Self::validate_catalog_sku(sku)?;

        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        self.ensure_catalog_writable(guard.recovery_drain_only, "mengubah produk")?;
        if !self.is_active_catalog_item(&normalized_hex) {
            return Err(FfiClientError::InvalidInput {
                message: "Produk tidak ditemukan atau sudah dinonaktifkan.".to_owned(),
            });
        }
        guard.last_activity_mono_ms = Some(now_mono_ms);
        self.handle
            .dispatch_blocking(Intent::UpsertCatalogItem {
                item_id: ItemId::from_bytes(raw_item_id),
                sku: normalized_sku,
                item_name: Some(trimmed_name),
                selling_price_minor: Some(selling_price_minor),
                is_active: Some(true),
            })
            .map_err(map_engine_error)?;

        let view = self.snapshot_state(&guard);
        let updated = view
            .catalog
            .iter()
            .find(|item| item.item_id_hex == normalized_hex)
            .cloned()
            .ok_or_else(|| FfiClientError::EngineFailure {
                message: "Perubahan produk tersimpan tetapi gagal dimuat ulang.".to_owned(),
            })?;
        drop(guard);
        self.emit_state(view);
        Ok(updated)
    }

    pub fn set_catalog_item_active(
        &self,
        item_id_hex: String,
        is_active: bool,
    ) -> Result<(), FfiClientError> {
        let raw_item_id = decode_hex_16(&item_id_hex)?;
        let normalized_hex = encode_hex_lower(&raw_item_id);
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        self.ensure_catalog_writable(guard.recovery_drain_only, "memperbarui status produk")?;
        if !is_active && !self.is_active_catalog_item(&normalized_hex) {
            return Err(FfiClientError::InvalidInput {
                message: "Produk tidak ditemukan atau sudah dinonaktifkan.".to_owned(),
            });
        }
        guard.last_activity_mono_ms = Some(now_mono_ms);
        self.handle
            .dispatch_blocking(Intent::UpsertCatalogItem {
                item_id: ItemId::from_bytes(raw_item_id),
                sku: None,
                item_name: None,
                selling_price_minor: None,
                is_active: Some(is_active),
            })
            .map_err(map_engine_error)?;

        let view = self.snapshot_state(&guard);
        drop(guard);
        self.emit_state(view);
        Ok(())
    }

    pub fn add_to_cart_item(
        &self,
        item_id_hex: String,
        qty_scaled: u64,
    ) -> Result<FfiAppViewState, FfiClientError> {
        if qty_scaled == 0 {
            return Err(FfiClientError::InvalidInput {
                message: "Jumlah barang harus lebih dari nol.".to_owned(),
            });
        }
        let item_id = ItemId::from_bytes(decode_hex_16(&item_id_hex)?);
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        guard.last_activity_mono_ms = Some(now_mono_ms);
        self.handle
            .dispatch_blocking(Intent::AddCartItem {
                item_id,
                qty_scaled,
            })
            .map_err(map_engine_error)?;
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.emit_state(view.clone());
        Ok(view)
    }

    pub fn set_cart_item_qty(
        &self,
        item_id_hex: String,
        qty_scaled: u64,
    ) -> Result<FfiAppViewState, FfiClientError> {
        let item_id = ItemId::from_bytes(decode_hex_16(&item_id_hex)?);
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        guard.last_activity_mono_ms = Some(now_mono_ms);
        self.handle
            .dispatch_blocking(Intent::SetCartItemQty {
                item_id,
                qty_scaled,
            })
            .map_err(map_engine_error)?;
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.emit_state(view.clone());
        Ok(view)
    }

    pub fn park_active_cart(&self, label: String) -> Result<FfiAppViewState, FfiClientError> {
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        guard.last_activity_mono_ms = Some(now_mono_ms);
        self.handle
            .dispatch_blocking(Intent::ParkActiveCart {
                label: if label.trim().is_empty() {
                    None
                } else {
                    Some(label)
                },
            })
            .map_err(map_engine_error)?;
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.emit_state(view.clone());
        Ok(view)
    }

    pub fn resume_parked_cart(
        &self,
        cart_id_hex: String,
    ) -> Result<FfiAppViewState, FfiClientError> {
        let cart_id = decode_hex_16(&cart_id_hex)?;
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        guard.last_activity_mono_ms = Some(now_mono_ms);
        self.handle
            .dispatch_blocking(Intent::ResumeParkedCart { cart_id })
            .map_err(map_engine_error)?;
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.emit_state(view.clone());
        Ok(view)
    }

    pub fn checkout_cash_fast(
        &self,
        cash_received_minor: i64,
    ) -> Result<FfiAppViewState, FfiClientError> {
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        if guard.recovery_drain_only {
            return Err(FfiClientError::SessionLocked {
                message: "Vault sedang dalam mode drain pemulihan; transaksi baru ditolak."
                    .to_owned(),
            });
        }
        if self
            .handle
            .sandbox_active_blocking()
            .map_err(map_engine_error)?
        {
            return Err(FfiClientError::InvalidInput {
                message: "Mode latihan sedang aktif; transaksi produksi diblokir.".to_owned(),
            });
        }
        guard.last_activity_mono_ms = Some(now_mono_ms);
        self.handle
            .dispatch_blocking(Intent::CheckoutSale {
                cash_received_minor: Some(cash_received_minor),
            })
            .map_err(map_engine_error)?;
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.emit_state(view.clone());
        Ok(view)
    }

    pub fn checkout_with_request(
        &self,
        request: FfiCheckoutRequest,
    ) -> Result<FfiAppViewState, FfiClientError> {
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        if guard.recovery_drain_only {
            return Err(FfiClientError::SessionLocked {
                message: "Vault sedang dalam mode drain pemulihan; transaksi baru ditolak."
                    .to_owned(),
            });
        }
        if self
            .handle
            .sandbox_active_blocking()
            .map_err(map_engine_error)?
        {
            return Err(FfiClientError::InvalidInput {
                message: "Mode latihan sedang aktif; transaksi produksi diblokir.".to_owned(),
            });
        }
        let current = self.handle.current_state();
        if current.vault_status != VaultUiStatus::Unlocked
            || current.session_epoch != request.expected_session_epoch
        {
            return Err(FfiClientError::SessionLocked {
                message: "Sesi kasir telah terkunci atau epoch berubah.".to_owned(),
            });
        }
        guard.last_activity_mono_ms = Some(now_mono_ms);
        let sale_req = Self::build_sale_v2_request(request)?;
        self.handle
            .dispatch_blocking(Intent::CheckoutSaleV2(Box::new(sale_req)))
            .map_err(map_engine_error)?;
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.emit_state(view.clone());
        Ok(view)
    }

    pub fn void_sale_with_step_up(
        &self,
        original_event_id_hex: String,
        approver_actor_id_hex: String,
        mut approver_pin_bytes: Vec<u8>,
    ) -> Result<FfiAppViewState, FfiClientError> {
        let pin = wrap_zeroizing_pin(core::mem::take(&mut approver_pin_bytes));
        approver_pin_bytes.zeroize();
        validate_pin_bytes(pin.as_slice())?;
        let parent_event_id = EventId::from_bytes(decode_hex_16(&original_event_id_hex)?);
        let approver_actor_id = ActorId::from_bytes(decode_hex_16(&approver_actor_id_hex)?);
        let now_mono_ms = self.read_mono_ms()?;
        let mut guard = self.lock_inner()?;
        guard.last_activity_mono_ms = Some(now_mono_ms);
        self.handle
            .dispatch_step_up_v2_blocking(StepUpWithPinV2Request {
                approver_actor_id: Some(approver_actor_id),
                pin,
                allow_owner_fallback: true,
                allowed_supervisor_actor_ids: Some(vec![approver_actor_id]),
                action: StepUpV2Action::VoidSale { parent_event_id },
            })
            .map_err(map_engine_error)?;
        let view = self.snapshot_state(&guard);
        drop(guard);
        self.emit_state(view.clone());
        Ok(view)
    }

    pub fn toggle_sandbox_mode(&self, enabled: bool) -> Result<bool, FfiClientError> {
        let _guard = self.lock_inner()?;
        if enabled {
            self.handle
                .enter_sandbox_mode_blocking()
                .map_err(map_engine_error)?;
            Ok(true)
        } else {
            self.handle
                .exit_sandbox_mode_blocking()
                .map_err(map_engine_error)?;
            Ok(false)
        }
    }

    pub fn gamma5_snapshot(&self) -> Result<FfiGamma5SnapshotView, FfiClientError> {
        let _guard = self.lock_inner()?;
        if self.handle.current_state().vault_status != VaultUiStatus::Unlocked {
            return Ok(FfiGamma5SnapshotView::default());
        }
        let status_opt = self
            .handle
            .sandbox_status_blocking()
            .map_err(map_engine_error)?;
        let (is_active, catalog_items_loaded, training_tx_count) = match status_opt {
            Some((cat, tx)) => (
                true,
                u64::try_from(cat).unwrap_or(0),
                u64::try_from(tx).unwrap_or(0),
            ),
            None => (false, 0, 0),
        };
        let snap = FfiGamma5SnapshotView {
            sandbox_status: Some(FfiSandboxStatusView {
                active: is_active,
                watermark: if is_active {
                    Some("[LATIHAN — BUKAN STRUK RESMI]".to_owned())
                } else {
                    None
                },
                catalog_items_loaded,
                training_tx_count,
            }),
            ..FfiGamma5SnapshotView::default()
        };
        Ok(snap)
    }

    /// Triggers a single Jalur A sync cycle using configured `server_base_url` + SPKI pins.
    pub fn trigger_sync_once(&self) -> Result<FfiAppViewState, FfiClientError> {
        let guard = self.lock_inner()?;
        if guard.server_base_url.is_empty() || guard.spki_pins.pins().len() < 2 {
            return Err(FfiClientError::NetworkError {
                message: "Konfigurasi server sinkronisasi belum lengkap.".to_owned(),
            });
        }
        if guard.ca_pem_bytes.as_deref().is_some_and(<[u8]>::is_empty) {
            return Err(FfiClientError::InvalidInput {
                message: "Bundle CA PEM tidak boleh kosong.".to_owned(),
            });
        }
        match self.handle.dispatch_blocking(Intent::SyncNow) {
            Ok(_) => Ok(self.snapshot_state(&guard)),
            Err(ClientEngineError::InvalidConfig(msg)) => {
                Err(FfiClientError::NetworkError { message: msg })
            }
            Err(err) => Err(map_engine_error(err)),
        }
    }

    /// Opens a cashier shift and records a real signed `shift_open` event into SQLCipher.
    pub fn open_shift(
        &self,
        opening_cash_minor: u64,
        location_id_hex: Option<String>,
    ) -> Result<FfiActiveShiftView, FfiClientError> {
        if opening_cash_minor == 0 {
            return Err(FfiClientError::InvalidInput {
                message: "Modal awal laci harus lebih dari Rp 0.".to_owned(),
            });
        }
        let location_bytes = match location_id_hex.as_deref() {
            Some(hex) if !hex.trim().is_empty() => Some(decode_hex_16(hex)?),
            _ => None,
        };
        let now_mono_ms = self.read_mono_ms()?;
        let opened_at_micros = SystemTimeSource::default().now_unix_micros();
        let mut guard = self.lock_inner()?;
        if guard.recovery_drain_only {
            return Err(FfiClientError::SessionLocked {
                message: "Vault sedang dalam mode drain pemulihan; buka shift dinonaktifkan."
                    .to_owned(),
            });
        }
        if guard.active_shift.is_none() {
            guard.active_shift = load_persisted_active_shift(&guard.vault_dir);
        }
        if guard.active_shift.is_some() {
            return Err(FfiClientError::InvalidInput {
                message: "Shift masih aktif. Lanjutkan transaksi atau tutup shift terlebih dahulu."
                    .to_owned(),
            });
        }
        let effective_location = location_bytes.unwrap_or(guard.tenant_id);
        self.handle
            .dispatch_blocking(Intent::OpenShift {
                opening_cash_minor,
                location_id: Some(effective_location),
            })
            .map_err(map_engine_error)?;
        guard.last_activity_mono_ms = Some(now_mono_ms);
        let cash_i64 = i64::try_from(opening_cash_minor).unwrap_or(i64::MAX);
        let shift_view = FfiActiveShiftView {
            shift_id_hex: encode_hex_lower(&guard.device_id),
            location_id_hex: encode_hex_lower(&effective_location),
            opening_cash_minor,
            opening_cash_formatted: crate::formatting::format_idr_minor(cash_i64),
            opened_at_micros,
        };
        let _ = persist_active_shift(&guard.vault_dir, &shift_view);
        guard.active_shift = Some(shift_view.clone());
        Ok(shift_view)
    }

    /// Returns the currently active shift view for the unlocked session (if opened).
    /// Returns `None` while the vault is locked so shift details never leak to locked UI.
    pub fn active_shift_status(&self) -> Result<Option<FfiActiveShiftView>, FfiClientError> {
        let guard = self.lock_inner()?;
        if self.handle.current_state().vault_status != VaultUiStatus::Unlocked {
            return Ok(None);
        }
        Ok(guard.active_shift.clone())
    }

    pub fn outbox_drain_status(&self) -> Result<FfiOutboxDrainStatus, FfiClientError> {
        let guard = self.lock_inner()?;
        if let Some(drain) = guard.last_drain_status {
            return Ok(to_ffi_outbox_drain(drain));
        }
        let outbox = self.handle.current_state().outbox;
        Ok(to_ffi_outbox_drain(OutboxDrainStatus {
            pending_count: outbox.pending_count,
            sent_count: outbox.sent_count,
            unrecoverable_needs_recovery_count: outbox.needs_recovery_count,
        }))
    }
}

impl FfiLiveEngineHandle {
    fn ensure_catalog_writable(
        &self,
        recovery_drain_only: bool,
        action: &str,
    ) -> Result<(), FfiClientError> {
        if recovery_drain_only {
            return Err(FfiClientError::SessionLocked {
                message: format!("Vault sedang dalam mode pemulihan; {action} dinonaktifkan."),
            });
        }
        if self.handle.current_state().vault_status != VaultUiStatus::Unlocked {
            return Err(FfiClientError::SessionLocked {
                message: format!(
                    "Sesi kasir sedang terkunci. Buka sesi terlebih dahulu untuk {action}."
                ),
            });
        }
        Ok(())
    }

    fn is_active_catalog_item(&self, item_id_hex: &str) -> bool {
        from_engine_app_view_state(&self.handle.current_state())
            .catalog
            .iter()
            .any(|item| item.item_id_hex == item_id_hex && item.is_active)
    }

    fn validate_catalog_name(item_name: &str) -> Result<String, FfiClientError> {
        let trimmed = item_name.trim();
        if trimmed.is_empty() {
            return Err(FfiClientError::InvalidInput {
                message: "Nama produk wajib diisi.".to_owned(),
            });
        }
        if trimmed.len() > MAX_CATALOG_ITEM_NAME_BYTES || trimmed.chars().any(char::is_control) {
            return Err(FfiClientError::InvalidInput {
                message: "Nama produk terlalu panjang atau mengandung karakter tidak valid."
                    .to_owned(),
            });
        }
        Ok(trimmed.to_owned())
    }

    fn validate_catalog_price(selling_price_minor: i64) -> Result<(), FfiClientError> {
        if selling_price_minor <= 0 {
            return Err(FfiClientError::InvalidInput {
                message: "Harga jual harus lebih dari Rp 0.".to_owned(),
            });
        }
        let price_u64 =
            u64::try_from(selling_price_minor).map_err(|_| FfiClientError::InvalidInput {
                message: "Harga jual tidak valid.".to_owned(),
            })?;
        if price_u64 > MAX_AMOUNT_MINOR {
            return Err(FfiClientError::InvalidInput {
                message: "Harga jual melebihi batas maksimum.".to_owned(),
            });
        }
        Ok(())
    }

    fn validate_catalog_sku(sku: Option<String>) -> Result<Option<String>, FfiClientError> {
        match sku.as_deref().map(str::trim) {
            Some("") | None => Ok(None),
            Some(s) => {
                if s.len() > MAX_CATALOG_SKU_BYTES || s.chars().any(char::is_control) {
                    return Err(FfiClientError::InvalidInput {
                        message:
                            "Kode / barcode terlalu panjang atau mengandung karakter tidak valid."
                                .to_owned(),
                    });
                }
                Ok(Some(s.to_owned()))
            }
        }
    }
}

/// Maps unlock-stage engine errors, labelling bundle-format failures as `pembukaan sesi vault`.
fn map_unlock_error(err: ClientEngineError) -> FfiClientError {
    if matches!(
        err,
        ClientEngineError::VaultV2(
            atago_core::vault_v2::error::VaultV2Error::InvalidBundle
                | atago_core::vault_v2::error::VaultV2Error::InvalidKeyring
        )
    ) {
        return FfiClientError::EngineFailure {
            message: format!("Pembukaan sesi vault gagal: {err}"),
        };
    }
    map_engine_error(err)
}

fn map_engine_error(err: ClientEngineError) -> FfiClientError {
    match err {
        ClientEngineError::VaultLocked | ClientEngineError::SessionLocked(_) => {
            FfiClientError::SessionLocked {
                message: err.to_string(),
            }
        }
        ClientEngineError::PinWipeRequired => FfiClientError::SessionLocked {
            message: "Vault terkunci setelah batas percobaan PIN gagal.".to_owned(),
        },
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

fn merge_catalog_search_results(
    catalog: Vec<FfiCatalogItemView>,
    trimmed_query: &str,
    neuro_ids: &[String],
) -> Vec<FfiCatalogItemView> {
    let q_lower = trimmed_query.to_ascii_lowercase();
    let mut slots: Vec<Option<FfiCatalogItemView>> = catalog.into_iter().map(Some).collect();
    let mut merged = Vec::with_capacity(slots.len());

    for target_id in neuro_ids {
        if let Some(pos) = slots.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|item| item.is_active && item.item_id_hex == *target_id)
        }) {
            if let Some(item) = slots.get_mut(pos).and_then(Option::take) {
                merged.push(item);
            }
        }
    }
    for slot in &mut slots {
        let matches_text = slot.as_ref().is_some_and(|item| {
            item.is_active
                && (item
                    .item_name
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().contains(&q_lower))
                    || item
                        .sku
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(&q_lower)))
        });
        if matches_text {
            if let Some(item) = slot.take() {
                merged.push(item);
            }
        }
    }
    merged
}
