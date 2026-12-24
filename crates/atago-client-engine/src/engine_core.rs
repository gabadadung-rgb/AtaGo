//! Single-source-of-truth unidirectional client state engine (`ADR-0122`, `ADR-0137`).

mod blackbox_hooks;
pub mod fulfillment_flows;
pub mod grosir_audit_flows;
pub mod grosir_flows;
pub(crate) mod lan_sync;
mod neuro_deferred_flows;
mod neuro_draft_flows;
mod neuro_host;
mod onboarding_flows;
mod owner_vault_flows;
mod parked_carts_hooks;
pub mod phone_rescue;
pub mod pii_ops;
mod ppob_flows;
mod ppob_online_flows;
mod preset_flows;
mod provisional_sku_flows;
mod review_inbox_flows;
mod sale_v2_flows;
pub mod sandbox_flows;
mod special_flows;
mod tender_saga_flows;
mod tender_saga_seal;
mod tender_saga_support;
mod tender_saga_takeover_flows;
mod vault_v2_flows;
mod vault_v2_session;
pub mod vault_v2_step_up;
mod vault_v2_unlock;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::blackbox::BlackboxCode;
use crate::blackbox_runtime::BlackboxRuntime;
use crate::blackbox_seal::BlackboxContext;
use crate::lan_registry::LanSessionRegistry;
use atago_core::actor_record::ActorStatus;
use atago_core::admit_profile::AdmitProfile;
use atago_core::capability_check::{check_certificate, CertificateInput};
use atago_core::catalog_lww::{
    parse_catalog_item_upsert_payload, parse_catalog_price_update_payload,
    EVENT_TYPE_CATALOG_ITEM_UPSERT, EVENT_TYPE_CATALOG_PRICE_UPDATE, KEY_IS_ACTIVE, KEY_ITEM_ID,
    KEY_ITEM_NAME, KEY_SELLING_PRICE_MINOR, KEY_SKU, MAX_CATALOG_ITEM_NAME_BYTES,
    MAX_CATALOG_SKU_BYTES,
};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, KEY_ACTOR_ID, KEY_APPROVER_ACTOR_ID, KEY_PAYLOAD,
    MAX_AMOUNT_MINOR, VAULT_DEK_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_vault_sql::vacuum::VacuumStepReport;

use crate::storage_maintenance::maintenance_due;
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::{
    encode_sale_body, encode_sale_reversal_body, parse_sale_payload, DecodedSale, SaleItemLine,
    SaleJournalIds, SaleReversalSpec, SaleSpec, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL,
    POS_M1_SCHEMA_VERSION,
};
use atago_core::signature::validate_ed25519_enrollment_key;
use atago_core::signer::{ActorSignerPort, DeviceSignerPort, SoftwareEd25519ActorSigner};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{ProtectionAssessment, ProtectionLevel};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_platform::{
    DynSecretMemoryLocker, LockedActorSigner, LockedMldsa65DeviceSigner, MemlockStatus,
    OsMonotonicClock, OsSecretMemoryLocker, SharedLockedKeyPage, UnsupportedDeviceSecretDestroyer,
};
use atago_vault_sql::guarded::{GuardedDb, MldsaGuardOpen};
use atago_vault_sql::projection::{
    LocalCatalogCacheRow, LwwCatalogEpochCheckpoint, LwwCatalogSnapshotItem, LwwServerTailEvent,
};
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use atago_vault_sql::recovery::{
    OutboxEntry, OutboxStatus, ResignInput, StoredOutboxEnvelope, SyncEventStatus, SyncStatusReply,
};
use atago_vault_store::io::StdIo;
use atago_vault_store::provision::provision_vault_with_options;
use atago_vault_store::state_store::FilePinStateStore;
use atago_vault_store::DiskVault;
use zeroize::Zeroizing;

use crate::constants::{
    MAX_CART_LINES, MAX_SYNC_BATCH_EVENTS, OWNER_HPP_CAPABILITY_ACTION,
    ROSTER_REFRESH_MIN_INTERVAL_MICROS,
};
use crate::edc_port::EdcTerminalPort;
use crate::error::ClientEngineError;
use crate::lan_certificate::DynamicRosterVerifier;
use crate::lan_transport::{LanSession, LanTransportError};
use crate::peer_ingest::PeerClockInputs;
use crate::peer_roster::{
    evaluate_roster_freshness, RosterOwnerKeyStatus, RosterSaveOutcome, StoreRosterSnapshot,
    StoredStoreRoster,
};
use crate::peer_verify::{
    pos_type_registry, verify_and_ingest_peer_event, PeerVerifyError, VerifiedPeerIngestOutcome,
};
use crate::receipt::{
    build_receipt_view, BuildReceiptInput, ReceiptKind, ReceiptLineView, ReceiptViewState,
};
use crate::session::{Cashier, Owner, OwnerCostItemView, Session, SessionRoleKind};
use crate::types::{
    AppViewState, CartLineView, CartViewState, CatalogItemView, EngineEvent, EngineRuntimeConfig,
    Intent, OutboxSummaryView, OwnerSessionProof, RecoverableEventView, SessionLockReason,
    SyncReport, TimeSource, UnlockOwnerVaultRequest, VaultUiStatus,
};
use crate::wire_client::{ClientIngestOutcome, JalurASyncClient, RosterFetchOutcome};

#[derive(Clone)]
enum CatalogBase {
    SnapshotLww(Vec<LwwCatalogSnapshotItem>),
    EpochLww {
        checkpoint: Option<Box<LwwCatalogEpochCheckpoint>>,
        server_tail: Vec<LwwServerTailEvent>,
    },
}

type CatalogLabelMap = BTreeMap<ItemId, (Option<String>, String)>;

#[derive(Clone)]
pub(super) struct CachedIntentReceipt {
    pub(super) digest: [u8; 32],
    pub(super) cart: BTreeMap<ItemId, u64>,
    pub(super) receipt: ReceiptViewState,
}
pub(crate) type EngineGuard = GuardedDb<
    LockedActorSigner<DynSecretMemoryLocker>,
    LockedMldsa65DeviceSigner<DynSecretMemoryLocker>,
>;

struct PageBackedVaultSession<'a> {
    vault: &'a mut DiskVault<StdIo>,
    key_page: &'a SharedLockedKeyPage<DynSecretMemoryLocker>,
}

impl VaultSessionPort for PageBackedVaultSession<'_> {
    fn with_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        self.vault.require_unlocked(now)?;
        self.key_page.with_dek(f)
    }

    fn state(&mut self, now: MonotonicMicros) -> LockState {
        self.vault.state(now)
    }

    fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.vault.require_unlocked(now)
    }

    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.vault.touch(now)
    }

    fn lock_on_shift_change(&mut self) {
        self.vault.lock_on_shift_change();
        self.key_page.zeroize_and_unlock();
    }

    fn take_key_wipe_request(&mut self) -> bool {
        let signal = self.vault.take_key_wipe_request();
        if signal {
            self.key_page.zeroize_and_unlock();
        }
        signal
    }
}

enum ActiveSession {
    Cashier(Session<Cashier>),
    Owner(Session<Owner>),
}

impl ActiveSession {
    fn role_kind(&self) -> SessionRoleKind {
        match self {
            Self::Cashier(s) => s.role_kind(),
            Self::Owner(s) => s.role_kind(),
        }
    }

    fn actor_id(&self) -> ActorId {
        match self {
            Self::Cashier(s) => s.actor_id(),
            Self::Owner(s) => s.actor_id(),
        }
    }

    fn cert_validity(&self) -> CertValidityWindow {
        match self {
            Self::Cashier(s) => s.cert_validity(),
            Self::Owner(s) => s.cert_validity(),
        }
    }

    fn protection_level(&self) -> ProtectionLevel {
        match self {
            Self::Cashier(s) => s.protection_level(),
            Self::Owner(s) => s.protection_level(),
        }
    }

    fn protection_label(&self) -> Option<String> {
        match self {
            Self::Cashier(s) => s.protection_label().map(str::to_owned),
            Self::Owner(s) => s.protection_label().map(str::to_owned),
        }
    }

    fn last_seen_monotonic(&self) -> u64 {
        match self {
            Self::Cashier(s) => s.last_seen_monotonic(),
            Self::Owner(s) => s.last_seen_monotonic(),
        }
    }

    fn touch_monotonic(&mut self, now_u64: u64) {
        match self {
            Self::Cashier(s) => s.touch_monotonic(now_u64),
            Self::Owner(s) => s.touch_monotonic(now_u64),
        }
    }
}

struct UnlockedGuardOutcome {
    guard: EngineGuard,
    key_page: SharedLockedKeyPage<DynSecretMemoryLocker>,
    actor_id: ActorId,
    protection_level: ProtectionLevel,
    protection_label: Option<String>,
}

/// Prepared non-borrowing sync snapshot allowing worker network I/O to yield on `SessionLocked`.
pub(crate) struct PreparedSyncStep {
    pub(crate) epoch: u64,
    pub(crate) client: JalurASyncClient,
    pub(crate) pending_batch: Vec<StoredOutboxEnvelope>,
    pub(crate) poll_ids: Vec<EventId>,
}

/// Execution result of one intent processed by [`ClientEngineCore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchOutput {
    pub state: AppViewState,
    pub events: Vec<EngineEvent>,
}

/// Core client engine managing vault gate, SQLCipher, cart, signing, projection, and sync.
pub struct ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    config: EngineRuntimeConfig,
    secret_port: S,
    security_port: P,
    device_signer: D,
    entropy: E,
    time_source: T,
    store: FilePinStateStore<StdIo>,
    vault: DiskVault<StdIo>,
    secret_locker: DynSecretMemoryLocker,
    key_page: Option<SharedLockedKeyPage<DynSecretMemoryLocker>>,
    owner_dek_page: Option<SharedLockedKeyPage<DynSecretMemoryLocker>>,
    mono_clock: Arc<dyn atago_core::vault_v2::ports::MonotonicClockPort>,
    destroy_port: Box<dyn atago_core::vault_v2::ports::DeviceSecretDestroyPort>,
    last_anchored_server_us: Option<i64>,
    vault_v2_policy: Option<atago_core::vault_v2::pin_policy::PinFailurePolicy>,
    vault_v2_expected_kdf: Option<atago_core::argon2id::KdfParams>,
    presealed_mldsa_blob: Option<atago_core::mldsa_blob::MldsaSeedBlob>,
    active_locked_actor: Option<LockedActorSigner<DynSecretMemoryLocker>>,
    last_seen_occurred_at_micros: Option<i64>,
    v2_idle_tracker: Option<vault_v2_session::V2IdleTracker>,
    guard: Option<EngineGuard>,
    owner_guard: Option<atago_vault_sql::owner_vault::OwnerGuardedDb>,
    active_session: Option<ActiveSession>,
    last_lock_reason: Option<SessionLockReason>,
    session_epoch: u64,
    catalog_base: CatalogBase,
    quarantined_ids: BTreeSet<EventId>,
    cart: BTreeMap<ItemId, u64>,
    receipt_seq_counter: u64,
    intent_receipts: BTreeMap<[u8; 16], CachedIntentReceipt>,
    last_receipt: Option<ReceiptViewState>,
    active_ppob_intent: Option<crate::ppob_types::ClientPpobIntentSnapshot>,
    last_ppob_receipt_intent_id: Option<[u8; atago_core::constants::UUID_LEN]>,
    last_sync_error: Option<String>,
    sync_client: Option<JalurASyncClient>,
    edc_port: Option<Arc<dyn EdcTerminalPort>>,
    lan_roster_verifier: Option<Arc<DynamicRosterVerifier>>,
    lan_registry: LanSessionRegistry,
    last_storage_maintenance_micros: Option<u64>,
    blackbox: BlackboxRuntime,
    neuro_host: neuro_host::NeuroHostState,
    pii_ram_index: crate::pii_ram_index::PiiRamIndex,
    sandbox: Option<crate::sandbox::SandboxSessionState>,
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub fn open(
        config: EngineRuntimeConfig,
        secret_port: S,
        security_port: P,
        device_signer: D,
        entropy: E,
        time_source: T,
    ) -> Result<Self, ClientEngineError> {
        if device_signer.device_id() != config.device_id {
            return Err(ClientEngineError::InvalidConfig(
                "device_signer.device_id tidak cocok dengan config.device_id".to_owned(),
            ));
        }
        if let Some(roster_pub) = config.trusted_server_roster_pub.as_ref() {
            validate_ed25519_enrollment_key(roster_pub).map_err(|_| {
                ClientEngineError::InvalidConfig(
                    "trusted_server_roster_pub tidak valid atau lemah".to_owned(),
                )
            })?;
        }
        if let Some(owner_pub) = config.trusted_owner_pub.as_ref() {
            validate_ed25519_enrollment_key(owner_pub).map_err(|_| {
                ClientEngineError::InvalidConfig(
                    "trusted_owner_pub tidak valid atau lemah".to_owned(),
                )
            })?;
        }
        let sync_client = match config.jalur_a.as_ref() {
            Some(cfg) => Some(JalurASyncClient::from_config(
                cfg,
                &config.tenant_id,
                &config.device_id,
            )?),
            None => None,
        };
        let sandbox_base = match config.db_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => std::path::PathBuf::from("."),
        };
        // Startup crash recovery (P5): sweep leftover sandbox files/-wal/-shm before opening.
        let _ = crate::sandbox::cleanup_sandbox_dir_safely(&sandbox_base);
        let store = FilePinStateStore::open(
            config.pin_state_path.clone(),
            config.dek_blob_path.clone(),
            StdIo,
        );
        let vault = DiskVault::open(store.clone(), config.idle_timeout_secs)?;
        let initial_reason = vault
            .is_wipe_required()
            .then_some(SessionLockReason::PinWipe);
        let mut blackbox = BlackboxRuntime::new(
            config.dek_blob_path.clone(),
            BlackboxContext {
                device_id: *config.device_id.as_bytes(),
                tenant_id: config.tenant_id,
            },
        );
        blackbox.record(
            time_source.now_monotonic_micros(),
            BlackboxCode::EngineOpened,
            0,
        );
        Ok(Self {
            config,
            secret_port,
            security_port,
            device_signer,
            entropy,
            time_source,
            store,
            vault,
            secret_locker: Arc::new(OsSecretMemoryLocker),
            key_page: None,
            owner_dek_page: None,
            mono_clock: Arc::new(OsMonotonicClock),
            destroy_port: Box::new(UnsupportedDeviceSecretDestroyer),
            last_anchored_server_us: None,
            vault_v2_policy: None,
            vault_v2_expected_kdf: None,
            presealed_mldsa_blob: None,
            active_locked_actor: None,
            last_seen_occurred_at_micros: None,
            v2_idle_tracker: None,
            guard: None,
            owner_guard: None,
            active_session: None,
            last_lock_reason: initial_reason,
            session_epoch: 0,
            catalog_base: CatalogBase::SnapshotLww(Vec::new()),
            quarantined_ids: BTreeSet::new(),
            cart: BTreeMap::new(),
            receipt_seq_counter: 0,
            intent_receipts: BTreeMap::new(),
            last_receipt: None,
            active_ppob_intent: None,
            last_ppob_receipt_intent_id: None,
            last_sync_error: None,
            sync_client,
            edc_port: None,
            lan_roster_verifier: None,
            lan_registry: LanSessionRegistry::new(),
            last_storage_maintenance_micros: None,
            blackbox,
            neuro_host: neuro_host::NeuroHostState::default(),
            pii_ram_index: crate::pii_ram_index::PiiRamIndex::new(),
            sandbox: None,
        })
    }

    /// Returns a read-only reference to the zeroized in-memory PII search index.
    pub fn pii_ram_index(&self) -> &crate::pii_ram_index::PiiRamIndex {
        &self.pii_ram_index
    }

    /// Returns a mutable reference to the zeroized in-memory PII search index.
    pub fn pii_ram_index_mut(&mut self) -> &mut crate::pii_ram_index::PiiRamIndex {
        &mut self.pii_ram_index
    }

    pub fn set_lan_roster_verifier(&mut self, verifier: Arc<DynamicRosterVerifier>) {
        self.lan_roster_verifier = Some(verifier);
    }

    /// Injects an Integrated ECR terminal port (`RFC 12B-4 §2.3` Mode 2).
    pub fn set_edc_terminal_port(&mut self, port: Arc<dyn EdcTerminalPort>) {
        self.edc_port = Some(port);
    }

    /// Shares the registry the handle registers LAN sessions in, so a vault lock can close them.
    pub fn set_lan_session_registry(&mut self, registry: LanSessionRegistry) {
        self.lan_registry = registry;
    }

    /// Overrides the OS secret memory locker used for subsequent vault unlocks (tests / platform HAL).
    pub fn set_secret_memory_locker(&mut self, locker: DynSecretMemoryLocker) {
        self.secret_locker = locker;
    }

    /// Builder variant overriding the OS secret memory locker before unlocking.
    pub fn with_secret_memory_locker(mut self, locker: DynSecretMemoryLocker) -> Self {
        self.secret_locker = locker;
        self
    }

    /// Current RAM key-page locking status while unlocked, or `None` when locked.
    pub fn memlock_status(&self) -> Option<MemlockStatus> {
        self.key_page.as_ref().map(SharedLockedKeyPage::status)
    }

    /// Public ML-DSA-65 device key (public half only). Fails closed while the vault is locked.
    pub fn device_mldsa65_public_key(
        &mut self,
    ) -> Result<[u8; atago_core::constants::MLDSA65_PUBKEY_LEN], ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        self.guard
            .as_ref()
            .and_then(|guard| guard.mldsa_public_key())
            .ok_or(ClientEngineError::VaultLocked)
    }

    pub fn view_state(&self) -> AppViewState {
        self.build_view_state()
    }

    /// Reads one locally recorded signed envelope CBOR while the vault is unlocked (Zero-HPP).
    pub fn read_recorded_envelope(
        &mut self,
        event_id: &EventId,
    ) -> Result<Option<Vec<u8>>, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        Ok(guard.read_local_event_cbor(event_id)?)
    }

    /// Reads the inner deterministic CBOR payload of one locally recorded event while unlocked.
    pub fn read_recorded_payload(
        &mut self,
        event_id: &EventId,
    ) -> Result<Option<Vec<u8>>, ClientEngineError> {
        let Some(envelope) = self.read_recorded_envelope(event_id)? else {
            return Ok(None);
        };
        Ok(Some(extract_envelope_payload(&envelope)?))
    }

    /// Current unlocked typestate role, or `None` while the vault is locked.
    pub fn session_role(&self) -> Option<SessionRoleKind> {
        self.active_session.as_ref().map(ActiveSession::role_kind)
    }

    /// Active compile-time Zero-HPP cashier session handle when unlocked as `Cashier`.
    pub fn active_cashier_session(&self) -> Option<&Session<Cashier>> {
        match self.active_session.as_ref() {
            Some(ActiveSession::Cashier(s)) => Some(s),
            Some(ActiveSession::Owner(_)) | None => None,
        }
    }

    /// Reads the owner cost snapshot persisted in `owner_vault.db` (`RFC owner-vault-split-v1`).
    /// Owner sessions only. It does not load anything into the RAM session.
    pub fn read_owner_cost_snapshot(
        &mut self,
    ) -> Result<Option<atago_vault_sql::snapshot::OwnerSnapshotBytes>, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        match self.active_session.as_ref() {
            Some(ActiveSession::Owner(_)) => {}
            Some(ActiveSession::Cashier(_)) => return Err(ClientEngineError::OwnerRoleRequired),
            None => return Err(ClientEngineError::VaultLocked),
        }
        let snapshot = self.read_owner_snapshot_from_owner_vault()?;
        self.touch_unlocked(now)?;
        Ok(snapshot)
    }

    /// Reads the cashier-safe catalog snapshot written by the last projection rebuild (ADR-0164).
    pub fn read_catalog_snapshot(
        &mut self,
    ) -> Result<Option<atago_vault_sql::snapshot::CatalogSnapshotBytes>, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        Ok(guard.read_catalog_snapshot()?)
    }

    /// Fail-closed accessor for `Session<Owner>`: locks/rejects on timeout, rollback, lock, or `Cashier`.
    pub fn active_owner_session(&mut self) -> Result<&Session<Owner>, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        match self.active_session.as_ref() {
            Some(ActiveSession::Owner(owner)) => Ok(owner),
            Some(ActiveSession::Cashier(_)) => Err(ClientEngineError::OwnerRoleRequired),
            None => Err(ClientEngineError::VaultLocked),
        }
    }

    /// Downgrades an active owner session to `Session<Cashier>`, zeroizing owner HPP RAM buffers.
    pub fn downgrade_to_cashier(&mut self) -> Result<Session<Cashier>, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        self.apply_downgrade_to_cashier()
    }

    /// Checks whether the vault transitioned from unlocked to locked (idle 5m / clock rollback).
    pub fn poll_lock_state(&mut self) -> Option<EngineEvent> {
        self.blackbox_tick();
        let now_u64 = self.time_source.now_monotonic_micros();
        let now = MonotonicMicros(now_u64);
        self.active_session.as_ref()?;
        let state = if let Some(guard) = self.guard.as_mut() {
            match (self.v2_idle_tracker.as_mut(), self.key_page.as_ref()) {
                (Some(tracker), Some(page)) => {
                    let mut v2_session = vault_v2_session::V2VaultSession {
                        tracker,
                        key_page: page,
                    };
                    guard.sync_lock(&mut v2_session, now)
                }
                (None, Some(page)) => {
                    let mut page_session = PageBackedVaultSession {
                        vault: &mut self.vault,
                        key_page: page,
                    };
                    guard.sync_lock(&mut page_session, now)
                }
                _ => guard.sync_lock(&mut self.vault, now),
            }
        } else {
            self.vault.state(now)
        };
        let owner_locked = self.sync_owner_guard_lock(now);
        if state == LockState::Locked || owner_locked {
            let reason = self.detect_lock_reason(now_u64);
            self.clear_ram_session(reason);
            return Some(EngineEvent::SessionLocked {
                reason,
                state: self.build_view_state(),
            });
        }
        if let Some(session) = self.active_session.as_mut() {
            session.touch_monotonic(now_u64);
        }
        None
    }

    /// Runs one bounded SQLCipher `incremental_vacuum` step (`SAD §6.1` item 4, `ADR-0165` K3-beta).
    ///
    /// Housekeeping for the worker tick, to be called right after `poll_lock_state` reported no
    /// lock. It is inert while locked, never touches the idle timer, and is throttled by
    /// `STORAGE_MAINTENANCE_MIN_INTERVAL_MICROS`. It never runs inside a sale commit.
    pub fn run_storage_maintenance_tick(
        &mut self,
    ) -> Result<Option<VacuumStepReport>, ClientEngineError> {
        let now_micros = self.time_source.now_monotonic_micros();
        if self.active_session.is_none()
            || !maintenance_due(self.last_storage_maintenance_micros, now_micros)
        {
            return Ok(None);
        }
        let Some(guard) = self.guard.as_ref() else {
            return Ok(None);
        };
        self.last_storage_maintenance_micros = Some(now_micros);
        let outcome = guard.run_storage_maintenance();
        if outcome.is_err() {
            self.blackbox_record(BlackboxCode::MaintenanceFailed, 0);
        }
        Ok(outcome?)
    }

    /// Locks the vault immediately on shift change and wipes DEK & actor key from RAM.
    pub fn lock_shift_change(&mut self) -> DispatchOutput {
        self.clear_auto_idle_cart_before_shift_change();
        self.discard_uncommitted_sagas_before_shift_change();
        self.lock_owner_guard_on_shift_change();
        if let Some(guard) = self.guard.as_mut() {
            match self.key_page.as_ref() {
                Some(page) => {
                    let mut page_session = PageBackedVaultSession {
                        vault: &mut self.vault,
                        key_page: page,
                    };
                    guard.lock_on_shift_change(&mut page_session);
                }
                None => guard.lock_on_shift_change(&mut self.vault),
            }
        } else {
            self.vault.lock_on_shift_change();
        }
        self.clear_ram_session(SessionLockReason::ShiftChange);
        let state = self.build_view_state();
        let events = vec![
            EngineEvent::SessionLocked {
                reason: SessionLockReason::ShiftChange,
                state: state.clone(),
            },
            EngineEvent::StateUpdated(state.clone()),
        ];
        DispatchOutput { state, events }
    }

    /// Dispatches one non-network UI intent synchronously against the local vault.
    pub fn dispatch_local(
        &mut self,
        intent: Intent,
    ) -> Result<DispatchOutput, (ClientEngineError, Vec<EngineEvent>)> {
        let mut events = Vec::new();
        if let Some(lock_evt) = self.poll_lock_state() {
            let reason = match &lock_evt {
                EngineEvent::SessionLocked { reason, .. } => *reason,
                _ => SessionLockReason::IdleTimeout,
            };
            events.push(lock_evt);
            if !matches!(
                intent,
                Intent::UnlockVault(_)
                    | Intent::UnlockOwnerVault(_)
                    | Intent::ProvisionVault(_)
                    | Intent::EnrollOwnerV2(_)
                    | Intent::UnlockVaultV2(_)
                    | Intent::UnlockOwnerVaultV2(_)
                    | Intent::ChangeOwnerPinV2(_)
                    | Intent::CheckIdleTimer
                    | Intent::LockShiftChange
                    | Intent::LockIdle
            ) {
                return Err((ClientEngineError::SessionLocked(reason), events));
            }
        }

        let res = self.execute_local_intent(intent, &mut events);
        match res {
            Ok(()) => {
                let state = self.build_view_state();
                events.push(EngineEvent::StateUpdated(state.clone()));
                Ok(DispatchOutput { state, events })
            }
            Err(err) => {
                self.blackbox_note_command_error(&err);
                if let Some(lock_evt) = self.poll_lock_state() {
                    events.push(lock_evt);
                }
                Err((err, events))
            }
        }
    }

    fn execute_local_intent(
        &mut self,
        intent: Intent,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        match intent {
            Intent::ProvisionVault(req) => self.handle_provision(req.pin),
            Intent::UnlockVault(req) => self.handle_unlock(req.pin, req.actor, events),
            Intent::UnlockOwnerVault(req) => self.handle_unlock_owner(req, events),
            Intent::EnrollOwnerV2(req) => self.handle_enroll_owner_v2(req),
            Intent::EnrollCashierV2(req) => self.handle_enroll_cashier_v2(req),
            Intent::RevokeCashierSlotV2(req) => self.handle_revoke_cashier_slot_v2(req),
            Intent::ChangeOwnerPinV2(req) => self.handle_change_owner_pin_v2(req),
            Intent::UnlockVaultV2(req) => self.handle_unlock_v2(req, events),
            Intent::UnlockOwnerVaultV2(req) => self.handle_unlock_owner_v2(req, events),
            Intent::DowngradeToCashier => self.handle_downgrade_to_cashier(),
            Intent::LoadOwnerCostItems { items } => self.handle_load_owner_cost_items(items),
            Intent::RecordActivity => self.handle_record_activity(),
            Intent::CheckIdleTimer => Ok(()),
            Intent::LockShiftChange => {
                let out = self.lock_shift_change();
                if let Some(first) = out.events.into_iter().next() {
                    events.push(first);
                }
                Ok(())
            }
            Intent::LockIdle => {
                let _ = self.handle_park_active_cart(Some("AUTO_IDLE".to_owned()));
                let _ = self.exit_sandbox_mode();
                self.clear_ram_session(SessionLockReason::IdleTimeout);
                let state = self.build_view_state();
                events.push(EngineEvent::SessionLocked {
                    reason: SessionLockReason::IdleTimeout,
                    state,
                });
                Ok(())
            }
            Intent::LoadCatalogSnapshot {
                snapshot,
                quarantined_ids,
            } => self.handle_load_snapshot(snapshot, quarantined_ids),
            Intent::LoadCatalogEpochLww {
                checkpoint,
                server_tail,
                quarantined_ids,
            } => self.handle_load_epoch_lww(checkpoint, server_tail, quarantined_ids),
            Intent::UpsertCatalogItem {
                item_id,
                sku,
                item_name,
                selling_price_minor,
                is_active,
            } => self.handle_upsert_catalog_item(
                item_id,
                sku,
                item_name,
                selling_price_minor,
                is_active,
            ),
            Intent::UpdateCatalogPrice {
                item_id,
                selling_price_minor,
                is_active,
                approver,
            } => {
                self.handle_update_catalog_price(item_id, selling_price_minor, is_active, approver)
            }
            Intent::AddCartItem {
                item_id,
                qty_scaled,
            } => self.handle_add_cart_item(item_id, qty_scaled),
            Intent::SetCartItemQty {
                item_id,
                qty_scaled,
            } => self.handle_set_cart_qty(item_id, qty_scaled),
            Intent::RemoveCartItem { item_id } => self.handle_remove_cart_item(item_id),
            Intent::ClearCart => self.handle_clear_cart(),
            Intent::ParkActiveCart { label } => self.handle_park_active_cart(label),
            Intent::ResumeParkedCart { cart_id } => self.handle_resume_parked_cart(cart_id),
            Intent::DiscardParkedCart { cart_id } => self.handle_discard_parked_cart(cart_id),
            Intent::CheckoutSale {
                cash_received_minor,
            } => {
                self.ensure_no_frozen_tender_saga()?;
                self.handle_checkout_sale(cash_received_minor, events)
            }
            Intent::CheckoutSaleWithHooks {
                client_intent_id,
                cash_received_minor,
                payment_legs,
                rounding_minor,
                manual_discount_minor,
                customer_id,
                step_up,
            } => {
                self.ensure_no_frozen_tender_saga()?;
                if payment_legs.is_empty()
                    && rounding_minor == 0
                    && manual_discount_minor == 0
                    && customer_id.is_none()
                    && step_up.is_none()
                {
                    self.handle_checkout_sale(cash_received_minor, events)
                } else {
                    let req = sale_v2_flows::convert_hooks_to_sale_v2(
                        client_intent_id,
                        cash_received_minor,
                        payment_legs,
                        rounding_minor,
                        manual_discount_minor,
                        customer_id,
                        step_up,
                    )?;
                    self.handle_checkout_sale_v2(req, events)
                }
            }
            Intent::CheckoutSaleV2(req) => {
                self.ensure_no_frozen_tender_saga()?;
                self.handle_checkout_sale_v2(*req, events)
            }
            Intent::VoidSale {
                parent_event_id,
                approver,
            } => self.handle_void_sale(parent_event_id, approver, events),
            Intent::RecordSalesReturn(req) => self.handle_record_sales_return(*req, events),
            Intent::RecordCustomerDeposit(req) => self.handle_record_customer_deposit(req, events),
            Intent::RecordDebtSettlement(req) => self.handle_record_debt_settlement(req, events),
            Intent::RecordContainerLoanReturn(req) => {
                self.handle_record_container_loan_return(req, events)
            }
            Intent::RecordContainerDepositRefund(req) => {
                self.handle_record_container_deposit_refund(*req, events)
            }
            Intent::RecordSupplierContainerExchange(req) => {
                self.handle_record_supplier_container_exchange(req, events)
            }
            Intent::OpenShift {
                opening_cash_minor,
                location_id,
            } => self.handle_open_shift(opening_cash_minor, location_id),
            Intent::ResignRecoveryEvent {
                original_event_id,
                approver,
            } => self.handle_resign_recovery(original_event_id, approver),
            Intent::AbandonRecoveryEvent { original_event_id } => {
                self.handle_abandon_recovery(original_event_id)
            }
            Intent::LoadStoreRoster {
                snapshot,
                trusted_server_roster_pub,
            } => self.handle_load_store_roster(snapshot, trusted_server_roster_pub),
            Intent::IngestPeerEnvelope { envelope_cbor } => {
                self.handle_ingest_peer_envelope(envelope_cbor)
            }
            Intent::BeginTenderSaga(req) => self.handle_begin_tender_saga(*req),
            Intent::CaptureStandaloneEdcLeg { amount_minor, slip } => {
                self.handle_capture_standalone_edc_leg(amount_minor, slip)
            }
            Intent::CaptureEcrEdcLeg {
                amount_minor,
                card_kind,
                ecr_idempotency_key,
            } => self.handle_capture_ecr_edc_leg(amount_minor, card_kind, ecr_idempotency_key),
            Intent::InquireLastEcrTx { leg_id } => self.handle_inquire_last_ecr_tx(leg_id),
            Intent::AuthorizeVirtualAccountInvoice { intent_id } => {
                self.handle_authorize_va_invoice(intent_id)
            }
            Intent::AddResidualTenderLeg {
                method,
                amount_minor,
                external_ref,
            } => self.handle_add_residual_tender_leg(method, amount_minor, external_ref),
            Intent::RemoveUnsealedLocalLeg { leg_id } => {
                self.handle_remove_unsealed_local_leg(leg_id)
            }
            Intent::SealTenderSaga {
                cash_received_minor,
                step_up,
            } => self.handle_seal_tender_saga(cash_received_minor, step_up, events),
            Intent::AbortTenderSaga => self.handle_abort_tender_saga(),
            Intent::RecordTenderLegCompensation(req) => {
                self.handle_record_tender_leg_compensation(req)
            }
            Intent::TakeoverTenderSaga(req) => self.handle_takeover_tender_saga(*req),
            Intent::RecordPpobSale(req) => self.handle_record_ppob_sale(*req, events),
            Intent::RecordPpobRefund(req) => self.handle_record_ppob_refund(*req, events),
            Intent::RecordPpobDepositTopup(req) => self.handle_record_ppob_deposit_topup(*req),
            Intent::CreateDigitalPaymentLeg { .. }
            | Intent::PollDigitalPaymentLeg { .. }
            | Intent::CancelDigitalPaymentLeg { .. } => Err(ClientEngineError::InvalidConfig(
                "Operasi pembayaran digital daring dijalankan lewat worker asinkron".to_owned(),
            )),
            Intent::PpobInquiry(_)
            | Intent::ExecutePpobOrder(_)
            | Intent::PollPpobOrderStatus { .. } => Err(ClientEngineError::InvalidConfig(
                "Operasi PPOB daring dijalankan lewat worker asinkron".to_owned(),
            )),
            Intent::SyncNow => Err(ClientEngineError::InvalidConfig(
                "SyncNow dijalankan lewat worker asinkron".to_owned(),
            )),
        }
    }

    /// Executes full intent including Jalur A sync and online digital payment intents.
    pub async fn dispatch(
        &mut self,
        intent: Intent,
    ) -> Result<DispatchOutput, (ClientEngineError, Vec<EngineEvent>)> {
        if !matches!(
            intent,
            Intent::SyncNow
                | Intent::CreateDigitalPaymentLeg { .. }
                | Intent::PollDigitalPaymentLeg { .. }
                | Intent::CancelDigitalPaymentLeg { .. }
                | Intent::PpobInquiry(_)
                | Intent::ExecutePpobOrder(_)
                | Intent::PollPpobOrderStatus { .. }
        ) {
            return self.dispatch_local(intent);
        }
        let mut events = Vec::new();
        if let Some(lock_evt) = self.poll_lock_state() {
            let reason = match &lock_evt {
                EngineEvent::SessionLocked { reason, .. } => *reason,
                _ => SessionLockReason::IdleTimeout,
            };
            events.push(lock_evt);
            return Err((ClientEngineError::SessionLocked(reason), events));
        }
        let res = match intent {
            Intent::SyncNow => self.run_sync_sequence().await,
            Intent::CreateDigitalPaymentLeg {
                intent_id,
                profile_id,
                channel,
                amount_minor,
                ttl_us,
            } => {
                self.run_dp_create_sequence(intent_id, profile_id, channel, amount_minor, ttl_us)
                    .await
            }
            Intent::PollDigitalPaymentLeg { intent_id } => {
                self.run_dp_poll_sequence(intent_id).await
            }
            Intent::CancelDigitalPaymentLeg { intent_id } => {
                self.run_dp_cancel_sequence(intent_id).await
            }
            Intent::PpobInquiry(req) => self.run_ppob_inquiry_sequence(*req).await,
            Intent::ExecutePpobOrder(req) => self.run_ppob_execute_sequence(*req).await,
            Intent::PollPpobOrderStatus { intent_id } => {
                self.run_ppob_poll_sequence(intent_id).await
            }
            _ => Err(ClientEngineError::TenderSagaInvalidState),
        };
        match res {
            Ok(out) => Ok(out),
            Err(err) => {
                if let Some(lock_evt) = self.poll_lock_state() {
                    events.push(lock_evt);
                }
                Err((err, events))
            }
        }
    }

    async fn run_dp_create_sequence(
        &mut self,
        intent_id: [u8; 16],
        profile_id: [u8; 16],
        channel: crate::digital_payment_wire::ClientDpChannel,
        amount_minor: i64,
        ttl_us: Option<i64>,
    ) -> Result<DispatchOutput, ClientEngineError> {
        let prep =
            self.prepare_dp_create_leg(intent_id, profile_id, channel, amount_minor, ttl_us)?;
        let reply = prep.client.post_dp_intent_create(&prep.input).await?;
        self.apply_dp_intent_reply(prep.epoch, prep.saga_id, &reply, false)?;
        let state = self.build_view_state();
        Ok(DispatchOutput {
            events: vec![EngineEvent::StateUpdated(state.clone())],
            state,
        })
    }

    async fn run_dp_poll_sequence(
        &mut self,
        intent_id: [u8; 16],
    ) -> Result<DispatchOutput, ClientEngineError> {
        let prep = self.prepare_dp_lookup_leg(intent_id)?;
        let reply = prep.client.post_dp_intent_status(&prep.intent_id).await?;
        self.apply_dp_intent_reply(prep.epoch, prep.saga_id, &reply, false)?;
        let state = self.build_view_state();
        Ok(DispatchOutput {
            events: vec![EngineEvent::StateUpdated(state.clone())],
            state,
        })
    }

    async fn run_dp_cancel_sequence(
        &mut self,
        intent_id: [u8; 16],
    ) -> Result<DispatchOutput, ClientEngineError> {
        let prep = self.prepare_dp_lookup_leg(intent_id)?;
        let reply = match prep.client.post_dp_intent_cancel(&prep.intent_id).await {
            Ok(rep) => rep,
            Err(ClientEngineError::ServerRejectedHttp { status: 409, .. }) => {
                prep.client.post_dp_intent_status(&prep.intent_id).await?
            }
            Err(err) => return Err(err),
        };
        self.apply_dp_intent_reply(prep.epoch, prep.saga_id, &reply, true)?;
        let state = self.build_view_state();
        Ok(DispatchOutput {
            events: vec![EngineEvent::StateUpdated(state.clone())],
            state,
        })
    }

    async fn run_sync_sequence(&mut self) -> Result<DispatchOutput, ClientEngineError> {
        let prep = self.prepare_sync_step()?;
        let mut uploaded_count = 0usize;
        let mut newly_inserted_count = 0usize;
        if !prep.pending_batch.is_empty() {
            let outcome = match prep.client.post_ingest(&prep.pending_batch).await {
                Ok(out) => out,
                Err(err) => {
                    self.record_sync_error(&err);
                    return Err(err);
                }
            };
            uploaded_count = outcome.accepted_ids.len();
            newly_inserted_count = outcome.newly_inserted_count;
            self.apply_ingest_outcome(prep.epoch, &outcome)?;
        }
        let mut reply = match prep.client.post_status(&prep.poll_ids).await {
            Ok(rep) => rep,
            Err(err) => {
                self.record_sync_error(&err);
                return Err(err);
            }
        };
        let to_reupload = self.collect_sent_missing_envelopes(prep.epoch, &reply)?;
        let mut reuploaded_missing_count = 0usize;
        if !to_reupload.is_empty() {
            let re_out = match prep.client.post_ingest(&to_reupload).await {
                Ok(out) => out,
                Err(err) => {
                    self.record_sync_error(&err);
                    return Err(err);
                }
            };
            reuploaded_missing_count = re_out.accepted_ids.len();
            reply = match prep.client.post_status(&prep.poll_ids).await {
                Ok(rep) => rep,
                Err(err) => {
                    self.record_sync_error(&err);
                    return Err(err);
                }
            };
        }
        self.sync_roster_step(&prep).await?;
        self.apply_status_reconcile(
            prep.epoch,
            reply,
            uploaded_count,
            newly_inserted_count,
            reuploaded_missing_count,
        )
    }

    async fn sync_roster_step(&mut self, prep: &PreparedSyncStep) -> Result<(), ClientEngineError> {
        if !self.roster_fetch_due(prep.epoch)? {
            return Ok(());
        }
        let res = prep.client.post_roster().await;
        self.apply_roster_fetch(prep.epoch, res)
    }

    pub(crate) fn roster_fetch_due(
        &mut self,
        expected_epoch: u64,
    ) -> Result<bool, ClientEngineError> {
        self.ensure_same_unlocked_epoch(expected_epoch)?;
        if self.config.trusted_server_roster_pub.is_none() {
            return Ok(false);
        }
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let Some(stored) = guard.load_store_roster(&self.config.tenant_id)? else {
            return Ok(true);
        };
        let elapsed = self
            .time_source
            .now_unix_micros()
            .saturating_sub(stored.received_at_micros);
        Ok(!(0..ROSTER_REFRESH_MIN_INTERVAL_MICROS).contains(&elapsed))
    }

    pub(crate) fn apply_roster_fetch(
        &mut self,
        expected_epoch: u64,
        res: Result<RosterFetchOutcome, ClientEngineError>,
    ) -> Result<(), ClientEngineError> {
        self.ensure_same_unlocked_epoch(expected_epoch)?;
        let outcome = match res {
            Ok(out) => out,
            Err(err) => {
                self.record_sync_error(&err);
                return Err(err);
            }
        };
        let RosterFetchOutcome::Received(snapshot) = outcome else {
            return Ok(());
        };
        let Some(trusted_pub) = self.config.trusted_server_roster_pub else {
            return Err(ClientEngineError::InvalidConfig(
                "trusted_server_roster_pub wajib tersedia untuk memverifikasi roster".to_owned(),
            ));
        };
        if snapshot.tenant_id != self.config.tenant_id {
            let err = ClientEngineError::PeerVerify(PeerVerifyError::TenantMismatch);
            self.record_sync_error(&err);
            return Err(err);
        }
        let received_at_us = self.time_source.now_unix_micros();
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let save_outcome =
            match guard.save_store_roster(&snapshot, received_at_us, Some(&trusted_pub)) {
                Ok(outcome) => outcome,
                Err(dom_err) => {
                    let err = ClientEngineError::from(dom_err);
                    self.record_sync_error(&err);
                    return Err(err);
                }
            };
        if save_outcome == RosterSaveOutcome::Saved {
            if let (Some(verifier), Ok(Some(stored))) = (
                self.lan_roster_verifier.as_ref(),
                guard.load_store_roster(&self.config.tenant_id),
            ) {
                let _ = verifier.replace_stored(stored);
            }
        }
        Ok(())
    }

    pub(crate) fn prepare_sync_step(&mut self) -> Result<PreparedSyncStep, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let client = self
            .sync_client
            .clone()
            .ok_or(ClientEngineError::SyncNotConfigured)?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let raw_pending = guard.list_pending_envelopes(MAX_SYNC_BATCH_EVENTS)?;
        let pending_len = crate::wire_client::select_ingest_batch_prefix(
            &raw_pending,
            client.negotiated_dict_id(),
        )?
        .len();
        let pending_batch: Vec<StoredOutboxEnvelope> =
            raw_pending.into_iter().take(pending_len).collect();
        let mut poll_ids = Vec::new();
        for entry in guard.list_outbox_entries()? {
            if matches!(
                entry.status,
                OutboxStatus::Pending | OutboxStatus::Sent | OutboxStatus::NeedsRecovery
            ) {
                poll_ids.push(entry.event_id);
                if poll_ids.len() >= MAX_SYNC_BATCH_EVENTS {
                    break;
                }
            }
        }
        for env in &pending_batch {
            if !poll_ids.contains(&env.event_id) && poll_ids.len() < MAX_SYNC_BATCH_EVENTS {
                poll_ids.push(env.event_id);
            }
        }
        Ok(PreparedSyncStep {
            epoch: self.session_epoch,
            client,
            pending_batch,
            poll_ids,
        })
    }

    pub(crate) fn apply_ingest_outcome(
        &mut self,
        expected_epoch: u64,
        outcome: &ClientIngestOutcome,
    ) -> Result<(), ClientEngineError> {
        self.ensure_same_unlocked_epoch(expected_epoch)?;
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let _ = guard.mark_outbox_sent_and_advance_hwm(
            &mut session,
            now,
            &outcome.accepted_ids,
            outcome.server_now_micros,
        )?;
        self.note_anchored_server_time_micros(outcome.server_now_micros);
        Ok(())
    }

    pub(crate) fn collect_sent_missing_envelopes(
        &mut self,
        expected_epoch: u64,
        reply: &SyncStatusReply,
    ) -> Result<Vec<StoredOutboxEnvelope>, ClientEngineError> {
        self.ensure_same_unlocked_epoch(expected_epoch)?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let mut missing_ids = Vec::new();
        for st in &reply.statuses {
            if st.status == SyncEventStatus::Missing {
                if let Some(entry) = guard.outbox_entry(&st.event_id)? {
                    if entry.status == OutboxStatus::Sent {
                        missing_ids.push(st.event_id);
                    }
                }
            }
        }
        if missing_ids.is_empty() {
            Ok(Vec::new())
        } else {
            let raw_missing = guard.read_outbox_envelopes(&missing_ids)?;
            let dict_id = self
                .sync_client
                .as_ref()
                .and_then(JalurASyncClient::negotiated_dict_id);
            let take_len =
                crate::wire_client::select_ingest_batch_prefix(&raw_missing, dict_id)?.len();
            Ok(raw_missing.into_iter().take(take_len).collect())
        }
    }

    pub(crate) fn apply_status_reconcile(
        &mut self,
        expected_epoch: u64,
        reply: SyncStatusReply,
        uploaded_count: usize,
        newly_inserted_count: usize,
        reuploaded_missing_count: usize,
    ) -> Result<DispatchOutput, ClientEngineError> {
        self.ensure_same_unlocked_epoch(expected_epoch)?;
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let reconcile = guard.reconcile_sync_status(&mut session, now, &reply)?;
        self.rebuild_active_projection(now)?;
        self.last_sync_error = None;
        self.blackbox_note_reconcile(&reconcile);
        let report = SyncReport {
            uploaded_count,
            newly_inserted_count,
            reuploaded_missing_count,
            reconcile,
        };
        let state = self.build_view_state();
        let events = vec![
            EngineEvent::SyncCompleted {
                report,
                state: state.clone(),
            },
            EngineEvent::StateUpdated(state.clone()),
        ];
        Ok(DispatchOutput { state, events })
    }

    pub(crate) fn record_sync_error(&mut self, err: &ClientEngineError) {
        self.last_sync_error = Some(err.to_string());
        self.blackbox_note_sync_error(err);
    }

    fn ensure_same_unlocked_epoch(&mut self, expected_epoch: u64) -> Result<(), ClientEngineError> {
        if expected_epoch != self.session_epoch {
            return Err(ClientEngineError::VaultLocked);
        }
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)
    }

    fn handle_provision(&mut self, pin: Zeroizing<Vec<u8>>) -> Result<(), ClientEngineError> {
        let ctx = VaultContext {
            device_id: self.config.device_id.as_bytes(),
            tenant_id: &self.config.tenant_id,
        };
        let mut dek = Zeroizing::new([0u8; VAULT_DEK_LEN]);
        self.entropy.fill(dek.as_mut_slice())?;
        provision_vault_with_options(
            &mut self.store,
            &dek,
            &pin,
            &ctx,
            &self.secret_port,
            &self.security_port,
            self.config.policy_options,
            &mut self.entropy,
        )?;
        self.vault = DiskVault::open(self.store.clone(), self.config.idle_timeout_secs)?;
        self.last_lock_reason = None;
        Ok(())
    }

    fn unlock_and_open_guard(
        &mut self,
        pin: &[u8],
        actor_signer: SoftwareEd25519ActorSigner,
        now: MonotonicMicros,
        events: &mut Vec<EngineEvent>,
    ) -> Result<UnlockedGuardOutcome, ClientEngineError> {
        let ctx = VaultContext {
            device_id: self.config.device_id.as_bytes(),
            tenant_id: &self.config.tenant_id,
        };
        let outcome = self.vault.unlock_with_options(
            pin,
            &ctx,
            &self.secret_port,
            &self.security_port,
            self.config.policy_options,
            now,
        );
        match outcome {
            Ok((SubmitPinOutcome::Unlocked, assessment)) => {
                self.build_locked_guard_outcome(actor_signer, &assessment, now)
            }
            Ok((SubmitPinOutcome::Rejected { remaining }, _)) => {
                Err(ClientEngineError::InvalidPin { remaining })
            }
            Ok((SubmitPinOutcome::WipeRequired, _)) | Err(DomainError::PinWipeRequired) => {
                self.clear_ram_session(SessionLockReason::PinWipe);
                let state = self.build_view_state();
                events.push(EngineEvent::SessionLocked {
                    reason: SessionLockReason::PinWipe,
                    state,
                });
                Err(ClientEngineError::PinWipeRequired)
            }
            Err(other) => Err(ClientEngineError::from(other)),
        }
    }

    fn build_locked_guard_outcome(
        &mut self,
        actor_signer: SoftwareEd25519ActorSigner,
        assessment: &ProtectionAssessment,
        now: MonotonicMicros,
    ) -> Result<UnlockedGuardOutcome, ClientEngineError> {
        let actor_id = actor_signer.actor_id();
        let (_, actor_seed) = actor_signer.into_parts();
        let dek = match self.vault.take_dek_for_locked_page(now) {
            Ok(d) => d,
            Err(err) => {
                self.fail_closed_vault_reset();
                return Err(ClientEngineError::from(err));
            }
        };
        let (key_page, locked_actor) = match populate_locked_key_page(
            Arc::clone(&self.secret_locker),
            dek,
            actor_id,
            actor_seed,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.fail_closed_vault_reset();
                return Err(ClientEngineError::from(err));
            }
        };
        let guard = self.open_guard_on_locked_page(&key_page, locked_actor, assessment, now)?;
        let protection_label = (assessment.level == ProtectionLevel::Software)
            .then(|| "perlindungan kasual".to_owned());
        Ok(UnlockedGuardOutcome {
            guard,
            key_page,
            actor_id,
            protection_level: assessment.level,
            protection_label,
        })
    }

    fn open_guard_on_locked_page(
        &mut self,
        key_page: &SharedLockedKeyPage<DynSecretMemoryLocker>,
        locked_actor: LockedActorSigner<DynSecretMemoryLocker>,
        assessment: &ProtectionAssessment,
        now: MonotonicMicros,
    ) -> Result<EngineGuard, ClientEngineError> {
        let mut page_session = PageBackedVaultSession {
            vault: &mut self.vault,
            key_page,
        };
        let open = MldsaGuardOpen {
            path: &self.config.db_path,
            device_id: self.config.device_id,
            actor: locked_actor,
            assessment: Some(assessment),
        };
        match GuardedDb::open_with_mldsa_builder(
            &mut page_session,
            open,
            &mut self.entropy,
            now,
            |raw_mldsa| {
                let (dev_id, mldsa_seed, mldsa_pub) = raw_mldsa.into_parts();
                key_page.store_mldsa_signer(dev_id, mldsa_seed, mldsa_pub)
            },
        ) {
            Ok(guard) => Ok(guard),
            Err(err) => {
                key_page.zeroize_and_unlock();
                self.fail_closed_vault_reset();
                Err(ClientEngineError::from(err))
            }
        }
    }

    fn finish_unlock_session(
        &mut self,
        mut guard: EngineGuard,
        key_page: SharedLockedKeyPage<DynSecretMemoryLocker>,
        now: MonotonicMicros,
        session: ActiveSession,
    ) -> Result<(), ClientEngineError> {
        if let Err(err) = self.rebuild_projection_with_guard(&mut guard, now) {
            guard.lock_on_shift_change(&mut self.vault);
            drop(guard);
            key_page.zeroize_and_unlock();
            self.fail_closed_vault_reset();
            return Err(err);
        }
        if let Err(err) = self.rebuild_pii_ram_with_guard(&guard) {
            guard.lock_on_shift_change(&mut self.vault);
            drop(guard);
            key_page.zeroize_and_unlock();
            self.fail_closed_vault_reset();
            return Err(err);
        }
        if let Some(prev_page) = self.key_page.take() {
            prev_page.zeroize_and_unlock();
        }
        self.key_page = Some(key_page);
        self.guard = Some(guard);
        self.active_session = Some(session);
        self.restore_auto_idle_cart_for_active_actor();
        self.restore_active_saga_cart_for_active_actor();
        self.last_lock_reason = None;
        self.last_sync_error = None;
        self.neuro_host.on_unlock_sync(self.session_epoch);
        self.blackbox_record(BlackboxCode::VaultUnlocked, 0);
        Ok(())
    }

    fn fail_closed_vault_reset(&mut self) {
        let had_active = self.active_session.is_some();
        self.vault.lock_on_shift_change();
        if had_active {
            self.clear_ram_session(SessionLockReason::ShiftChange);
        } else {
            self.owner_guard = None;
            self.guard = None;
            if let Some(page) = self.key_page.take() {
                page.zeroize_and_unlock();
            }
            if let Some(owner_page) = self.owner_dek_page.take() {
                owner_page.zeroize_and_unlock();
            }
            self.active_session = None;
            self.cart.clear();
            self.intent_receipts.clear();
            self.last_receipt = None;
            self.lan_registry.close_all();
        }
    }

    fn handle_unlock(
        &mut self,
        pin: Zeroizing<Vec<u8>>,
        actor: crate::types::ActorCredentials,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let now_u64 = self.time_source.now_monotonic_micros();
        let now = MonotonicMicros(now_u64);
        let unlocked = self.unlock_and_open_guard(&pin, actor.signer, now, events)?;
        let next_epoch = self.session_epoch.saturating_add(1);
        let session = ActiveSession::Cashier(Session::new_cashier(
            next_epoch,
            unlocked.actor_id,
            actor.cert_validity,
            unlocked.protection_level,
            unlocked.protection_label,
            now_u64,
        ));
        self.session_epoch = next_epoch;
        self.finish_unlock_session(unlocked.guard, unlocked.key_page, now, session)
    }

    fn handle_unlock_owner(
        &mut self,
        _req: UnlockOwnerVaultRequest,
        _events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        Err(ClientEngineError::OwnerVaultUnavailableV1)
    }

    fn apply_downgrade_to_cashier(&mut self) -> Result<Session<Cashier>, ClientEngineError> {
        let current = self
            .active_session
            .take()
            .ok_or(ClientEngineError::VaultLocked)?;
        // Required close order: (1) owner_guard, (2) owner neuro store, (3) owner_dek_page, (4) session.
        self.owner_guard = None;
        self.neuro_host.on_downgrade_to_cashier();
        if let Some(owner_page) = self.owner_dek_page.take() {
            owner_page.zeroize_and_unlock();
        }
        let cashier = match current {
            ActiveSession::Cashier(c) => c,
            ActiveSession::Owner(owner) => owner.downgrade_to_cashier(),
        };
        let copy = cashier.to_cashier_copy();
        self.active_session = Some(ActiveSession::Cashier(cashier));
        Ok(copy)
    }

    fn handle_downgrade_to_cashier(&mut self) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let _ = self.apply_downgrade_to_cashier()?;
        self.touch_unlocked(now)
    }

    fn handle_load_owner_cost_items(
        &mut self,
        mut items: Vec<OwnerCostItemView>,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let snapshot = match self.active_session.as_ref() {
            Some(ActiveSession::Owner(owner)) => {
                crate::owner_snapshot::owner_snapshot_from(owner, &items)
            }
            Some(ActiveSession::Cashier(_)) => return Err(ClientEngineError::OwnerRoleRequired),
            None => return Err(ClientEngineError::VaultLocked),
        };
        // Disk first: a failed write leaves the RAM session untouched (ADR-0164).
        if let Err(error) = self.write_owner_snapshot_to_owner_vault(now, &snapshot) {
            for item in &mut items {
                zeroize::Zeroize::zeroize(item);
            }
            return Err(error);
        }
        if let Some(ActiveSession::Owner(owner)) = self.active_session.as_mut() {
            owner.replace_cost_items(items);
        }
        self.touch_unlocked(now)
    }

    fn handle_record_activity(&mut self) -> Result<(), ClientEngineError> {
        let now_u64 = self.time_source.now_monotonic_micros();
        let now = MonotonicMicros(now_u64);
        self.require_unlocked_guard(now)?;
        self.touch_unlocked(now)
    }

    fn handle_load_snapshot(
        &mut self,
        snapshot: Vec<LwwCatalogSnapshotItem>,
        quarantined_ids: BTreeSet<EventId>,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        self.catalog_base = CatalogBase::SnapshotLww(snapshot);
        self.blackbox_note_quarantine(&quarantined_ids);
        self.quarantined_ids = quarantined_ids;
        self.rebuild_active_projection(now)?;
        self.touch_unlocked(now)
    }

    fn handle_load_epoch_lww(
        &mut self,
        checkpoint: Option<Box<LwwCatalogEpochCheckpoint>>,
        server_tail: Vec<LwwServerTailEvent>,
        quarantined_ids: BTreeSet<EventId>,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        self.catalog_base = CatalogBase::EpochLww {
            checkpoint,
            server_tail,
        };
        self.blackbox_note_quarantine(&quarantined_ids);
        self.quarantined_ids = quarantined_ids;
        self.rebuild_active_projection(now)?;
        self.touch_unlocked(now)
    }

    fn handle_upsert_catalog_item(
        &mut self,
        item_id: ItemId,
        sku: Option<String>,
        item_name: Option<String>,
        selling_price_minor: Option<i64>,
        is_active: Option<bool>,
    ) -> Result<(), ClientEngineError> {
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let body_cbor = encode_catalog_upsert_body(
            actor_id,
            item_id,
            sku.as_deref(),
            item_name.as_deref(),
            selling_price_minor,
            is_active,
        )?;
        let event_id = self.fresh_event_id(occurred_at)?;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let _ = guard.record(
            &mut session,
            &self.device_signer,
            &mut self.entropy,
            now,
            &SignedRecordInput {
                event_id,
                schema: 1,
                event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
                body_cbor: &body_cbor,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up: None,
            },
        )?;
        self.rebuild_active_projection(now)?;
        self.touch_unlocked(now)
    }

    fn handle_update_catalog_price(
        &mut self,
        item_id: ItemId,
        selling_price_minor: Option<i64>,
        is_active: Option<bool>,
        approver: crate::types::StepUpApproverCredentials,
    ) -> Result<(), ClientEngineError> {
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let body_cbor =
            encode_catalog_price_body(actor_id, item_id, selling_price_minor, is_active)?;
        let event_id = self.fresh_event_id(occurred_at)?;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let _ = guard.record(
            &mut session,
            &self.device_signer,
            &mut self.entropy,
            now,
            &SignedRecordInput {
                event_id,
                schema: 1,
                event_type: EVENT_TYPE_CATALOG_PRICE_UPDATE,
                body_cbor: &body_cbor,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up: Some(StepUpApproval {
                    approver_signer: &approver.signer,
                }),
            },
        )?;
        self.rebuild_active_projection(now)?;
        self.touch_unlocked(now)
    }

    fn handle_add_cart_item(
        &mut self,
        item_id: ItemId,
        qty_scaled: u64,
    ) -> Result<(), ClientEngineError> {
        if qty_scaled == 0 {
            return Err(ClientEngineError::InvalidQuantity);
        }
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        let row = self.load_sellable_item(now, &item_id)?;
        self.ensure_no_frozen_tender_saga()?;
        let current = self.cart.get(&item_id).copied().unwrap_or(0);
        let next_qty = current
            .checked_add(qty_scaled)
            .ok_or(ClientEngineError::InvalidQuantity)?;
        if !self.cart.contains_key(&item_id) && self.cart.len() >= MAX_CART_LINES {
            return Err(ClientEngineError::CartTooLarge);
        }
        self.validate_cart_line(&row, next_qty)?;
        self.cart.insert(item_id, next_qty);
        self.persist_active_cart_auto_idle(now)?;
        self.touch_unlocked(now)
    }

    fn handle_set_cart_qty(
        &mut self,
        item_id: ItemId,
        qty_scaled: u64,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        self.ensure_no_frozen_tender_saga()?;
        if qty_scaled == 0 {
            self.cart.remove(&item_id);
            self.persist_active_cart_auto_idle(now)?;
            return self.touch_unlocked(now);
        }
        let row = self.load_sellable_item(now, &item_id)?;
        if !self.cart.contains_key(&item_id) && self.cart.len() >= MAX_CART_LINES {
            return Err(ClientEngineError::CartTooLarge);
        }
        self.validate_cart_line(&row, qty_scaled)?;
        self.cart.insert(item_id, qty_scaled);
        self.persist_active_cart_auto_idle(now)?;
        self.touch_unlocked(now)
    }

    fn handle_remove_cart_item(&mut self, item_id: ItemId) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        self.ensure_no_frozen_tender_saga()?;
        self.cart.remove(&item_id);
        self.persist_active_cart_auto_idle(now)?;
        self.touch_unlocked(now)
    }

    fn handle_clear_cart(&mut self) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        self.ensure_no_frozen_tender_saga()?;
        self.cart.clear();
        self.persist_active_cart_auto_idle(now)?;
        self.touch_unlocked(now)
    }

    fn handle_checkout_sale(
        &mut self,
        cash_received_minor: Option<i64>,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        if self.cart.is_empty() {
            return Err(ClientEngineError::EmptyCart);
        }
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let cart_view = self.build_cart_view()?;
        if cart_view.lines.is_empty() || cart_view.total_minor <= 0 {
            return Err(ClientEngineError::EmptyCart);
        }
        let change_minor = compute_cash_change(cart_view.total_minor, cash_received_minor)?;
        let (sale_items, receipt_lines) = build_sale_and_receipt_lines(&cart_view.lines)?;

        let sale_event_id = self.fresh_event_id(occurred_at)?;
        let journal_ids = SaleJournalIds {
            debit_cash_entry_id: self.fresh_uuidv7_bytes(occurred_at)?,
            credit_sales_entry_id: self.fresh_uuidv7_bytes(occurred_at)?,
        };
        let body_cbor = encode_sale_body(&SaleSpec {
            actor_id,
            items: sale_items,
            journal_ids,
        })?;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let committed_at = guard.record(
            &mut session,
            &self.device_signer,
            &mut self.entropy,
            now,
            &SignedRecordInput {
                event_id: sale_event_id,
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE,
                body_cbor: &body_cbor,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up: None,
            },
        )?;
        self.cart.clear();
        self.persist_active_cart_auto_idle(now)?;
        self.rebuild_active_projection(now)?;
        let receipt = build_receipt_view(BuildReceiptInput {
            receipt_id: sale_event_id,
            kind: ReceiptKind::Sale,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            cashier_actor_id: actor_id,
            approver_actor_id: None,
            reversal_of: None,
            receipt_seq: None,
            order_label: None,
            lines: receipt_lines,
            discount_minor: 0,
            service_charge_minor: 0,
            tax_minor: 0,
            rounding_minor: 0,
            total_minor: cart_view.total_minor,
            payment_legs: Vec::new(),
            container_summary: Vec::new(),
            ppob_details: None,
            note: None,
            cash_received_minor,
            change_minor,
        });
        self.last_receipt = Some(receipt.clone());
        events.push(EngineEvent::ReceiptIssued {
            session_epoch: self.session_epoch,
            receipt,
        });
        self.touch_unlocked(now)
    }

    fn handle_void_sale(
        &mut self,
        parent_event_id: EventId,
        approver: crate::types::StepUpApproverCredentials,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let (parent_payload, item_names) = self.load_reversible_sale_data(&parent_event_id)?;
        let (_, view) = atago_core::payload_shape::decode_payload(&parent_payload)
            .map_err(|_| ClientEngineError::ParentSaleNotReversible)?;
        if view.schema == atago_core::constants::SALE_V2_SCHEMA_VERSION
            && (view.event_type == EVENT_TYPE_SALE
                || view.event_type == atago_core::sale_v2::EVENT_TYPE_SALE_AUTHORIZED)
        {
            return self.handle_void_sale_v2(
                parent_event_id,
                view.event_type,
                &parent_payload,
                &item_names,
                approver,
                events,
            );
        }
        let approver_id = approver.signer.actor_id();
        let decoded_parent = parse_sale_payload(&parent_payload)
            .map_err(|_| ClientEngineError::ParentSaleNotReversible)?;

        let mut replacement_entry_ids = Vec::with_capacity(decoded_parent.entries.len());
        for _ in 0..decoded_parent.entries.len() {
            replacement_entry_ids.push(self.fresh_uuidv7_bytes(occurred_at)?);
        }
        let body_cbor = encode_sale_reversal_body(&SaleReversalSpec {
            actor_id,
            parent_event_id,
            parent_sale_payload: &parent_payload,
            replacement_entry_ids,
        })?;
        let reversal_event_id = self.fresh_event_id(occurred_at)?;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let committed_at = guard.record(
            &mut session,
            &self.device_signer,
            &mut self.entropy,
            now,
            &SignedRecordInput {
                event_id: reversal_event_id,
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE_REVERSAL,
                body_cbor: &body_cbor,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up: Some(StepUpApproval {
                    approver_signer: &approver.signer,
                }),
            },
        )?;
        self.rebuild_active_projection(now)?;
        let receipt = assemble_void_receipt(VoidReceiptInput {
            reversal_event_id,
            parent_event_id,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            actor_id,
            approver_id,
            decoded_parent: &decoded_parent,
            item_names: &item_names,
        })?;
        self.last_receipt = Some(receipt.clone());
        events.push(EngineEvent::ReceiptIssued {
            session_epoch: self.session_epoch,
            receipt,
        });
        self.touch_unlocked(now)
    }

    fn load_reversible_sale_data(
        &self,
        parent_event_id: &EventId,
    ) -> Result<(Vec<u8>, CatalogLabelMap), ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let outbox = guard
            .outbox_entry(parent_event_id)?
            .ok_or(ClientEngineError::ParentSaleNotFound)?;
        if matches!(
            outbox.status,
            OutboxStatus::Rejected | OutboxStatus::Superseded | OutboxStatus::NeedsRecovery
        ) {
            return Err(ClientEngineError::ParentSaleNotReversible);
        }
        if self.is_sale_already_reversed_locally(guard, parent_event_id)? {
            return Err(ClientEngineError::SaleAlreadyReversed);
        }
        let envelope_cbor = guard
            .read_local_event_cbor(parent_event_id)?
            .ok_or(ClientEngineError::ParentSaleNotFound)?;
        let parent_payload = extract_envelope_payload(&envelope_cbor)?;
        let mut names = BTreeMap::new();
        for row in guard.active_cashier_catalog_cache().unwrap_or_default() {
            if let Some(name) = row.item_name {
                names.insert(row.item_id, (row.sku, name));
            }
        }
        Ok((parent_payload, names))
    }

    fn handle_resign_recovery(
        &mut self,
        original_event_id: EventId,
        approver: Option<crate::types::StepUpApproverCredentials>,
    ) -> Result<(), ClientEngineError> {
        let (now, occurred_at, _actor_id, cert_validity) =
            self.prepare_signed_write_ignoring_recovery_block()?;
        let new_event_id = self.fresh_event_id(occurred_at)?;
        let step_up = approver.as_ref().map(|a| StepUpApproval {
            approver_signer: &a.signer,
        });
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let _ = guard.resign_after_reject(
            &mut session,
            &self.device_signer,
            &mut self.entropy,
            now,
            &ResignInput {
                original_event_id,
                new_event_id,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up,
            },
        )?;
        self.rebuild_active_projection(now)?;
        self.touch_unlocked(now)
    }

    fn handle_abandon_recovery(
        &mut self,
        original_event_id: EventId,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        if guard.outbox_entry(&original_event_id)?.is_none() {
            return Err(ClientEngineError::RecoveryEventNotFound);
        }
        let mut session = vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        guard.abandon_recovery_event(&mut session, now, original_event_id)?;
        self.rebuild_active_projection(now)?;
        self.touch_unlocked(now)
    }

    fn handle_load_store_roster(
        &mut self,
        snapshot: StoreRosterSnapshot,
        trusted_server_roster_pub: Option<[u8; 32]>,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        if snapshot.tenant_id != self.config.tenant_id {
            return Err(ClientEngineError::PeerVerify(
                PeerVerifyError::TenantMismatch,
            ));
        }
        let received_at_us = self.time_source.now_unix_micros();
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let save_outcome = guard.save_store_roster(
            &snapshot,
            received_at_us,
            trusted_server_roster_pub.as_ref(),
        )?;
        if save_outcome == RosterSaveOutcome::Saved {
            if let (Some(verifier), Ok(Some(stored))) = (
                self.lan_roster_verifier.as_ref(),
                guard.load_store_roster(&self.config.tenant_id),
            ) {
                let _ = verifier.replace_stored(stored);
            }
        }
        self.touch_unlocked(now)
    }

    pub(crate) fn prepare_lan_roster_exchange(
        &mut self,
    ) -> Result<(u64, StoreRosterSnapshot), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let trusted_pub = self.config.trusted_server_roster_pub.ok_or_else(|| {
            ClientEngineError::InvalidConfig(
                "trusted_server_roster_pub wajib tersedia untuk pertukaran roster LAN".to_owned(),
            )
        })?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let stored = guard.load_store_roster(&self.config.tenant_id)?.ok_or(
            ClientEngineError::PeerVerify(PeerVerifyError::RosterNotLoaded),
        )?;
        if stored.snapshot.tenant_id != self.config.tenant_id {
            return Err(ClientEngineError::PeerVerify(
                PeerVerifyError::TenantMismatch,
            ));
        }
        stored.snapshot.verify_server_signature(&trusted_pub)?;
        Ok((self.view_state().session_epoch, stored.snapshot))
    }

    pub(crate) fn apply_lan_roster_snapshot(
        &mut self,
        expected_epoch: u64,
        snapshot: StoreRosterSnapshot,
        session: &LanSession,
    ) -> Result<StoredStoreRoster, ClientEngineError> {
        self.ensure_same_unlocked_epoch(expected_epoch)?;
        if snapshot.tenant_id != self.config.tenant_id {
            return Err(ClientEngineError::PeerVerify(
                PeerVerifyError::TenantMismatch,
            ));
        }
        let trusted_pub = self.config.trusted_server_roster_pub.ok_or_else(|| {
            ClientEngineError::InvalidConfig(
                "trusted_server_roster_pub wajib tersedia untuk memverifikasi roster".to_owned(),
            )
        })?;
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        let received_at_us = self.time_source.now_unix_micros();
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let save_outcome =
            guard.save_store_roster(&snapshot, received_at_us, Some(&trusted_pub))?;
        if save_outcome == RosterSaveOutcome::RollbackRejected {
            let stored = guard.load_store_roster(&self.config.tenant_id)?.ok_or(
                ClientEngineError::PeerVerify(PeerVerifyError::RosterNotLoaded),
            )?;
            if let Some(verifier) = self.lan_roster_verifier.as_ref() {
                let _ = verifier.replace_stored(stored);
            }
        } else if let (Some(verifier), Ok(Some(stored))) = (
            self.lan_roster_verifier.as_ref(),
            guard.load_store_roster(&self.config.tenant_id),
        ) {
            let _ = verifier.replace_stored(stored);
        }
        let stored = guard.load_store_roster(&self.config.tenant_id)?.ok_or(
            ClientEngineError::PeerVerify(PeerVerifyError::RosterNotLoaded),
        )?;
        if stored.snapshot.tenant_id != self.config.tenant_id {
            return Err(ClientEngineError::PeerVerify(
                PeerVerifyError::TenantMismatch,
            ));
        }
        stored.snapshot.verify_server_signature(&trusted_pub)?;
        self.touch_unlocked(now)?;
        session
            .verify_peer_against(&stored, self.time_source.now_unix_micros())
            .map_err(|_| {
                ClientEngineError::LanTransport(LanTransportError::RosterVerificationFailed)
            })?;
        Ok(stored)
    }

    fn handle_ingest_peer_envelope(
        &mut self,
        envelope_cbor: Vec<u8>,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let clock = PeerClockInputs::sample(&self.time_source, None);
        let registry = pos_type_registry()?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let outcome = verify_and_ingest_peer_event(
            guard,
            &self.config.tenant_id,
            &envelope_cbor,
            clock.physical_now_us,
            clock,
            &registry,
            AdmitProfile::Production,
        )
        .map_err(ClientEngineError::PeerVerify)?;
        if matches!(
            outcome,
            VerifiedPeerIngestOutcome::Inserted
                | VerifiedPeerIngestOutcome::InsertedWithClockWarning
        ) {
            self.rebuild_active_projection(now)?;
        }
        self.touch_unlocked(now)
    }

    fn require_unlocked_guard(&mut self, now: MonotonicMicros) -> Result<(), ClientEngineError> {
        if self.v2_idle_tracker.is_none() && self.vault.is_wipe_required() {
            self.clear_ram_session(SessionLockReason::PinWipe);
            return Err(ClientEngineError::PinWipeRequired);
        }
        let Some(guard) = self.guard.as_mut() else {
            return Err(ClientEngineError::VaultLocked);
        };
        let locked = match (self.v2_idle_tracker.as_mut(), self.key_page.as_ref()) {
            (Some(tracker), Some(page)) => {
                let mut v2_session = vault_v2_session::V2VaultSession {
                    tracker,
                    key_page: page,
                };
                guard.sync_lock(&mut v2_session, now) == LockState::Locked
            }
            (None, Some(page)) => {
                let mut page_session = PageBackedVaultSession {
                    vault: &mut self.vault,
                    key_page: page,
                };
                guard.sync_lock(&mut page_session, now) == LockState::Locked
            }
            _ => guard.sync_lock(&mut self.vault, now) == LockState::Locked,
        };
        let owner_locked = self.sync_owner_guard_lock(now);
        if locked || owner_locked {
            let reason = self.detect_lock_reason(now.0);
            self.clear_ram_session(reason);
            return Err(ClientEngineError::SessionLocked(reason));
        }
        Ok(())
    }

    fn detect_lock_reason(&self, now_u64: u64) -> SessionLockReason {
        let last_seen = self
            .active_session
            .as_ref()
            .map_or(0, ActiveSession::last_seen_monotonic);
        if self.vault.is_wipe_required() {
            SessionLockReason::PinWipe
        } else if now_u64 < last_seen {
            SessionLockReason::ClockRollback
        } else {
            SessionLockReason::IdleTimeout
        }
    }

    fn touch_unlocked(&mut self, now: MonotonicMicros) -> Result<(), ClientEngineError> {
        if let Some(tracker) = self.v2_idle_tracker.as_mut() {
            tracker.touch(now)?;
        } else {
            self.vault.touch(now)?;
        }
        if let Some(session) = self.active_session.as_mut() {
            session.touch_monotonic(now.0);
        }
        Ok(())
    }

    fn prepare_signed_write(
        &mut self,
    ) -> Result<(MonotonicMicros, i64, ActorId, CertValidityWindow), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let outbox = {
            let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
            guard.list_outbox_entries()?
        };
        if has_blocking_recovery(&outbox) {
            return Err(ClientEngineError::ChainRecoveryBlocking);
        }
        let session = self
            .active_session
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        Ok((
            now,
            self.time_source.now_unix_micros(),
            session.actor_id(),
            session.cert_validity(),
        ))
    }

    fn prepare_signed_write_ignoring_recovery_block(
        &mut self,
    ) -> Result<(MonotonicMicros, i64, ActorId, CertValidityWindow), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let session = self
            .active_session
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        Ok((
            now,
            self.time_source.now_unix_micros(),
            session.actor_id(),
            session.cert_validity(),
        ))
    }

    fn rebuild_active_projection(&mut self, now: MonotonicMicros) -> Result<(), ClientEngineError> {
        let mut guard = self.guard.take().ok_or(ClientEngineError::VaultLocked)?;
        let res = self.rebuild_projection_with_guard(&mut guard, now);
        self.guard = Some(guard);
        res
    }

    fn rebuild_projection_with_guard(
        &mut self,
        guard: &mut EngineGuard,
        now: MonotonicMicros,
    ) -> Result<(), ClientEngineError> {
        let mut session = vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        match &self.catalog_base {
            CatalogBase::SnapshotLww(snap) => {
                let _ = guard.rebuild_projection_cache_with_lww(
                    &mut session,
                    now,
                    snap,
                    &self.quarantined_ids,
                )?;
            }
            CatalogBase::EpochLww {
                checkpoint,
                server_tail,
            } => {
                let _ = guard.rebuild_projection_cache_from_epoch_lww(
                    &mut session,
                    now,
                    checkpoint.as_deref(),
                    server_tail,
                    &self.quarantined_ids,
                )?;
            }
        }
        Ok(())
    }

    fn load_sellable_item(
        &mut self,
        now: MonotonicMicros,
        item_id: &ItemId,
    ) -> Result<LocalCatalogCacheRow, ClientEngineError> {
        self.require_unlocked_guard(now)?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let row = guard
            .catalog_cache_item(item_id)?
            .ok_or(ClientEngineError::ItemNotFound)?;
        if !row.is_active {
            return Err(ClientEngineError::ItemInactive);
        }
        if row.selling_price_minor.is_none() {
            return Err(ClientEngineError::ItemPriceMissing);
        }
        Ok(row)
    }

    fn validate_cart_line(
        &self,
        row: &LocalCatalogCacheRow,
        qty_scaled: u64,
    ) -> Result<(), ClientEngineError> {
        if qty_scaled == 0 {
            return Err(ClientEngineError::InvalidQuantity);
        }
        let price = row
            .selling_price_minor
            .ok_or(ClientEngineError::ItemPriceMissing)?;
        let price_u64 = u64::try_from(price).map_err(|_| ClientEngineError::InvalidQuantity)?;
        let _ = SaleItemLine::from_qty_and_price(row.item_id, qty_scaled, price_u64)?;
        if !self.config.allow_oversell {
            let qty_i64 =
                i64::try_from(qty_scaled).map_err(|_| ClientEngineError::InvalidQuantity)?;
            if row.stock_qty_scaled < qty_i64 {
                return Err(ClientEngineError::InsufficientStock);
            }
        }
        Ok(())
    }

    fn fresh_uuid_bytes(&mut self) -> Result<[u8; 16], ClientEngineError> {
        let mut bytes = [0u8; 16];
        self.entropy.fill(&mut bytes)?;
        if let Some(b6) = bytes.get_mut(6) {
            *b6 = (*b6 & 0x0f) | 0x40;
        }
        if let Some(b8) = bytes.get_mut(8) {
            *b8 = (*b8 & 0x3f) | 0x80;
        }
        Ok(bytes)
    }

    pub(super) fn fresh_uuidv7_bytes(
        &mut self,
        unix_micros: i64,
    ) -> Result<[u8; 16], ClientEngineError> {
        let mut bytes = [0u8; 16];
        self.entropy.fill(&mut bytes)?;
        let ms = u64::try_from(unix_micros.max(0)).unwrap_or(0) / 1_000;
        let ts_bytes = ms.to_be_bytes();
        if let (Some(dst), Some(src)) = (bytes.get_mut(..6), ts_bytes.get(2..8)) {
            dst.copy_from_slice(src);
        }
        if let Some(b6) = bytes.get_mut(6) {
            *b6 = (*b6 & 0x0f) | 0x70;
        }
        if let Some(b8) = bytes.get_mut(8) {
            *b8 = (*b8 & 0x3f) | 0x80;
        }
        Ok(bytes)
    }

    pub(super) fn fresh_event_id(
        &mut self,
        occurred_at_micros: i64,
    ) -> Result<EventId, ClientEngineError> {
        Ok(EventId::from_bytes(
            self.fresh_uuidv7_bytes(occurred_at_micros)?,
        ))
    }

    fn is_sale_already_reversed_locally(
        &self,
        guard: &EngineGuard,
        parent_event_id: &EventId,
    ) -> Result<bool, ClientEngineError> {
        for entry in guard.list_outbox_entries()? {
            if matches!(
                entry.status,
                OutboxStatus::Rejected | OutboxStatus::Superseded
            ) {
                continue;
            }
            let Some(cbor) = guard.read_local_event_cbor(&entry.event_id)? else {
                continue;
            };
            let payload = extract_envelope_payload(&cbor)?;
            let Ok((_, view)) = atago_core::payload_shape::decode_payload(&payload) else {
                continue;
            };
            if view.event_type == EVENT_TYPE_SALE_REVERSAL
                && &atago_core::pos_m1::parse_sale_reversal_payload(&payload)?.reversal_of
                    == parent_event_id
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn clear_ram_session(&mut self, reason: SessionLockReason) {
        self.session_epoch = self.session_epoch.saturating_add(1);
        // Required close order: (1) owner_guard & guard, (2) neuro stores, (3) zeroize pages, (4) purge on PinWipe.
        self.owner_guard = None;
        self.guard = None;
        self.sandbox = None;
        self.pii_ram_index.clear_and_zeroize();
        let neuro_dir = self.resolve_neuro_dir();
        self.neuro_host
            .on_session_locked_or_wipe(reason, self.session_epoch, &neuro_dir);
        if let Some(owner_page) = self.owner_dek_page.take() {
            owner_page.zeroize_and_unlock();
        }
        if let Some(page) = self.key_page.take() {
            page.zeroize_and_unlock();
        }
        self.active_locked_actor = None;
        self.v2_idle_tracker = None;
        self.last_anchored_server_us = None;
        if matches!(
            reason,
            SessionLockReason::PinWipe | SessionLockReason::RecoveryWipe
        ) {
            let sandbox_base = self.sandbox_base_dir();
            let _ = crate::sandbox::cleanup_sandbox_dir_safely(&sandbox_base);
        }
        if reason == SessionLockReason::PinWipe {
            let owner_path = self.owner_vault_path();
            owner_vault_flows::best_effort_remove_owner_vault_files(&owner_path);
        }
        // Note: `SessionLockReason::RecoveryWipe` intentionally keeps `vault.db`,
        // `owner_vault.db`, and `vault_recovery.bin` intact for `RecoveryDrainOnly` (`D10`).
        self.active_session = None;
        self.cart.clear();
        self.intent_receipts.clear();
        self.last_receipt = None;
        self.active_ppob_intent = None;
        self.last_ppob_receipt_intent_id = None;
        self.last_lock_reason = Some(reason);
        self.lan_registry.close_all();
        self.blackbox_note_lock(reason);
    }

    fn build_cart_view(&self) -> Result<CartViewState, ClientEngineError> {
        let Some(guard) = self.guard.as_ref() else {
            return Ok(CartViewState::default());
        };
        let mut by_id = BTreeMap::new();
        for row in guard.active_cashier_catalog_cache().unwrap_or_default() {
            by_id.insert(row.item_id, row);
        }
        let mut lines = Vec::new();
        let mut total_minor: i64 = 0;
        for (item_id, qty_scaled) in &self.cart {
            let Some(row) = by_id.get(item_id) else {
                continue;
            };
            let line = build_single_cart_line(*item_id, *qty_scaled, row)?;
            total_minor = total_minor
                .checked_add(line.subtotal_minor)
                .ok_or(ClientEngineError::InvalidQuantity)?;
            lines.push(line);
        }
        let total_lines = lines.len();
        Ok(CartViewState {
            lines,
            total_minor,
            total_lines,
        })
    }

    fn build_view_state(&self) -> AppViewState {
        let vault_status = self.current_vault_ui_status();
        let (
            catalog,
            cart,
            parked_carts,
            active_tender_saga,
            claimable_tender_sagas,
            outbox,
            operational_alerts,
        ) = if vault_status == VaultUiStatus::Unlocked {
            let catalog = self.build_catalog_views();
            let cart = self.build_cart_view().unwrap_or_default();
            let parked_carts = self.build_parked_cart_views();
            let active_tender_saga = self.build_active_tender_saga_view();
            let claimable_tender_sagas = self.build_claimable_tender_saga_views();
            let outbox = self
                .guard
                .as_ref()
                .and_then(|g| build_outbox_summary(g).ok())
                .unwrap_or_default();
            let operational_alerts =
                self.build_live_operational_alerts(&catalog, &outbox, claimable_tender_sagas.len());
            (
                catalog,
                cart,
                parked_carts,
                active_tender_saga,
                claimable_tender_sagas,
                outbox,
                operational_alerts,
            )
        } else {
            (
                Vec::new(),
                CartViewState::default(),
                Vec::new(),
                None,
                Vec::new(),
                OutboxSummaryView::default(),
                Vec::new(),
            )
        };
        AppViewState {
            session_epoch: self.session_epoch,
            capabilities: self.effective_capabilities(),
            vault_status,
            lock_reason: self.last_lock_reason,
            protection_level: self
                .active_session
                .as_ref()
                .map(ActiveSession::protection_level),
            protection_label: self
                .active_session
                .as_ref()
                .and_then(ActiveSession::protection_label),
            memlock_status: self.memlock_status(),
            active_actor_id: self.active_session.as_ref().map(ActiveSession::actor_id),
            store_name: self.config.store_name.clone(),
            device_id: self.config.device_id,
            server_anchor: None,
            catalog,
            cart,
            parked_carts,
            active_tender_saga,
            claimable_tender_sagas,
            active_ppob_intent: (vault_status == VaultUiStatus::Unlocked)
                .then(|| self.active_ppob_intent.clone())
                .flatten(),
            selected_customer: None,
            last_receipt: (vault_status == VaultUiStatus::Unlocked)
                .then(|| self.last_receipt.clone())
                .flatten(),
            outbox,
            operational_alerts,
            last_sync_error: self.last_sync_error.clone(),
            roster_status: self.build_roster_status_view(vault_status),
        }
    }

    fn current_vault_ui_status(&self) -> VaultUiStatus {
        if let Some(status) = self.recovery_ui_status_override() {
            return status;
        }
        let is_v2_vault = self
            .vault_v2_dir()
            .join(atago_vault_store::vault_v2_store::KEYRING_V2_FILE_NAME)
            .exists();
        if self.guard.is_some() && self.active_session.is_some() {
            VaultUiStatus::Unlocked
        } else if !is_v2_vault && self.vault.is_wipe_required() {
            VaultUiStatus::WipedLocked
        } else if is_v2_vault {
            VaultUiStatus::Locked
        } else {
            match self.store.load() {
                Ok(StoredPinState::NotProvisioned) => VaultUiStatus::NotProvisioned,
                _ => VaultUiStatus::Locked,
            }
        }
    }

    fn recovery_ui_status_override(&self) -> Option<VaultUiStatus> {
        let dir = self.vault_v2_dir();
        let rec_store = atago_vault_store::vault_recovery_store::FileRecoveryStore::new(&dir);
        let ws_store = atago_vault_store::vault_recovery_store::FileWipeStateStore::new(&dir);
        let rec_registered =
            atago_core::vault_v2::ports::RecoveryRegistration::is_registered(&rec_store);
        if self.last_lock_reason == Some(SessionLockReason::PinWipe) {
            return Some(VaultUiStatus::WipedLocked);
        }
        let secret = self.secret_port.device_secret().ok();
        if secret.is_none() {
            return rec_registered.then_some(VaultUiStatus::RecoveryDrainOnly);
        }
        if !rec_registered && self.is_high_value_v2_pin_wiped(&dir, secret.as_deref()) {
            return Some(VaultUiStatus::WipedLocked);
        }
        let agws = crate::recovery_flow::classify_wipe_state_status(
            &ws_store,
            secret.as_deref(),
            self.config.tenant_id,
            *self.config.device_id.as_bytes(),
        );
        match agws {
            atago_core::vault_v2::recovery_mode::WipeStateStatus::Valid(
                atago_core::vault_v2::wipe_state::WipeState::ReEnrollRequired,
            ) => Some(VaultUiStatus::ReEnrollRequired),
            atago_core::vault_v2::recovery_mode::WipeStateStatus::Valid(
                atago_core::vault_v2::wipe_state::WipeState::RecoveryDrainOnly,
            )
            | atago_core::vault_v2::recovery_mode::WipeStateStatus::Corrupt => {
                if rec_registered {
                    Some(VaultUiStatus::RecoveryDrainOnly)
                } else {
                    Some(VaultUiStatus::WipedLocked)
                }
            }
            _ if self.last_lock_reason == Some(SessionLockReason::RecoveryWipe) => {
                Some(VaultUiStatus::RecoveryDrainOnly)
            }
            _ => None,
        }
    }

    fn is_high_value_v2_pin_wiped(
        &self,
        dir: &std::path::Path,
        secret: Option<&[u8; atago_core::constants::KDF_SECRET_LEN]>,
    ) -> bool {
        let Some(wipe_after) = self.vault_v2_policy.and_then(|p| p.wipe_after()) else {
            return false;
        };
        if wipe_after != atago_core::vault_v2::consts::WIPE_THRESHOLD_HIGH_VALUE {
            return false;
        }
        let Some(secret_bytes) = secret else {
            return false;
        };
        let pin_store = atago_vault_store::vault_v2_store::FilePinStateStoreV2::new(dir);
        let Ok(Some(raw)) =
            atago_core::vault_v2::ports::PinStateStoreV2Port::load_bytes(&pin_store)
        else {
            return false;
        };
        matches!(
            atago_core::vault_v2::pin_state_codec::decode_pin_state(
                &raw,
                secret_bytes,
                atago_core::vault_v2::types::TenantId(self.config.tenant_id),
                atago_core::vault_v2::types::DeviceId(*self.config.device_id.as_bytes()),
            ),
            atago_core::vault_v2::types::LoadedPinState::Valid(st)
                if st.device_failed_count >= u16::from(wipe_after)
        )
    }

    fn build_roster_status_view(
        &self,
        vault_status: VaultUiStatus,
    ) -> crate::peer_roster::RosterStatusView {
        let now_us = self.time_source.now_unix_micros();
        if vault_status != VaultUiStatus::Unlocked {
            return evaluate_roster_freshness(None, now_us);
        }
        let stored = self
            .guard
            .as_ref()
            .and_then(|g| g.load_store_roster(&self.config.tenant_id).ok())
            .flatten();
        evaluate_roster_freshness(stored.as_ref(), now_us)
    }

    fn build_catalog_views(&self) -> Vec<CatalogItemView> {
        let rows = self
            .guard
            .as_ref()
            .and_then(|g| g.active_cashier_catalog_cache().ok())
            .unwrap_or_default();
        let mut catalog = Vec::with_capacity(rows.len());
        for row in rows {
            let Some(price) = row.selling_price_minor else {
                continue;
            };
            let reserved = i64::try_from(self.cart.get(&row.item_id).copied().unwrap_or(0))
                .unwrap_or(i64::MAX);
            catalog.push(CatalogItemView {
                item_id: row.item_id,
                base_uom_code: "PCS".to_owned(),
                sku: row.sku,
                item_name: row.item_name,
                selling_price_minor: price,
                stock_qty_scaled: row.stock_qty_scaled,
                available_stock_scaled: row.stock_qty_scaled.saturating_sub(reserved),
                oversell_flag: row.oversell_flag,
                is_active: row.is_active,
                uom_options: Vec::new(),
            });
        }
        catalog
    }
}

impl<S, P, D, E, T> Drop for ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    fn drop(&mut self) {
        self.guard = None;
        self.active_session = None;
        if let Some(page) = self.key_page.take() {
            page.zeroize_and_unlock();
        }
    }
}

fn populate_locked_key_page(
    locker: DynSecretMemoryLocker,
    dek: Zeroizing<[u8; VAULT_DEK_LEN]>,
    actor_id: ActorId,
    actor_seed: Zeroizing<[u8; atago_core::constants::ED25519_SEED_LEN]>,
) -> Result<
    (
        SharedLockedKeyPage<DynSecretMemoryLocker>,
        LockedActorSigner<DynSecretMemoryLocker>,
    ),
    DomainError,
> {
    let page = SharedLockedKeyPage::new_locked(locker);
    if let Err(err) = page.store_dek(dek) {
        page.zeroize_and_unlock();
        return Err(err);
    }
    match page.store_actor_signer(actor_id, actor_seed) {
        Ok(actor) => Ok((page, actor)),
        Err(err) => {
            page.zeroize_and_unlock();
            Err(err)
        }
    }
}

fn compute_cash_change(
    total_minor: i64,
    cash_received_minor: Option<i64>,
) -> Result<Option<i64>, ClientEngineError> {
    match cash_received_minor {
        Some(cash) => {
            if cash < total_minor {
                return Err(ClientEngineError::InsufficientCashReceived);
            }
            let diff = cash
                .checked_sub(total_minor)
                .ok_or(ClientEngineError::InvalidQuantity)?;
            Ok(Some(diff))
        }
        None => Ok(None),
    }
}

fn build_sale_and_receipt_lines(
    cart_lines: &[CartLineView],
) -> Result<(Vec<SaleItemLine>, Vec<ReceiptLineView>), ClientEngineError> {
    let mut sale_items = Vec::with_capacity(cart_lines.len());
    let mut receipt_lines = Vec::with_capacity(cart_lines.len());
    for line in cart_lines {
        let unit_u64 =
            u64::try_from(line.unit_price_minor).map_err(|_| ClientEngineError::InvalidQuantity)?;
        sale_items.push(SaleItemLine::from_qty_and_price(
            line.item_id,
            line.qty_scaled,
            unit_u64,
        )?);
        receipt_lines.push(ReceiptLineView {
            item_id: line.item_id,
            sku: line.sku.clone(),
            item_name: line.item_name.clone(),
            qty_scaled: line.qty_scaled,
            unit_price_minor: line.unit_price_minor,
            subtotal_minor: line.subtotal_minor,
        });
    }
    Ok((sale_items, receipt_lines))
}

struct VoidReceiptInput<'a> {
    reversal_event_id: EventId,
    parent_event_id: EventId,
    store_name: String,
    occurred_at_micros: i64,
    actor_id: ActorId,
    approver_id: ActorId,
    decoded_parent: &'a DecodedSale,
    item_names: &'a CatalogLabelMap,
}

fn assemble_void_receipt(
    input: VoidReceiptInput<'_>,
) -> Result<ReceiptViewState, ClientEngineError> {
    let mut receipt_lines = Vec::with_capacity(input.decoded_parent.items.len());
    for line in &input.decoded_parent.items {
        let (sku, item_name) = match input.item_names.get(&line.item_id) {
            Some((s, n)) => (s.clone(), n.clone()),
            None => (None, "Barang POS".to_owned()),
        };
        receipt_lines.push(ReceiptLineView {
            item_id: line.item_id,
            sku,
            item_name,
            qty_scaled: line.qty_scaled,
            unit_price_minor: i64::try_from(line.unit_price_minor)
                .map_err(|_| ClientEngineError::InvalidQuantity)?,
            subtotal_minor: i64::try_from(line.subtotal_minor)
                .map_err(|_| ClientEngineError::InvalidQuantity)?,
        });
    }
    let total_minor = i64::try_from(input.decoded_parent.total_minor)
        .map_err(|_| ClientEngineError::InvalidQuantity)?;
    Ok(build_receipt_view(BuildReceiptInput {
        receipt_id: input.reversal_event_id,
        kind: ReceiptKind::SaleReversal,
        store_name: input.store_name,
        occurred_at_micros: input.occurred_at_micros,
        cashier_actor_id: input.actor_id,
        approver_actor_id: Some(input.approver_id),
        reversal_of: Some(input.parent_event_id),
        receipt_seq: None,
        order_label: None,
        lines: receipt_lines,
        discount_minor: 0,
        service_charge_minor: 0,
        tax_minor: 0,
        rounding_minor: 0,
        total_minor,
        payment_legs: Vec::new(),
        container_summary: Vec::new(),
        ppob_details: None,
        note: None,
        cash_received_minor: None,
        change_minor: None,
    }))
}

fn build_single_cart_line(
    item_id: ItemId,
    qty_scaled: u64,
    row: &LocalCatalogCacheRow,
) -> Result<CartLineView, ClientEngineError> {
    let price = row
        .selling_price_minor
        .ok_or(ClientEngineError::ItemPriceMissing)?;
    let price_u64 = u64::try_from(price).map_err(|_| ClientEngineError::InvalidQuantity)?;
    let line = SaleItemLine::from_qty_and_price(item_id, qty_scaled, price_u64)?;
    let sub_i64 =
        i64::try_from(line.subtotal_minor).map_err(|_| ClientEngineError::InvalidQuantity)?;
    Ok(CartLineView {
        item_id,
        sku: row.sku.clone(),
        uom_code: "PCS".to_owned(),
        item_name: row
            .item_name
            .clone()
            .unwrap_or_else(|| "Barang POS".to_owned()),
        qty_scaled,
        unit_price_minor: price,
        subtotal_minor: sub_i64,
    })
}

fn has_blocking_recovery(entries: &[OutboxEntry]) -> bool {
    entries.iter().any(|e| {
        e.status == OutboxStatus::NeedsRecovery
            || (e.status == OutboxStatus::Rejected
                && e.reject_code == Some(RejectCode::DeviceChainGap))
    })
}

fn build_outbox_summary(guard: &EngineGuard) -> Result<OutboxSummaryView, ClientEngineError> {
    let entries = guard.list_outbox_entries()?;
    let mut summary = OutboxSummaryView::default();
    for e in entries {
        match e.status {
            OutboxStatus::Pending => {
                summary.pending_count = summary.pending_count.saturating_add(1)
            }
            OutboxStatus::Sent => summary.sent_count = summary.sent_count.saturating_add(1),
            OutboxStatus::Acked => summary.acked_count = summary.acked_count.saturating_add(1),
            OutboxStatus::Rejected => {
                summary.rejected_count = summary.rejected_count.saturating_add(1);
                if e.reject_code == Some(RejectCode::DeviceChainGap) {
                    summary.chain_blocked = true;
                    summary.recoverable_events.push(RecoverableEventView {
                        event_id: e.event_id,
                        status: e.status,
                        reject_code: e.reject_code,
                        requires_step_up: event_requires_step_up(guard, &e.event_id),
                    });
                }
            }
            OutboxStatus::Superseded => {
                summary.superseded_count = summary.superseded_count.saturating_add(1);
            }
            OutboxStatus::NeedsRecovery => {
                summary.needs_recovery_count = summary.needs_recovery_count.saturating_add(1);
                summary.chain_blocked = true;
                summary.recoverable_events.push(RecoverableEventView {
                    event_id: e.event_id,
                    status: e.status,
                    reject_code: e.reject_code,
                    requires_step_up: event_requires_step_up(guard, &e.event_id),
                });
            }
        }
    }
    Ok(summary)
}

fn event_requires_step_up(guard: &EngineGuard, event_id: &EventId) -> bool {
    let Ok(Some(raw)) = guard.read_local_event_cbor(event_id) else {
        return false;
    };
    let Ok(CborValue::Map(entries)) = decode_deterministic(&raw) else {
        return false;
    };
    entries.iter().any(|(k, _)| *k == KEY_APPROVER_ACTOR_ID)
}

fn extract_envelope_payload(raw_envelope: &[u8]) -> Result<Vec<u8>, ClientEngineError> {
    let root = decode_deterministic(raw_envelope)?;
    let CborValue::Map(entries) = root else {
        return Err(ClientEngineError::Domain(DomainError::DatabaseCorrupt));
    };
    for (k, v) in entries {
        if k == KEY_PAYLOAD {
            if let CborValue::Bytes(bytes) = v {
                return Ok(bytes.to_vec());
            }
        }
    }
    Err(ClientEngineError::Domain(DomainError::DatabaseCorrupt))
}

fn validate_opt_text(
    raw: Option<&str>,
    max_bytes: usize,
) -> Result<Option<&str>, ClientEngineError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    if text.trim().is_empty() || text.len() > max_bytes || text.chars().any(char::is_control) {
        return Err(ClientEngineError::Domain(DomainError::InvalidPosPayload));
    }
    Ok(Some(text))
}

fn validate_opt_price(val: Option<i64>) -> Result<Option<u64>, ClientEngineError> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v < 0 {
        return Err(ClientEngineError::Domain(DomainError::InvalidPosPayload));
    }
    let u =
        u64::try_from(v).map_err(|_| ClientEngineError::Domain(DomainError::InvalidPosPayload))?;
    if u > MAX_AMOUNT_MINOR {
        return Err(ClientEngineError::Domain(DomainError::InvalidPosPayload));
    }
    Ok(Some(u))
}

pub(super) fn encode_catalog_upsert_body(
    actor_id: ActorId,
    item_id: ItemId,
    sku: Option<&str>,
    item_name: Option<&str>,
    selling_price_minor: Option<i64>,
    is_active: Option<bool>,
) -> Result<Vec<u8>, ClientEngineError> {
    let mut entries = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ITEM_ID, CborValue::Bytes(item_id.as_bytes())),
    ];
    if let Some(s) = validate_opt_text(sku, MAX_CATALOG_SKU_BYTES)? {
        entries.push((KEY_SKU, CborValue::Text(s)));
    }
    if let Some(n) = validate_opt_text(item_name, MAX_CATALOG_ITEM_NAME_BYTES)? {
        entries.push((KEY_ITEM_NAME, CborValue::Text(n)));
    }
    if let Some(p) = validate_opt_price(selling_price_minor)? {
        entries.push((KEY_SELLING_PRICE_MINOR, CborValue::Uint(p)));
    }
    if let Some(act) = is_active {
        entries.push((KEY_IS_ACTIVE, CborValue::Uint(u64::from(act))));
    }
    let body_cbor = encode(&CborValue::Map(entries))?;
    let full = atago_core::payload::encode_validated_payload(
        1,
        EVENT_TYPE_CATALOG_ITEM_UPSERT,
        &body_cbor,
        &actor_id,
    )?;
    let _ = parse_catalog_item_upsert_payload(&full)?;
    Ok(body_cbor)
}

fn encode_catalog_price_body(
    actor_id: ActorId,
    item_id: ItemId,
    selling_price_minor: Option<i64>,
    is_active: Option<bool>,
) -> Result<Vec<u8>, ClientEngineError> {
    let mut entries = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ITEM_ID, CborValue::Bytes(item_id.as_bytes())),
    ];
    if let Some(p) = validate_opt_price(selling_price_minor)? {
        entries.push((KEY_SELLING_PRICE_MINOR, CborValue::Uint(p)));
    }
    if let Some(act) = is_active {
        entries.push((KEY_IS_ACTIVE, CborValue::Uint(u64::from(act))));
    }
    let body_cbor = encode(&CborValue::Map(entries))?;
    let full = atago_core::payload::encode_validated_payload(
        1,
        EVENT_TYPE_CATALOG_PRICE_UPDATE,
        &body_cbor,
        &actor_id,
    )?;
    let _ = parse_catalog_price_update_payload(&full)?;
    Ok(body_cbor)
}

fn verify_owner_session_proof<A: ActorSignerPort, M: atago_core::signer::DeviceMldsaSignerPort>(
    guard: &GuardedDb<A, M>,
    config: &EngineRuntimeConfig,
    now_unix_us: i64,
    actor_id: ActorId,
    actor_pub: [u8; ED25519_PUBKEY_LEN],
    proof: &OwnerSessionProof,
) -> Result<(), ClientEngineError> {
    if validate_ed25519_enrollment_key(&actor_pub).is_err() {
        return Err(ClientEngineError::OwnerRoleRequired);
    }
    let stored = guard.load_store_roster(&config.tenant_id)?;
    let trusted_keys = trusted_owner_keys_for_session(stored.as_ref(), config, actor_id)?;
    let (cert_cbor, owner_sig, owner_pub, required_action) =
        extract_and_authorize_owner_proof(&actor_pub, &trusted_keys, proof)?;
    if required_action != OWNER_HPP_CAPABILITY_ACTION || cert_cbor.is_empty() {
        return Err(ClientEngineError::OwnerRoleRequired);
    }
    if is_cert_revoked_in_roster(stored.as_ref(), cert_cbor, owner_sig) {
        return Err(ClientEngineError::OwnerRoleRequired);
    }
    let cert_in = CertificateInput {
        bytes: cert_cbor,
        owner_sig,
        revoked: false,
    };
    check_certificate(
        cert_in,
        &owner_pub,
        &config.tenant_id,
        actor_id.as_bytes(),
        required_action,
        now_unix_us,
    )
    .map_err(|_| ClientEngineError::OwnerRoleRequired)
}

fn trusted_owner_keys_for_session(
    stored: Option<&StoredStoreRoster>,
    config: &EngineRuntimeConfig,
    actor_id: ActorId,
) -> Result<Vec<[u8; ED25519_PUBKEY_LEN]>, ClientEngineError> {
    if let Some(roster) = stored {
        if roster.snapshot.tenant_id != config.tenant_id {
            return Err(ClientEngineError::OwnerRoleRequired);
        }
        if roster
            .snapshot
            .actors
            .iter()
            .any(|a| a.actor_id == actor_id && a.status != ActorStatus::Active)
        {
            return Err(ClientEngineError::OwnerRoleRequired);
        }
        let keys: Vec<[u8; ED25519_PUBKEY_LEN]> = roster
            .snapshot
            .owner_keys
            .iter()
            .filter(|k| {
                matches!(
                    k.status,
                    RosterOwnerKeyStatus::Active | RosterOwnerKeyStatus::Grace
                ) && validate_ed25519_enrollment_key(&k.ed25519_pub).is_ok()
            })
            .map(|k| k.ed25519_pub)
            .collect();
        return Ok(keys);
    }
    match config.trusted_owner_pub {
        Some(pk) if validate_ed25519_enrollment_key(&pk).is_ok() => Ok(vec![pk]),
        _ => Ok(Vec::new()),
    }
}

type AuthorizedOwnerProof<'a> = (
    &'a [u8],
    &'a [u8; ED25519_SIG_LEN],
    [u8; ED25519_PUBKEY_LEN],
    &'a str,
);

fn extract_and_authorize_owner_proof<'a>(
    actor_pub: &[u8; ED25519_PUBKEY_LEN],
    trusted_keys: &[[u8; ED25519_PUBKEY_LEN]],
    proof: &'a OwnerSessionProof,
) -> Result<AuthorizedOwnerProof<'a>, ClientEngineError> {
    match proof {
        OwnerSessionProof::DirectOwnerKey {
            cert_cbor,
            owner_sig_ed25519,
            required_action,
        } => {
            if !trusted_keys.contains(actor_pub) {
                return Err(ClientEngineError::OwnerRoleRequired);
            }
            Ok((
                cert_cbor.as_slice(),
                owner_sig_ed25519,
                *actor_pub,
                required_action.as_str(),
            ))
        }
        OwnerSessionProof::OwnerSignedDelegation {
            cert_cbor,
            owner_sig_ed25519,
            owner_pub,
            required_action,
        } => {
            if validate_ed25519_enrollment_key(owner_pub).is_err()
                || !trusted_keys.contains(owner_pub)
            {
                return Err(ClientEngineError::OwnerRoleRequired);
            }
            Ok((
                cert_cbor.as_slice(),
                owner_sig_ed25519,
                *owner_pub,
                required_action.as_str(),
            ))
        }
    }
}

fn is_cert_revoked_in_roster(
    stored: Option<&StoredStoreRoster>,
    cert_cbor: &[u8],
    owner_sig: &[u8; ED25519_SIG_LEN],
) -> bool {
    let Some(roster) = stored else {
        return false;
    };
    roster.snapshot.certs.iter().any(|entry| {
        (entry.cert_cbor == cert_cbor || entry.owner_sig_ed25519 == *owner_sig)
            && (entry.revoked || roster.snapshot.revoked_cert_ids.contains(&entry.cert_id))
    })
}
