//! Dedicated off-main-thread engine actor (`tokio::task::LocalSet` + background OS thread).
//!
//! Keeps `Argon2id`, `SQLCipher`, ML-DSA-65 signing, and Jalur A HTTPS sync completely off the
//! UI main thread, while allowing idle lock & shift-change lock to preempt in-flight network I/O.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::edc_port::EdcTerminalPort;
use crate::engine_core::lan_sync::CoreLanSyncStore;
use crate::engine_core::pii_ops::{
    ClientPiiError, ClientPiiLookup, ClientPiiTombstoneTrust, ClientPiiUpsertInput,
    ClientPiiUpsertOutcome,
};
use crate::engine_core::vault_v2_step_up::StepUpWithPinV2Request;
use crate::engine_core::{ClientEngineCore, DispatchOutput};
use crate::error::ClientEngineError;
use crate::lan_bucket_sync::{run_lan_bucket_sync, LanSyncReport};
use crate::lan_certificate::DynamicRosterVerifier;
use crate::lan_registry::{LanSessionRegistration, LanSessionRegistry};
use crate::lan_transport::{LanRuntimeConfig, LanSession};
use crate::peer_roster::StoreRosterSnapshot;
use crate::pii_ram_index::PiiSearchHit;
use crate::types::{AppViewState, EngineEvent, EngineRuntimeConfig, Intent, TimeSource};
use crate::wire_client::JalurASyncClient;
use atago_core::argon2id::KdfParams;
use atago_core::constants::UUID_LEN;
use atago_core::mldsa_blob::MldsaSeedBlob;
use atago_core::pii_envelope::PiiServerKey;
use atago_core::signer::SoftwareEd25519ActorSigner;
use atago_core::vault_v2::pin_policy::PinFailurePolicy;
use atago_core::vault_v2::ports::MonotonicClockPort;

const EVENT_CHANNEL_CAPACITY: usize = 128;

/// Optional V2 vault configuration supplied when spawning [`ClientEngineHandle`].
#[derive(Default)]
pub struct VaultV2SpawnOptions {
    pub monotonic_clock: Option<Arc<dyn MonotonicClockPort + Send + Sync>>,
    pub expected_kdf: Option<KdfParams>,
    pub policy: Option<PinFailurePolicy>,
    pub presealed_mldsa_blob: Option<MldsaSeedBlob>,
}

pub(crate) enum WorkerMessage {
    Dispatch {
        intent: Box<Intent>,
        reply: oneshot::Sender<Result<AppViewState, ClientEngineError>>,
    },
    DispatchStepUpV2 {
        req: Box<StepUpWithPinV2Request>,
        reply: oneshot::Sender<Result<AppViewState, ClientEngineError>>,
    },
    ReadLastLocalOccurredAt {
        reply: oneshot::Sender<Result<Option<i64>, ClientEngineError>>,
    },
    ReadTrustedOwnerPubKeys {
        reply: oneshot::Sender<Result<Vec<[u8; 32]>, ClientEngineError>>,
    },
    ExchangeLanRosterSnapshot {
        session: Box<LanSession>,
        reply: oneshot::Sender<Result<LanSession, ClientEngineError>>,
    },
    ExchangeLanBucketSync {
        session: Box<LanSession>,
        reply: oneshot::Sender<LanSyncReply>,
    },
    SetLanRosterVerifier {
        verifier: Arc<DynamicRosterVerifier>,
    },
    SetEdcTerminalPort {
        port: Arc<dyn EdcTerminalPort>,
    },
    ReadDeviceMldsaPublicKey {
        reply: oneshot::Sender<
            Result<[u8; atago_core::constants::MLDSA65_PUBKEY_LEN], ClientEngineError>,
        >,
    },
    Pii(Box<PiiWorkerCommand>),
    Gamma5(Box<crate::worker_gamma5::Gamma5WorkerCommand>),
    SuggestDuplicateSkus {
        query: String,
        reply: oneshot::Sender<
            Result<Vec<crate::provisional_sku_types::DuplicateSuggestion>, ClientEngineError>,
        >,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Non-blocking, `Clone + Send + Sync` handle used by thin UIs (`Kotlin`/`Swift`/`Desktop`/`Web`).
#[derive(Clone)]
pub struct ClientEngineHandle {
    tx: mpsc::UnboundedSender<WorkerMessage>,
    state_rx: watch::Receiver<AppViewState>,
    event_tx: broadcast::Sender<EngineEvent>,
    lan_registry: LanSessionRegistry,
    device_id: atago_core::ids::DeviceId,
    tenant_id: [u8; 16],
    lan_config: LanRuntimeConfig,
}

impl ClientEngineHandle {
    /// Spawns a dedicated background OS thread hosting a `current_thread` Tokio `LocalSet`.
    pub fn spawn<S, P, D, E, T>(
        config: EngineRuntimeConfig,
        secret_port: S,
        security_port: P,
        device_signer: D,
        entropy: E,
        time_source: T,
    ) -> Result<Self, ClientEngineError>
    where
        S: DeviceSecretPort + Send + 'static,
        P: DeviceSecurityPort + Send + 'static,
        D: DeviceSignerPort + Send + 'static,
        E: EntropyPort + Send + 'static,
        T: TimeSource,
    {
        Self::spawn_with_v2_options(
            config,
            secret_port,
            security_port,
            device_signer,
            entropy,
            time_source,
            VaultV2SpawnOptions::default(),
        )
    }

    /// Spawns the engine worker with optional `vault_v2` clock, KDF, policy, and pre-sealed ML-DSA blob.
    pub fn spawn_with_v2_options<S, P, D, E, T>(
        config: EngineRuntimeConfig,
        secret_port: S,
        security_port: P,
        device_signer: D,
        entropy: E,
        time_source: T,
        v2_options: VaultV2SpawnOptions,
    ) -> Result<Self, ClientEngineError>
    where
        S: DeviceSecretPort + Send + 'static,
        P: DeviceSecurityPort + Send + 'static,
        D: DeviceSignerPort + Send + 'static,
        E: EntropyPort + Send + 'static,
        T: TimeSource,
    {
        let tick_millis = config.worker_tick_millis.max(5);
        let device_id = config.device_id;
        let tenant_id = config.tenant_id;
        let lan_config = config.lan.clone();
        let (tx, mut rx) = mpsc::unbounded_channel::<WorkerMessage>();
        let (event_tx, _) = broadcast::channel::<EngineEvent>(EVENT_CHANNEL_CAPACITY);
        let event_tx_worker = event_tx.clone();
        let lan_registry = LanSessionRegistry::new();
        let lan_registry_worker = lan_registry.clone();
        let (init_tx, init_rx) =
            std::sync::mpsc::channel::<Result<watch::Receiver<AppViewState>, ClientEngineError>>();

        std::thread::Builder::new()
            .name("atago-client-engine".to_owned())
            .spawn(move || {
                let mut core = match ClientEngineCore::open(
                    config,
                    secret_port,
                    security_port,
                    device_signer,
                    entropy,
                    time_source,
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };
                if let Some(clock) = v2_options.monotonic_clock {
                    core = core.with_monotonic_clock(clock);
                }
                if let Some(kdf) = v2_options.expected_kdf {
                    core = core.with_vault_v2_expected_kdf(kdf);
                }
                if let Some(policy) = v2_options.policy {
                    core = core.with_vault_v2_policy(policy);
                }
                if let Some(blob) = v2_options.presealed_mldsa_blob {
                    core = core.with_presealed_mldsa_blob(blob);
                }
                core.set_lan_session_registry(lan_registry_worker);
                let (state_tx, state_rx) = watch::channel(core.view_state());
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    let _ = init_tx.send(Err(ClientEngineError::WorkerChannelClosed));
                    return;
                };
                if init_tx.send(Ok(state_rx)).is_err() {
                    return;
                }
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    run_worker_loop(core, &mut rx, event_tx_worker, state_tx, tick_millis).await;
                });
            })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;

        let state_rx = init_rx
            .recv()
            .map_err(|_| ClientEngineError::WorkerChannelClosed)??;
        Ok(Self {
            tx,
            state_rx,
            event_tx,
            lan_registry,
            device_id,
            tenant_id,
            lan_config,
        })
    }

    pub fn device_id(&self) -> atago_core::ids::DeviceId {
        self.device_id
    }

    pub(crate) fn send_worker_message(&self, msg: WorkerMessage) -> Result<(), ClientEngineError> {
        self.tx
            .send(msg)
            .map_err(|_| ClientEngineError::WorkerChannelClosed)
    }

    pub(crate) fn tenant_id(&self) -> [u8; 16] {
        self.tenant_id
    }

    pub fn lan_runtime_config(&self) -> &LanRuntimeConfig {
        &self.lan_config
    }

    pub fn current_state(&self) -> AppViewState {
        self.state_rx.borrow().clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.event_tx.subscribe()
    }

    /// Dispatches an [`Intent`] asynchronously off the caller/UI thread.
    pub async fn dispatch(&self, intent: Intent) -> Result<AppViewState, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::Dispatch {
                intent: Box::new(intent),
                reply: reply_tx,
            })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;
        reply_rx
            .await
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    /// Dispatches an [`Intent`] synchronously to the off-main-thread worker (for UniFFI sync bridges).
    pub fn dispatch_blocking(&self, intent: Intent) -> Result<AppViewState, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::Dispatch {
                intent: Box::new(intent),
                reply: reply_tx,
            })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;
        reply_rx
            .blocking_recv()
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    /// Runs offline `CatalogMatcher` + role-scoped neuro aliases synchronously (Zero-HPP).
    pub fn suggest_duplicate_skus_blocking(
        &self,
        query: String,
    ) -> Result<Vec<crate::provisional_sku_types::DuplicateSuggestion>, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::SuggestDuplicateSkus {
                query,
                reply: reply_tx,
            })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;
        reply_rx
            .blocking_recv()
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    /// Dispatches a V2 step-up PIN request synchronously to the off-main-thread worker.
    pub fn dispatch_step_up_v2_blocking(
        &self,
        req: StepUpWithPinV2Request,
    ) -> Result<AppViewState, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::DispatchStepUpV2 {
                req: Box::new(req),
                reply: reply_tx,
            })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;
        reply_rx
            .blocking_recv()
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    /// Executes one supervisor step-up protected V2 action without opening `owner_vault.db`.
    pub async fn dispatch_step_up_with_pin_v2(
        &self,
        req: StepUpWithPinV2Request,
    ) -> Result<AppViewState, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::DispatchStepUpV2 {
                req: Box::new(req),
                reply: reply_tx,
            })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;
        reply_rx
            .await
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    /// Reads the persisted local HLC high-water mark (microseconds).
    pub async fn last_local_occurred_at_micros(&self) -> Result<Option<i64>, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::ReadLastLocalOccurredAt { reply: reply_tx })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;
        reply_rx
            .await
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    /// Reads trusted owner Ed25519 public keys from the configured anchor and local roster cache.
    pub async fn trusted_owner_pub_keys(&self) -> Result<Vec<[u8; 32]>, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::ReadTrustedOwnerPubKeys { reply: reply_tx })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;
        reply_rx
            .await
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    pub async fn exchange_lan_roster_snapshot(
        &self,
        session: LanSession,
    ) -> Result<LanSession, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::ExchangeLanRosterSnapshot {
                session: Box::new(session),
                reply: reply_tx,
            })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;
        reply_rx
            .await
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    /// Runs one delta-sync round on a roster-exchanged session; the session comes back for reuse.
    pub async fn sync_lan_buckets(
        &self,
        session: LanSession,
    ) -> Result<(LanSession, LanSyncReport), ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::ExchangeLanBucketSync {
                session: Box::new(session),
                reply: reply_tx,
            })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;
        reply_rx
            .await
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    /// Reads the public ML-DSA-65 device key; `VaultLocked` while the vault is locked.
    pub async fn device_mldsa65_public_key(
        &self,
    ) -> Result<[u8; atago_core::constants::MLDSA65_PUBKEY_LEN], ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::ReadDeviceMldsaPublicKey { reply: reply_tx })
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?;
        reply_rx
            .await
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    pub fn set_lan_roster_verifier(&self, verifier: Arc<DynamicRosterVerifier>) {
        let _ = self
            .tx
            .send(WorkerMessage::SetLanRosterVerifier { verifier });
    }

    pub fn set_edc_terminal_port(&self, port: Arc<dyn EdcTerminalPort>) {
        let _ = self.tx.send(WorkerMessage::SetEdcTerminalPort { port });
    }

    /// Registers a LAN session so locking the vault or changing shift closes it (`ADR-0144` 2.6).
    /// A newer session of the same peer closes the older one.
    pub fn register_lan_session(&self, session: &LanSession) -> LanSessionRegistration {
        self.lan_registry.register(session)
    }

    /// Gracefully stops the worker thread and drops all held RAM secrets.
    pub async fn shutdown(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(WorkerMessage::Shutdown { reply: reply_tx })
            .is_ok()
        {
            let _ = reply_rx.await;
        }
    }

    async fn send_pii<R>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<R, ClientPiiError>>) -> PiiWorkerCommand,
    ) -> Result<R, ClientPiiError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WorkerMessage::Pii(Box::new(make(reply_tx))))
            .map_err(|_| ClientPiiError::VaultLocked)?;
        reply_rx.await.map_err(|_| ClientPiiError::VaultLocked)?
    }

    /// Searches active customer PII strictly in zeroized RAM (`limit <= 64`).
    pub async fn pii_search_customers(
        &self,
        query: String,
        limit: usize,
    ) -> Result<Vec<PiiSearchHit>, ClientPiiError> {
        self.send_pii(|reply| PiiWorkerCommand::Search {
            query,
            limit,
            reply,
        })
        .await
    }

    /// Looks up one `party_ref`, distinguishing `Active`, `Tombstoned`, and `Absent`.
    pub async fn pii_get_customer(
        &self,
        party_ref: [u8; UUID_LEN],
    ) -> Result<ClientPiiLookup, ClientPiiError> {
        self.send_pii(|reply| PiiWorkerCommand::Get { party_ref, reply })
            .await
    }

    /// Signs, persists atomically, and indexes a local customer PII upsert.
    pub async fn pii_upsert_customer(
        &self,
        input: ClientPiiUpsertInput,
        actor_signer: SoftwareEd25519ActorSigner,
    ) -> Result<ClientPiiUpsertOutcome, ClientPiiError> {
        self.send_pii(|reply| PiiWorkerCommand::Upsert {
            input,
            actor_signer,
            reply,
        })
        .await
    }

    /// Signs, persists atomically, and indexes a local customer PII upsert using the active locked actor signer.
    pub async fn pii_upsert_customer_active(
        &self,
        input: ClientPiiUpsertInput,
    ) -> Result<ClientPiiUpsertOutcome, ClientPiiError> {
        self.send_pii(|reply| PiiWorkerCommand::UpsertActive { input, reply })
            .await
    }

    /// Builds an Owner-signed fixed-bucket `PII_ERASE` frame without deleting local data.
    pub async fn pii_build_erase_frame(
        &self,
        party_ref: [u8; UUID_LEN],
        occurred_at_us: i64,
        actor_signer: SoftwareEd25519ActorSigner,
    ) -> Result<Vec<u8>, ClientPiiError> {
        self.send_pii(|reply| PiiWorkerCommand::BuildErase {
            party_ref,
            occurred_at_us,
            actor_signer,
            reply,
        })
        .await
    }

    /// Stores append-only server tombstone verify keys into `local_pii_verify_keys`.
    pub async fn pii_upsert_verify_keys(
        &self,
        keys: Vec<PiiServerKey>,
    ) -> Result<usize, ClientPiiError> {
        self.send_pii(|reply| PiiWorkerCommand::UpsertVerifyKeys { keys, reply })
            .await
    }

    /// Verifies and applies a server tombstone, purging `local_party_pii`, `pii_outbox`, and RAM.
    pub async fn pii_apply_tombstone(
        &self,
        tombstone_cbor: Vec<u8>,
        trust: ClientPiiTombstoneTrust,
    ) -> Result<bool, ClientPiiError> {
        self.send_pii(|reply| PiiWorkerCommand::ApplyTombstone {
            tombstone_cbor,
            trust,
            reply,
        })
        .await
    }
}

pub(crate) enum PiiWorkerCommand {
    Search {
        query: String,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<PiiSearchHit>, ClientPiiError>>,
    },
    Get {
        party_ref: [u8; UUID_LEN],
        reply: oneshot::Sender<Result<ClientPiiLookup, ClientPiiError>>,
    },
    Upsert {
        input: ClientPiiUpsertInput,
        actor_signer: SoftwareEd25519ActorSigner,
        reply: oneshot::Sender<Result<ClientPiiUpsertOutcome, ClientPiiError>>,
    },
    UpsertActive {
        input: ClientPiiUpsertInput,
        reply: oneshot::Sender<Result<ClientPiiUpsertOutcome, ClientPiiError>>,
    },
    BuildErase {
        party_ref: [u8; UUID_LEN],
        occurred_at_us: i64,
        actor_signer: SoftwareEd25519ActorSigner,
        reply: oneshot::Sender<Result<Vec<u8>, ClientPiiError>>,
    },
    UpsertVerifyKeys {
        keys: Vec<PiiServerKey>,
        reply: oneshot::Sender<Result<usize, ClientPiiError>>,
    },
    ApplyTombstone {
        tombstone_cbor: Vec<u8>,
        trust: ClientPiiTombstoneTrust,
        reply: oneshot::Sender<Result<bool, ClientPiiError>>,
    },
}

fn handle_pii_command<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    cmd: PiiWorkerCommand,
) where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    match cmd {
        PiiWorkerCommand::Search {
            query,
            limit,
            reply,
        } => {
            let _ = reply.send(core.pii_search_customers(&query, limit));
        }
        PiiWorkerCommand::Get { party_ref, reply } => {
            let _ = reply.send(core.pii_get_customer(party_ref));
        }
        PiiWorkerCommand::Upsert {
            input,
            actor_signer,
            reply,
        } => {
            let _ = reply.send(core.pii_upsert_customer(input, &actor_signer));
        }
        PiiWorkerCommand::UpsertActive { input, reply } => {
            let _ = reply.send(core.pii_upsert_customer_active(input));
        }
        PiiWorkerCommand::BuildErase {
            party_ref,
            occurred_at_us,
            actor_signer,
            reply,
        } => {
            let _ =
                reply.send(core.pii_build_erase_frame(party_ref, occurred_at_us, &actor_signer));
        }
        PiiWorkerCommand::UpsertVerifyKeys { keys, reply } => {
            let _ = reply.send(core.pii_upsert_verify_keys(&keys));
        }
        PiiWorkerCommand::ApplyTombstone {
            tombstone_cbor,
            trust,
            reply,
        } => {
            let _ = reply.send(core.pii_apply_tombstone_owned(&tombstone_cbor, &trust));
        }
    }
}

async fn run_worker_loop<S, P, D, E, T>(
    mut core: ClientEngineCore<S, P, D, E, T>,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: broadcast::Sender<EngineEvent>,
    state_tx: watch::Sender<AppViewState>,
    tick_millis: u64,
) where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let mut interval = tokio::time::interval(Duration::from_millis(tick_millis));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            msg_opt = rx.recv() => {
                let Some(msg) = msg_opt else {
                    break;
                };
                match msg {
                    WorkerMessage::Shutdown { reply } => {
                        let _ = reply.send(());
                        break;
                    }
                    WorkerMessage::SetLanRosterVerifier { verifier } => {
                        core.set_lan_roster_verifier(verifier);
                    }
                    WorkerMessage::SetEdcTerminalPort { port } => {
                        core.set_edc_terminal_port(port);
                    }
                    WorkerMessage::ReadDeviceMldsaPublicKey { reply } => {
                        let _ = reply.send(core.device_mldsa65_public_key());
                    }
                    WorkerMessage::ReadLastLocalOccurredAt { reply } => {
                        let _ = reply.send(core.last_local_occurred_at_micros());
                    }
                    WorkerMessage::ReadTrustedOwnerPubKeys { reply } => {
                        let _ = reply.send(core.trusted_owner_pub_keys());
                    }
                    WorkerMessage::SuggestDuplicateSkus { query, reply } => {
                        let _ = reply.send(core.search_catalog_ranked(&query, 20));
                    }
                    WorkerMessage::DispatchStepUpV2 { req, reply } => {
                        match core.dispatch_step_up_with_pin_v2(*req) {
                            Ok(output) => {
                                publish_output(&output, &event_tx, &state_tx);
                                let _ = reply.send(Ok(output.state));
                            }
                            Err((err, emitted)) => {
                                let _ = state_tx.send(core.view_state());
                                for evt in emitted {
                                    let _ = event_tx.send(evt);
                                }
                                let _ = event_tx.send(EngineEvent::CommandFailed {
                                    session_epoch: core.view_state().session_epoch,
                                    command_name: "step_up_v2",
                                    message: err.to_string(),
                                });
                                let _ = reply.send(Err(err));
                            }
                        }
                    }
                    WorkerMessage::Pii(cmd) => {
                        handle_pii_command(&mut core, *cmd);
                    }
                    WorkerMessage::Gamma5(cmd) => {
                        crate::worker_gamma5::handle_gamma5_command(&mut core, *cmd);
                    }
                    WorkerMessage::ExchangeLanBucketSync { session, reply } => {
                        let keep_running = Box::pin(handle_lan_bucket_sync(
                            &mut core,
                            *session,
                            reply,
                            rx,
                            &event_tx,
                            &state_tx,
                            &mut interval,
                        ))
                        .await;
                        if !keep_running {
                            break;
                        }
                    }
                    WorkerMessage::ExchangeLanRosterSnapshot { session, reply } => {
                        let keep_running = handle_lan_roster_exchange(
                            &mut core,
                            *session,
                            reply,
                            rx,
                            &event_tx,
                            &state_tx,
                            &mut interval,
                        )
                        .await;
                        if !keep_running {
                            break;
                        }
                    }
                    WorkerMessage::Dispatch { intent, reply } => {
                        let keep_running = handle_message(
                            &mut core,
                            *intent,
                            reply,
                            rx,
                            &event_tx,
                            &state_tx,
                            &mut interval,
                        )
                        .await;
                        if !keep_running {
                            break;
                        }
                    }
                }
            }
            _ = interval.tick() => {
                if let Some(lock_evt) = core.poll_lock_state() {
                    let _ = state_tx.send(core.view_state());
                    let _ = event_tx.send(lock_evt);
                } else {
                    // Housekeeping only: a failed step is retried after the next interval.
                    let _maintenance = core.run_storage_maintenance_tick();
                }
            }
        }
    }
}

async fn handle_message<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    intent: Intent,
    reply: oneshot::Sender<Result<AppViewState, ClientEngineError>>,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> bool
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let cmd_name = intent_label(&intent);
    if matches!(intent, Intent::SyncNow) {
        return handle_sync_message(core, reply, rx, event_tx, state_tx, interval).await;
    }
    if matches!(
        intent,
        Intent::CreateDigitalPaymentLeg { .. }
            | Intent::PollDigitalPaymentLeg { .. }
            | Intent::CancelDigitalPaymentLeg { .. }
    ) {
        return handle_dp_network_message(core, intent, reply, rx, event_tx, state_tx, interval)
            .await;
    }
    if matches!(
        intent,
        Intent::PpobInquiry(_) | Intent::ExecutePpobOrder(_) | Intent::PollPpobOrderStatus { .. }
    ) {
        return crate::worker_ppob::handle_ppob_network_message(
            core, intent, reply, rx, event_tx, state_tx, interval,
        )
        .await;
    }
    match core.dispatch_local(intent) {
        Ok(output) => {
            publish_output(&output, event_tx, state_tx);
            let _ = reply.send(Ok(output.state));
        }
        Err((err, emitted)) => {
            let _ = state_tx.send(core.view_state());
            for evt in emitted {
                let _ = event_tx.send(evt);
            }
            let _ = event_tx.send(EngineEvent::CommandFailed {
                session_epoch: core.view_state().session_epoch,
                command_name: cmd_name,
                message: err.to_string(),
            });
            let _ = reply.send(Err(err));
        }
    }
    true
}

async fn handle_sync_message<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    reply: oneshot::Sender<Result<AppViewState, ClientEngineError>>,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> bool
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let (res, keep_running) = run_cancellable_sync(core, rx, event_tx, state_tx, interval).await;
    match res {
        Ok(output) => {
            publish_output(&output, event_tx, state_tx);
            let _ = reply.send(Ok(output.state));
        }
        Err(err) => {
            let _ = state_tx.send(core.view_state());
            let _ = event_tx.send(EngineEvent::CommandFailed {
                session_epoch: core.view_state().session_epoch,
                command_name: "sync_now",
                message: err.to_string(),
            });
            let _ = reply.send(Err(err));
        }
    }
    keep_running
}

async fn handle_lan_roster_exchange<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    mut session: LanSession,
    reply: oneshot::Sender<Result<LanSession, ClientEngineError>>,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> bool
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let (epoch, local_snapshot) = match core.prepare_lan_roster_exchange() {
        Ok(prepared) => prepared,
        Err(err) => {
            return report_lan_roster_failure(core, session, reply, err, event_tx, state_tx).await
        }
    };
    let exchange = async {
        session
            .exchange_roster_snapshot(&local_snapshot)
            .await
            .map_err(ClientEngineError::from)
    };
    let (exchange, keep_running) =
        await_preemptible(exchange, core, rx, event_tx, state_tx, interval).await;
    if !keep_running {
        let error = match session.abort().await {
            Ok(()) => ClientEngineError::WorkerChannelClosed,
            Err(error) => ClientEngineError::from(error),
        };
        let _ = reply.send(Err(error));
        return false;
    }
    let peer_snapshot = match exchange {
        Ok(snapshot) => snapshot,
        Err(err) => {
            return report_lan_roster_failure(core, session, reply, err, event_tx, state_tx).await
        }
    };
    finish_lan_roster_exchange(
        core,
        epoch,
        peer_snapshot,
        session,
        reply,
        event_tx,
        state_tx,
    )
    .await
}

async fn finish_lan_roster_exchange<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    epoch: u64,
    peer_snapshot: StoreRosterSnapshot,
    session: LanSession,
    reply: oneshot::Sender<Result<LanSession, ClientEngineError>>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
) -> bool
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    match core.apply_lan_roster_snapshot(epoch, peer_snapshot, &session) {
        Ok(_) => {
            let _ = state_tx.send(core.view_state());
            let _ = reply.send(Ok(session));
            true
        }
        Err(err) => report_lan_roster_failure(core, session, reply, err, event_tx, state_tx).await,
    }
}

async fn report_lan_roster_failure<S, P, D, E, T>(
    core: &ClientEngineCore<S, P, D, E, T>,
    mut session: LanSession,
    reply: oneshot::Sender<Result<LanSession, ClientEngineError>>,
    error: ClientEngineError,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
) -> bool
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let error = close_session_with_error(&mut session, error).await;
    publish_command_error(core, "lan_roster_exchange", &error, event_tx, state_tx);
    let _ = reply.send(Err(error));
    true
}

async fn close_session_with_error(
    session: &mut LanSession,
    error: ClientEngineError,
) -> ClientEngineError {
    match session.abort().await {
        Ok(()) => error,
        Err(close_error) => ClientEngineError::from(close_error),
    }
}

pub(crate) fn publish_command_error<S, P, D, E, T>(
    core: &ClientEngineCore<S, P, D, E, T>,
    command_name: &'static str,
    error: &ClientEngineError,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
) where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let state = core.view_state();
    let _ = state_tx.send(state.clone());
    let _ = event_tx.send(EngineEvent::CommandFailed {
        session_epoch: state.session_epoch,
        command_name,
        message: error.to_string(),
    });
}

async fn run_cancellable_sync<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> (Result<DispatchOutput, ClientEngineError>, bool)
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let prep = match core.prepare_sync_step() {
        Ok(p) => p,
        Err(err) => return (Err(err), true),
    };
    let mut uploaded_count = 0usize;
    let mut newly_inserted_count = 0usize;
    if !prep.pending_batch.is_empty() {
        let (ing_res, keep) = await_preemptible(
            prep.client.post_ingest(&prep.pending_batch),
            core,
            rx,
            event_tx,
            state_tx,
            interval,
        )
        .await;
        if !keep {
            return (Err(ClientEngineError::WorkerChannelClosed), false);
        }
        let outcome = match ing_res {
            Ok(out) => out,
            Err(err) => {
                core.record_sync_error(&err);
                return (Err(err), true);
            }
        };
        uploaded_count = outcome.accepted_ids.len();
        newly_inserted_count = outcome.newly_inserted_count;
        if let Err(err) = core.apply_ingest_outcome(prep.epoch, &outcome) {
            return (Err(err), true);
        }
    }

    let (st_res, keep) = await_preemptible(
        prep.client.post_status(&prep.poll_ids),
        core,
        rx,
        event_tx,
        state_tx,
        interval,
    )
    .await;
    if !keep {
        return (Err(ClientEngineError::WorkerChannelClosed), false);
    }
    let mut status_reply = match st_res {
        Ok(rep) => rep,
        Err(err) => {
            core.record_sync_error(&err);
            return (Err(err), true);
        }
    };

    let to_reupload = match core.collect_sent_missing_envelopes(prep.epoch, &status_reply) {
        Ok(list) => list,
        Err(err) => return (Err(err), true),
    };
    let mut reuploaded_missing_count = 0usize;
    if !to_reupload.is_empty() {
        let (re_res, keep_re) = await_preemptible(
            prep.client.post_ingest(&to_reupload),
            core,
            rx,
            event_tx,
            state_tx,
            interval,
        )
        .await;
        if !keep_re {
            return (Err(ClientEngineError::WorkerChannelClosed), false);
        }
        let re_out = match re_res {
            Ok(out) => out,
            Err(err) => {
                core.record_sync_error(&err);
                return (Err(err), true);
            }
        };
        reuploaded_missing_count = re_out.accepted_ids.len();
        let (poll2_res, keep2) = await_preemptible(
            prep.client.post_status(&prep.poll_ids),
            core,
            rx,
            event_tx,
            state_tx,
            interval,
        )
        .await;
        if !keep2 {
            return (Err(ClientEngineError::WorkerChannelClosed), false);
        }
        match poll2_res {
            Ok(rep) => status_reply = rep,
            Err(err) => {
                core.record_sync_error(&err);
                return (Err(err), true);
            }
        }
    }

    let (roster_res, keep_roster) = run_cancellable_roster_sync(
        core,
        prep.epoch,
        &prep.client,
        rx,
        event_tx,
        state_tx,
        interval,
    )
    .await;
    if !keep_roster {
        return (Err(ClientEngineError::WorkerChannelClosed), false);
    }
    if let Err(err) = roster_res {
        return (Err(err), true);
    }

    let out = core.apply_status_reconcile(
        prep.epoch,
        status_reply,
        uploaded_count,
        newly_inserted_count,
        reuploaded_missing_count,
    );
    (out, true)
}

async fn run_cancellable_roster_sync<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    epoch: u64,
    client: &JalurASyncClient,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> (Result<(), ClientEngineError>, bool)
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    match core.roster_fetch_due(epoch) {
        Ok(true) => {}
        Ok(false) => return (Ok(()), true),
        Err(err) => return (Err(err), true),
    }
    let (res, keep) =
        await_preemptible(client.post_roster(), core, rx, event_tx, state_tx, interval).await;
    if !keep {
        return (Err(ClientEngineError::WorkerChannelClosed), false);
    }
    (core.apply_roster_fetch(epoch, res), true)
}

pub(crate) async fn await_preemptible<TOut, S, P, D, E, T>(
    fut: impl Future<Output = Result<TOut, ClientEngineError>>,
    core: &mut ClientEngineCore<S, P, D, E, T>,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> (Result<TOut, ClientEngineError>, bool)
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    tokio::pin!(fut);
    loop {
        tokio::select! {
            res = &mut fut => return (res, true),
            _ = interval.tick() => {
                if let Some(lock_evt) = core.poll_lock_state() {
                    let reason = match &lock_evt {
                        EngineEvent::SessionLocked { reason, .. } => *reason,
                        _ => crate::types::SessionLockReason::IdleTimeout,
                    };
                    let _ = state_tx.send(core.view_state());
                    let _ = event_tx.send(lock_evt);
                    return (Err(ClientEngineError::SessionLocked(reason)), true);
                }
            }
            msg_opt = rx.recv() => {
                let Some(msg) = msg_opt else {
                    return (Err(ClientEngineError::WorkerChannelClosed), false);
                };
                match msg {
                    WorkerMessage::Shutdown { reply } => {
                        let _ = reply.send(());
                        return (Err(ClientEngineError::WorkerChannelClosed), false);
                    }
                    WorkerMessage::SetLanRosterVerifier { verifier } => {
                        core.set_lan_roster_verifier(verifier);
                    }
                    WorkerMessage::SetEdcTerminalPort { port } => {
                        core.set_edc_terminal_port(port);
                    }
                    WorkerMessage::ReadDeviceMldsaPublicKey { reply } => {
                        let _ = reply.send(core.device_mldsa65_public_key());
                    }
                    WorkerMessage::ReadLastLocalOccurredAt { reply } => {
                        let _ = reply.send(core.last_local_occurred_at_micros());
                    }
                    WorkerMessage::ReadTrustedOwnerPubKeys { reply } => {
                        let _ = reply.send(core.trusted_owner_pub_keys());
                    }
                    WorkerMessage::SuggestDuplicateSkus { query, reply } => {
                        let _ = reply.send(core.search_catalog_ranked(&query, 20));
                    }
                    WorkerMessage::DispatchStepUpV2 { req, reply } => {
                        match core.dispatch_step_up_with_pin_v2(*req) {
                            Ok(output) => {
                                publish_output(&output, event_tx, state_tx);
                                let _ = reply.send(Ok(output.state));
                            }
                            Err((err, emitted)) => {
                                let _ = state_tx.send(core.view_state());
                                for evt in emitted {
                                    let _ = event_tx.send(evt);
                                }
                                let _ = event_tx.send(EngineEvent::CommandFailed {
                                    session_epoch: core.view_state().session_epoch,
                                    command_name: "step_up_v2",
                                    message: err.to_string(),
                                });
                                let _ = reply.send(Err(err));
                            }
                        }
                    }
                    WorkerMessage::Pii(cmd) => {
                        handle_pii_command(core, *cmd);
                    }
                    WorkerMessage::Gamma5(cmd) => {
                        crate::worker_gamma5::handle_gamma5_command(core, *cmd);
                    }
                    WorkerMessage::Dispatch { intent, reply }
                        if matches!(*intent, Intent::LockShiftChange) =>
                    {
                        let out = core.lock_shift_change();
                        publish_output(&out, event_tx, state_tx);
                        let _ = reply.send(Ok(out.state));
                        return (
                            Err(ClientEngineError::SessionLocked(
                                crate::types::SessionLockReason::ShiftChange,
                            )),
                            true,
                        );
                    }
                    WorkerMessage::Dispatch { intent, reply }
                        if matches!(*intent, Intent::LockIdle) =>
                    {
                        match core.dispatch_local(Intent::LockIdle) {
                            Ok(out) => {
                                publish_output(&out, event_tx, state_tx);
                                let _ = reply.send(Ok(out.state));
                            }
                            Err((err, events)) => {
                                for event in events {
                                    let _ = event_tx.send(event);
                                }
                                let _ = reply.send(Err(err));
                            }
                        }
                        return (
                            Err(ClientEngineError::SessionLocked(
                                crate::types::SessionLockReason::IdleTimeout,
                            )),
                            true,
                        );
                    }
                    WorkerMessage::ExchangeLanRosterSnapshot { mut session, reply } => {
                        let error = ClientEngineError::LanGossipInProgress;
                        let error = close_session_with_error(&mut session, error).await;
                        let _ = reply.send(Err(error));
                    }
                    WorkerMessage::ExchangeLanBucketSync { mut session, reply } => {
                        let error = ClientEngineError::LanSyncInProgress;
                        let error = close_session_with_error(&mut session, error).await;
                        let _ = reply.send(Err(error));
                    }
                    WorkerMessage::Dispatch { intent, reply } => {
                        let intent = *intent;
                        let cmd = intent_label(&intent);
                        match core.dispatch_local(intent) {
                            Ok(out) => {
                                publish_output(&out, event_tx, state_tx);
                                let _ = reply.send(Ok(out.state));
                            }
                            Err((err, evts)) => {
                                let _ = state_tx.send(core.view_state());
                                for e in evts {
                                    let _ = event_tx.send(e);
                                }
                                let _ = event_tx.send(EngineEvent::CommandFailed {
                                    session_epoch: core.view_state().session_epoch,
                                    command_name: cmd,
                                    message: err.to_string(),
                                });
                                let _ = reply.send(Err(err));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Like `await_preemptible`, but the core sits in a `RefCell` so `fut` may use it as well.
/// Borrows here are short and never held across an await.
async fn await_preemptible_shared<TOut, S, P, D, E, T>(
    fut: impl Future<Output = Result<TOut, ClientEngineError>>,
    core: &std::cell::RefCell<&mut ClientEngineCore<S, P, D, E, T>>,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> (Result<TOut, ClientEngineError>, bool)
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    tokio::pin!(fut);
    loop {
        tokio::select! {
            res = &mut fut => return (res, true),
            _ = interval.tick() => {
                let lock_event = core.borrow_mut().poll_lock_state();
                if let Some(lock_evt) = lock_event {
                    let reason = match &lock_evt {
                        EngineEvent::SessionLocked { reason, .. } => *reason,
                        _ => crate::types::SessionLockReason::IdleTimeout,
                    };
                    let state = core.borrow_mut().view_state();
                    let _ = state_tx.send(state);
                    let _ = event_tx.send(lock_evt);
                    return (Err(ClientEngineError::SessionLocked(reason)), true);
                }
            }
            msg_opt = rx.recv() => {
                let Some(msg) = msg_opt else {
                    return (Err(ClientEngineError::WorkerChannelClosed), false);
                };
                match msg {
                    WorkerMessage::Shutdown { reply } => {
                        let _ = reply.send(());
                        return (Err(ClientEngineError::WorkerChannelClosed), false);
                    }
                    WorkerMessage::SetLanRosterVerifier { verifier } => {
                        core.borrow_mut().set_lan_roster_verifier(verifier);
                    }
                    WorkerMessage::SetEdcTerminalPort { port } => {
                        core.borrow_mut().set_edc_terminal_port(port);
                    }
                    WorkerMessage::ReadDeviceMldsaPublicKey { reply } => {
                        let key = core.borrow_mut().device_mldsa65_public_key();
                        let _ = reply.send(key);
                    }
                    WorkerMessage::ReadLastLocalOccurredAt { reply } => {
                        let ts = core.borrow_mut().last_local_occurred_at_micros();
                        let _ = reply.send(ts);
                    }
                    WorkerMessage::ReadTrustedOwnerPubKeys { reply } => {
                        let keys = core.borrow().trusted_owner_pub_keys();
                        let _ = reply.send(keys);
                    }
                    WorkerMessage::SuggestDuplicateSkus { query, reply } => {
                        let result = core.borrow_mut().search_catalog_ranked(&query, 20);
                        let _ = reply.send(result);
                    }
                    WorkerMessage::DispatchStepUpV2 { req, reply } => {
                        let result = core.borrow_mut().dispatch_step_up_with_pin_v2(*req);
                        match result {
                            Ok(out) => {
                                publish_output(&out, event_tx, state_tx);
                                let _ = reply.send(Ok(out.state));
                            }
                            Err((err, evts)) => {
                                let state = core.borrow_mut().view_state();
                                let epoch = state.session_epoch;
                                let _ = state_tx.send(state);
                                for e in evts {
                                    let _ = event_tx.send(e);
                                }
                                let _ = event_tx.send(EngineEvent::CommandFailed {
                                    session_epoch: epoch,
                                    command_name: "step_up_v2",
                                    message: err.to_string(),
                                });
                                let _ = reply.send(Err(err));
                            }
                        }
                    }
                    WorkerMessage::Pii(cmd) => {
                        handle_pii_command(&mut core.borrow_mut(), *cmd);
                    }
                    WorkerMessage::Gamma5(cmd) => {
                        crate::worker_gamma5::handle_gamma5_command(&mut core.borrow_mut(), *cmd);
                    }
                    WorkerMessage::Dispatch { intent, reply }
                        if matches!(*intent, Intent::LockShiftChange) =>
                    {
                        let out = core.borrow_mut().lock_shift_change();
                        publish_output(&out, event_tx, state_tx);
                        let _ = reply.send(Ok(out.state));
                        return (
                            Err(ClientEngineError::SessionLocked(
                                crate::types::SessionLockReason::ShiftChange,
                            )),
                            true,
                        );
                    }
                    WorkerMessage::Dispatch { intent, reply }
                        if matches!(*intent, Intent::LockIdle) =>
                    {
                        match core.borrow_mut().dispatch_local(Intent::LockIdle) {
                            Ok(out) => {
                                publish_output(&out, event_tx, state_tx);
                                let _ = reply.send(Ok(out.state));
                            }
                            Err((err, events)) => {
                                for event in events {
                                    let _ = event_tx.send(event);
                                }
                                let _ = reply.send(Err(err));
                            }
                        }
                        return (
                            Err(ClientEngineError::SessionLocked(
                                crate::types::SessionLockReason::IdleTimeout,
                            )),
                            true,
                        );
                    }
                    WorkerMessage::ExchangeLanRosterSnapshot { mut session, reply } => {
                        let error = ClientEngineError::LanGossipInProgress;
                        let error = close_session_with_error(&mut session, error).await;
                        let _ = reply.send(Err(error));
                    }
                    WorkerMessage::ExchangeLanBucketSync { mut session, reply } => {
                        let error = ClientEngineError::LanSyncInProgress;
                        let error = close_session_with_error(&mut session, error).await;
                        let _ = reply.send(Err(error));
                    }
                    WorkerMessage::Dispatch { intent, reply } => {
                        let intent = *intent;
                        let cmd = intent_label(&intent);
                        let result = core.borrow_mut().dispatch_local(intent);
                        match result {
                            Ok(out) => {
                                publish_output(&out, event_tx, state_tx);
                                let _ = reply.send(Ok(out.state));
                            }
                            Err((err, evts)) => {
                                let state = core.borrow_mut().view_state();
                                let epoch = state.session_epoch;
                                let _ = state_tx.send(state);
                                for e in evts {
                                    let _ = event_tx.send(e);
                                }
                                let _ = event_tx.send(EngineEvent::CommandFailed {
                                    session_epoch: epoch,
                                    command_name: cmd,
                                    message: err.to_string(),
                                });
                                let _ = reply.send(Err(err));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn publish_output(
    output: &DispatchOutput,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
) {
    let _ = state_tx.send(output.state.clone());
    for evt in &output.events {
        let _ = event_tx.send(evt.clone());
    }
}

pub(crate) const fn intent_label(intent: &Intent) -> &'static str {
    match intent {
        Intent::ProvisionVault(_) => "provision_vault",
        Intent::UnlockVault(_) => "unlock_vault",
        Intent::UnlockOwnerVault(_) => "unlock_owner_vault",
        Intent::EnrollOwnerV2(_) => "enroll_owner_v2",
        Intent::EnrollCashierV2(_) => "enroll_cashier_v2",
        Intent::RevokeCashierSlotV2(_) => "revoke_cashier_slot_v2",
        Intent::ChangeOwnerPinV2(_) => "change_owner_pin_v2",
        Intent::UnlockVaultV2(_) => "unlock_vault_v2",
        Intent::UnlockOwnerVaultV2(_) => "unlock_owner_vault_v2",
        Intent::DowngradeToCashier => "downgrade_to_cashier",
        Intent::LoadOwnerCostItems { .. } => "load_owner_cost_items",
        Intent::RecordActivity => "record_activity",
        Intent::CheckIdleTimer => "check_idle_timer",
        Intent::LockShiftChange => "lock_shift_change",
        Intent::LockIdle => "lock_idle",
        Intent::LoadCatalogSnapshot { .. } => "load_catalog_snapshot",
        Intent::LoadCatalogEpochLww { .. } => "load_catalog_epoch_lww",
        Intent::UpsertCatalogItem { .. } => "upsert_catalog_item",
        Intent::UpdateCatalogPrice { .. } => "update_catalog_price",
        Intent::AddCartItem { .. } => "add_cart_item",
        Intent::SetCartItemQty { .. } => "set_cart_item_qty",
        Intent::RemoveCartItem { .. } => "remove_cart_item",
        Intent::ClearCart => "clear_cart",
        Intent::ParkActiveCart { .. } => "park_active_cart",
        Intent::ResumeParkedCart { .. } => "resume_parked_cart",
        Intent::DiscardParkedCart { .. } => "discard_parked_cart",
        Intent::CheckoutSale { .. } => "checkout_sale",
        Intent::CheckoutSaleWithHooks { .. } => "checkout_sale_with_hooks",
        Intent::CheckoutSaleV2(_) => "checkout_sale_v2",
        Intent::VoidSale { .. } => "void_sale",
        Intent::RecordSalesReturn(_) => "record_sales_return",
        Intent::RecordCustomerDeposit(_) => "record_customer_deposit",
        Intent::RecordDebtSettlement(_) => "record_debt_settlement",
        Intent::RecordContainerLoanReturn(_) => "record_container_loan_return",
        Intent::RecordContainerDepositRefund(_) => "record_container_deposit_refund",
        Intent::RecordSupplierContainerExchange(_) => "record_supplier_container_exchange",
        Intent::SyncNow => "sync_now",
        Intent::ResignRecoveryEvent { .. } => "resign_recovery_event",
        Intent::AbandonRecoveryEvent { .. } => "abandon_recovery_event",
        Intent::LoadStoreRoster { .. } => "load_store_roster",
        Intent::IngestPeerEnvelope { .. } => "ingest_peer_envelope",
        Intent::BeginTenderSaga(_) => "begin_tender_saga",
        Intent::CaptureStandaloneEdcLeg { .. } => "capture_standalone_edc_leg",
        Intent::CaptureEcrEdcLeg { .. } => "capture_ecr_edc_leg",
        Intent::InquireLastEcrTx { .. } => "inquire_last_ecr_tx",
        Intent::CreateDigitalPaymentLeg { .. } => "create_digital_payment_leg",
        Intent::PollDigitalPaymentLeg { .. } => "poll_digital_payment_leg",
        Intent::CancelDigitalPaymentLeg { .. } => "cancel_digital_payment_leg",
        Intent::AuthorizeVirtualAccountInvoice { .. } => "authorize_virtual_account_invoice",
        Intent::AddResidualTenderLeg { .. } => "add_residual_tender_leg",
        Intent::RemoveUnsealedLocalLeg { .. } => "remove_unsealed_local_leg",
        Intent::SealTenderSaga { .. } => "seal_tender_saga",
        Intent::AbortTenderSaga => "abort_tender_saga",
        Intent::RecordTenderLegCompensation(_) => "record_tender_leg_compensation",
        Intent::TakeoverTenderSaga(_) => "takeover_tender_saga",
        Intent::PpobInquiry(_) => "ppob_inquiry",
        Intent::ExecutePpobOrder(_) => "execute_ppob_order",
        Intent::PollPpobOrderStatus { .. } => "poll_ppob_order_status",
        Intent::RecordPpobSale(_) => "record_ppob_sale",
        Intent::RecordPpobRefund(_) => "record_ppob_refund",
        Intent::RecordPpobDepositTopup(_) => "record_ppob_deposit_topup",
        Intent::OpenShift { .. } => "open_shift",
    }
}

async fn handle_dp_network_message<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    intent: Intent,
    reply: oneshot::Sender<Result<AppViewState, ClientEngineError>>,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> bool
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let cmd_name = intent_label(&intent);
    let (res, keep_running) =
        run_cancellable_dp_intent(core, intent, rx, event_tx, state_tx, interval).await;
    match res {
        Ok(state) => {
            let _ = state_tx.send(state.clone());
            let _ = event_tx.send(EngineEvent::StateUpdated(state.clone()));
            let _ = reply.send(Ok(state));
        }
        Err(err) => {
            publish_command_error(core, cmd_name, &err, event_tx, state_tx);
            let _ = reply.send(Err(err));
        }
    }
    keep_running
}

async fn run_cancellable_dp_intent<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    intent: Intent,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> (Result<AppViewState, ClientEngineError>, bool)
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    match intent {
        Intent::CreateDigitalPaymentLeg {
            intent_id,
            profile_id,
            channel,
            amount_minor,
            ttl_us,
        } => {
            let prep = match core.prepare_dp_create_leg(
                intent_id,
                profile_id,
                channel,
                amount_minor,
                ttl_us,
            ) {
                Ok(p) => p,
                Err(err) => return (Err(err), true),
            };
            let (res, keep) = await_preemptible(
                prep.client.post_dp_intent_create(&prep.input),
                core,
                rx,
                event_tx,
                state_tx,
                interval,
            )
            .await;
            if !keep {
                return (Err(ClientEngineError::WorkerChannelClosed), false);
            }
            let reply = match res {
                Ok(r) => r,
                Err(err) => return (Err(err), true),
            };
            if let Err(err) = core.apply_dp_intent_reply(prep.epoch, prep.saga_id, &reply, false) {
                return (Err(err), true);
            }
            (Ok(core.view_state()), true)
        }
        Intent::PollDigitalPaymentLeg { intent_id } => {
            let prep = match core.prepare_dp_lookup_leg(intent_id) {
                Ok(p) => p,
                Err(err) => return (Err(err), true),
            };
            let (res, keep) = await_preemptible(
                prep.client.post_dp_intent_status(&prep.intent_id),
                core,
                rx,
                event_tx,
                state_tx,
                interval,
            )
            .await;
            if !keep {
                return (Err(ClientEngineError::WorkerChannelClosed), false);
            }
            let reply = match res {
                Ok(r) => r,
                Err(err) => return (Err(err), true),
            };
            if let Err(err) = core.apply_dp_intent_reply(prep.epoch, prep.saga_id, &reply, false) {
                return (Err(err), true);
            }
            (Ok(core.view_state()), true)
        }
        Intent::CancelDigitalPaymentLeg { intent_id } => {
            let prep = match core.prepare_dp_lookup_leg(intent_id) {
                Ok(p) => p,
                Err(err) => return (Err(err), true),
            };
            let (res, keep) = await_preemptible(
                prep.client.post_dp_intent_cancel(&prep.intent_id),
                core,
                rx,
                event_tx,
                state_tx,
                interval,
            )
            .await;
            if !keep {
                return (Err(ClientEngineError::WorkerChannelClosed), false);
            }
            let reply = match res {
                Ok(r) => r,
                Err(ClientEngineError::ServerRejectedHttp { status: 409, .. }) => {
                    let (poll_res, keep2) = await_preemptible(
                        prep.client.post_dp_intent_status(&prep.intent_id),
                        core,
                        rx,
                        event_tx,
                        state_tx,
                        interval,
                    )
                    .await;
                    if !keep2 {
                        return (Err(ClientEngineError::WorkerChannelClosed), false);
                    }
                    match poll_res {
                        Ok(r) => r,
                        Err(err) => return (Err(err), true),
                    }
                }
                Err(err) => return (Err(err), true),
            };
            if let Err(err) = core.apply_dp_intent_reply(prep.epoch, prep.saga_id, &reply, true) {
                return (Err(err), true);
            }
            (Ok(core.view_state()), true)
        }
        _ => (Err(ClientEngineError::TenderSagaInvalidState), true),
    }
}

type LanSyncReply = Result<(LanSession, LanSyncReport), ClientEngineError>;

async fn handle_lan_bucket_sync<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    mut session: LanSession,
    reply: oneshot::Sender<LanSyncReply>,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> bool
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let start = match core.begin_lan_bucket_sync() {
        Ok(start) => start,
        Err(err) => {
            return report_lan_sync_failure(core, session, reply, err, event_tx, state_tx).await
        }
    };
    let cell = std::cell::RefCell::new(&mut *core);
    let mut store = CoreLanSyncStore::new(&cell, start.epoch);
    let sync = Box::pin(async {
        run_lan_bucket_sync(&mut session, &mut store, start.local_device, start.now_us)
            .await
            .map_err(ClientEngineError::from)
    });
    let (outcome, keep_running) =
        await_preemptible_shared(sync, &cell, rx, event_tx, state_tx, interval).await;
    let inserted_any = store.inserted_any();
    let core = cell.into_inner();
    if !keep_running {
        let error =
            close_session_with_error(&mut session, ClientEngineError::WorkerChannelClosed).await;
        let _ = reply.send(Err(error));
        return false;
    }
    let finished = core.finish_lan_bucket_sync(inserted_any);
    match (outcome, finished) {
        (Ok(report), Ok(())) => {
            let _ = state_tx.send(core.view_state());
            let _ = reply.send(Ok((session, report)));
            true
        }
        (Err(err), _) | (Ok(_), Err(err)) => {
            report_lan_sync_failure(core, session, reply, err, event_tx, state_tx).await
        }
    }
}

async fn report_lan_sync_failure<S, P, D, E, T>(
    core: &ClientEngineCore<S, P, D, E, T>,
    mut session: LanSession,
    reply: oneshot::Sender<LanSyncReply>,
    error: ClientEngineError,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
) -> bool
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let error = close_session_with_error(&mut session, error).await;
    publish_command_error(core, "lan_bucket_sync", &error, event_tx, state_tx);
    let _ = reply.send(Err(error));
    true
}
