//! Caller-owned LAN listener and peer scheduler (`ADR-0149`, B4.8b).

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atago_core::ids::DeviceId;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::constants::{
    LAN_ACCEPT_CHANNEL_CAPACITY, LAN_ACCEPT_RETRY_DELAY_MILLIS, LAN_SYNC_ROUND_INTERVAL_SECS,
};
use crate::error::ClientEngineError;
use crate::lan_bucket_sync::LanSyncReport;
use crate::lan_certificate::{parse_lan_certificate, LanCertificateError, LanRosterVerifier};
use crate::lan_registry::LanSessionRegistration;
use crate::lan_transport::{
    lan_should_dial_device_ids, LanListener, LanPeerEndpoint, LanRuntimeConfig,
    LanRuntimeConfigError, LanSession, LanTlsMaterials, LanTransportError, LanTransportPort,
};
use crate::types::VaultUiStatus;
use crate::worker::ClientEngineHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanRuntimeStage {
    Accept,
    Connect,
    PeerIdentity,
    HelloExchange,
    RosterExchange,
    BucketSync,
    SessionClose,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanRuntimeFailure {
    Transport {
        peer_device_id: Option<DeviceId>,
        stage: LanRuntimeStage,
        error: LanTransportError,
    },
    Engine {
        peer_device_id: DeviceId,
        stage: LanRuntimeStage,
        error: ClientEngineError,
    },
    PeerIdentityMismatch {
        expected: DeviceId,
        actual: DeviceId,
    },
    PeerNotConfigured {
        actual: DeviceId,
    },
    DialDirectionInvalid {
        peer_device_id: DeviceId,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LanRuntimeRoundReport {
    pub active_peer_ids: Vec<DeviceId>,
    pub synced_peers: Vec<(DeviceId, LanSyncReport)>,
    pub idle_closed_peer_ids: Vec<DeviceId>,
    pub failures: Vec<LanRuntimeFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanRuntimeError {
    InvalidConfiguration(LanRuntimeConfigError),
    EngineIdentityMismatch,
    LocalTlsIdentityMismatch,
    InvalidLocalCertificate(LanCertificateError),
    ListenerSetup(LanTransportError),
    ListenerTaskStopped,
}

impl std::fmt::Display for LanRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration(error) => write!(f, "{error}"),
            Self::EngineIdentityMismatch => {
                write!(
                    f,
                    "Identitas dan konfigurasi runtime LAN tidak cocok dengan engine."
                )
            }
            Self::LocalTlsIdentityMismatch => {
                write!(
                    f,
                    "Identitas sertifikat atau key TLS LAN tidak cocok dengan engine."
                )
            }
            Self::InvalidLocalCertificate(error) => {
                write!(f, "Sertifikat lokal LAN tidak valid: {error}")
            }
            Self::ListenerSetup(error) => write!(f, "Listener LAN gagal disiapkan: {error}"),
            Self::ListenerTaskStopped => write!(f, "Tugas listener LAN berhenti."),
        }
    }
}

impl std::error::Error for LanRuntimeError {}

struct ManagedSession {
    session: LanSession,
    _registration: LanSessionRegistration,
    skip_round: Option<u64>,
}

enum AcceptEvent {
    Session(Box<LanSession>),
    Failure(LanTransportError),
}

pub struct LanRuntime {
    local_device_id: DeviceId,
    config: LanRuntimeConfig,
    tls: LanTlsMaterials,
    verifier: Arc<dyn LanRosterVerifier>,
    transport: Arc<dyn LanTransportPort>,
    engine: ClientEngineHandle,
    sessions: BTreeMap<[u8; 16], ManagedSession>,
    round_sequence: u64,
    round_in_progress: bool,
    accept_rx: Option<mpsc::Receiver<AcceptEvent>>,
    accept_task: Option<JoinHandle<()>>,
    pending_failures: Vec<LanRuntimeFailure>,
}

impl LanRuntime {
    pub async fn start_for_engine(
        tls: LanTlsMaterials,
        verifier: Arc<dyn LanRosterVerifier>,
        transport: Arc<dyn LanTransportPort>,
        engine: ClientEngineHandle,
    ) -> Result<Self, LanRuntimeError> {
        Self::start(
            engine.lan_runtime_config().clone(),
            engine.device_id(),
            tls,
            verifier,
            transport,
            engine,
        )
        .await
    }

    pub async fn start(
        config: LanRuntimeConfig,
        local_device_id: DeviceId,
        tls: LanTlsMaterials,
        verifier: Arc<dyn LanRosterVerifier>,
        transport: Arc<dyn LanTransportPort>,
        engine: ClientEngineHandle,
    ) -> Result<Self, LanRuntimeError> {
        if local_device_id != engine.device_id() || &config != engine.lan_runtime_config() {
            return Err(LanRuntimeError::EngineIdentityMismatch);
        }
        validate_local_tls_identity(&tls, engine.tenant_id(), local_device_id)?;
        config
            .validate(local_device_id)
            .map_err(LanRuntimeError::InvalidConfiguration)?;
        let listener = bind_listener(&config, &tls, Arc::clone(&verifier), &transport).await?;
        let (accept_rx, accept_task) = start_accept_task(listener);
        Ok(Self {
            local_device_id,
            config,
            tls,
            verifier,
            transport,
            engine,
            sessions: BTreeMap::new(),
            round_sequence: 0,
            round_in_progress: false,
            accept_rx,
            accept_task,
            pending_failures: Vec::new(),
        })
    }

    pub async fn run_until<F, C>(
        mut self,
        shutdown: F,
        mut on_round: C,
    ) -> Result<(), LanRuntimeError>
    where
        F: Future<Output = ()>,
        C: FnMut(LanRuntimeRoundReport),
    {
        let mut rounds = tokio::time::interval(Duration::from_secs(LAN_SYNC_ROUND_INTERVAL_SECS));
        rounds.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tokio::pin!(shutdown);
        loop {
            let idle_deadline = self.next_idle_deadline();
            tokio::select! {
                () = &mut shutdown => break,
                event = receive_accept_event(&mut self.accept_rx), if self.accept_rx.is_some() => {
                    match event {
                        Some(AcceptEvent::Session(session)) => {
                            self.accept_session(*session).await
                        }
                        Some(AcceptEvent::Failure(error)) => self.pending_failures.push(
                            LanRuntimeFailure::Transport {
                                peer_device_id: None,
                                stage: LanRuntimeStage::Accept,
                                error,
                            },
                        ),
                        None => return Err(LanRuntimeError::ListenerTaskStopped),
                    }
                }
                () = wait_for_idle_deadline(idle_deadline) => {
                    let mut report = LanRuntimeRoundReport::default();
                    self.close_idle_sessions(Instant::now(), &mut report).await;
                    on_round(report);
                }
                _ = rounds.tick() => {
                    on_round(self.run_round().await);
                }
            }
        }
        self.stop().await;
        Ok(())
    }

    async fn accept_session(&mut self, mut session: LanSession) {
        let actual = session.identity().device_id;
        let Some(peer) = find_peer(&self.config.peers, actual) else {
            self.pending_failures
                .push(LanRuntimeFailure::PeerNotConfigured { actual });
            self.record_close_failure(&mut session, actual).await;
            return;
        };
        if lan_should_dial_device_ids(self.local_device_id, peer.device_id) {
            self.pending_failures
                .push(LanRuntimeFailure::DialDirectionInvalid {
                    peer_device_id: peer.device_id,
                });
            self.record_close_failure(&mut session, actual).await;
            return;
        }
        if !self.vault_is_unlocked() {
            self.pending_failures.push(LanRuntimeFailure::Engine {
                peer_device_id: actual,
                stage: LanRuntimeStage::RosterExchange,
                error: ClientEngineError::VaultLocked,
            });
            self.record_close_failure(&mut session, actual).await;
            return;
        }
        self.establish_session(session, peer.device_id).await;
    }

    async fn establish_session(&mut self, mut session: LanSession, expected: DeviceId) {
        let actual = session.identity().device_id;
        if actual != expected {
            self.pending_failures
                .push(LanRuntimeFailure::PeerIdentityMismatch { expected, actual });
            self.record_close_failure(&mut session, actual).await;
            return;
        }
        let registration = self.engine.register_lan_session(&session);
        let skip_round = if self.round_in_progress {
            Some(self.round_sequence)
        } else if self.round_sequence == 0 {
            Some(self.round_sequence.saturating_add(1))
        } else {
            None
        };
        if let Err(error) = session.exchange_hello().await {
            self.pending_failures.push(LanRuntimeFailure::Transport {
                peer_device_id: Some(expected),
                stage: LanRuntimeStage::HelloExchange,
                error,
            });
            return;
        }
        match self.engine.exchange_lan_roster_snapshot(session).await {
            Ok(session) => {
                let key = *expected.as_bytes();
                self.sessions.insert(
                    key,
                    ManagedSession {
                        session,
                        _registration: registration,
                        skip_round,
                    },
                );
            }
            Err(error) => self.pending_failures.push(LanRuntimeFailure::Engine {
                peer_device_id: expected,
                stage: LanRuntimeStage::RosterExchange,
                error,
            }),
        }
    }

    async fn run_round(&mut self) -> LanRuntimeRoundReport {
        self.round_sequence = self.round_sequence.saturating_add(1);
        self.round_in_progress = true;
        let mut report = LanRuntimeRoundReport {
            failures: std::mem::take(&mut self.pending_failures),
            ..LanRuntimeRoundReport::default()
        };
        self.close_idle_sessions(Instant::now(), &mut report).await;
        if self.vault_is_unlocked() {
            self.connect_configured_peers(&mut report).await;
            self.sync_active_sessions(&mut report).await;
        }
        self.round_in_progress = false;
        report.active_peer_ids = self
            .sessions
            .values()
            .map(|managed| managed.session.identity().device_id)
            .collect();
        report
    }

    fn vault_is_unlocked(&self) -> bool {
        self.engine.current_state().vault_status == VaultUiStatus::Unlocked
    }

    async fn connect_configured_peers(&mut self, report: &mut LanRuntimeRoundReport) {
        let mut index = 0;
        loop {
            let Some(peer) = self.config.peers.get(index).cloned() else {
                break;
            };
            index += 1;
            if !lan_should_dial_device_ids(self.local_device_id, peer.device_id)
                || self.sessions.contains_key(peer.device_id.as_bytes())
            {
                continue;
            }
            self.connect_peer(peer, report).await;
        }
    }

    async fn connect_peer(&mut self, peer: LanPeerEndpoint, report: &mut LanRuntimeRoundReport) {
        let result = self
            .transport
            .connect(
                peer.address.clone(),
                self.config.mode,
                self.tls.clone(),
                Arc::clone(&self.verifier),
            )
            .await;
        match result {
            Ok(session) => self.establish_session(session, peer.device_id).await,
            Err(error) => report.failures.push(LanRuntimeFailure::Transport {
                peer_device_id: Some(peer.device_id),
                stage: LanRuntimeStage::Connect,
                error,
            }),
        }
    }

    async fn sync_active_sessions(&mut self, report: &mut LanRuntimeRoundReport) {
        let peer_ids: Vec<[u8; 16]> = self.sessions.keys().copied().collect();
        for peer_id in peer_ids {
            let Some(mut managed) = self.sessions.remove(&peer_id) else {
                continue;
            };
            if managed._registration.is_closed() {
                continue;
            }
            let device_id = managed.session.identity().device_id;
            if managed.session.close_if_idle(Instant::now()) {
                record_idle_session_close(managed, device_id, report).await;
                continue;
            }
            if managed.skip_round == Some(self.round_sequence) {
                managed.skip_round = None;
                self.sessions.insert(peer_id, managed);
                continue;
            }
            match self.engine.sync_lan_buckets(managed.session).await {
                Ok((session, sync_report)) => {
                    managed.session = session;
                    if !managed._registration.is_closed() {
                        self.sessions.insert(peer_id, managed);
                        report.synced_peers.push((device_id, sync_report));
                    }
                }
                Err(error) => report.failures.push(LanRuntimeFailure::Engine {
                    peer_device_id: device_id,
                    stage: LanRuntimeStage::BucketSync,
                    error,
                }),
            }
        }
    }

    async fn close_idle_sessions(&mut self, now: Instant, report: &mut LanRuntimeRoundReport) {
        let idle_ids: Vec<[u8; 16]> = self
            .sessions
            .iter_mut()
            .filter_map(|(id, managed)| managed.session.close_if_idle(now).then_some(*id))
            .collect();
        for peer_id in idle_ids {
            if let Some(managed) = self.sessions.remove(&peer_id) {
                let device_id = managed.session.identity().device_id;
                record_idle_session_close(managed, device_id, report).await;
            }
        }
        self.remove_registry_closed_sessions();
    }

    fn remove_registry_closed_sessions(&mut self) {
        self.sessions
            .retain(|_, managed| !managed._registration.is_closed());
    }

    fn next_idle_deadline(&self) -> Option<Instant> {
        self.sessions
            .values()
            .map(|managed| managed.session.idle_deadline())
            .min()
    }

    async fn record_close_failure(&mut self, session: &mut LanSession, device_id: DeviceId) {
        if let Err(error) = session.abort().await {
            self.pending_failures.push(LanRuntimeFailure::Transport {
                peer_device_id: Some(device_id),
                stage: LanRuntimeStage::SessionClose,
                error,
            });
        }
    }

    async fn stop(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
            let _ = task.await;
        }
        self.accept_rx = None;
        self.sessions.clear();
    }
}

async fn record_idle_session_close(
    mut managed: ManagedSession,
    device_id: DeviceId,
    report: &mut LanRuntimeRoundReport,
) {
    if let Err(error) = managed.session.abort().await {
        report.failures.push(LanRuntimeFailure::Transport {
            peer_device_id: Some(device_id),
            stage: LanRuntimeStage::SessionClose,
            error,
        });
    }
    report.idle_closed_peer_ids.push(device_id);
}

impl Drop for LanRuntime {
    fn drop(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
    }
}

fn validate_local_tls_identity(
    tls: &LanTlsMaterials,
    tenant_id: [u8; 16],
    device_id: DeviceId,
) -> Result<(), LanRuntimeError> {
    if tls.device_key.device_id() != device_id {
        return Err(LanRuntimeError::LocalTlsIdentityMismatch);
    }
    let certificate = parse_lan_certificate(&tls.certificate_pem)
        .map_err(LanRuntimeError::InvalidLocalCertificate)?;
    if certificate.tenant_id != tenant_id || certificate.device_id != device_id {
        return Err(LanRuntimeError::LocalTlsIdentityMismatch);
    }
    Ok(())
}

async fn bind_listener(
    config: &LanRuntimeConfig,
    tls: &LanTlsMaterials,
    verifier: Arc<dyn LanRosterVerifier>,
    transport: &Arc<dyn LanTransportPort>,
) -> Result<Option<LanListener>, LanRuntimeError> {
    let Some(listen_address) = config.listen_address else {
        return Ok(None);
    };
    transport
        .listen(
            crate::lan_transport::LanTransportConfig {
                listen_address,
                mode: config.mode,
            },
            tls.clone(),
            verifier,
        )
        .await
        .map(Some)
        .map_err(LanRuntimeError::ListenerSetup)
}

fn start_accept_task(
    listener: Option<LanListener>,
) -> (Option<mpsc::Receiver<AcceptEvent>>, Option<JoinHandle<()>>) {
    let Some(listener) = listener else {
        return (None, None);
    };
    let (sender, receiver) = mpsc::channel(LAN_ACCEPT_CHANNEL_CAPACITY);
    let task = tokio::spawn(async move {
        accept_loop(listener, sender).await;
    });
    (Some(receiver), Some(task))
}

async fn accept_loop(listener: LanListener, sender: mpsc::Sender<AcceptEvent>) {
    loop {
        match listener.accept().await {
            Ok(session) => {
                if sender
                    .send(AcceptEvent::Session(Box::new(session)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(LanTransportError::Timeout) => continue,
            Err(error) => {
                if sender.send(AcceptEvent::Failure(error)).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(LAN_ACCEPT_RETRY_DELAY_MILLIS)).await;
            }
        }
    }
}

async fn receive_accept_event(
    receiver: &mut Option<mpsc::Receiver<AcceptEvent>>,
) -> Option<AcceptEvent> {
    match receiver {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

async fn wait_for_idle_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => {
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
        }
        None => std::future::pending().await,
    }
}

fn find_peer(peers: &[LanPeerEndpoint], device_id: DeviceId) -> Option<&LanPeerEndpoint> {
    peers.iter().find(|peer| peer.device_id == device_id)
}
