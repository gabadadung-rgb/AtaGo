//! Unlock and session-finalization flows for `vault_v2` (`ADR-0176` Rev. 3, D3a + D3b).

use std::sync::Arc;

use atago_core::constants::VAULT_DEK_LEN;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::ActorId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::{DeviceSignerPort, SoftwareEd25519ActorSigner};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_policy::{ProtectionAssessment, ProtectionLevel, VaultTierPolicy};
use atago_core::vault_unlock::VaultSessionPort;
use atago_core::vault_v2::consts::{CASHIER_BUNDLE_PLAINTEXT_LEN, OWNER_BUNDLE_PLAINTEXT_LEN};
use atago_core::vault_v2::error::VaultV2Error;
use atago_core::vault_v2::pin_gate::PinGate;
use atago_core::vault_v2::recovery_ops::{
    unlock_into_with_recovery, RecoveryGateOutcome, RecoveryUnlockPorts, RecoveryUnlockRequest,
};
use atago_core::vault_v2::types::{
    ActorId as V2ActorId, DeviceId as V2DeviceId, TenantId as V2TenantId,
};
use atago_vault_platform::{DynSecretMemoryLocker, LockedActorSigner, SharedLockedKeyPage};
use atago_vault_store::constants::DEK_BLOB_FILE_NAME;
use atago_vault_store::vault_recovery_store::{FileRecoveryStore, FileWipeStateStore};
use atago_vault_store::vault_v2_store::{FileKeyringV2Store, FilePinStateStoreV2};
use zeroize::Zeroizing;

use super::vault_v2_session::{
    check_v2_dir_generation, current_assessment, load_v2_gate, populate_owner_dek_page,
    split_unlocked_bundle, DynClockRef, DynDestroyRef, RamServerAnchor, V2BundleSplit,
    V2IdleTracker, V2VaultSession,
};
use super::{ActiveSession, CatalogBase, ClientEngineCore, EngineGuard};
use crate::blackbox::BlackboxCode;
use crate::constants::OWNER_IDLE_LOCK_TIMEOUT_SECS;
use crate::error::ClientEngineError;
use crate::session::{OwnerVault, Session};
use crate::types::{EngineEvent, SessionLockReason, TimeSource};
use crate::vault_v2_types::{UnlockOwnerVaultV2Request, UnlockVaultV2Request};

fn protection_label_for(level: ProtectionLevel) -> Option<String> {
    (level == ProtectionLevel::Software).then(|| "perlindungan kasual".to_owned())
}

type PreparedV2KeyPage = (
    SharedLockedKeyPage<DynSecretMemoryLocker>,
    LockedActorSigner<DynSecretMemoryLocker>,
    LockedActorSigner<DynSecretMemoryLocker>,
);

fn prepare_v2_key_page(
    locker: DynSecretMemoryLocker,
    actor_id: ActorId,
    dek_main: Zeroizing<[u8; VAULT_DEK_LEN]>,
    actor_seed: Zeroizing<[u8; 32]>,
) -> Result<PreparedV2KeyPage, ClientEngineError> {
    let key_page = SharedLockedKeyPage::new_locked(locker);
    key_page.store_dek(dek_main)?;
    let seed_copy = Zeroizing::new(*actor_seed);
    let signer = SoftwareEd25519ActorSigner::new(actor_id, actor_seed);
    let (_, seed) = signer.into_parts();
    let locked_actor = key_page.store_actor_signer(actor_id, seed)?;
    let pii_actor = key_page.store_actor_signer(actor_id, seed_copy)?;
    Ok((key_page, locked_actor, pii_actor))
}

fn rebuild_v2_projection(
    guard: &mut EngineGuard,
    v2_session: &mut V2VaultSession<'_>,
    catalog_base: &CatalogBase,
    quarantined_ids: &std::collections::BTreeSet<atago_core::ids::EventId>,
    now: MonotonicMicros,
) -> Result<(), ClientEngineError> {
    match catalog_base {
        CatalogBase::SnapshotLww(snap) => guard
            .rebuild_projection_cache_with_lww(v2_session, now, snap, quarantined_ids)
            .map(|_| ()),
        CatalogBase::EpochLww {
            checkpoint,
            server_tail,
        } => guard
            .rebuild_projection_cache_from_epoch_lww(
                v2_session,
                now,
                checkpoint.as_deref(),
                server_tail,
                quarantined_ids,
            )
            .map(|_| ()),
    }
    .map_err(ClientEngineError::from)
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    fn load_unlock_context(
        &self,
    ) -> Result<(std::path::PathBuf, PinGate, ProtectionLevel, bool), ClientEngineError> {
        let dir = self.vault_v2_dir();
        let _ = check_v2_dir_generation(&dir)?;
        let ctx = VaultContext {
            device_id: self.config.device_id.as_bytes(),
            tenant_id: &self.config.tenant_id,
        };
        let (gate, meta) =
            load_v2_gate(&dir, &ctx, self.vault_v2_policy, self.vault_v2_expected_kdf)?;
        let has_v1 = dir.join(DEK_BLOB_FILE_NAME).exists();
        Ok((dir, gate, meta.level, has_v1))
    }

    #[allow(clippy::too_many_arguments)]
    fn run_gate_in_scratch(
        &mut self,
        actor_id: V2ActorId,
        pin: &[u8],
        expect_owner: bool,
        scratch_len: usize,
        dir: &std::path::Path,
        gate: &PinGate,
        has_v1: bool,
    ) -> Result<Result<V2BundleSplit, RecoveryGateOutcome>, ClientEngineError> {
        let req = RecoveryUnlockRequest {
            tenant_id: V2TenantId(self.config.tenant_id),
            device_id: V2DeviceId(*self.config.device_id.as_bytes()),
            actor_id,
            pin,
            has_v1_blob: has_v1,
        };
        let scratch_page = SharedLockedKeyPage::new_locked(Arc::clone(&self.secret_locker));
        let outcome =
            self.exec_gate_scratch(&scratch_page, scratch_len, expect_owner, dir, gate, &req)?;
        scratch_page.zeroize_and_unlock();
        Ok(outcome)
    }

    fn exec_gate_scratch(
        &mut self,
        scratch_page: &SharedLockedKeyPage<DynSecretMemoryLocker>,
        scratch_len: usize,
        expect_owner: bool,
        dir: &std::path::Path,
        gate: &PinGate,
        req: &RecoveryUnlockRequest<'_>,
    ) -> Result<Result<V2BundleSplit, RecoveryGateOutcome>, ClientEngineError> {
        let (mut kr, mut ps) = (FileKeyringV2Store::new(dir), FilePinStateStoreV2::new(dir));
        let rec_store = FileRecoveryStore::new(dir);
        let mut ws_store = FileWipeStateStore::new(dir);
        let clock = DynClockRef(self.mono_clock.as_ref());
        let server_time = RamServerAnchor(self.last_anchored_server_us);
        let mut destroyer = DynDestroyRef(self.destroy_port.as_mut());
        Ok(scratch_page.with_unlock_scratch_mut(
            scratch_len,
            |dst| -> Result<Result<V2BundleSplit, RecoveryGateOutcome>, VaultV2Error> {
                let mut ports = RecoveryUnlockPorts {
                    secret_port: &self.secret_port,
                    clock_port: &clock,
                    server_time_port: &server_time,
                    keyring_store: &mut kr,
                    pin_state_store: &mut ps,
                    destroy_port: &mut destroyer,
                    wipe_state_store: &mut ws_store,
                    recovery: &rec_store,
                };
                match unlock_into_with_recovery(gate, req, dst, &mut ports)? {
                    RecoveryGateOutcome::Unlocked { .. } => {
                        Ok(Ok(split_unlocked_bundle(dst, expect_owner)?))
                    }
                    other => Ok(Err(other)),
                }
            },
        )??)
    }

    pub(super) fn execute_pin_gate_scratch(
        &mut self,
        actor_id: V2ActorId,
        pin: &[u8],
        expect_owner: bool,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(V2BundleSplit, ProtectionLevel), ClientEngineError> {
        let (dir, gate, level, has_v1) = self.load_unlock_context()?;
        let scratch_len = if expect_owner {
            OWNER_BUNDLE_PLAINTEXT_LEN
        } else {
            CASHIER_BUNDLE_PLAINTEXT_LEN
        };
        let outcome = self.run_gate_in_scratch(
            actor_id,
            pin,
            expect_owner,
            scratch_len,
            &dir,
            &gate,
            has_v1,
        )?;
        self.map_gate_outcome(outcome, level, events)
    }

    fn map_gate_outcome(
        &mut self,
        outcome: Result<V2BundleSplit, RecoveryGateOutcome>,
        level: ProtectionLevel,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(V2BundleSplit, ProtectionLevel), ClientEngineError> {
        match outcome {
            Ok(split) => Ok((split, level)),
            Err(RecoveryGateOutcome::WrongPin { backoff_ms }) => {
                Err(ClientEngineError::VaultV2(VaultV2Error::WrongPin {
                    backoff_ms,
                }))
            }
            Err(RecoveryGateOutcome::Locked { remaining_ms }) => {
                Err(ClientEngineError::PinBackoffActive { remaining_ms })
            }
            Err(RecoveryGateOutcome::RecoveryWiped) => {
                self.clear_ram_session(SessionLockReason::RecoveryWipe);
                events.push(EngineEvent::SessionLocked {
                    reason: SessionLockReason::RecoveryWipe,
                    state: self.build_view_state(),
                });
                Err(ClientEngineError::PinWipeRequired)
            }
            Err(RecoveryGateOutcome::HighValueWiped(_)) => {
                self.clear_ram_session(SessionLockReason::PinWipe);
                events.push(EngineEvent::SessionLocked {
                    reason: SessionLockReason::PinWipe,
                    state: self.build_view_state(),
                });
                Err(ClientEngineError::PinWipeRequired)
            }
            Err(RecoveryGateOutcome::NotEnrolled) => Err(ClientEngineError::VaultNotProvisioned),
            Err(RecoveryGateOutcome::Unlocked { .. }) => Err(ClientEngineError::VaultLocked),
        }
    }

    fn open_guard_on_v2_locked_page(
        &mut self,
        key_page: &SharedLockedKeyPage<DynSecretMemoryLocker>,
        locked_actor: LockedActorSigner<DynSecretMemoryLocker>,
        assessment: &ProtectionAssessment,
        timeout_secs: u64,
        now: MonotonicMicros,
    ) -> Result<(EngineGuard, V2IdleTracker), ClientEngineError> {
        let mut tracker = V2IdleTracker::unlocked(timeout_secs, now);
        let mut v2_session = V2VaultSession {
            tracker: &mut tracker,
            key_page,
        };
        let open_res = if let Some(blob) = self.presealed_mldsa_blob.as_ref() {
            let seed = v2_session
                .with_dek(now, |dek| {
                    atago_core::mldsa_blob::open_mldsa_seed(
                        blob.as_bytes(),
                        dek,
                        &self.config.device_id,
                    )
                })
                .and_then(|r| r);
            match seed.and_then(|s| {
                atago_core::signer::SoftwareMldsa65DeviceSigner::new(self.config.device_id, s)
            }) {
                Ok(raw_mldsa) => {
                    let (dev_id, mldsa_seed, mldsa_pub) = raw_mldsa.into_parts();
                    key_page
                        .store_mldsa_signer(dev_id, mldsa_seed, mldsa_pub)
                        .and_then(|locked_mldsa| {
                            atago_vault_sql::guarded::GuardedDb::open_with_policy(
                                &self.config.db_path,
                                &mut v2_session,
                                self.config.device_id,
                                locked_actor,
                                locked_mldsa,
                                assessment,
                                now,
                            )
                        })
                }
                Err(err) => Err(err),
            }
        } else {
            let open = atago_vault_sql::guarded::MldsaGuardOpen {
                path: &self.config.db_path,
                device_id: self.config.device_id,
                actor: locked_actor,
                assessment: Some(assessment),
            };
            atago_vault_sql::guarded::GuardedDb::open_with_mldsa_builder(
                &mut v2_session,
                open,
                &mut self.entropy,
                now,
                |raw_mldsa| {
                    let (dev_id, mldsa_seed, mldsa_pub) = raw_mldsa.into_parts();
                    key_page.store_mldsa_signer(dev_id, mldsa_seed, mldsa_pub)
                },
            )
        };
        match open_res {
            Ok(guard) => Ok((guard, tracker)),
            Err(err) => {
                key_page.zeroize_and_unlock();
                self.fail_closed_vault_reset();
                Err(ClientEngineError::from(err))
            }
        }
    }

    fn finish_unlock_v2_session(
        &mut self,
        mut guard: EngineGuard,
        key_page: SharedLockedKeyPage<DynSecretMemoryLocker>,
        mut tracker: V2IdleTracker,
        now: MonotonicMicros,
        session: ActiveSession,
    ) -> Result<(), ClientEngineError> {
        let mut v2_session = V2VaultSession {
            tracker: &mut tracker,
            key_page: &key_page,
        };
        if let Err(err) = rebuild_v2_projection(
            &mut guard,
            &mut v2_session,
            &self.catalog_base,
            &self.quarantined_ids,
            now,
        ) {
            guard.lock_on_shift_change(&mut v2_session);
            drop(guard);
            key_page.zeroize_and_unlock();
            self.fail_closed_vault_reset();
            return Err(err);
        }
        self.install_unlocked_v2_state(guard, key_page, tracker, session);
        Ok(())
    }

    fn install_unlocked_v2_state(
        &mut self,
        guard: EngineGuard,
        key_page: SharedLockedKeyPage<DynSecretMemoryLocker>,
        tracker: V2IdleTracker,
        session: ActiveSession,
    ) {
        self.owner_guard = None;
        if let Some(prev_owner_page) = self.owner_dek_page.take() {
            prev_owner_page.zeroize_and_unlock();
        }
        if let Some(prev_page) = self.key_page.take() {
            prev_page.zeroize_and_unlock();
        }
        if self.rebuild_pii_ram_with_guard(&guard).is_err() {
            self.pii_ram_index.clear_and_zeroize();
        }
        if let Ok(Some(ts)) = guard.last_local_occurred_at() {
            self.last_seen_occurred_at_micros = Some(match self.last_seen_occurred_at_micros {
                Some(prev) => prev.max(ts),
                None => ts,
            });
        }
        self.key_page = Some(key_page);
        self.v2_idle_tracker = Some(tracker);
        self.guard = Some(guard);
        self.active_session = Some(session);
        self.restore_auto_idle_cart_for_active_actor();
        self.restore_active_saga_cart_for_active_actor();
        self.last_lock_reason = None;
        self.last_sync_error = None;
        self.neuro_host.on_unlock_sync(self.session_epoch);
        self.blackbox_record(BlackboxCode::VaultUnlocked, 0);
    }

    fn verify_owner_proof_or_reset(
        &mut self,
        guard: &mut EngineGuard,
        tracker: &mut V2IdleTracker,
        key_page: &SharedLockedKeyPage<DynSecretMemoryLocker>,
        actor_id: ActorId,
        actor_pub: [u8; 32],
        proof: &crate::types::OwnerSessionProof,
    ) -> Result<(), ClientEngineError> {
        if let Err(err) = super::verify_owner_session_proof(
            guard,
            &self.config,
            self.time_source.now_unix_micros(),
            actor_id,
            actor_pub,
            proof,
        ) {
            let mut s = V2VaultSession { tracker, key_page };
            guard.lock_on_shift_change(&mut s);
            key_page.zeroize_and_unlock();
            self.fail_closed_vault_reset();
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn handle_unlock_v2(
        &mut self,
        req: UnlockVaultV2Request,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let now_u64 = self.time_source.now_monotonic_micros();
        let now = MonotonicMicros(now_u64);
        let (split, level) =
            self.execute_pin_gate_scratch(req.actor_id, &req.pin, false, events)?;
        let actor_id = ActorId::from_bytes(req.actor_id.0);
        let assessment = current_assessment(&self.security_port, VaultTierPolicy::Standard);
        let (key_page, locked_actor, pii_actor) = prepare_v2_key_page(
            Arc::clone(&self.secret_locker),
            actor_id,
            split.dek_main,
            split.actor_seed,
        )?;
        let (guard, tracker) = self.open_guard_on_v2_locked_page(
            &key_page,
            locked_actor,
            &assessment,
            self.config.idle_timeout_secs,
            now,
        )?;
        self.active_locked_actor = Some(pii_actor);
        let next_epoch = self.session_epoch.saturating_add(1);
        let session = ActiveSession::Cashier(Session::new_cashier(
            next_epoch,
            actor_id,
            req.cert_validity,
            level,
            protection_label_for(level),
            now_u64,
        ));
        self.session_epoch = next_epoch;
        self.finish_unlock_v2_session(guard, key_page, tracker, now, session)
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_owner_v2_session(
        &mut self,
        mut guard: EngineGuard,
        key_page: SharedLockedKeyPage<DynSecretMemoryLocker>,
        mut tracker: V2IdleTracker,
        dek_owner: Zeroizing<[u8; VAULT_DEK_LEN]>,
        actor_id: ActorId,
        cert_validity: atago_core::clock_drift_check::CertValidityWindow,
        level: ProtectionLevel,
        now_u64: u64,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(now_u64);
        let owner_page = populate_owner_dek_page(Arc::clone(&self.secret_locker), dek_owner)?;
        let owner_guard = match self.open_owner_guarded_db(&owner_page, &mut tracker, now) {
            Ok(og) => og,
            Err(err) => {
                let mut s = V2VaultSession {
                    tracker: &mut tracker,
                    key_page: &key_page,
                };
                guard.lock_on_shift_change(&mut s);
                drop(guard);
                key_page.zeroize_and_unlock();
                owner_page.zeroize_and_unlock();
                self.fail_closed_vault_reset();
                return Err(err);
            }
        };
        let next_epoch = self.session_epoch.saturating_add(1);
        let session = ActiveSession::Owner(Session::new_owner(
            next_epoch,
            actor_id,
            cert_validity,
            level,
            protection_label_for(level),
            now_u64,
            OwnerVault::new_verified(),
        ));
        self.session_epoch = next_epoch;
        if let Err(err) = self.finish_unlock_v2_session(guard, key_page, tracker, now, session) {
            drop(owner_guard);
            owner_page.zeroize_and_unlock();
            return Err(err);
        }
        self.owner_guard = Some(owner_guard);
        self.owner_dek_page = Some(owner_page);
        Ok(())
    }

    pub(super) fn handle_unlock_owner_v2(
        &mut self,
        req: UnlockOwnerVaultV2Request,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let now_u64 = self.time_source.now_monotonic_micros();
        let now = MonotonicMicros(now_u64);
        let (split, level) = self.execute_pin_gate_scratch(req.actor_id, &req.pin, true, events)?;
        let dek_owner = split
            .dek_owner
            .ok_or(ClientEngineError::VaultV2(VaultV2Error::InvalidBundle))?;
        let actor_id = ActorId::from_bytes(req.actor_id.0);
        let actor_pub =
            SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new(*split.actor_seed))
                .public_key_bytes();
        let (key_page, locked_actor, pii_actor) = prepare_v2_key_page(
            Arc::clone(&self.secret_locker),
            actor_id,
            split.dek_main,
            split.actor_seed,
        )?;
        let assessment = current_assessment(&self.security_port, VaultTierPolicy::Standard);
        let owner_timeout_secs = self
            .config
            .idle_timeout_secs
            .min(OWNER_IDLE_LOCK_TIMEOUT_SECS);
        let (mut guard, mut tracker) = self.open_guard_on_v2_locked_page(
            &key_page,
            locked_actor,
            &assessment,
            owner_timeout_secs,
            now,
        )?;
        self.active_locked_actor = Some(pii_actor);
        self.verify_owner_proof_or_reset(
            &mut guard,
            &mut tracker,
            &key_page,
            actor_id,
            actor_pub,
            &req.proof,
        )?;
        self.finalize_owner_v2_session(
            guard,
            key_page,
            tracker,
            dek_owner,
            actor_id,
            req.cert_validity,
            level,
            now_u64,
        )
    }
}
