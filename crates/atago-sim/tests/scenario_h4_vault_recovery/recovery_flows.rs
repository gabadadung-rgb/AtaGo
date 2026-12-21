//! Deterministic flows for H4 Scenarios 1, 2, 3, and 5 (`RFC vault-recovery-v1` §10).

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    inspect_recovery_mode_for_dir, open_recovery_drain_session, reset_owner_pin_with_cross_check,
    ClientEngineError, EngineEvent, Intent, OpenDrainSessionRequest, RecoveryDrainState,
    RecoveryModeContext, RecoveryResetRequest, SessionLockReason, UnlockOwnerVaultV2Request,
    UnlockVaultV2Request, VaultUiStatus,
};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{ED25519_SEED_LEN, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, VAULT_DEK_LEN};
use atago_core::decision::RejectCode;
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::idle_lock::LockState;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{DeviceId, Hash32};
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareEd25519ActorSigner};
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_unlock::VaultSessionPort;
use atago_core::vault_v2::error::VaultV2Error;
use atago_core::vault_v2::pin_policy::{resolve_policy, RequestedPinPolicy};
use atago_core::vault_v2::pin_state_codec::decode_pin_state;
use atago_core::vault_v2::ports::{PinStateStoreV2Port, WipeStateStorePort};
use atago_core::vault_v2::recovery_mode::{KeyringStatus, RecoveryModeDecision};
use atago_core::vault_v2::recovery_ops::{register_recovery_bundle, RegisterRecoveryRequest};
use atago_core::vault_v2::types::{
    ActorId as V2ActorId, DeviceId as V2DeviceId, LoadedPinState, TenantId as V2TenantId,
};
use atago_core::vault_v2::vault_recovery::{RecoveryBundle, VAULT_RECOVERY_FILE_NAME};
use atago_core::vault_v2::wipe_state::{decode_wipe_state, WipeState};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::owner_vault::OWNER_VAULT_DB_FILENAME;
use atago_vault_sql::recovery::{DeviceHorizon, SyncEventStatus, SyncStatusEntry, SyncStatusReply};
use atago_vault_store::vault_recovery_store::{FileRecoveryStore, FileWipeStateStore};
use atago_vault_store::vault_v2_store::{
    FileKeyringV2Store, FilePinStateStoreV2, KEYRING_V2_FILE_NAME,
};
use zeroize::Zeroizing;

use crate::harness::{
    build_engine, cert_window, enroll_cashier, enroll_owner_and_unlock, extract_owner_deks,
    format_grouped_lowercase_code, owner_proof, register_recovery_for_dir,
    seed_catalog_parked_and_edc_saga, unwrap_dispatch, SimEngine, SimResult, SimSecret, TempDir,
    BASE_UNIX_US, CASHIER_ACTOR_BYTES, CASHIER_PIN, DEVICE_BYTES, DEVICE_SECRET, OWNER_ACTOR_BYTES,
    OWNER_NEW_PIN, OWNER_SEED, RECOVERY_NONCE, RECOVERY_SECRET, TENANT_ID,
};

struct DummySession {
    dek: [u8; VAULT_DEK_LEN],
}
impl VaultSessionPort for DummySession {
    fn with_dek<R>(
        &mut self,
        _now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        Ok(f(&self.dek))
    }
    fn state(&mut self, _now: MonotonicMicros) -> LockState {
        LockState::Unlocked
    }
    fn require_unlocked(&mut self, _now: MonotonicMicros) -> Result<(), DomainError> {
        Ok(())
    }
    fn touch(&mut self, _now: MonotonicMicros) -> Result<(), DomainError> {
        Ok(())
    }
    fn lock_on_shift_change(&mut self) {}
    fn take_key_wipe_request(&mut self) -> bool {
        false
    }
}

struct DummyMldsa(DeviceId);
impl DeviceMldsaSignerPort for DummyMldsa {
    fn device_id(&self) -> DeviceId {
        self.0
    }
    fn public_key_bytes(&self) -> [u8; MLDSA65_PUBKEY_LEN] {
        [0u8; MLDSA65_PUBKEY_LEN]
    }
    fn sign_device_preimage_mldsa65(
        &self,
        _preimage: &[u8],
        _entropy: &mut dyn EntropyPort,
    ) -> Result<[u8; MLDSA65_SIG_LEN], DomainError> {
        Err(DomainError::DeviceMldsaKeyUnavailable)
    }
}

fn read_cashier_failed_count(dir: &Path) -> SimResult<u16> {
    let ps = FilePinStateStoreV2::new(dir);
    let raw = ps
        .load_bytes()
        .map_err(|e| format!("{e:?}"))?
        .ok_or("missing pin_state.bin")?;
    let LoadedPinState::Valid(st) = decode_pin_state(
        &raw,
        &DEVICE_SECRET,
        V2TenantId(TENANT_ID),
        V2DeviceId(DEVICE_BYTES),
    ) else {
        return Err("expected valid pin_state.bin".into());
    };
    let entry = st
        .actors
        .iter()
        .find(|a| a.actor_id == V2ActorId(CASHIER_ACTOR_BYTES))
        .ok_or("missing cashier pin_state entry")?;
    Ok(entry.failed_count)
}

fn compute_last_head(
    gdb: &GuardedDb<SoftwareEd25519ActorSigner, DummyMldsa>,
    entries: &[atago_vault_sql::recovery::OutboxEntry],
    device_id: &DeviceId,
) -> SimResult<Hash32> {
    let ids: Vec<_> = entries.iter().map(|e| e.event_id).collect();
    let envelopes = gdb.read_outbox_envelopes(&ids)?;
    let mut head = Hash32::from_bytes([0u8; 32]);
    for env in envelopes {
        let val = atago_core::cbor::decode_deterministic(&env.envelope_cbor)?;
        let atago_core::cbor::CborValue::Map(map) = val else {
            return Err("expected envelope map".into());
        };
        let mut prev = Hash32::from_bytes([0u8; 32]);
        let mut payload = Vec::new();
        for (k, v) in map {
            if k == atago_core::constants::KEY_DEVICE_PREV_HASH {
                if let atago_core::cbor::CborValue::Bytes(b) = v {
                    let raw: [u8; 32] = b.try_into()?;
                    prev = Hash32::from_bytes(raw);
                }
            } else if k == atago_core::constants::KEY_PAYLOAD {
                if let atago_core::cbor::CborValue::Bytes(b) = v {
                    payload = b.to_vec();
                }
            }
        }
        let preimage = device_preimage(
            device_id,
            &env.event_id,
            &prev,
            env.occurred_at_micros,
            &payload,
        );
        head = next_device_head(&preimage)?;
    }
    Ok(head)
}

fn reconcile_outbox_for_drain(
    dir: &Path,
    dek_main: [u8; VAULT_DEK_LEN],
    mark_one_needs_recovery: bool,
) -> SimResult<usize> {
    let mut sess = DummySession { dek: dek_main };
    let device_id = DeviceId::from_bytes(DEVICE_BYTES);
    let actor = SoftwareEd25519ActorSigner::new(
        atago_core::ids::ActorId::from_bytes(OWNER_ACTOR_BYTES),
        Zeroizing::new([0x12; ED25519_SEED_LEN]),
    );
    let mut gdb = GuardedDb::open(
        &dir.join("vault.db"),
        &mut sess,
        device_id,
        actor,
        DummyMldsa(device_id),
        MonotonicMicros(100),
    )?;
    let entries = gdb.list_outbox_entries()?;
    let horizon_head = if mark_one_needs_recovery {
        Hash32::from_bytes([0u8; 32])
    } else {
        compute_last_head(&gdb, &entries, &device_id)?
    };
    let mut statuses = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        let status = if mark_one_needs_recovery && idx == 0 {
            SyncEventStatus::Rejected(RejectCode::DeviceChainGap)
        } else {
            SyncEventStatus::Acked
        };
        statuses.push(SyncStatusEntry {
            event_id: entry.event_id,
            status,
        });
    }
    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: horizon_head,
            last_accepted_occurred_at: None,
        },
        statuses,
        server_now_micros: BASE_UNIX_US + 1_000,
    };
    let report = gdb.reconcile_sync_status(&mut sess, MonotonicMicros(101), &reply)?;
    Ok(report.marked_needs_recovery_count)
}

fn run_wrong_owner_attempts(
    engine: &mut SimEngine,
    mono: &Arc<AtomicU64>,
    max_tries: u8,
) -> (u8, Option<SessionLockReason>) {
    let mut attempts = 0u8;
    for _ in 0..max_tries {
        mono.fetch_add(86_400_000, Ordering::Relaxed);
        attempts = attempts.saturating_add(1);
        let res = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"999999".to_vec()),
            cert_validity: cert_window().unwrap_or_else(|_| unreachable!()),
            proof: owner_proof(OWNER_ACTOR_BYTES),
        }));
        if let Err((ClientEngineError::PinWipeRequired, events)) = res {
            let reason = events.into_iter().find_map(|e| match e {
                EngineEvent::SessionLocked { reason, .. } => Some(reason),
                _ => None,
            });
            return (attempts, reason);
        }
    }
    (attempts, None)
}

pub fn scenario_1_reset_pin_and_continue() -> SimResult {
    let dir = TempDir::new("h4_sim_s1_reset");
    let mono = Arc::new(AtomicU64::new(1_000));
    let destroys = Arc::new(AtomicU64::new(0));
    let mut engine = build_engine(
        &dir.0,
        Arc::clone(&mono),
        BASE_UNIX_US,
        OfflinePolicy::default(),
        destroys,
    )?;
    enroll_owner_and_unlock(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    )?;
    enroll_cashier(&mut engine)?;
    seed_catalog_parked_and_edc_saga(&mut engine)?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);

    let (dek_main, dek_owner) = extract_owner_deks(&dir.0)?;
    let code56 = register_recovery_for_dir(&dir.0, dek_main, dek_owner)?;
    let formatted_code = format_grouped_lowercase_code(&code56);

    // Partial failures (< 10) for Owner and Cashier.
    let _ = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
        actor_id: V2ActorId(OWNER_ACTOR_BYTES),
        pin: Zeroizing::new(b"000001".to_vec()),
        cert_validity: cert_window()?,
        proof: owner_proof(OWNER_ACTOR_BYTES),
    }));
    let _ = engine.dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
        actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
        pin: Zeroizing::new(b"000002".to_vec()),
        cert_validity: cert_window()?,
    }));
    let cashier_fail_before = read_cashier_failed_count(&dir.0)?;
    assert_eq!(cashier_fail_before, 1);

    let mut kr = FileKeyringV2Store::new(&dir.0);
    let mut ps = FilePinStateStoreV2::new(&dir.0);
    let rec = FileRecoveryStore::new(&dir.0);
    let ws = FileWipeStateStore::new(&dir.0);

    // H3 anti-bypass: candidate equal to cashier PIN must fail without incrementing counter.
    let collision = reset_owner_pin_with_cross_check(
        &RecoveryResetRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &formatted_code,
            new_owner_pin: Zeroizing::new(CASHIER_PIN.to_vec()),
            new_salt: [0x21; 16],
            new_nonce: [0x31; 24],
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        &SimSecret(DEVICE_SECRET),
        &mut kr,
        &mut ps,
        &rec,
        &ws,
    );
    assert!(matches!(
        collision,
        Err(ClientEngineError::VaultV2(
            VaultV2Error::OwnerPinMustDifferFromCashier
        ))
    ));
    assert_eq!(read_cashier_failed_count(&dir.0)?, cashier_fail_before);

    // Valid ResetPinAndContinue with grouped/lowercase/whitespace Crockford Base32 code.
    reset_owner_pin_with_cross_check(
        &RecoveryResetRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &formatted_code,
            new_owner_pin: Zeroizing::new(OWNER_NEW_PIN.to_vec()),
            new_salt: [0x22; 16],
            new_nonce: [0x32; 24],
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        &SimSecret(DEVICE_SECRET),
        &mut kr,
        &mut ps,
        &rec,
        &ws,
    )?;
    assert_eq!(read_cashier_failed_count(&dir.0)?, cashier_fail_before);

    let owner_ok = unwrap_dispatch(engine.dispatch_local(Intent::UnlockOwnerVaultV2(
        UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(OWNER_NEW_PIN.to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        },
    )))?;
    assert!(owner_ok.state.outbox.pending_count >= 1);

    let _ = engine.dispatch_local(Intent::LockShiftChange);
    mono.fetch_add(120_000, Ordering::Relaxed);
    let cashier_ok = engine.dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
        actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
        pin: Zeroizing::new(CASHIER_PIN.to_vec()),
        cert_validity: cert_window()?,
    }));
    assert!(cashier_ok.is_ok());
    Ok(())
}

pub fn scenario_2_wipe_after_ten_staged_drain() -> SimResult {
    let dir = TempDir::new("h4_sim_s2_wipe10");
    let mono = Arc::new(AtomicU64::new(1_000));
    let destroys = Arc::new(AtomicU64::new(0));
    let mut engine = build_engine(
        &dir.0,
        Arc::clone(&mono),
        BASE_UNIX_US,
        OfflinePolicy::default(),
        Arc::clone(&destroys),
    )?;
    enroll_owner_and_unlock(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    )?;
    seed_catalog_parked_and_edc_saga(&mut engine)?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);

    let (dek_main, dek_owner) = extract_owner_deks(&dir.0)?;
    let code56 = register_recovery_for_dir(&dir.0, dek_main, dek_owner)?;
    drop(engine);

    let rec_store = FileRecoveryStore::new(&dir.0);
    let policy = resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::WipeAfter(10),
        &rec_store,
    )?;
    let mut engine = build_engine(
        &dir.0,
        Arc::clone(&mono),
        BASE_UNIX_US,
        OfflinePolicy::default(),
        Arc::clone(&destroys),
    )?
    .with_vault_v2_policy(policy);

    let (attempts, reason) = run_wrong_owner_attempts(&mut engine, &mono, 12);
    assert_eq!(attempts, 10);
    assert_eq!(reason, Some(SessionLockReason::RecoveryWipe));
    assert_eq!(destroys.load(Ordering::Relaxed), 0);
    assert!(dir.0.join("vault.db").is_file());
    assert!(dir.0.join(OWNER_VAULT_DB_FILENAME).is_file());
    assert!(dir.0.join(VAULT_RECOVERY_FILE_NAME).is_file());
    assert!(dir.0.join("pin_state.bin").is_file());
    assert!(!dir.0.join(KEYRING_V2_FILE_NAME).exists());

    let mut ws_store = FileWipeStateStore::new(&dir.0);
    let agws_raw = ws_store
        .load_bytes()
        .map_err(|e| format!("{e:?}"))?
        .ok_or("missing AGWS")?;
    let agws = decode_wipe_state(
        &agws_raw,
        &DEVICE_SECRET,
        V2TenantId(TENANT_ID),
        V2DeviceId(DEVICE_BYTES),
    )?;
    assert_eq!(agws.state, WipeState::RecoveryDrainOnly);

    let mut drain = open_recovery_drain_session(
        &OpenDrainSessionRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &code56,
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        Some(&SimSecret(DEVICE_SECRET)),
        &rec_store,
        &mut ws_store,
    )?;
    assert_eq!(drain.state(), RecoveryDrainState::RecoveryDrainOnly);
    assert_eq!(drain.purged_warnings().len(), 1);
    assert_eq!(drain.purged_warnings()[0].captured_external_leg_count, 1);
    assert!(!drain.has_mldsa65_seed_blob()?);
    assert!(drain.drain_status().pending_count >= 1);
    assert!(drain.ensure_signing_allowed().is_err());
    assert!(drain.ensure_reset_allowed().is_err());

    let marked_nr = reconcile_outbox_for_drain(&dir.0, dek_main, true)?;
    let final_state = drain.refresh_drain_status(Some(&SimSecret(DEVICE_SECRET)), &mut ws_store)?;
    assert_eq!(final_state, RecoveryDrainState::ReEnrollRequired);
    assert_eq!(drain.ui_status(), VaultUiStatus::ReEnrollRequired);
    assert_eq!(drain.unrecoverable_needs_recovery_count(), marked_nr);

    let agws_final = decode_wipe_state(
        &ws_store
            .load_bytes()
            .map_err(|e| format!("{e:?}"))?
            .ok_or("missing final AGWS")?,
        &DEVICE_SECRET,
        V2TenantId(TENANT_ID),
        V2DeviceId(DEVICE_BYTES),
    )?;
    assert_eq!(agws_final.state, WipeState::ReEnrollRequired);
    assert!(open_recovery_drain_session(
        &OpenDrainSessionRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &code56,
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        Some(&SimSecret(DEVICE_SECRET)),
        &rec_store,
        &mut ws_store,
    )
    .is_err());
    Ok(())
}

pub fn scenario_3_os_keystore_reset() -> SimResult {
    let dir = TempDir::new("h4_sim_s3_os_reset");
    let mono = Arc::new(AtomicU64::new(1_000));
    let mut engine = build_engine(
        &dir.0,
        Arc::clone(&mono),
        BASE_UNIX_US,
        OfflinePolicy::default(),
        Arc::new(AtomicU64::new(0)),
    )?;
    enroll_owner_and_unlock(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    )?;
    seed_catalog_parked_and_edc_saga(&mut engine)?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    let (dek_main, dek_owner) = extract_owner_deks(&dir.0)?;
    let code56 = register_recovery_for_dir(&dir.0, dek_main, dek_owner)?;

    let rec_store = FileRecoveryStore::new(&dir.0);
    let mut ws_store = FileWipeStateStore::new(&dir.0);
    let decision = inspect_recovery_mode_for_dir(&RecoveryModeContext {
        tier: VaultTierPolicy::Standard,
        tenant_id: TENANT_ID,
        device_id: DEVICE_BYTES,
        device_secret: None,
        keyring_status: KeyringStatus::Absent,
        recovery_store: &rec_store,
        wipe_state_store: &ws_store,
        vault_db_path: &dir.0.join("vault.db"),
    });
    assert_eq!(decision, RecoveryModeDecision::RecoveryDrainOnly);

    let mut drain = open_recovery_drain_session::<SimSecret>(
        &OpenDrainSessionRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &code56,
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        None,
        &rec_store,
        &mut ws_store,
    )?;
    assert_eq!(drain.state(), RecoveryDrainState::RecoveryDrainOnly);
    assert!(!drain.has_mldsa65_seed_blob()?);
    assert!(drain.ensure_signing_allowed().is_err());

    let _ = reconcile_outbox_for_drain(&dir.0, dek_main, false)?;
    let final_state = drain.refresh_drain_status::<SimSecret>(None, &mut ws_store)?;
    assert_eq!(final_state, RecoveryDrainState::ReEnrollRequired);
    Ok(())
}

pub fn scenario_5_high_value_no_recovery_wipe_five() -> SimResult {
    let dir_reg = TempDir::new("h4_sim_s5_hv_reg");
    let mut rec_store = FileRecoveryStore::new(&dir_reg.0);
    let bundle = RecoveryBundle::new([0x91; 32], [0x92; 32], OWNER_SEED)?;
    let reg_err = register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::HighValue,
            tenant_id: V2TenantId(TENANT_ID),
            device_id: V2DeviceId(DEVICE_BYTES),
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            bundle: &bundle,
            recovery_secret: &RECOVERY_SECRET,
            nonce: &RECOVERY_NONCE,
        },
        &mut rec_store,
    );
    assert!(matches!(
        reg_err,
        Err(VaultV2Error::PolicyNotAllowedForTier)
    ));

    let dir_wipe = TempDir::new("h4_sim_s5_hv_wipe5");
    let mono = Arc::new(AtomicU64::new(1_000));
    let destroys = Arc::new(AtomicU64::new(0));
    let mut engine = build_engine(
        &dir_wipe.0,
        Arc::clone(&mono),
        BASE_UNIX_US,
        OfflinePolicy::default(),
        Arc::clone(&destroys),
    )?;
    enroll_owner_and_unlock(
        &mut engine,
        VaultTierPolicy::HighValue,
        RequestedPinPolicy::WipeAfter(5),
    )?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    let (attempts, reason) = run_wrong_owner_attempts(&mut engine, &mono, 8);
    assert_eq!(attempts, 5);
    assert_eq!(reason, Some(SessionLockReason::PinWipe));
    assert_eq!(destroys.load(Ordering::Relaxed), 1);
    assert!(!dir_wipe.0.join(KEYRING_V2_FILE_NAME).exists());
    Ok(())
}

pub fn run_deterministic_h4_digest(seed: u64) -> SimResult<[u8; 32]> {
    let dir = TempDir::new(&format!("h4_sim_det_{seed}"));
    let mono = Arc::new(AtomicU64::new(1_000));
    let destroys = Arc::new(AtomicU64::new(0));
    let mut engine = build_engine(
        &dir.0,
        Arc::clone(&mono),
        BASE_UNIX_US,
        OfflinePolicy::default(),
        Arc::clone(&destroys),
    )?;
    enroll_owner_and_unlock(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    )?;
    seed_catalog_parked_and_edc_saga(&mut engine)?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    let (dek_main, dek_owner) = extract_owner_deks(&dir.0)?;
    let code56 = register_recovery_for_dir(&dir.0, dek_main, dek_owner)?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(&seed.to_be_bytes());
    hasher.update(code56.as_bytes());
    let rec_store = FileRecoveryStore::new(&dir.0);
    let mut ws_store = FileWipeStateStore::new(&dir.0);
    let drain = open_recovery_drain_session(
        &OpenDrainSessionRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &code56,
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        Some(&SimSecret(DEVICE_SECRET)),
        &rec_store,
        &mut ws_store,
    )?;
    hasher.update(&[u8::from(drain.has_mldsa65_seed_blob()?)]);
    hasher.update(&drain.purged_warnings().len().to_be_bytes());
    hasher.update(&drain.drain_status().pending_count.to_be_bytes());
    Ok(*hasher.finalize().as_bytes())
}
