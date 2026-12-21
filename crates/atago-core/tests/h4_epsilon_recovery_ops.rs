//! Integration tests for pure `H4-epsilon` recovery domain logic (`docs/rfc/vault-recovery-v1.md`).

use std::cell::RefCell;
use std::rc::Rc;

use atago_core::argon2id::KdfParams;
use atago_core::constants::{ED25519_SEED_LEN, KDF_SECRET_LEN, VAULT_DEK_LEN, VAULT_NONCE_LEN};
use atago_core::error::DomainError;
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::consts::{
    OWNER_BUNDLE_PLAINTEXT_LEN, WIPE_THRESHOLD_HIGH_VALUE, WIPE_THRESHOLD_STANDARD_RECOVERY,
};
use atago_core::vault_v2::error::{ClockError, DestroyError, StoreError, VaultV2Error};
use atago_core::vault_v2::keyring_codec::decode_keyring;
use atago_core::vault_v2::keyring_ops::{enroll_cashier, enroll_owner};
use atago_core::vault_v2::pin_gate::PinGate;
use atago_core::vault_v2::pin_machine::install_owner_change_timer;
use atago_core::vault_v2::pin_policy::{resolve_policy, RequestedPinPolicy};
use atago_core::vault_v2::pin_state_codec::{decode_pin_state, encode_pin_state};
use atago_core::vault_v2::ports::{
    AnchoredServerTimePort, DeviceSecretDestroyPort, KeyringV2StorePort, MonotonicClockPort,
    NoRecoveryRegistered, PinStateStoreV2Port, RecoveryRegistration, RecoveryStorePort,
    WipeStateStorePort,
};
use atago_core::vault_v2::recovery_code::decode_recovery_code;
use atago_core::vault_v2::recovery_mode::{
    resolve_recovery_mode, KeyringStatus, RecoveryModeDecision, RecoveryModeInput,
    StoreRecoveryRegistration, WipeStateStatus,
};
use atago_core::vault_v2::recovery_ops::{
    mark_re_enroll_required, open_recovery_drain_only, register_recovery_bundle,
    reset_owner_pin_with_recovery, unlock_into_with_recovery, OpenDrainRequest,
    RecoveryGateOutcome, RecoveryUnlockPorts, RecoveryUnlockRequest, RegisterRecoveryRequest,
    ResetPinPorts, ResetPinRequest,
};
use atago_core::vault_v2::types::{
    ActorId, ActorPinState, BackoffTimer, DestroyOutcome, DeviceId, LoadedPinState, TenantId,
};
use atago_core::vault_v2::vault_recovery::{
    unwrap_recovery_bundle, RecoveryBundle, RECOVERY_FILE_LEN, RECOVERY_SECRET_LEN,
};
use atago_core::vault_v2::wipe_state::{
    decode_wipe_state, encode_wipe_state, WipeState, WipeStateRecord, WIPE_STATE_FILE_LEN,
};
use zeroize::Zeroizing;

fn test_kdf() -> KdfParams {
    KdfParams::hardware_tier()
}

fn tenant_id() -> TenantId {
    TenantId([0x11; 16])
}

fn device_id() -> DeviceId {
    DeviceId([0x22; 16])
}

fn owner_id() -> ActorId {
    ActorId([0x33; 16])
}

fn cashier_id() -> ActorId {
    ActorId([0x44; 16])
}

fn device_secret() -> [u8; KDF_SECRET_LEN] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3))
}

fn recovery_secret() -> [u8; RECOVERY_SECRET_LEN] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5))
}

fn test_nonce(seed: u8) -> [u8; VAULT_NONCE_LEN] {
    std::array::from_fn(|i| seed.wrapping_add(i as u8))
}

fn test_salt(seed: u8) -> [u8; 16] {
    std::array::from_fn(|i| seed.wrapping_add((i as u8).wrapping_mul(3)))
}

struct TestSecret([u8; KDF_SECRET_LEN]);

impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

struct DetEntropy(u8);

impl EntropyPort for DetEntropy {
    fn fill(&mut self, dst: &mut [u8]) -> Result<(), DomainError> {
        for b in dst.iter_mut() {
            self.0 = self.0.wrapping_add(17);
            *b = self.0;
        }
        Ok(())
    }
}

struct TestClock(u64);

impl MonotonicClockPort for TestClock {
    fn now_mono_ms(&self) -> Result<u64, ClockError> {
        Ok(self.0)
    }
}

struct NoServerTime;

impl AnchoredServerTimePort for NoServerTime {}

#[derive(Default)]
struct SpyKeyringStore {
    bytes: Option<Vec<u8>>,
    events: Rc<RefCell<Vec<&'static str>>>,
    wipe_calls: usize,
}

impl KeyringV2StorePort for SpyKeyringStore {
    fn load_bytes(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.bytes.clone())
    }

    fn persist_bytes(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.events.borrow_mut().push("keyring_persist");
        self.bytes = Some(bytes.to_vec());
        Ok(())
    }

    fn zero_and_delete(&mut self) -> Result<(), StoreError> {
        self.events.borrow_mut().push("keyring_wipe");
        self.wipe_calls += 1;
        self.bytes = None;
        Ok(())
    }
}

#[derive(Default)]
struct SpyPinStateStore {
    bytes: Option<Vec<u8>>,
    persist_calls: usize,
}

impl PinStateStoreV2Port for SpyPinStateStore {
    fn load_bytes(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.bytes.clone())
    }

    fn persist_bytes(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.persist_calls += 1;
        self.bytes = Some(bytes.to_vec());
        Ok(())
    }
}

#[derive(Default)]
struct SpyDestroyPort {
    calls: usize,
    events: Rc<RefCell<Vec<&'static str>>>,
}

impl DeviceSecretDestroyPort for SpyDestroyPort {
    fn destroy_device_secret(&mut self) -> Result<DestroyOutcome, DestroyError> {
        self.calls += 1;
        self.events.borrow_mut().push("destroy_device_secret");
        Ok(DestroyOutcome::Destroyed)
    }
}

#[derive(Default)]
struct SpyWipeStateStore {
    bytes: Option<[u8; WIPE_STATE_FILE_LEN]>,
    events: Rc<RefCell<Vec<&'static str>>>,
    fail_persist: bool,
    load_err: Option<StoreError>,
}

impl WipeStateStorePort for SpyWipeStateStore {
    fn load_bytes(&self) -> Result<Option<[u8; WIPE_STATE_FILE_LEN]>, StoreError> {
        if let Some(err) = self.load_err {
            return Err(err);
        }
        Ok(self.bytes)
    }

    fn persist_bytes(&mut self, bytes: &[u8; WIPE_STATE_FILE_LEN]) -> Result<(), StoreError> {
        self.events.borrow_mut().push("wipe_state_persist");
        if self.fail_persist {
            return Err(StoreError::IoFailure);
        }
        self.bytes = Some(*bytes);
        Ok(())
    }
}

#[derive(Default)]
struct SpyRecoveryStore {
    bytes: Option<[u8; RECOVERY_FILE_LEN]>,
    persist_calls: usize,
    load_err: Option<StoreError>,
}

impl RecoveryStorePort for SpyRecoveryStore {
    fn load_bytes(&self) -> Result<Option<[u8; RECOVERY_FILE_LEN]>, StoreError> {
        if let Some(err) = self.load_err {
            return Err(err);
        }
        Ok(self.bytes)
    }

    fn persist_bytes(&mut self, bytes: &[u8; RECOVERY_FILE_LEN]) -> Result<(), StoreError> {
        self.persist_calls += 1;
        self.bytes = Some(*bytes);
        Ok(())
    }

    fn exists(&self) -> bool {
        self.bytes.is_some()
    }
}

fn split_owner_bundle(
    plain: &[u8],
) -> (
    [u8; VAULT_DEK_LEN],
    [u8; ED25519_SEED_LEN],
    [u8; VAULT_DEK_LEN],
) {
    let mut dek_main = [0u8; VAULT_DEK_LEN];
    let mut seed = [0u8; ED25519_SEED_LEN];
    let mut dek_owner = [0u8; VAULT_DEK_LEN];
    dek_main.copy_from_slice(&plain[0..32]);
    seed.copy_from_slice(&plain[32..64]);
    dek_owner.copy_from_slice(&plain[64..96]);
    (dek_main, seed, dek_owner)
}

#[test]
fn mode_matrix_section_5_4_complete() {
    let std_tier = VaultTierPolicy::Standard;
    let hi_tier = VaultTierPolicy::HighValue;

    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: std_tier,
            device_secret_present: true,
            wipe_state_status: WipeStateStatus::Absent,
            keyring_status: KeyringStatus::ValidOwnerActive,
            recovery_file_present: true,
            vault_db_present: true,
        }),
        RecoveryModeDecision::ResetPinAndContinueAllowed
    );
    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: std_tier,
            device_secret_present: true,
            wipe_state_status: WipeStateStatus::Valid(WipeState::None),
            keyring_status: KeyringStatus::ValidOwnerActive,
            recovery_file_present: true,
            vault_db_present: true,
        }),
        RecoveryModeDecision::ResetPinAndContinueAllowed
    );
    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: std_tier,
            device_secret_present: true,
            wipe_state_status: WipeStateStatus::Valid(WipeState::RecoveryDrainOnly),
            keyring_status: KeyringStatus::ValidOwnerActive,
            recovery_file_present: true,
            vault_db_present: true,
        }),
        RecoveryModeDecision::RecoveryDrainOnly
    );
    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: std_tier,
            device_secret_present: true,
            wipe_state_status: WipeStateStatus::Valid(WipeState::ReEnrollRequired),
            keyring_status: KeyringStatus::Absent,
            recovery_file_present: false,
            vault_db_present: true,
        }),
        RecoveryModeDecision::ReEnrollRequired
    );
    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: std_tier,
            device_secret_present: true,
            wipe_state_status: WipeStateStatus::Corrupt,
            keyring_status: KeyringStatus::ValidOwnerActive,
            recovery_file_present: true,
            vault_db_present: true,
        }),
        RecoveryModeDecision::RecoveryDrainOnly
    );
    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: std_tier,
            device_secret_present: true,
            wipe_state_status: WipeStateStatus::Absent,
            keyring_status: KeyringStatus::Absent,
            recovery_file_present: true,
            vault_db_present: true,
        }),
        RecoveryModeDecision::RecoveryDrainOnly
    );
    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: std_tier,
            device_secret_present: false,
            wipe_state_status: WipeStateStatus::Absent,
            keyring_status: KeyringStatus::Absent,
            recovery_file_present: true,
            vault_db_present: true,
        }),
        RecoveryModeDecision::RecoveryDrainOnly
    );
    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: std_tier,
            device_secret_present: true,
            wipe_state_status: WipeStateStatus::Corrupt,
            keyring_status: KeyringStatus::ValidOwnerActive,
            recovery_file_present: false,
            vault_db_present: true,
        }),
        RecoveryModeDecision::WipedLocked
    );
    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: hi_tier,
            device_secret_present: true,
            wipe_state_status: WipeStateStatus::Absent,
            keyring_status: KeyringStatus::ValidOwnerActive,
            recovery_file_present: true,
            vault_db_present: true,
        }),
        RecoveryModeDecision::HighValueRecoveryForbidden
    );
    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: hi_tier,
            device_secret_present: true,
            wipe_state_status: WipeStateStatus::Absent,
            keyring_status: KeyringStatus::ValidOwnerActive,
            recovery_file_present: false,
            vault_db_present: true,
        }),
        RecoveryModeDecision::Normal
    );
    assert_eq!(
        resolve_recovery_mode(RecoveryModeInput {
            tier: std_tier,
            device_secret_present: true,
            wipe_state_status: WipeStateStatus::Absent,
            keyring_status: KeyringStatus::Absent,
            recovery_file_present: false,
            vault_db_present: false,
        }),
        RecoveryModeDecision::NotProvisioned
    );
}

#[test]
fn register_recovery_bundle_standard_ok_and_high_value_rejected() {
    let bundle = RecoveryBundle::new([0xA1; 32], [0xB2; 32], [0xC3; 32]).expect("bundle");
    let sec = recovery_secret();
    let nonce = test_nonce(9);
    let mut store = SpyRecoveryStore::default();

    let hi_req = RegisterRecoveryRequest {
        tier: VaultTierPolicy::HighValue,
        tenant_id: tenant_id(),
        device_id: device_id(),
        owner_actor_id: owner_id(),
        bundle: &bundle,
        recovery_secret: &sec,
        nonce: &nonce,
    };
    assert_eq!(
        register_recovery_bundle(&hi_req, &mut store).unwrap_err(),
        VaultV2Error::PolicyNotAllowedForTier
    );
    assert_eq!(store.persist_calls, 0);
    assert!(!store.exists());

    let std_req = RegisterRecoveryRequest {
        tier: VaultTierPolicy::Standard,
        ..hi_req
    };
    let codes = register_recovery_bundle(&std_req, &mut store).expect("register ok");
    assert_eq!(store.persist_calls, 1);
    assert_eq!(codes.code56.len(), 56);
    assert!(codes.qr.starts_with("ATAGO-RCV1:"));
    assert_eq!(decode_recovery_code(&codes.grouped).unwrap().as_ref(), &sec);
    assert_eq!(decode_recovery_code(&codes.qr).unwrap().as_ref(), &sec);

    let saved = store.load_bytes().unwrap().unwrap();
    let (hdr, unwrapped) = unwrap_recovery_bundle(&saved, &sec).expect("unwrap ok");
    assert_eq!(hdr.tenant_id, tenant_id());
    assert_eq!(hdr.device_id, device_id());
    assert_eq!(hdr.owner_actor_id, owner_id());
    assert_eq!(unwrapped.dek_main(), &[0xA1; 32]);
    assert_eq!(unwrapped.dek_owner(), &[0xB2; 32]);
    assert_eq!(unwrapped.owner_actor_ed25519_seed(), &[0xC3; 32]);
}

#[test]
fn wipe_after_10_write_ahead_order_and_fault_injection() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let secret = TestSecret(device_secret());
    let mut entropy = DetEntropy(1);
    let mut kr_store = SpyKeyringStore {
        bytes: None,
        events: Rc::clone(&events),
        wipe_calls: 0,
    };
    let mut ps_store = SpyPinStateStore::default();
    let mut wipe_store = SpyWipeStateStore {
        bytes: None,
        events: Rc::clone(&events),
        fail_persist: false,
        load_err: None,
    };
    let mut destroy_port = SpyDestroyPort {
        calls: 0,
        events: Rc::clone(&events),
    };
    let mut rec_store = SpyRecoveryStore::default();

    enroll_owner(
        tenant_id(),
        device_id(),
        owner_id(),
        b"123456",
        &[0x55; 32],
        test_kdf(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    )
    .expect("enroll");

    let bundle = RecoveryBundle::new([0xA1; 32], [0xB2; 32], [0x55; 32]).expect("bundle");
    register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: tenant_id(),
            device_id: device_id(),
            owner_actor_id: owner_id(),
            bundle: &bundle,
            recovery_secret: &recovery_secret(),
            nonce: &test_nonce(1),
        },
        &mut rec_store,
    )
    .expect("register recovery");

    let reg = StoreRecoveryRegistration::new(&rec_store);
    let policy = resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::WipeAfter(WIPE_THRESHOLD_STANDARD_RECOVERY),
        &reg,
    )
    .expect("policy 10");
    let gate = PinGate::new(VaultTierPolicy::Standard, policy, test_kdf());

    events.borrow_mut().clear();
    let mut now_ms = 1_000u64;
    let mut dst = [0u8; OWNER_BUNDLE_PLAINTEXT_LEN];
    for attempt in 1..=9 {
        let clock = TestClock(now_ms);
        let req = RecoveryUnlockRequest {
            tenant_id: tenant_id(),
            device_id: device_id(),
            actor_id: owner_id(),
            pin: b"999999",
            has_v1_blob: false,
        };
        let mut ports = RecoveryUnlockPorts {
            secret_port: &secret,
            clock_port: &clock,
            server_time_port: &NoServerTime,
            keyring_store: &mut kr_store,
            pin_state_store: &mut ps_store,
            destroy_port: &mut destroy_port,
            wipe_state_store: &mut wipe_store,
            recovery: &reg,
        };
        let res = unlock_into_with_recovery(&gate, &req, &mut dst, &mut ports).expect("attempt");
        assert!(
            matches!(res, RecoveryGateOutcome::WrongPin { .. }),
            "attempt {attempt}"
        );
        assert_eq!(kr_store.wipe_calls, 0);
        assert!(wipe_store.bytes.is_none());
        now_ms += 20_000_000;
    }

    // Fault-injection: wipe_state_store persist fails on #10 -> keyring must NOT be wiped.
    wipe_store.fail_persist = true;
    let clock = TestClock(now_ms);
    let req = RecoveryUnlockRequest {
        tenant_id: tenant_id(),
        device_id: device_id(),
        actor_id: owner_id(),
        pin: b"999999",
        has_v1_blob: false,
    };
    let mut ports = RecoveryUnlockPorts {
        secret_port: &secret,
        clock_port: &clock,
        server_time_port: &NoServerTime,
        keyring_store: &mut kr_store,
        pin_state_store: &mut ps_store,
        destroy_port: &mut destroy_port,
        wipe_state_store: &mut wipe_store,
        recovery: &reg,
    };
    assert_eq!(
        unlock_into_with_recovery(&gate, &req, &mut dst, &mut ports).unwrap_err(),
        VaultV2Error::WipeFailed
    );
    assert_eq!(kr_store.wipe_calls, 0);

    // Clear fault: next wrong attempt writes AGWS = RecoveryDrainOnly BEFORE keyring_wipe.
    events.borrow_mut().clear();
    wipe_store.fail_persist = false;
    now_ms += 20_000_000;
    let clock = TestClock(now_ms);
    let mut ports = RecoveryUnlockPorts {
        secret_port: &secret,
        clock_port: &clock,
        server_time_port: &NoServerTime,
        keyring_store: &mut kr_store,
        pin_state_store: &mut ps_store,
        destroy_port: &mut destroy_port,
        wipe_state_store: &mut wipe_store,
        recovery: &reg,
    };
    let res = unlock_into_with_recovery(&gate, &req, &mut dst, &mut ports).expect("wipe10");
    assert_eq!(res, RecoveryGateOutcome::RecoveryWiped);
    assert_eq!(*events.borrow(), vec!["wipe_state_persist", "keyring_wipe"]);
    assert_eq!(destroy_port.calls, 0);
    assert!(rec_store.exists());
    assert!(ps_store.bytes.is_some());
    let ws = decode_wipe_state(
        &wipe_store.bytes.unwrap(),
        &device_secret(),
        tenant_id(),
        device_id(),
    )
    .expect("valid agws");
    assert_eq!(ws.state, WipeState::RecoveryDrainOnly);
}

#[test]
fn high_value_wipe_after_5_distinct_from_recovery_wipe() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let secret = TestSecret(device_secret());
    let mut entropy = DetEntropy(2);
    let mut kr_store = SpyKeyringStore {
        bytes: None,
        events: Rc::clone(&events),
        wipe_calls: 0,
    };
    let mut ps_store = SpyPinStateStore::default();
    let mut wipe_store = SpyWipeStateStore {
        bytes: None,
        events: Rc::clone(&events),
        fail_persist: false,
        load_err: None,
    };
    let mut destroy_port = SpyDestroyPort {
        calls: 0,
        events: Rc::clone(&events),
    };
    enroll_owner(
        tenant_id(),
        device_id(),
        owner_id(),
        b"123456",
        &[0x66; 32],
        test_kdf(),
        VaultTierPolicy::HighValue,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    )
    .expect("enroll");
    let policy = resolve_policy(
        VaultTierPolicy::HighValue,
        RequestedPinPolicy::WipeAfter(WIPE_THRESHOLD_HIGH_VALUE),
        &NoRecoveryRegistered,
    )
    .expect("hv policy");
    let gate = PinGate::new(VaultTierPolicy::HighValue, policy, test_kdf());
    let mut dst = [0u8; OWNER_BUNDLE_PLAINTEXT_LEN];
    let clock = TestClock(10_000);
    for attempt in 1..=5 {
        let req = RecoveryUnlockRequest {
            tenant_id: tenant_id(),
            device_id: device_id(),
            actor_id: owner_id(),
            pin: b"999999",
            has_v1_blob: false,
        };
        let mut ports = RecoveryUnlockPorts {
            secret_port: &secret,
            clock_port: &clock,
            server_time_port: &NoServerTime,
            keyring_store: &mut kr_store,
            pin_state_store: &mut ps_store,
            destroy_port: &mut destroy_port,
            wipe_state_store: &mut wipe_store,
            recovery: &NoRecoveryRegistered,
        };
        let res = unlock_into_with_recovery(&gate, &req, &mut dst, &mut ports).expect("hv attempt");
        if attempt < 5 {
            assert!(matches!(res, RecoveryGateOutcome::WrongPin { .. }));
        } else {
            assert!(matches!(res, RecoveryGateOutcome::HighValueWiped(_)));
        }
    }
    assert_eq!(destroy_port.calls, 1);
    assert!(wipe_store.bytes.is_none());
}

#[test]
fn reset_pin_and_continue_preserves_cashiers_and_blocks_collisions_and_downgrade() {
    let secret = TestSecret(device_secret());
    let mut entropy = DetEntropy(7);
    let mut kr_store = SpyKeyringStore::default();
    let mut ps_store = SpyPinStateStore::default();
    let mut rec_store = SpyRecoveryStore::default();
    let wipe_store = SpyWipeStateStore::default();
    let mut destroy_port = SpyDestroyPort::default();

    enroll_owner(
        tenant_id(),
        device_id(),
        owner_id(),
        b"111222",
        &[0x77; 32],
        test_kdf(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    )
    .expect("enroll owner");

    let gate = PinGate::new(
        VaultTierPolicy::Standard,
        resolve_policy(
            VaultTierPolicy::Standard,
            RequestedPinPolicy::BackoffOnly,
            &NoRecoveryRegistered,
        )
        .unwrap(),
        test_kdf(),
    );
    let mut orig_plain = [0u8; OWNER_BUNDLE_PLAINTEXT_LEN];
    let clock = TestClock(1_000);
    gate.unlock_into(
        owner_id(),
        b"111222",
        &mut orig_plain,
        false,
        &secret,
        &clock,
        &NoServerTime,
        &mut kr_store,
        &mut ps_store,
        &mut destroy_port,
    )
    .expect("unlock orig");
    let (dek_main, owner_seed, dek_owner) = split_owner_bundle(&orig_plain);

    enroll_cashier(
        tenant_id(),
        device_id(),
        cashier_id(),
        b"333444",
        &[0x88; 32],
        &dek_main,
        test_kdf(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
    )
    .expect("enroll cashier");

    let rec_bundle = RecoveryBundle::new(dek_main, dek_owner, owner_seed).expect("rec bundle");
    let codes = register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: tenant_id(),
            device_id: device_id(),
            owner_actor_id: owner_id(),
            bundle: &rec_bundle,
            recovery_secret: &recovery_secret(),
            nonce: &test_nonce(42),
        },
        &mut rec_store,
    )
    .expect("register");

    // Seed pin_state with Owner failures, Cashier failures, device failures, and owner throttle.
    let ps_raw = ps_store.load_bytes().unwrap().unwrap();
    let LoadedPinState::Valid(mut ps) =
        decode_pin_state(&ps_raw, &device_secret(), tenant_id(), device_id())
    else {
        panic!("expected valid pin state");
    };
    ps.device_failed_count = 6;
    ps.device_timer = BackoffTimer::new_active(60_000, 1_000, None);
    install_owner_change_timer(&mut ps, 1_000, None);
    ps.actors.push(ActorPinState {
        actor_id: owner_id(),
        failed_count: 4,
        actor_timer: BackoffTimer::new_active(120_000, 1_000, None),
    });
    ps.actors.push(ActorPinState {
        actor_id: cashier_id(),
        failed_count: 2,
        actor_timer: BackoffTimer::inactive(),
    });
    ps_store
        .persist_bytes(&encode_pin_state(&ps, &device_secret()).unwrap())
        .unwrap();

    // Anti-bypass H3: candidate PIN collides with active cashier -> rejected without bumping cashier count.
    let gen_before = decode_keyring(kr_store.bytes.as_ref().unwrap(), &device_secret())
        .unwrap()
        .generation;
    let collide_req = ResetPinRequest {
        tier: VaultTierPolicy::Standard,
        tenant_id: tenant_id(),
        device_id: device_id(),
        recovery_code: &codes.grouped,
        new_owner_pin: b"333444",
        new_salt: test_salt(5),
        new_nonce: test_nonce(5),
    };
    let res = reset_owner_pin_with_recovery(
        &collide_req,
        &mut ResetPinPorts {
            secret_port: &secret,
            keyring_store: &mut kr_store,
            pin_state_store: &mut ps_store,
            recovery_store: &rec_store,
            wipe_state_store: &wipe_store,
        },
    );
    assert_eq!(
        res.unwrap_err(),
        VaultV2Error::OwnerPinMustDifferFromCashier
    );
    assert_eq!(
        decode_keyring(kr_store.bytes.as_ref().unwrap(), &device_secret())
            .unwrap()
            .generation,
        gen_before
    );
    let LoadedPinState::Valid(ps_after_collide) = decode_pin_state(
        ps_store.bytes.as_ref().unwrap(),
        &device_secret(),
        tenant_id(),
        device_id(),
    ) else {
        panic!("expected valid");
    };
    let c_entry = ps_after_collide
        .actors
        .iter()
        .find(|a| a.actor_id == cashier_id())
        .unwrap();
    assert_eq!(c_entry.failed_count, 2);

    // Anti-downgrade: blocked when RecoveryDrainOnly or ReEnrollRequired or corrupt AGWS.
    for st in [WipeState::RecoveryDrainOnly, WipeState::ReEnrollRequired] {
        let ws = SpyWipeStateStore {
            bytes: Some(encode_wipe_state(
                &WipeStateRecord {
                    tenant_id: tenant_id(),
                    device_id: device_id(),
                    state: st,
                },
                &device_secret(),
            )),
            ..Default::default()
        };
        let ok_req = ResetPinRequest {
            new_owner_pin: b"555666",
            ..collide_req
        };
        assert!(reset_owner_pin_with_recovery(
            &ok_req,
            &mut ResetPinPorts {
                secret_port: &secret,
                keyring_store: &mut kr_store,
                pin_state_store: &mut ps_store,
                recovery_store: &rec_store,
                wipe_state_store: &ws,
            },
        )
        .is_err());
    }
    let bad_ws = SpyWipeStateStore {
        bytes: Some([0xFF; WIPE_STATE_FILE_LEN]),
        ..Default::default()
    };
    let ok_req = ResetPinRequest {
        new_owner_pin: b"555666",
        ..collide_req
    };
    assert_eq!(
        reset_owner_pin_with_recovery(
            &ok_req,
            &mut ResetPinPorts {
                secret_port: &secret,
                keyring_store: &mut kr_store,
                pin_state_store: &mut ps_store,
                recovery_store: &rec_store,
                wipe_state_store: &bad_ws,
            },
        )
        .unwrap_err(),
        VaultV2Error::WipeStateBlocksReset
    );

    // Valid reset with messy lowercase/spaced code.
    let messy = format!("  {}  ", codes.grouped.to_ascii_lowercase());
    let reset_req = ResetPinRequest {
        tier: VaultTierPolicy::Standard,
        tenant_id: tenant_id(),
        device_id: device_id(),
        recovery_code: &messy,
        new_owner_pin: b"555666",
        new_salt: test_salt(9),
        new_nonce: test_nonce(9),
    };
    reset_owner_pin_with_recovery(
        &reset_req,
        &mut ResetPinPorts {
            secret_port: &secret,
            keyring_store: &mut kr_store,
            pin_state_store: &mut ps_store,
            recovery_store: &rec_store,
            wipe_state_store: &wipe_store,
        },
    )
    .expect("reset ok");

    let kr_after = decode_keyring(kr_store.bytes.as_ref().unwrap(), &device_secret()).unwrap();
    assert_eq!(kr_after.generation, gen_before + 1);

    let LoadedPinState::Valid(ps_after) = decode_pin_state(
        ps_store.bytes.as_ref().unwrap(),
        &device_secret(),
        tenant_id(),
        device_id(),
    ) else {
        panic!("expected valid");
    };
    assert_eq!(ps_after.device_failed_count, 0);
    assert_eq!(ps_after.device_timer, BackoffTimer::inactive());
    assert!(ps_after.owner_pin_change_timer.backoff_ms > 0);
    assert!(!ps_after.actors.iter().any(|a| a.actor_id == owner_id()));
    assert_eq!(
        ps_after
            .actors
            .iter()
            .find(|a| a.actor_id == cashier_id())
            .unwrap()
            .failed_count,
        2
    );

    // New Owner PIN unlocks identical bundle.
    let mut new_plain = [0u8; OWNER_BUNDLE_PLAINTEXT_LEN];
    gate.unlock_into(
        owner_id(),
        b"555666",
        &mut new_plain,
        false,
        &secret,
        &clock,
        &NoServerTime,
        &mut kr_store,
        &mut ps_store,
        &mut destroy_port,
    )
    .expect("unlock new owner pin");
    assert_eq!(new_plain, orig_plain);

    // Old Cashier PIN still unlocks Cashier slot.
    let mut cashier_plain = [0u8; 64];
    gate.unlock_into(
        cashier_id(),
        b"333444",
        &mut cashier_plain,
        false,
        &secret,
        &clock,
        &NoServerTime,
        &mut kr_store,
        &mut ps_store,
        &mut destroy_port,
    )
    .expect("unlock cashier");
    assert_eq!(&cashier_plain[0..32], &dek_main);
}

#[test]
fn recovery_drain_only_without_device_secret_and_re_enroll_one_way_gate() {
    let secret = TestSecret(device_secret());
    let bundle = RecoveryBundle::new([0xA1; 32], [0xB2; 32], [0xC3; 32]).expect("bundle");
    let mut rec_store = SpyRecoveryStore::default();
    let mut wipe_store = SpyWipeStateStore::default();

    let codes = register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: tenant_id(),
            device_id: device_id(),
            owner_actor_id: owner_id(),
            bundle: &bundle,
            recovery_secret: &recovery_secret(),
            nonce: &test_nonce(77),
        },
        &mut rec_store,
    )
    .expect("register");

    // Works WITHOUT device_bound_secret (OS keystore reset).
    let (hdr, keys) = open_recovery_drain_only(
        &OpenDrainRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: tenant_id(),
            device_id: device_id(),
            recovery_code: &codes.code56,
            device_secret: None,
        },
        &rec_store,
        &wipe_store,
    )
    .expect("drain ok");
    assert_eq!(hdr.tenant_id, tenant_id());
    assert_eq!(keys.dek_main(), &[0xA1; 32]);
    assert_eq!(keys.dek_owner(), &[0xB2; 32]);
    assert_eq!(format!("{keys:?}"), "DrainKeys(<redacted>)");

    // Rejected on HighValue.
    assert_eq!(
        open_recovery_drain_only(
            &OpenDrainRequest {
                tier: VaultTierPolicy::HighValue,
                tenant_id: tenant_id(),
                device_id: device_id(),
                recovery_code: &codes.code56,
                device_secret: None,
            },
            &rec_store,
            &wipe_store,
        )
        .unwrap_err(),
        VaultV2Error::PolicyNotAllowedForTier
    );

    // One-way gate: mark ReEnrollRequired -> subsequent open_recovery_drain_only rejected.
    mark_re_enroll_required(
        VaultTierPolicy::Standard,
        tenant_id(),
        device_id(),
        &secret,
        &mut wipe_store,
    )
    .expect("mark re-enroll");
    let ds = device_secret();
    assert_eq!(
        open_recovery_drain_only(
            &OpenDrainRequest {
                tier: VaultTierPolicy::Standard,
                tenant_id: tenant_id(),
                device_id: device_id(),
                recovery_code: &codes.code56,
                device_secret: Some(&ds),
            },
            &rec_store,
            &wipe_store,
        )
        .unwrap_err(),
        VaultV2Error::ReEnrollRequired
    );
}

#[test]
fn backoff_only_with_registered_recovery_does_not_wipe_on_tenth_failure() {
    let secret = TestSecret(device_secret());
    let mut entropy = DetEntropy(13);
    let mut kr_store = SpyKeyringStore::default();
    let mut ps_store = SpyPinStateStore::default();
    let mut rec_store = SpyRecoveryStore::default();
    let mut wipe_store = SpyWipeStateStore::default();
    let mut destroy_port = SpyDestroyPort::default();

    enroll_owner(
        tenant_id(),
        device_id(),
        owner_id(),
        b"123456",
        &[0x44; 32],
        test_kdf(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    )
    .expect("enroll");

    let bundle = RecoveryBundle::new([0xA1; 32], [0xB2; 32], [0x44; 32]).expect("bundle");
    register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: tenant_id(),
            device_id: device_id(),
            owner_actor_id: owner_id(),
            bundle: &bundle,
            recovery_secret: &recovery_secret(),
            nonce: &test_nonce(12),
        },
        &mut rec_store,
    )
    .expect("register");

    let reg = StoreRecoveryRegistration::new(&rec_store);
    let policy = resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
        &reg,
    )
    .expect("backoff policy");
    let gate = PinGate::new(VaultTierPolicy::Standard, policy, test_kdf());

    let mut now_ms = 1_000u64;
    let mut dst = [0u8; OWNER_BUNDLE_PLAINTEXT_LEN];
    for attempt in 1..=10 {
        let clock = TestClock(now_ms);
        let req = RecoveryUnlockRequest {
            tenant_id: tenant_id(),
            device_id: device_id(),
            actor_id: owner_id(),
            pin: b"999999",
            has_v1_blob: false,
        };
        let mut ports = RecoveryUnlockPorts {
            secret_port: &secret,
            clock_port: &clock,
            server_time_port: &NoServerTime,
            keyring_store: &mut kr_store,
            pin_state_store: &mut ps_store,
            destroy_port: &mut destroy_port,
            wipe_state_store: &mut wipe_store,
            recovery: &reg,
        };
        let res = unlock_into_with_recovery(&gate, &req, &mut dst, &mut ports).expect("attempt");
        assert!(
            matches!(res, RecoveryGateOutcome::WrongPin { .. }),
            "attempt {attempt}"
        );
        assert_eq!(kr_store.wipe_calls, 0);
        assert!(wipe_store.bytes.is_none());
        now_ms += 20_000_000;
    }
}

#[test]
fn pre_unlock_wipe_state_closes_crash_window_and_blocks_re_enroll() {
    let secret = TestSecret(device_secret());
    let mut entropy = DetEntropy(19);
    let mut kr_store = SpyKeyringStore::default();
    let mut ps_store = SpyPinStateStore::default();
    let mut rec_store = SpyRecoveryStore::default();
    let mut destroy_port = SpyDestroyPort::default();

    enroll_owner(
        tenant_id(),
        device_id(),
        owner_id(),
        b"123456",
        &[0x55; 32],
        test_kdf(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    )
    .expect("enroll");
    let bundle = RecoveryBundle::new([0xA1; 32], [0xB2; 32], [0x55; 32]).expect("bundle");
    register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: tenant_id(),
            device_id: device_id(),
            owner_actor_id: owner_id(),
            bundle: &bundle,
            recovery_secret: &recovery_secret(),
            nonce: &test_nonce(21),
        },
        &mut rec_store,
    )
    .expect("register");

    let reg = StoreRecoveryRegistration::new(&rec_store);
    let policy = resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::WipeAfter(WIPE_THRESHOLD_STANDARD_RECOVERY),
        &reg,
    )
    .expect("policy 10");
    let gate = PinGate::new(VaultTierPolicy::Standard, policy, test_kdf());

    // ReEnrollRequired blocks unlock immediately without wiping or unlocking.
    let mut re_enroll_ws = SpyWipeStateStore {
        bytes: Some(encode_wipe_state(
            &WipeStateRecord {
                tenant_id: tenant_id(),
                device_id: device_id(),
                state: WipeState::ReEnrollRequired,
            },
            &device_secret(),
        )),
        ..Default::default()
    };
    let mut dst = [0u8; OWNER_BUNDLE_PLAINTEXT_LEN];
    let clock = TestClock(10_000);
    let req = RecoveryUnlockRequest {
        tenant_id: tenant_id(),
        device_id: device_id(),
        actor_id: owner_id(),
        pin: b"123456",
        has_v1_blob: false,
    };
    let mut ports = RecoveryUnlockPorts {
        secret_port: &secret,
        clock_port: &clock,
        server_time_port: &NoServerTime,
        keyring_store: &mut kr_store,
        pin_state_store: &mut ps_store,
        destroy_port: &mut destroy_port,
        wipe_state_store: &mut re_enroll_ws,
        recovery: &reg,
    };
    assert_eq!(
        unlock_into_with_recovery(&gate, &req, &mut dst, &mut ports).unwrap_err(),
        VaultV2Error::ReEnrollRequired
    );
    assert_eq!(kr_store.wipe_calls, 0);

    // Crash window: RecoveryDrainOnly with keyring still present -> correct PIN still finishes wipe.
    let mut drain_ws = SpyWipeStateStore {
        bytes: Some(encode_wipe_state(
            &WipeStateRecord {
                tenant_id: tenant_id(),
                device_id: device_id(),
                state: WipeState::RecoveryDrainOnly,
            },
            &device_secret(),
        )),
        ..Default::default()
    };
    let mut ports = RecoveryUnlockPorts {
        secret_port: &secret,
        clock_port: &clock,
        server_time_port: &NoServerTime,
        keyring_store: &mut kr_store,
        pin_state_store: &mut ps_store,
        destroy_port: &mut destroy_port,
        wipe_state_store: &mut drain_ws,
        recovery: &reg,
    };
    assert_eq!(
        unlock_into_with_recovery(&gate, &req, &mut dst, &mut ports).expect("finish wipe"),
        RecoveryGateOutcome::RecoveryWiped
    );
    assert_eq!(kr_store.wipe_calls, 1);
    assert!(kr_store.bytes.is_none());
}

#[test]
fn store_recovery_registration_fails_closed_on_bad_magic_and_corrupt() {
    let bad_magic = SpyRecoveryStore {
        bytes: Some([0xFF; RECOVERY_FILE_LEN]),
        persist_calls: 0,
        load_err: None,
    };
    assert!(!StoreRecoveryRegistration::new(&bad_magic).is_registered());

    let corrupt = SpyRecoveryStore {
        bytes: None,
        persist_calls: 0,
        load_err: Some(StoreError::Corrupt),
    };
    assert!(!StoreRecoveryRegistration::new(&corrupt).is_registered());
}

#[test]
fn reset_pin_negative_cases_identity_short_pin_and_high_value() {
    let secret = TestSecret(device_secret());
    let mut entropy = DetEntropy(29);
    let mut kr_store = SpyKeyringStore::default();
    let mut ps_store = SpyPinStateStore::default();
    let mut rec_store = SpyRecoveryStore::default();
    let wipe_store = SpyWipeStateStore::default();

    enroll_owner(
        tenant_id(),
        device_id(),
        owner_id(),
        b"111222",
        &[0x77; 32],
        test_kdf(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    )
    .expect("enroll owner");

    // Register recovery with mismatched owner_actor_id.
    let bundle = RecoveryBundle::new([0xA1; 32], [0xB2; 32], [0x77; 32]).expect("bundle");
    let codes = register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: tenant_id(),
            device_id: device_id(),
            owner_actor_id: ActorId([0x99; 16]),
            bundle: &bundle,
            recovery_secret: &recovery_secret(),
            nonce: &test_nonce(31),
        },
        &mut rec_store,
    )
    .expect("register");

    let run = |tier, tid, did, new_pin: &[u8]| {
        let mut kr = SpyKeyringStore {
            bytes: kr_store.bytes.clone(),
            ..Default::default()
        };
        let mut ps = SpyPinStateStore {
            bytes: ps_store.bytes.clone(),
            ..Default::default()
        };
        reset_owner_pin_with_recovery(
            &ResetPinRequest {
                tier,
                tenant_id: tid,
                device_id: did,
                recovery_code: &codes.code56,
                new_owner_pin: new_pin,
                new_salt: test_salt(3),
                new_nonce: test_nonce(3),
            },
            &mut ResetPinPorts {
                secret_port: &secret,
                keyring_store: &mut kr,
                pin_state_store: &mut ps,
                recovery_store: &rec_store,
                wipe_state_store: &wipe_store,
            },
        )
    };

    assert_eq!(
        run(
            VaultTierPolicy::HighValue,
            tenant_id(),
            device_id(),
            b"555666"
        )
        .unwrap_err(),
        VaultV2Error::PolicyNotAllowedForTier
    );
    assert_eq!(
        run(VaultTierPolicy::Standard, tenant_id(), device_id(), b"123").unwrap_err(),
        VaultV2Error::PinTooShort
    );
    assert_eq!(
        run(
            VaultTierPolicy::Standard,
            tenant_id(),
            device_id(),
            b"555666"
        )
        .unwrap_err(),
        VaultV2Error::RecoveryIdentityMismatch
    );
    assert_eq!(
        run(
            VaultTierPolicy::Standard,
            TenantId([0xEE; 16]),
            device_id(),
            b"555666"
        )
        .unwrap_err(),
        VaultV2Error::InvalidKeyring
    );
    assert_eq!(
        run(
            VaultTierPolicy::Standard,
            tenant_id(),
            DeviceId([0xDD; 16]),
            b"555666"
        )
        .unwrap_err(),
        VaultV2Error::InvalidKeyring
    );
}

#[test]
fn open_recovery_drain_only_allows_corrupt_wipe_state_store() {
    let bundle = RecoveryBundle::new([0xA1; 32], [0xB2; 32], [0xC3; 32]).expect("bundle");
    let mut rec_store = SpyRecoveryStore::default();
    let codes = register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: tenant_id(),
            device_id: device_id(),
            owner_actor_id: owner_id(),
            bundle: &bundle,
            recovery_secret: &recovery_secret(),
            nonce: &test_nonce(88),
        },
        &mut rec_store,
    )
    .expect("register");

    let corrupt_ws = SpyWipeStateStore {
        load_err: Some(StoreError::Corrupt),
        ..Default::default()
    };
    let ds = device_secret();
    let (_hdr, keys) = open_recovery_drain_only(
        &OpenDrainRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: tenant_id(),
            device_id: device_id(),
            recovery_code: &codes.code56,
            device_secret: Some(&ds),
        },
        &rec_store,
        &corrupt_ws,
    )
    .expect("drain allowed on corrupt agws");
    assert_eq!(keys.dek_main(), &[0xA1; 32]);
    assert_eq!(keys.dek_owner(), &[0xB2; 32]);
}
