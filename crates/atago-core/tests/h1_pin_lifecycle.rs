//! H1-alpha tests: distinct PIN enforcement, change_owner_pin 5-step sequence,
//! throttle persistence across unlock, constant-work cashier probing, opaque collision error,
//! MIN_VAULT_PIN_LEN enforcement, and cashier revocation + pin_state pruning.

mod h1_fakes;

use atago_core::argon2id::KdfParams;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::clock::FakeMonotonicClock;
use atago_core::vault_v2::consts::MIN_OWNER_PIN_CHANGE_INTERVAL_MS;
use atago_core::vault_v2::error::VaultV2Error;
use atago_core::vault_v2::keyring_codec::decode_keyring;
use atago_core::vault_v2::keyring_ops::{
    change_owner_pin, enroll_cashier, enroll_owner, revoke_cashier_slot,
};
use atago_core::vault_v2::pin_gate::PinGate;
use atago_core::vault_v2::pin_policy::{resolve_policy, RequestedPinPolicy};
use atago_core::vault_v2::pin_state_codec::decode_pin_state;
use atago_core::vault_v2::ports::{KeyringV2StorePort, NoRecoveryRegistered};
use atago_core::vault_v2::types::{DestroyOutcome, LoadedPinState, PinGateOutcome, SlotStatus};
use h1_fakes::{
    actor_seed_bytes, dek_main_bytes, device_secret_bytes, DeterministicEntropy, FakeServerTime,
    FixedSecret, SpyDestroyPort, SpyKeyringStore, SpyLog, SpyPinStateStore, CASHIER_A_ID,
    CASHIER_A_PIN, CASHIER_B_ID, CASHIER_B_PIN, DEVICE, OWNER_ID, OWNER_PIN, OWNER_PIN_NEW, TENANT,
    WRONG_PIN,
};

fn setup_owner_and_two_cashiers() -> (
    SpyLog,
    SpyKeyringStore,
    SpyPinStateStore,
    FakeMonotonicClock,
    FakeServerTime,
) {
    let log = SpyLog::new();
    let mut kr_store = SpyKeyringStore::empty(log.clone_handle());
    let mut ps_store = SpyPinStateStore::empty(log.clone_handle());
    let mut entropy = DeterministicEntropy::new(1);
    let secret = FixedSecret::new(device_secret_bytes());
    let clock = FakeMonotonicClock::new(1_000_000);
    let server_time = FakeServerTime::new(Some(1_700_000_000_000_000));

    enroll_owner(
        TENANT,
        DEVICE,
        OWNER_ID,
        OWNER_PIN,
        &actor_seed_bytes(0xA0),
        KdfParams::hardware_tier(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    )
    .unwrap();
    enroll_cashier(
        TENANT,
        DEVICE,
        CASHIER_A_ID,
        CASHIER_A_PIN,
        &actor_seed_bytes(0xB0),
        &dek_main_bytes(),
        KdfParams::hardware_tier(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
    )
    .unwrap();
    enroll_cashier(
        TENANT,
        DEVICE,
        CASHIER_B_ID,
        CASHIER_B_PIN,
        &actor_seed_bytes(0xC0),
        &dek_main_bytes(),
        KdfParams::hardware_tier(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
    )
    .unwrap();
    log.take();
    (log, kr_store, ps_store, clock, server_time)
}

#[test]
fn h1_pin_must_differ_enroll_and_min_len_enforced() {
    let log = SpyLog::new();
    let mut kr_store = SpyKeyringStore::empty(log.clone_handle());
    let mut ps_store = SpyPinStateStore::empty(log.clone_handle());
    let mut entropy = DeterministicEntropy::new(1);
    let secret = FixedSecret::new(device_secret_bytes());

    // enroll_owner enforces MIN_VAULT_PIN_LEN (6).
    let short_res = enroll_owner(
        TENANT,
        DEVICE,
        OWNER_ID,
        b"12345",
        &actor_seed_bytes(0xA0),
        KdfParams::hardware_tier(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    );
    assert_eq!(short_res, Err(VaultV2Error::PinTooShort));

    // Proper owner enroll.
    enroll_owner(
        TENANT,
        DEVICE,
        OWNER_ID,
        OWNER_PIN,
        &actor_seed_bytes(0xA0),
        KdfParams::hardware_tier(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    )
    .unwrap();

    // enroll_cashier enforces MIN_VAULT_PIN_LEN.
    let short_c = enroll_cashier(
        TENANT,
        DEVICE,
        CASHIER_A_ID,
        b"1234",
        &actor_seed_bytes(0xB0),
        &dek_main_bytes(),
        KdfParams::hardware_tier(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
    );
    assert_eq!(short_c, Err(VaultV2Error::PinTooShort));

    // enroll_cashier rejects PIN equal to Owner PIN.
    let same = enroll_cashier(
        TENANT,
        DEVICE,
        CASHIER_A_ID,
        OWNER_PIN,
        &actor_seed_bytes(0xB0),
        &dek_main_bytes(),
        KdfParams::hardware_tier(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
    );
    assert_eq!(same, Err(VaultV2Error::CashierPinMustDifferFromOwner));
}

#[test]
fn h1_owner_change_requires_old_pin_throttle_constant_work_and_opaque_error() {
    let (log, mut kr_store, mut ps_store, clock, server_time) = setup_owner_and_two_cashiers();
    let secret = FixedSecret::new(device_secret_bytes());
    let mut entropy = DeterministicEntropy::new(99);
    let mut destroy = SpyDestroyPort::new(Ok(DestroyOutcome::Destroyed), log.clone_handle());
    let policy = resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
        &NoRecoveryRegistered,
    )
    .unwrap();
    let gate = PinGate::new(
        VaultTierPolicy::Standard,
        policy,
        KdfParams::hardware_tier(),
    );

    // Min pin length enforced before anything else.
    let short_chg = change_owner_pin(
        OWNER_ID,
        OWNER_PIN,
        b"123",
        &gate,
        &secret,
        &mut entropy,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert_eq!(short_chg, Err(VaultV2Error::PinTooShort));

    // Wrong old PIN fails and counts normally.
    let wrong_old = change_owner_pin(
        OWNER_ID,
        WRONG_PIN,
        OWNER_PIN_NEW,
        &gate,
        &secret,
        &mut entropy,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert_eq!(wrong_old, Err(VaultV2Error::WrongPin { backoff_ms: 0 }));

    // Collision with Cashier A returns opaque error (no actor_id in Display/Debug) and
    // sets the 5-minute owner_pin_change_timer.
    let collide = change_owner_pin(
        OWNER_ID,
        OWNER_PIN,
        CASHIER_A_PIN,
        &gate,
        &secret,
        &mut entropy,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert_eq!(collide, Err(VaultV2Error::OwnerPinMustDifferFromCashier));
    let msg = format!("{}", collide.unwrap_err());
    assert!(
        !msg.contains("02"),
        "error message must not reveal actor_id"
    );

    // Successful unlock does NOT reset owner_pin_change_timer!
    let mut out_o = [0u8; 96];
    assert_eq!(
        gate.unlock_into(
            OWNER_ID,
            OWNER_PIN,
            &mut out_o,
            false,
            &secret,
            &clock,
            &server_time,
            &mut kr_store,
            &mut ps_store,
            &mut destroy,
        ),
        Ok(PinGateOutcome::Unlocked { len: 96 })
    );

    // Calling change_owner_pin before 5 minutes elapses is throttled (fail-fast).
    clock.advance(MIN_OWNER_PIN_CHANGE_INTERVAL_MS - 1);
    let throttled = change_owner_pin(
        OWNER_ID,
        OWNER_PIN,
        OWNER_PIN_NEW,
        &gate,
        &secret,
        &mut entropy,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert_eq!(
        throttled,
        Err(VaultV2Error::OwnerPinChangeThrottled { remaining_ms: 1 })
    );

    // After full 5 minutes, change succeeds!
    clock.advance(1);
    change_owner_pin(
        OWNER_ID,
        OWNER_PIN,
        OWNER_PIN_NEW,
        &gate,
        &secret,
        &mut entropy,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    )
    .unwrap();

    // Old PIN now fails; new PIN unlocks.
    assert!(matches!(
        gate.unlock_into(
            OWNER_ID,
            OWNER_PIN,
            &mut out_o,
            false,
            &secret,
            &clock,
            &server_time,
            &mut kr_store,
            &mut ps_store,
            &mut destroy,
        ),
        Ok(PinGateOutcome::WrongPin { .. })
    ));
    assert_eq!(
        gate.unlock_into(
            OWNER_ID,
            OWNER_PIN_NEW,
            &mut out_o,
            false,
            &secret,
            &clock,
            &server_time,
            &mut kr_store,
            &mut ps_store,
            &mut destroy,
        ),
        Ok(PinGateOutcome::Unlocked { len: 96 })
    );
}

#[test]
fn h1_owner_change_constant_work_probes_all_active_cashiers() {
    let (log, kr_store, mut ps_store, clock, server_time) = setup_owner_and_two_cashiers();
    let secret = FixedSecret::new(device_secret_bytes());
    let mut entropy = DeterministicEntropy::new(50);
    let mut destroy = SpyDestroyPort::new(Ok(DestroyOutcome::Destroyed), log.clone_handle());
    let policy = resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
        &NoRecoveryRegistered,
    )
    .unwrap();
    let gate = PinGate::new(
        VaultTierPolicy::Standard,
        policy,
        KdfParams::hardware_tier(),
    );

    // Constant-work helper counts exact probes even when the first slot matches.
    let kr_bytes = kr_store.load_bytes().unwrap().unwrap();
    let keyring = decode_keyring(&kr_bytes, &device_secret_bytes()).unwrap();
    let (matched_hit, probes_hit) =
        atago_core::vault_v2::keyring_ops::probe_cashiers_constant_work(
            &keyring,
            CASHIER_A_PIN,
            &device_secret_bytes(),
        )
        .unwrap();
    assert!(matched_hit);
    assert_eq!(probes_hit, 2);

    let (matched_miss, probes_miss) =
        atago_core::vault_v2::keyring_ops::probe_cashiers_constant_work(
            &keyring,
            OWNER_PIN_NEW,
            &device_secret_bytes(),
        )
        .unwrap();
    assert!(!matched_miss);
    assert_eq!(probes_miss, 2);

    // Unused variable silence.
    let _ = (
        &mut ps_store,
        &clock,
        &server_time,
        &mut entropy,
        &mut destroy,
        &secret,
        &gate,
    );
}

#[test]
fn h1_revoke_local_prunes_pin_entry_and_blocks_reuse() {
    let (log, mut kr_store, mut ps_store, clock, server_time) = setup_owner_and_two_cashiers();
    let secret = FixedSecret::new(device_secret_bytes());
    let mut entropy = DeterministicEntropy::new(77);
    let mut destroy = SpyDestroyPort::new(Ok(DestroyOutcome::Destroyed), log.clone_handle());
    let policy = resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
        &NoRecoveryRegistered,
    )
    .unwrap();
    let gate = PinGate::new(
        VaultTierPolicy::Standard,
        policy,
        KdfParams::hardware_tier(),
    );

    // Create a failed PIN entry for Cashier A first.
    let mut out_c = [0u8; 64];
    let _ = gate.unlock_into(
        CASHIER_A_ID,
        WRONG_PIN,
        &mut out_c,
        false,
        &secret,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );

    // Revoke Cashier A.
    revoke_cashier_slot(
        TENANT,
        DEVICE,
        CASHIER_A_ID,
        &secret,
        &mut kr_store,
        &mut ps_store,
    )
    .unwrap();

    // Keyring slot is Revoked with zeroed salt/nonce/wrapped_bundle.
    let kr_bytes = kr_store.load_bytes().unwrap().unwrap();
    let kr = decode_keyring(&kr_bytes, &device_secret_bytes()).unwrap();
    let slot_a = kr
        .slots
        .iter()
        .find(|s| s.actor_id == CASHIER_A_ID)
        .unwrap();
    assert_eq!(slot_a.status, SlotStatus::Revoked);
    assert_eq!(slot_a.salt, [0u8; 16]);
    assert_eq!(slot_a.nonce, [0u8; 24]);
    assert!(slot_a.wrapped_bundle.is_empty());

    // pin_state entry for Cashier A is pruned.
    let ps_raw = ps_store.raw().unwrap();
    let LoadedPinState::Valid(ps) =
        decode_pin_state(&ps_raw, &device_secret_bytes(), TENANT, DEVICE)
    else {
        panic!("expected valid state");
    };
    assert!(ps.actors.iter().all(|a| a.actor_id != CASHIER_A_ID));

    // Re-enrolling same actor_id MUST fail (never reuse).
    let reuse = enroll_cashier(
        TENANT,
        DEVICE,
        CASHIER_A_ID,
        b"556677",
        &actor_seed_bytes(0xD0),
        &dek_main_bytes(),
        KdfParams::hardware_tier(),
        VaultTierPolicy::Standard,
        &secret,
        &mut entropy,
        &mut kr_store,
    );
    assert_eq!(reuse, Err(VaultV2Error::DuplicateActorId));

    // Unlocking revoked actor fails without counting.
    let r = gate.unlock_into(
        CASHIER_A_ID,
        CASHIER_A_PIN,
        &mut out_c,
        false,
        &secret,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert_eq!(r, Err(VaultV2Error::SlotNotFoundOrRevoked));
}
