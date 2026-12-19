//! H1-alpha tests: pin_state.bin v2 codec hardening, V1 magic guard, missing/corrupt
//! fail-closed handling, interrupted enrollment, and mixed generation refusal.

mod h1_fakes;

use atago_core::argon2id::KdfParams;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::clock::FakeMonotonicClock;
use atago_core::vault_v2::consts::{
    MAX_BACKOFF_MS, MAX_DEVICE_CONSECUTIVE_PIN_FAILURES, PIN_STATE_HEADER_LEN, PIN_STATE_MAGIC,
    PIN_STATE_V1_MAGIC, PIN_STATE_VERSION,
};
use atago_core::vault_v2::error::VaultV2Error;
use atago_core::vault_v2::generation::{detect_generation, KeyringGeneration, PinStateMagic};
use atago_core::vault_v2::keyring_ops::enroll_owner;
use atago_core::vault_v2::pin_gate::PinGate;
use atago_core::vault_v2::pin_policy::{resolve_policy, RequestedPinPolicy};
use atago_core::vault_v2::pin_state_codec::{decode_pin_state, encode_pin_state};
use atago_core::vault_v2::ports::{KeyringV2StorePort, NoRecoveryRegistered, PinStateStoreV2Port};
use atago_core::vault_v2::types::DestroyOutcome;
use atago_core::vault_v2::types::{
    ActorPinState, BackoffTimer, LoadedPinState, PinGateOutcome, PinStateV2,
};
use h1_fakes::{
    actor_seed_bytes, device_secret_bytes, DeterministicEntropy, FakeServerTime, FixedSecret,
    SpyDestroyPort, SpyKeyringStore, SpyLog, SpyPinStateStore, DEVICE, OWNER_ID, OWNER_PIN, TENANT,
};

fn enroll_fixture(
    tier: VaultTierPolicy,
) -> (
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
    let clock = FakeMonotonicClock::new(10_000);
    let server_time = FakeServerTime::new(Some(1_700_000_000_000_000));
    enroll_owner(
        TENANT,
        DEVICE,
        OWNER_ID,
        OWNER_PIN,
        &actor_seed_bytes(0xA0),
        KdfParams::hardware_tier(),
        tier,
        &secret,
        &mut entropy,
        &mut kr_store,
        &mut ps_store,
    )
    .unwrap();
    log.take();
    ps_store.reset_persist_counter();
    (log, kr_store, ps_store, clock, server_time)
}

#[test]
fn h1_pin_state_codec_round_trip_and_bit_flips() {
    let secret = device_secret_bytes();
    let mut state = PinStateV2::new_empty(TENANT, DEVICE);
    state.device_failed_count = 3;
    state.device_timer = BackoffTimer::new_active(30_000, 1_000, Some(1_700_000_000_000_000));
    state.owner_pin_change_timer = BackoffTimer::new_active(300_000, 2_000, None);
    state.actors.push(ActorPinState {
        actor_id: OWNER_ID,
        failed_count: 3,
        actor_timer: BackoffTimer::new_active(30_000, 1_000, Some(1_700_000_000_000_000)),
    });

    let encoded = encode_pin_state(&state, &secret).unwrap();
    let decoded = decode_pin_state(&encoded, &secret, TENANT, DEVICE);
    assert_eq!(decoded, LoadedPinState::Valid(state));

    // Flip every single bit position (1 bit per byte) -> must fail closed as Corrupt.
    for i in 0..encoded.len() {
        let mut flipped = encoded.clone();
        flipped[i] ^= 0x01;
        assert_eq!(
            decode_pin_state(&flipped, &secret, TENANT, DEVICE),
            LoadedPinState::Corrupt,
            "byte {i} flip should be rejected"
        );
    }

    // Tenant/device mismatch -> treated same as Corrupt.
    let mut bad_tenant = TENANT;
    bad_tenant.0[0] ^= 1;
    assert_eq!(
        decode_pin_state(&encoded, &secret, bad_tenant, DEVICE),
        LoadedPinState::Corrupt
    );
    let mut bad_device = DEVICE;
    bad_device.0[0] ^= 1;
    assert_eq!(
        decode_pin_state(&encoded, &secret, TENANT, bad_device),
        LoadedPinState::Corrupt
    );

    // Truncation and trailing bytes.
    assert_eq!(
        decode_pin_state(&encoded[..encoded.len() - 1], &secret, TENANT, DEVICE),
        LoadedPinState::Corrupt
    );
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        decode_pin_state(&trailing, &secret, TENANT, DEVICE),
        LoadedPinState::Corrupt
    );
}

#[test]
fn h1_pin_state_missing_nonhv_locks_4h() {
    let (log, mut kr_store, mut ps_store, clock, server_time) =
        enroll_fixture(VaultTierPolicy::Standard);
    ps_store.set_raw(None);

    let secret = FixedSecret::new(device_secret_bytes());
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

    let mut out = [0u8; 96];
    let res = gate.unlock_into(
        OWNER_ID,
        OWNER_PIN,
        &mut out,
        false,
        &secret,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert_eq!(
        res,
        Ok(PinGateOutcome::Locked {
            remaining_ms: MAX_BACKOFF_MS
        })
    );
    assert_eq!(destroy.calls(), 0);

    // Persisted pin_state must have device_failed_count == 18 and 4-hour device lock with server ts.
    let saved = ps_store.raw().expect("fail-closed state must be persisted");
    match decode_pin_state(&saved, &device_secret_bytes(), TENANT, DEVICE) {
        LoadedPinState::Valid(st) => {
            assert_eq!(st.device_failed_count, 18);
            assert_eq!(st.device_timer.backoff_ms, MAX_BACKOFF_MS);
            assert_eq!(st.device_timer.lock_started_mono_ms, 10_000);
            assert_eq!(st.device_timer.server_flag, 1);
            assert_eq!(
                st.device_timer.lock_started_server_us,
                1_700_000_000_000_000
            );
        }
        other => panic!("expected valid persisted state, got {other:?}"),
    }
    const { assert!(MAX_DEVICE_CONSECUTIVE_PIN_FAILURES <= 18) };
}

#[test]
fn h1_pin_state_missing_hv_wipes_if_keyring_present() {
    let (log, mut kr_store, mut ps_store, clock, server_time) =
        enroll_fixture(VaultTierPolicy::HighValue);
    ps_store.set_raw(None);

    let secret = FixedSecret::new(device_secret_bytes());
    let mut destroy = SpyDestroyPort::new(Ok(DestroyOutcome::Destroyed), log.clone_handle());
    let policy = resolve_policy(
        VaultTierPolicy::HighValue,
        RequestedPinPolicy::WipeAfter(5),
        &NoRecoveryRegistered,
    )
    .unwrap();
    let gate = PinGate::new(
        VaultTierPolicy::HighValue,
        policy,
        KdfParams::hardware_tier(),
    );

    let mut out = [0u8; 96];
    let res = gate.unlock_into(
        OWNER_ID,
        OWNER_PIN,
        &mut out,
        false,
        &secret,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert!(matches!(res, Ok(PinGateOutcome::Wiped(_))));
    assert!(kr_store.was_wiped());
    assert_eq!(destroy.calls(), 1);
}

#[test]
fn h1_interrupted_enrollment_not_enrolled() {
    let log = SpyLog::new();
    let mut kr_store = SpyKeyringStore::empty(log.clone_handle());
    let mut ps_store = SpyPinStateStore::empty(log.clone_handle());
    let secret_bytes = device_secret_bytes();
    let secret = FixedSecret::new(secret_bytes);
    let clock = FakeMonotonicClock::new(10_000);
    let server_time = FakeServerTime::new(None);
    let mut destroy = SpyDestroyPort::new(Ok(DestroyOutcome::Destroyed), log.clone_handle());

    // Case A: no keyring, no pin_state -> NotEnrolled.
    let policy_hv = resolve_policy(
        VaultTierPolicy::HighValue,
        RequestedPinPolicy::WipeAfter(5),
        &NoRecoveryRegistered,
    )
    .unwrap();
    let gate_hv = PinGate::new(
        VaultTierPolicy::HighValue,
        policy_hv,
        KdfParams::hardware_tier(),
    );
    let mut out = [0u8; 96];
    assert_eq!(
        gate_hv.unlock_into(
            OWNER_ID,
            OWNER_PIN,
            &mut out,
            false,
            &secret,
            &clock,
            &server_time,
            &mut kr_store,
            &mut ps_store,
            &mut destroy,
        ),
        Ok(PinGateOutcome::NotEnrolled)
    );
    assert_eq!(destroy.calls(), 0);

    // Case B: no keyring, pin_state exists with device_failed_count < 5 -> NotEnrolled (no wipe, no 4h lock).
    let mut partial = PinStateV2::new_empty(TENANT, DEVICE);
    partial.device_failed_count = 4;
    ps_store.set_raw(Some(encode_pin_state(&partial, &secret_bytes).unwrap()));
    assert_eq!(
        gate_hv.unlock_into(
            OWNER_ID,
            OWNER_PIN,
            &mut out,
            false,
            &secret,
            &clock,
            &server_time,
            &mut kr_store,
            &mut ps_store,
            &mut destroy,
        ),
        Ok(PinGateOutcome::NotEnrolled)
    );
    assert_eq!(destroy.calls(), 0);
    assert_eq!(ps_store.persist_calls(), 0);
}

#[test]
fn h1_pin_state_foreign_format_no_overwrite() {
    let (log, mut kr_store, mut ps_store, clock, server_time) =
        enroll_fixture(VaultTierPolicy::Standard);

    // Place a V1 pin_state.bin starting with "ATAGOPIN".
    let mut v1_bytes = PIN_STATE_V1_MAGIC.to_vec();
    v1_bytes.extend_from_slice(&[0xAA; 24]);
    ps_store.set_raw(Some(v1_bytes.clone()));

    let secret = FixedSecret::new(device_secret_bytes());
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

    let mut out = [0u8; 96];
    let res = gate.unlock_into(
        OWNER_ID,
        OWNER_PIN,
        &mut out,
        false,
        &secret,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert_eq!(res, Err(VaultV2Error::LegacyPinState));
    // Must NEVER overwrite the V1 file.
    assert_eq!(ps_store.raw(), Some(v1_bytes));
    assert_eq!(ps_store.persist_calls(), 0);

    // Also verify valid-MAC unknown-version V2 pin_state returns PinStateUnsupported without overwrite.
    let mut future_bytes = Vec::new();
    future_bytes.extend_from_slice(&PIN_STATE_MAGIC);
    future_bytes.extend_from_slice(&(PIN_STATE_VERSION + 1).to_be_bytes());
    future_bytes.extend_from_slice(&TENANT.0);
    future_bytes.extend_from_slice(&DEVICE.0);
    future_bytes.resize(PIN_STATE_HEADER_LEN + 10, 0);
    let mac_key = blake3::derive_key("ATAGO_PIN_STATE_V2:", &device_secret_bytes());
    let mac = blake3::keyed_hash(&mac_key, &future_bytes);
    future_bytes.extend_from_slice(mac.as_bytes());
    assert_eq!(
        decode_pin_state(&future_bytes, &device_secret_bytes(), TENANT, DEVICE),
        LoadedPinState::UnsupportedVersion
    );
}

#[test]
fn h1_mixed_generation_refused() {
    assert_eq!(
        detect_generation(false, false, PinStateMagic::Absent),
        KeyringGeneration::NotEnrolled
    );
    assert_eq!(
        detect_generation(true, false, PinStateMagic::Absent),
        KeyringGeneration::V1
    );
    assert_eq!(
        detect_generation(false, true, PinStateMagic::V2),
        KeyringGeneration::V2
    );
    assert_eq!(
        detect_generation(false, true, PinStateMagic::V1),
        KeyringGeneration::LegacyPinState
    );
    assert_eq!(
        detect_generation(true, true, PinStateMagic::Absent),
        KeyringGeneration::MixedGenerations
    );
    assert_eq!(
        detect_generation(true, false, PinStateMagic::V2),
        KeyringGeneration::MixedGenerations
    );
    // Gate refuses mixed generation before touching stores or Argon2.
    let (log, mut kr_store, mut ps_store, clock, server_time) =
        enroll_fixture(VaultTierPolicy::Standard);
    let secret = FixedSecret::new(device_secret_bytes());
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
    let mut out = [0u8; 96];
    let res = gate.unlock_into(
        OWNER_ID,
        OWNER_PIN,
        &mut out,
        true,
        &secret,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert_eq!(res, Err(VaultV2Error::MixedGenerations));
    assert!(kr_store.load_bytes().unwrap().is_some());
    assert!(ps_store.load_bytes().unwrap().is_some());
}
