//! H1-alpha tests: write-ahead ordering, pre-verification failures, per-actor isolation,
//! device spray 15/16/17/18 schedule, BackoffOnly never wipes, HighValue global 5x wipe,
//! and WipeAfter(10) policy gate.

mod h1_fakes;

use atago_core::argon2id::KdfParams;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::clock::FakeMonotonicClock;
use atago_core::vault_v2::error::{DestroyError, VaultV2Error};
use atago_core::vault_v2::keyring_ops::{enroll_cashier, enroll_owner};
use atago_core::vault_v2::pin_gate::PinGate;
use atago_core::vault_v2::pin_machine::{actor_backoff_ms, device_spray_backoff_ms};
use atago_core::vault_v2::pin_policy::{resolve_policy, RequestedPinPolicy};
use atago_core::vault_v2::pin_state_codec::decode_pin_state;
use atago_core::vault_v2::ports::NoRecoveryRegistered;
use atago_core::vault_v2::types::{DestroyOutcome, LoadedPinState, PinGateOutcome};
use h1_fakes::{
    actor_seed_bytes, dek_main_bytes, device_secret_bytes, DeterministicEntropy, FailingSecret,
    FakeServerTime, FixedSecret, SpyDestroyPort, SpyEvent, SpyKeyringStore, SpyLog,
    SpyPinStateStore, CASHIER_A_ID, CASHIER_A_PIN, DEVICE, OWNER_ID, OWNER_PIN, TENANT, WRONG_PIN,
};

fn setup_with_cashier(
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
    let clock = FakeMonotonicClock::new(1_000_000);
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
    enroll_cashier(
        TENANT,
        DEVICE,
        CASHIER_A_ID,
        CASHIER_A_PIN,
        &actor_seed_bytes(0xB0),
        &dek_main_bytes(),
        KdfParams::hardware_tier(),
        tier,
        &secret,
        &mut entropy,
        &mut kr_store,
    )
    .unwrap();
    log.take();
    ps_store.reset_persist_counter();
    (log, kr_store, ps_store, clock, server_time)
}

#[test]
fn h1_write_ahead_order_and_reset_persist_fail() {
    let (log, mut kr_store, mut ps_store, clock, server_time) =
        setup_with_cashier(VaultTierPolicy::Standard);
    let secret = FixedSecret::with_log(device_secret_bytes(), log.clone_handle());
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
    assert_eq!(res, Ok(PinGateOutcome::Unlocked { len: 96 }));

    // Verify exact write-ahead sequence: PinStatePersist(1) before reset PinStatePersist(0).
    let events = log.take();
    let persists: Vec<u16> = events
        .iter()
        .filter_map(|e| match e {
            SpyEvent::PinStatePersist {
                device_failed_count,
                ..
            } => Some(*device_failed_count),
            _ => None,
        })
        .collect();
    assert_eq!(persists, vec![1, 0]);

    // If reset persist (call index 1) fails -> StateWriteFailed AND destination buffer zeroized!
    ps_store.reset_persist_counter();
    ps_store.fail_on_persist_call(1);
    let mut out2 = [0xFFu8; 96];
    let res2 = gate.unlock_into(
        OWNER_ID,
        OWNER_PIN,
        &mut out2,
        false,
        &secret,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert_eq!(res2, Err(VaultV2Error::StateWriteFailed));
    assert!(
        out2.iter().all(|&b| b == 0),
        "buffer must be zeroized on reset persist fail"
    );
}

#[test]
fn h1_pre_verification_not_counted_and_persist_fail_blocks_argon2() {
    let (log, mut kr_store, mut ps_store, clock, server_time) =
        setup_with_cashier(VaultTierPolicy::Standard);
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

    // DeviceSecretUnavailable -> pre-verification error, 0 persist.
    let mut out = [0u8; 96];
    let res = gate.unlock_into(
        OWNER_ID,
        OWNER_PIN,
        &mut out,
        false,
        &FailingSecret,
        &clock,
        &server_time,
        &mut kr_store,
        &mut ps_store,
        &mut destroy,
    );
    assert_eq!(res, Err(VaultV2Error::DeviceSecretUnavailable));
    assert_eq!(ps_store.persist_calls(), 0);

    // Write-ahead persist failure -> StateWriteFailed before Argon2, buffer stays zeroed.
    let secret = FixedSecret::new(device_secret_bytes());
    ps_store.fail_on_persist_call(0);
    let res2 = gate.unlock_into(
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
    assert_eq!(res2, Err(VaultV2Error::StateWriteFailed));
    assert!(out.iter().all(|&b| b == 0));
}

#[test]
fn h1_per_actor_isolation_and_backoff_only_never_wipes() {
    let (log, mut kr_store, mut ps_store, clock, server_time) =
        setup_with_cashier(VaultTierPolicy::Standard);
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

    // Fail Cashier A 3 times -> triggers 30s actor backoff for Cashier A.
    let mut out_c = [0u8; 64];
    for i in 0..3 {
        let r = gate.unlock_into(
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
        if i < 2 {
            assert_eq!(r, Ok(PinGateOutcome::WrongPin { backoff_ms: 0 }));
        } else {
            assert_eq!(r, Ok(PinGateOutcome::WrongPin { backoff_ms: 30_000 }));
        }
    }

    // Owner is NOT locked by Cashier A's failures!
    let mut out_o = [0u8; 96];
    let r_owner = gate.unlock_into(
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
    );
    assert_eq!(r_owner, Ok(PinGateOutcome::Unlocked { len: 96 }));

    // Cashier A's own entry was NOT reset by Owner's successful unlock!
    let st_raw = ps_store.raw().unwrap();
    let LoadedPinState::Valid(st) =
        decode_pin_state(&st_raw, &device_secret_bytes(), TENANT, DEVICE)
    else {
        panic!("expected valid state");
    };
    assert_eq!(st.device_failed_count, 0);
    let cashier_entry = st
        .actors
        .iter()
        .find(|a| a.actor_id == CASHIER_A_ID)
        .unwrap();
    assert_eq!(cashier_entry.failed_count, 3);
    assert!(!kr_store.was_wiped());
    assert_eq!(destroy.calls(), 0);
}

#[test]
fn h1_device_spray_schedule_and_actor_backoff_schedule() {
    assert_eq!(actor_backoff_ms(0), 0);
    assert_eq!(actor_backoff_ms(1), 0);
    assert_eq!(actor_backoff_ms(2), 0);
    assert_eq!(actor_backoff_ms(3), 30_000);
    assert_eq!(actor_backoff_ms(4), 120_000);
    assert_eq!(actor_backoff_ms(5), 600_000);
    assert_eq!(actor_backoff_ms(6), 3_600_000);
    assert_eq!(actor_backoff_ms(7), 14_400_000);
    assert_eq!(actor_backoff_ms(100), 14_400_000);

    assert_eq!(device_spray_backoff_ms(14), 0);
    assert_eq!(device_spray_backoff_ms(15), 300_000);
    assert_eq!(device_spray_backoff_ms(16), 1_800_000);
    assert_eq!(device_spray_backoff_ms(17), 3_600_000);
    assert_eq!(device_spray_backoff_ms(18), 14_400_000);
    assert_eq!(device_spray_backoff_ms(50), 14_400_000);
}

#[test]
fn h1_hv_global_5_fifth_correct_unlocks_and_fifth_wrong_wipes() {
    // Case A: 4 wrong then 5th CORRECT still unlocks!
    let (log, mut kr_store, mut ps_store, clock, server_time) =
        setup_with_cashier(VaultTierPolicy::HighValue);
    let secret = FixedSecret::new(device_secret_bytes());
    let mut destroy = SpyDestroyPort::new(Ok(DestroyOutcome::Unsupported), log.clone_handle());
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

    let mut out_o = [0u8; 96];
    let mut out_c = [0u8; 64];
    for _ in 0..2 {
        assert!(matches!(
            gate.unlock_into(
                OWNER_ID,
                WRONG_PIN,
                &mut out_o,
                false,
                &secret,
                &clock,
                &server_time,
                &mut kr_store,
                &mut ps_store,
                &mut destroy,
            ),
            Ok(PinGateOutcome::WrongPin { backoff_ms: 0 })
        ));
        assert!(matches!(
            gate.unlock_into(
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
            ),
            Ok(PinGateOutcome::WrongPin { backoff_ms: 0 })
        ));
    }
    // 5th attempt with CORRECT PIN must unlock and reset counter.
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
    assert!(!kr_store.was_wiped());
    assert_eq!(destroy.calls(), 0);

    // Case B: 5 consecutive wrong -> wipes keyring, calls destroy (Unsupported is NOT an error).
    for i in 0..5 {
        let r = gate.unlock_into(
            OWNER_ID,
            WRONG_PIN,
            &mut out_o,
            false,
            &secret,
            &clock,
            &server_time,
            &mut kr_store,
            &mut ps_store,
            &mut destroy,
        );
        if i < 4 {
            assert_eq!(r, Ok(PinGateOutcome::WrongPin { backoff_ms: 0 }));
        } else {
            match r {
                Ok(PinGateOutcome::Wiped(summary)) => {
                    assert_eq!(summary.destroy_outcome, DestroyOutcome::Unsupported);
                }
                other => panic!("expected Wiped(Unsupported), got {other:?}"),
            }
        }
    }
    assert!(kr_store.was_wiped());
    assert_eq!(destroy.calls(), 1);
    // pin_state.bin is NEVER deleted by wipe.
    assert!(ps_store.raw().is_some());

    // Case C: IoFailure on destroy returns WipeFailed, and boot reconciliation retries destroy!
    let (log2, mut kr_store2, mut ps_store2, clock2, server_time2) =
        setup_with_cashier(VaultTierPolicy::HighValue);
    let mut destroy_fail = SpyDestroyPort::new(Err(DestroyError::IoFailure), log2.clone_handle());
    for i in 0..5 {
        let r = gate.unlock_into(
            OWNER_ID,
            WRONG_PIN,
            &mut out_o,
            false,
            &secret,
            &clock2,
            &server_time2,
            &mut kr_store2,
            &mut ps_store2,
            &mut destroy_fail,
        );
        if i == 4 {
            assert_eq!(r, Err(VaultV2Error::WipeFailed));
        }
    }
    // On next boot, keyring is gone but pin_state has device_failed_count >= 5 -> reconciles wipe!
    let mut destroy_ok =
        SpyDestroyPort::new(Ok(DestroyOutcome::AlreadyAbsent), log2.clone_handle());
    let rec = gate.unlock_into(
        OWNER_ID,
        OWNER_PIN,
        &mut out_o,
        false,
        &secret,
        &clock2,
        &server_time2,
        &mut kr_store2,
        &mut ps_store2,
        &mut destroy_ok,
    );
    assert!(matches!(rec, Ok(PinGateOutcome::Wiped(_))));
    assert_eq!(destroy_ok.calls(), 1);
}

#[test]
fn h1_wipeafter10_requires_recovery() {
    // HighValue rejects BackoffOnly and WipeAfter(10), accepts WipeAfter(5).
    assert!(resolve_policy(
        VaultTierPolicy::HighValue,
        RequestedPinPolicy::BackoffOnly,
        &NoRecoveryRegistered
    )
    .is_err());
    assert!(resolve_policy(
        VaultTierPolicy::HighValue,
        RequestedPinPolicy::WipeAfter(10),
        &NoRecoveryRegistered
    )
    .is_err());
    assert!(resolve_policy(
        VaultTierPolicy::HighValue,
        RequestedPinPolicy::WipeAfter(5),
        &NoRecoveryRegistered
    )
    .is_ok());

    // Standard rejects WipeAfter(10) when no recovery is registered.
    assert_eq!(
        resolve_policy(
            VaultTierPolicy::Standard,
            RequestedPinPolicy::WipeAfter(10),
            &NoRecoveryRegistered
        ),
        Err(VaultV2Error::RecoveryRequiredForWipeAfter10)
    );
    // Rejects invalid n not in {5, 10}.
    assert!(resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::WipeAfter(7),
        &NoRecoveryRegistered
    )
    .is_err());
    // Accepts BackoffOnly.
    assert!(resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
        &NoRecoveryRegistered
    )
    .is_ok());
}
